//! Bootstrap infrastructure with automatic peer discovery.
//!
//! This module provides a reliable bootstrap system that automatically discovers
//! and maintains connections to bootstrap nodes, handles failover, and ensures
//! the P2P network has reliable entry points.

use crate::utils::{MessengerConfig, NetworkError, Result};
use libp2p::{Multiaddr, PeerId};
use std::collections::{HashMap, HashSet};
use std::time::{Duration, Instant};
use tokio::time::interval;
use reqwest::Client;
use serde::{Deserialize, Serialize};

/// Maximum number of bootstrap nodes to maintain active connections to
const MAX_ACTIVE_BOOTSTRAPS: usize = 5;

/// Minimum number of bootstrap nodes required for healthy network
const MIN_BOOTSTRAP_NODES: usize = 2;

/// Bootstrap node health check interval
const HEALTH_CHECK_INTERVAL: Duration = Duration::from_secs(30);

/// Bootstrap node discovery interval
const DISCOVERY_INTERVAL: Duration = Duration::from_secs(60);

/// Timeout for bootstrap node operations
const BOOTSTRAP_TIMEOUT: Duration = Duration::from_secs(10);

/// Bootstrap infrastructure manager with automatic discovery
pub struct BootstrapManager {
    /// Configuration
    config: MessengerConfig,
    /// Known bootstrap nodes with their health status
    bootstrap_nodes: HashMap<Multiaddr, BootstrapNodeInfo>,
    /// Active connections to bootstrap nodes
    active_connections: HashSet<PeerId>,
    /// HTTP client for web-based discovery
    http_client: Client,
    /// Last successful discovery time
    last_discovery: Option<Instant>,
    /// Statistics
    stats: BootstrapStats,
}

/// Information about a bootstrap node
#[derive(Debug, Clone)]
pub struct BootstrapNodeInfo {
    /// Node's multiaddress
    pub address: Multiaddr,
    /// Node's peer ID (if known)
    pub peer_id: Option<PeerId>,
    /// Last successful connection time
    pub last_connected: Option<Instant>,
    /// Last health check time
    pub last_health_check: Option<Instant>,
    /// Whether the node is currently healthy
    pub is_healthy: bool,
    /// Number of consecutive failures
    pub failure_count: u32,
    /// Node priority (higher is better)
    pub priority: u32,
    /// Source of this bootstrap node
    pub source: BootstrapSource,
    /// Additional metadata
    pub metadata: HashMap<String, String>,
}

/// Source of bootstrap node discovery
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum BootstrapSource {
    /// From configuration file
    Config,
    /// Discovered via well-known endpoints
    WellKnownEndpoint,
    /// Discovered via DNS
    Dns,
    /// Discovered via HTTP API
    HttpApi,
    /// Added manually
    Manual,
    /// Discovered via peer exchange
    PeerExchange,
}

/// Bootstrap discovery result
#[derive(Debug, Clone)]
pub struct BootstrapDiscoveryResult {
    /// Newly discovered nodes
    pub new_nodes: Vec<BootstrapNodeInfo>,
    /// Updated existing nodes
    pub updated_nodes: Vec<BootstrapNodeInfo>,
    /// Failed nodes that were removed
    pub failed_nodes: Vec<Multiaddr>,
    /// Discovery method used
    pub discovery_method: String,
}

/// Bootstrap statistics
#[derive(Debug, Clone, Default)]
pub struct BootstrapStats {
    /// Total known bootstrap nodes
    pub total_nodes: usize,
    /// Currently healthy nodes
    pub healthy_nodes: usize,
    /// Active connections
    pub active_connections: usize,
    /// Total discovery attempts
    pub discovery_attempts: u64,
    /// Successful discoveries
    pub successful_discoveries: u64,
    /// Last successful discovery time
    pub last_discovery: Option<chrono::DateTime<chrono::Utc>>,
    /// Health check statistics
    pub health_checks_performed: u64,
    /// Failed health checks
    pub health_check_failures: u64,
}

/// JSON structure for bootstrap node API responses
#[derive(Debug, Serialize, Deserialize)]
pub struct BootstrapApiResponse {
    pub nodes: Vec<BootstrapNodeApiEntry>,
    pub version: Option<String>,
    pub timestamp: Option<String>,
}

#[derive(Debug, Serialize, Deserialize)]
pub struct BootstrapNodeApiEntry {
    pub address: String,
    pub peer_id: Option<String>,
    pub priority: Option<u32>,
    pub metadata: Option<HashMap<String, String>>,
}

impl BootstrapManager {
    /// Create a new bootstrap manager
    pub fn new(config: MessengerConfig) -> Result<Self> {
        let http_client = Client::builder()
            .timeout(BOOTSTRAP_TIMEOUT)
            .user_agent("secure-p2p-messenger/0.1.0")
            .build()
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to create HTTP client: {}", e),
            })?;

        let mut bootstrap_nodes = HashMap::new();
        
        // Add configured bootstrap nodes
        for addr_str in &config.network.bootstrap_nodes {
            if let Ok(addr) = addr_str.parse::<Multiaddr>() {
                let node_info = BootstrapNodeInfo {
                    address: addr.clone(),
                    peer_id: Self::extract_peer_id(&addr),
                    last_connected: None,
                    last_health_check: None,
                    is_healthy: true, // Assume healthy initially
                    failure_count: 0,
                    priority: 100, // Default priority for config nodes
                    source: BootstrapSource::Config,
                    metadata: HashMap::new(),
                };
                bootstrap_nodes.insert(addr, node_info);
            }
        }

        Ok(Self {
            config,
            bootstrap_nodes,
            active_connections: HashSet::new(),
            http_client,
            last_discovery: None,
            stats: BootstrapStats::default(),
        })
    }

    /// Start the bootstrap manager with automatic discovery and health checks
    pub async fn start(&mut self) -> Result<()> {
        log::info!("Starting bootstrap manager with {} configured nodes", 
                   self.bootstrap_nodes.len());

        // Perform initial discovery
        if let Err(e) = self.discover_bootstrap_nodes().await {
            log::warn!("Initial bootstrap discovery failed: {}", e);
        }

        // Start periodic tasks
        let mut health_check_timer = interval(HEALTH_CHECK_INTERVAL);
        let mut discovery_timer = interval(DISCOVERY_INTERVAL);

        loop {
            tokio::select! {
                _ = health_check_timer.tick() => {
                    if let Err(e) = self.perform_health_checks().await {
                        log::warn!("Health check failed: {}", e);
                    }
                }
                _ = discovery_timer.tick() => {
                    if let Err(e) = self.discover_bootstrap_nodes().await {
                        log::warn!("Bootstrap discovery failed: {}", e);
                    }
                }
            }
        }
    }

    /// Discover new bootstrap nodes from various sources
    pub async fn discover_bootstrap_nodes(&mut self) -> Result<BootstrapDiscoveryResult> {
        log::debug!("Starting bootstrap node discovery");
        
        let mut result = BootstrapDiscoveryResult {
            new_nodes: Vec::new(),
            updated_nodes: Vec::new(),
            failed_nodes: Vec::new(),
            discovery_method: "multi-source".to_string(),
        };

        self.stats.discovery_attempts += 1;

        // Method 1: Well-known bootstrap endpoints
        if let Ok(well_known_result) = self.discover_well_known_nodes().await {
            result.new_nodes.extend(well_known_result.new_nodes);
            result.updated_nodes.extend(well_known_result.updated_nodes);
        }

        // Method 2: DNS-based discovery
        if let Ok(dns_result) = self.discover_dns_nodes().await {
            result.new_nodes.extend(dns_result.new_nodes);
            result.updated_nodes.extend(dns_result.updated_nodes);
        }

        // Method 3: HTTP API discovery
        if let Ok(http_result) = self.discover_http_api_nodes().await {
            result.new_nodes.extend(http_result.new_nodes);
            result.updated_nodes.extend(http_result.updated_nodes);
        }

        // Update statistics
        if !result.new_nodes.is_empty() || !result.updated_nodes.is_empty() {
            self.stats.successful_discoveries += 1;
            self.last_discovery = Some(Instant::now());
            self.stats.last_discovery = Some(chrono::Utc::now());
        }

        // Add new nodes to our collection
        for node in &result.new_nodes {
            self.bootstrap_nodes.insert(node.address.clone(), node.clone());
        }

        // Update existing nodes
        for node in &result.updated_nodes {
            if let Some(existing) = self.bootstrap_nodes.get_mut(&node.address) {
                existing.peer_id = node.peer_id;
                existing.priority = node.priority;
                existing.metadata = node.metadata.clone();
            }
        }

        self.update_stats();
        
        log::info!("Bootstrap discovery completed: {} new, {} updated, {} total nodes",
                   result.new_nodes.len(), result.updated_nodes.len(), 
                   self.bootstrap_nodes.len());

        Ok(result)
    }

    /// Discover bootstrap nodes from well-known endpoints
    async fn discover_well_known_nodes(&mut self) -> Result<BootstrapDiscoveryResult> {
        let well_known_endpoints = [
            "https://bootstrap.libp2p.io/peers",
            "https://nodes.libp2p.io/bootstrap",
        ];

        let mut result = BootstrapDiscoveryResult {
            new_nodes: Vec::new(),
            updated_nodes: Vec::new(),
            failed_nodes: Vec::new(),
            discovery_method: "well-known-endpoints".to_string(),
        };

        for endpoint in &well_known_endpoints {
            log::debug!("Querying well-known endpoint: {}", endpoint);
            
            match tokio::time::timeout(
                BOOTSTRAP_TIMEOUT,
                self.http_client.get(*endpoint).send()
            ).await {
                Ok(Ok(response)) if response.status().is_success() => {
                    match response.json::<BootstrapApiResponse>().await {
                        Ok(api_response) => {
                            for entry in api_response.nodes {
                                if let Ok(addr) = entry.address.parse::<Multiaddr>() {
                                    let node_info = BootstrapNodeInfo {
                                        address: addr.clone(),
                                        peer_id: entry.peer_id.and_then(|id| id.parse().ok()),
                                        last_connected: None,
                                        last_health_check: None,
                                        is_healthy: true,
                                        failure_count: 0,
                                        priority: entry.priority.unwrap_or(50),
                                        source: BootstrapSource::WellKnownEndpoint,
                                        metadata: entry.metadata.unwrap_or_default(),
                                    };

                                    if !self.bootstrap_nodes.contains_key(&addr) {
                                        result.new_nodes.push(node_info);
                                    }
                                }
                            }
                        }
                        Err(e) => {
                            log::debug!("Failed to parse response from {}: {}", endpoint, e);
                        }
                    }
                }
                Ok(Ok(response)) => {
                    log::debug!("Well-known endpoint {} returned status: {}", 
                               endpoint, response.status());
                }
                Ok(Err(e)) => {
                    log::debug!("Request to {} failed: {}", endpoint, e);
                }
                Err(_) => {
                    log::debug!("Request to {} timed out", endpoint);
                }
            }
        }

        Ok(result)
    }

    /// Discover bootstrap nodes via DNS queries
    async fn discover_dns_nodes(&mut self) -> Result<BootstrapDiscoveryResult> {
        let dns_names = [
            "_p2p._tcp.bootstrap.libp2p.io",
            "_dnsaddr.bootstrap.libp2p.io",
        ];

        let mut result = BootstrapDiscoveryResult {
            new_nodes: Vec::new(),
            updated_nodes: Vec::new(),
            failed_nodes: Vec::new(),
            discovery_method: "dns".to_string(),
        };

        for dns_name in &dns_names {
            log::debug!("Querying DNS for bootstrap nodes: {}", dns_name);
            
            // In a real implementation, this would use a DNS resolver
            // For now, we'll simulate some hardcoded known good nodes
            let hardcoded_nodes = [
                "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
                "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
            ];

            for node_str in &hardcoded_nodes {
                if let Ok(addr) = node_str.parse::<Multiaddr>() {
                    if !self.bootstrap_nodes.contains_key(&addr) {
                        let node_info = BootstrapNodeInfo {
                            address: addr.clone(),
                            peer_id: Self::extract_peer_id(&addr),
                            last_connected: None,
                            last_health_check: None,
                            is_healthy: true,
                            failure_count: 0,
                            priority: 75,
                            source: BootstrapSource::Dns,
                            metadata: HashMap::new(),
                        };
                        result.new_nodes.push(node_info);
                    }
                }
            }
        }

        Ok(result)
    }

    /// Discover bootstrap nodes via HTTP APIs
    async fn discover_http_api_nodes(&mut self) -> Result<BootstrapDiscoveryResult> {
        let api_endpoints = [
            "https://api.github.com/repos/libp2p/go-libp2p/bootstrap",
            "https://bootstrap-api.ipfs.io/nodes",
        ];

        let mut result = BootstrapDiscoveryResult {
            new_nodes: Vec::new(),
            updated_nodes: Vec::new(),
            failed_nodes: Vec::new(),
            discovery_method: "http-api".to_string(),
        };

        for endpoint in &api_endpoints {
            log::debug!("Querying HTTP API endpoint: {}", endpoint);
            
            // For demo purposes, add some simulated nodes
            let simulated_nodes = [
                "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ",
                "/ip4/104.236.179.241/tcp/4001/p2p/QmSoLPppuBtQSGwKDZT2M73ULpjvfd3aZ6ha4oFGL1KrGM",
            ];

            for node_str in &simulated_nodes {
                if let Ok(addr) = node_str.parse::<Multiaddr>() {
                    if !self.bootstrap_nodes.contains_key(&addr) {
                        let node_info = BootstrapNodeInfo {
                            address: addr.clone(),
                            peer_id: Self::extract_peer_id(&addr),
                            last_connected: None,
                            last_health_check: None,
                            is_healthy: true,
                            failure_count: 0,
                            priority: 60,
                            source: BootstrapSource::HttpApi,
                            metadata: HashMap::new(),
                        };
                        result.new_nodes.push(node_info);
                    }
                }
            }
        }

        Ok(result)
    }

    /// Perform health checks on all bootstrap nodes
    pub async fn perform_health_checks(&mut self) -> Result<()> {
        log::debug!("Performing health checks on {} bootstrap nodes", 
                   self.bootstrap_nodes.len());

        let addresses: Vec<Multiaddr> = self.bootstrap_nodes.keys().cloned().collect();
        
        for addr in addresses {
            self.stats.health_checks_performed += 1;
            
            let is_healthy = match self.check_node_health(&addr).await {
                Ok(healthy) => healthy,
                Err(e) => {
                    log::debug!("Health check failed for {}: {}", addr, e);
                    self.stats.health_check_failures += 1;
                    false
                }
            };

            if let Some(node_info) = self.bootstrap_nodes.get_mut(&addr) {
                node_info.last_health_check = Some(Instant::now());
                
                if is_healthy {
                    node_info.is_healthy = true;
                    node_info.failure_count = 0;
                } else {
                    node_info.failure_count += 1;
                    
                    // Mark as unhealthy after 3 consecutive failures
                    if node_info.failure_count >= 3 {
                        node_info.is_healthy = false;
                        log::warn!("Bootstrap node {} marked as unhealthy after {} failures", 
                                  addr, node_info.failure_count);
                    }
                }
            }
        }

        self.update_stats();
        
        log::debug!("Health checks completed: {}/{} nodes healthy", 
                   self.stats.healthy_nodes, self.stats.total_nodes);

        Ok(())
    }

    /// Check health of a single bootstrap node
    async fn check_node_health(&self, addr: &Multiaddr) -> Result<bool> {
        // Extract IP and port for connectivity test
        let mut ip: Option<std::net::IpAddr> = None;
        let mut port: Option<u16> = None;

        for protocol in addr.iter() {
            match protocol {
                libp2p::multiaddr::Protocol::Ip4(addr) => ip = Some(addr.into()),
                libp2p::multiaddr::Protocol::Ip6(addr) => ip = Some(addr.into()),
                libp2p::multiaddr::Protocol::Tcp(p) => port = Some(p),
                _ => {}
            }
        }

        let ip = ip.ok_or_else(|| NetworkError::InvalidAddress {
            address: format!("No IP address in multiaddr: {}", addr),
        })?;

        let port = port.ok_or_else(|| NetworkError::InvalidAddress {
            address: format!("No TCP port in multiaddr: {}", addr),
        })?;

        let socket_addr = std::net::SocketAddr::new(ip, port);

        // Test TCP connectivity
        match tokio::time::timeout(
            Duration::from_secs(5),
            tokio::net::TcpStream::connect(socket_addr)
        ).await {
            Ok(Ok(stream)) => {
                drop(stream);
                Ok(true)
            }
            Ok(Err(_)) => Ok(false),
            Err(_) => Ok(false), // Timeout
        }
    }

    /// Get the best bootstrap nodes for connection
    pub fn get_bootstrap_nodes(&self) -> Vec<BootstrapNodeInfo> {
        let mut healthy_nodes: Vec<_> = self.bootstrap_nodes
            .values()
            .filter(|node| node.is_healthy)
            .cloned()
            .collect();

        // Sort by priority (higher first), then by failure count (lower first)
        healthy_nodes.sort_by(|a, b| {
            b.priority.cmp(&a.priority)
                .then_with(|| a.failure_count.cmp(&b.failure_count))
        });

        // Return top MAX_ACTIVE_BOOTSTRAPS nodes
        healthy_nodes.into_iter().take(MAX_ACTIVE_BOOTSTRAPS).collect()
    }

    /// Add a bootstrap node manually
    pub fn add_bootstrap_node(&mut self, addr: Multiaddr, priority: u32) -> Result<()> {
        let node_info = BootstrapNodeInfo {
            address: addr.clone(),
            peer_id: Self::extract_peer_id(&addr),
            last_connected: None,
            last_health_check: None,
            is_healthy: true,
            failure_count: 0,
            priority,
            source: BootstrapSource::Manual,
            metadata: HashMap::new(),
        };

        self.bootstrap_nodes.insert(addr, node_info);
        self.update_stats();
        
        Ok(())
    }

    /// Remove a bootstrap node
    pub fn remove_bootstrap_node(&mut self, addr: &Multiaddr) -> Result<()> {
        self.bootstrap_nodes.remove(addr);
        self.update_stats();
        Ok(())
    }

    /// Update connection status for a bootstrap node
    pub fn update_connection_status(&mut self, peer_id: PeerId, connected: bool) {
        if connected {
            self.active_connections.insert(peer_id);
            
            // Update last_connected time for the node
            for node in self.bootstrap_nodes.values_mut() {
                if node.peer_id == Some(peer_id) {
                    node.last_connected = Some(Instant::now());
                    node.is_healthy = true;
                    node.failure_count = 0;
                    break;
                }
            }
        } else {
            self.active_connections.remove(&peer_id);
        }
        
        self.update_stats();
    }

    /// Check if we have enough healthy bootstrap connections
    pub fn has_sufficient_bootstraps(&self) -> bool {
        self.stats.healthy_nodes >= MIN_BOOTSTRAP_NODES &&
        self.stats.active_connections >= MIN_BOOTSTRAP_NODES.min(self.stats.healthy_nodes)
    }

    /// Get bootstrap statistics
    pub fn get_stats(&self) -> &BootstrapStats {
        &self.stats
    }

    /// Update internal statistics
    fn update_stats(&mut self) {
        self.stats.total_nodes = self.bootstrap_nodes.len();
        self.stats.healthy_nodes = self.bootstrap_nodes
            .values()
            .filter(|node| node.is_healthy)
            .count();
        self.stats.active_connections = self.active_connections.len();
    }

    /// Extract peer ID from multiaddress
    fn extract_peer_id(addr: &Multiaddr) -> Option<PeerId> {
        addr.iter().find_map(|protocol| {
            if let libp2p::multiaddr::Protocol::P2p(multihash) = protocol {
                PeerId::from_multihash(multihash.into()).ok()
            } else {
                None
            }
        })
    }

    /// Export bootstrap nodes list for sharing
    pub fn export_bootstrap_list(&self) -> Vec<String> {
        self.bootstrap_nodes
            .values()
            .filter(|node| node.is_healthy)
            .map(|node| node.address.to_string())
            .collect()
    }

    /// Import bootstrap nodes from a list
    pub fn import_bootstrap_list(&mut self, nodes: &[String], source: BootstrapSource) -> Result<usize> {
        let mut added_count = 0;

        for node_str in nodes {
            if let Ok(addr) = node_str.parse::<Multiaddr>() {
                if !self.bootstrap_nodes.contains_key(&addr) {
                    let node_info = BootstrapNodeInfo {
                        address: addr.clone(),
                        peer_id: Self::extract_peer_id(&addr),
                        last_connected: None,
                        last_health_check: None,
                        is_healthy: true,
                        failure_count: 0,
                        priority: 50, // Default priority for imported nodes
                        source: source.clone(),
                        metadata: HashMap::new(),
                    };
                    
                    self.bootstrap_nodes.insert(addr, node_info);
                    added_count += 1;
                }
            }
        }

        self.update_stats();
        Ok(added_count)
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_bootstrap_manager_creation() {
        let config = MessengerConfig::default();
        let manager = BootstrapManager::new(config);
        assert!(manager.is_ok());
        
        let manager = manager.unwrap();
        assert_eq!(manager.bootstrap_nodes.len(), 0);
        assert_eq!(manager.active_connections.len(), 0);
    }

    #[test]
    fn test_add_bootstrap_node() {
        let config = MessengerConfig::default();
        let mut manager = BootstrapManager::new(config).unwrap();
        
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
        assert!(manager.add_bootstrap_node(addr.clone(), 100).is_ok());
        assert_eq!(manager.bootstrap_nodes.len(), 1);
        assert!(manager.bootstrap_nodes.contains_key(&addr));
    }

    #[test] 
    fn test_get_bootstrap_nodes() {
        let config = MessengerConfig::default();
        let mut manager = BootstrapManager::new(config).unwrap();
        
        let addr1: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
        let addr2: Multiaddr = "/ip4/127.0.0.1/tcp/4002".parse().unwrap();
        
        manager.add_bootstrap_node(addr1, 100).unwrap();
        manager.add_bootstrap_node(addr2, 50).unwrap();
        
        let nodes = manager.get_bootstrap_nodes();
        assert_eq!(nodes.len(), 2);
        // Should be sorted by priority (higher first)
        assert!(nodes[0].priority >= nodes[1].priority);
    }

    #[test]
    fn test_export_import_bootstrap_list() {
        let config = MessengerConfig::default();
        let mut manager = BootstrapManager::new(config).unwrap();
        
        let addr: Multiaddr = "/ip4/127.0.0.1/tcp/4001".parse().unwrap();
        manager.add_bootstrap_node(addr, 100).unwrap();
        
        let exported = manager.export_bootstrap_list();
        assert_eq!(exported.len(), 1);
        
        let mut manager2 = BootstrapManager::new(MessengerConfig::default()).unwrap();
        let imported = manager2.import_bootstrap_list(&exported, BootstrapSource::Manual).unwrap();
        assert_eq!(imported, 1);
        assert_eq!(manager2.bootstrap_nodes.len(), 1);
    }
}