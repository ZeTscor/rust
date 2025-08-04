//! Peer discovery implementation for the secure P2P messenger.
//!
//! This module provides various peer discovery mechanisms including mDNS for
//! local network discovery, Kademlia DHT for global discovery, and relay nodes
//! for NAT traversal.

use crate::utils::{MessengerConfig, NetworkError, Result};
use libp2p::{Multiaddr, PeerId};
use std::collections::HashSet;
use std::time::Duration;
use std::net::{IpAddr, Ipv4Addr, SocketAddr};
use tokio::time::{interval, Instant, timeout};
use reqwest::Client;

/// Peer discovery manager
pub struct DiscoveryManager {
    /// Configuration
    config: MessengerConfig,
    /// Known bootstrap nodes
    bootstrap_nodes: Vec<Multiaddr>,
    /// Discovered peers
    discovered_peers: HashSet<PeerId>,
    /// Last discovery attempt
    last_discovery: Option<Instant>,
    /// Discovery interval
    discovery_interval: Duration,
}

/// Discovery result containing peer information
#[derive(Debug, Clone)]
pub struct DiscoveryResult {
    /// Discovered peer ID
    pub peer_id: PeerId,
    /// Peer's addresses
    pub addresses: Vec<Multiaddr>,
    /// Discovery method used
    pub discovery_method: DiscoveryMethod,
    /// Discovery timestamp
    pub discovered_at: chrono::DateTime<chrono::Utc>,
}

/// Discovery methods
#[derive(Debug, Clone, PartialEq, Eq)]
pub enum DiscoveryMethod {
    /// mDNS local network discovery
    Mdns,
    /// Kademlia DHT discovery
    Kademlia,
    /// Bootstrap node
    Bootstrap,
    /// Relay discovery
    Relay,
    /// Manual peer addition
    Manual,
}

impl DiscoveryManager {
    /// Create a new discovery manager
    pub fn new(config: MessengerConfig) -> Self {
        let bootstrap_nodes = config
            .network
            .bootstrap_nodes
            .iter()
            .filter_map(|addr| addr.parse().ok())
            .collect();

        Self {
            config,
            bootstrap_nodes,
            discovered_peers: HashSet::new(),
            last_discovery: None,
            discovery_interval: Duration::from_secs(30),
        }
    }

    /// Add a bootstrap node
    pub fn add_bootstrap_node(&mut self, addr: Multiaddr) {
        self.bootstrap_nodes.push(addr);
    }

    /// Get bootstrap nodes
    pub fn bootstrap_nodes(&self) -> &[Multiaddr] {
        &self.bootstrap_nodes
    }

    /// Start periodic discovery
    pub async fn start_periodic_discovery(&mut self) -> Result<()> {
        let mut discovery_timer = interval(self.discovery_interval);

        loop {
            discovery_timer.tick().await;
            
            if let Err(e) = self.perform_discovery().await {
                log::warn!("Discovery failed: {}", e);
            }
        }
    }

    /// Perform a single discovery round
    pub async fn perform_discovery(&mut self) -> Result<Vec<DiscoveryResult>> {
        let mut results = Vec::new();
        self.last_discovery = Some(Instant::now());

        // Bootstrap discovery
        if self.config.network.bootstrap_nodes.len() > 0 {
            for addr in &self.bootstrap_nodes.clone() {
                if let Some(peer_id) = self.extract_peer_id_from_addr(addr) {
                    if !self.discovered_peers.contains(&peer_id) {
                        self.discovered_peers.insert(peer_id);
                        results.push(DiscoveryResult {
                            peer_id,
                            addresses: vec![addr.clone()],
                            discovery_method: DiscoveryMethod::Bootstrap,
                            discovered_at: chrono::Utc::now(),
                        });
                    }
                }
            }
        }

        // mDNS discovery (would be handled by libp2p in real implementation)
        if self.config.network.enable_mdns {
            // In a real implementation, this would interface with libp2p's mDNS
            log::debug!("mDNS discovery enabled but not implemented in this example");
        }

        // DHT discovery
        if self.config.network.enable_dht {
            // In a real implementation, this would interface with libp2p's Kademlia
            log::debug!("DHT discovery enabled but not implemented in this example");
        }

        // Relay discovery
        if self.config.network.enable_relay {
            for relay_addr in &self.config.network.relay_addresses {
                if let Ok(addr) = relay_addr.parse::<Multiaddr>() {
                    if let Some(peer_id) = self.extract_peer_id_from_addr(&addr) {
                        if !self.discovered_peers.contains(&peer_id) {
                            self.discovered_peers.insert(peer_id);
                            results.push(DiscoveryResult {
                                peer_id,
                                addresses: vec![addr],
                                discovery_method: DiscoveryMethod::Relay,
                                discovered_at: chrono::Utc::now(),
                            });
                        }
                    }
                }
            }
        }

        Ok(results)
    }

    /// Extract peer ID from multiaddress
    fn extract_peer_id_from_addr(&self, addr: &Multiaddr) -> Option<PeerId> {
        addr.iter().find_map(|protocol| {
            if let libp2p::multiaddr::Protocol::P2p(multihash) = protocol {
                PeerId::from_multihash(multihash.into()).ok()
            } else {
                None
            }
        })
    }

    /// Manually add a discovered peer
    pub fn add_discovered_peer(&mut self, result: DiscoveryResult) {
        self.discovered_peers.insert(result.peer_id);
    }

    /// Get all discovered peers
    pub fn discovered_peers(&self) -> &HashSet<PeerId> {
        &self.discovered_peers
    }

    /// Remove a peer from discovered set
    pub fn remove_peer(&mut self, peer_id: &PeerId) {
        self.discovered_peers.remove(peer_id);
    }

    /// Check if discovery should be performed
    pub fn should_discover(&self) -> bool {
        match self.last_discovery {
            Some(last) => last.elapsed() >= self.discovery_interval,
            None => true,
        }
    }

    /// Get discovery statistics
    pub fn stats(&self) -> DiscoveryStats {
        DiscoveryStats {
            bootstrap_nodes: self.bootstrap_nodes.len(),
            discovered_peers: self.discovered_peers.len(),
            last_discovery: self.last_discovery.map(|i| {
                chrono::Utc::now() - chrono::Duration::from_std(i.elapsed()).unwrap_or_default()
            }),
            discovery_interval: self.discovery_interval,
            mdns_enabled: self.config.network.enable_mdns,
            dht_enabled: self.config.network.enable_dht,
            relay_enabled: self.config.network.enable_relay,
        }
    }
}

/// Discovery statistics
#[derive(Debug, Clone)]
pub struct DiscoveryStats {
    /// Number of bootstrap nodes
    pub bootstrap_nodes: usize,
    /// Number of discovered peers
    pub discovered_peers: usize,
    /// Last discovery timestamp
    pub last_discovery: Option<chrono::DateTime<chrono::Utc>>,
    /// Discovery interval
    pub discovery_interval: Duration,
    /// Whether mDNS is enabled
    pub mdns_enabled: bool,
    /// Whether DHT is enabled
    pub dht_enabled: bool,
    /// Whether relay is enabled
    pub relay_enabled: bool,
}

/// NAT traversal helper
pub struct NatTraversal {
    /// Whether UPnP is enabled
    upnp_enabled: bool,
    /// Whether relay is enabled
    relay_enabled: bool,
    /// Known relay addresses
    relay_addresses: Vec<Multiaddr>,
}

impl NatTraversal {
    /// Create a new NAT traversal helper
    pub fn new(config: &MessengerConfig) -> Self {
        let relay_addresses = config
            .network
            .relay_addresses
            .iter()
            .filter_map(|addr| addr.parse().ok())
            .collect();

        Self {
            upnp_enabled: config.network.enable_upnp,
            relay_enabled: config.network.enable_relay,
            relay_addresses,
        }
    }

    /// Attempt to traverse NAT and get public addresses
    pub async fn get_public_addresses(&self) -> Result<Vec<Multiaddr>> {
        let mut public_addresses = Vec::new();

        // Try UPnP first if enabled
        if self.upnp_enabled {
            if let Ok(upnp_addrs) = self.try_upnp().await {
                public_addresses.extend(upnp_addrs);
            }
        }

        // Add relay addresses if enabled and validate them
        if self.relay_enabled && !self.relay_addresses.is_empty() {
            // Validate relay addresses before using them
            let validated_relays = self.validate_relay_addresses().await;
            public_addresses.extend(validated_relays);
        }

        // If no NAT traversal worked, try to detect external IP
        if public_addresses.is_empty() {
            if let Ok(external_ip) = self.detect_external_ip().await {
                public_addresses.push(external_ip);
            }
        }

        Ok(public_addresses)
    }

    /// Try UPnP port mapping with production-grade implementation
    async fn try_upnp(&self) -> Result<Vec<Multiaddr>> {
        log::debug!("Attempting UPnP NAT traversal");
        
        // Search for UPnP gateway with timeout to avoid hanging
        let gateway_result = timeout(
            Duration::from_secs(10),
            tokio::task::spawn_blocking(|| igd::search_gateway(Default::default()))
        ).await;
        
        let gateway = match gateway_result {
            Ok(Ok(gateway)) => {
                log::info!("Found UPnP gateway");
                gateway
            }
            Ok(Err(e)) => {
                log::warn!("UPnP gateway search failed: {}", e);
                return Err(NetworkError::NatTraversal {
                    reason: format!("UPnP gateway not found: {}", e),
                }.into());
            }
            Err(_) => {
                log::warn!("UPnP gateway search timed out");
                return Err(NetworkError::Timeout {
                    operation: "UPnP gateway search".to_string(),
                }.into());
            }
        };

        // Perform all UPnP operations in one blocking task to avoid cloning issues
        let (external_ip, mapped_addresses) = match timeout(
            Duration::from_secs(30),
            tokio::task::spawn_blocking(move || {
                // Get external IP address from gateway
                let external_ip = match gateway.get_external_ip() {
                    Ok(ip) => {
                        log::info!("UPnP detected external IP: {}", ip);
                        ip
                    }
                    Err(e) => {
                        log::warn!("Failed to get external IP via UPnP: {}", e);
                        return Err(NetworkError::NatTraversal {
                            reason: format!("Failed to get external IP: {}", e),
                        });
                    }
                };

                let listen_port = 4001; // Default libp2p port, should come from config
                let mut mapped_addresses = Vec::new();
                
                // Try TCP port mapping
                let local_addr = std::net::SocketAddr::from(([0, 0, 0, 0], listen_port));
                match gateway.add_port(
                    igd::PortMappingProtocol::TCP,
                    listen_port,
                    local_addr,
                    300, // Lease duration in seconds
                    "P2P Messenger TCP"
                ) {
                    Ok(_) => {
                        log::info!("Successfully mapped TCP port {} via UPnP", listen_port);
                        let tcp_addr = format!("/ip4/{}/tcp/{}", external_ip, listen_port);
                        if let Ok(multiaddr) = tcp_addr.parse::<Multiaddr>() {
                            mapped_addresses.push(multiaddr);
                        }
                    }
                    Err(e) => {
                        log::warn!("TCP port mapping failed: {}", e);
                    }
                }

                // Try UDP port mapping for QUIC (future-proofing)
                match gateway.add_port(
                    igd::PortMappingProtocol::UDP,
                    listen_port,
                    local_addr,
                    300, // Lease duration in seconds
                    "P2P Messenger UDP"
                ) {
                    Ok(_) => {
                        log::info!("Successfully mapped UDP port {} via UPnP", listen_port);
                        let udp_addr = format!("/ip4/{}/udp/{}", external_ip, listen_port);
                        if let Ok(multiaddr) = udp_addr.parse::<Multiaddr>() {
                            mapped_addresses.push(multiaddr);
                        }
                    }
                    Err(e) => {
                        log::warn!("UDP port mapping failed: {}", e);
                    }
                }

                Ok((external_ip, mapped_addresses))
            })
        ).await {
            Ok(Ok((ip, addrs))) => (ip, addrs),
            Ok(Err(e)) => return Err(e.into()),
            Err(_) => {
                log::warn!("UPnP operations timed out");
                return Err(NetworkError::Timeout {
                    operation: "UPnP port mapping".to_string(),
                }.into());
            }
        };

        if mapped_addresses.is_empty() {
            return Err(NetworkError::NatTraversal {
                reason: "Failed to map any ports via UPnP".to_string(),
            }.into());
        }

        log::info!("UPnP successfully mapped {} addresses", mapped_addresses.len());
        Ok(mapped_addresses)
    }

    /// Detect external IP address using multiple methods (STUN servers and HTTP services)
    async fn detect_external_ip(&self) -> Result<Multiaddr> {
        log::debug!("Attempting to detect external IP using multiple methods");
        
        // Method 1: Try STUN servers (most reliable for P2P)
        let stun_servers = [
            "stun.l.google.com:19302",
            "stun1.l.google.com:19302", 
            "stun2.l.google.com:19302",
            "stun.stunprotocol.org:3478",
            "stun.cloudflare.com:3478",
        ];
        
        for stun_server in &stun_servers {
            log::debug!("Trying STUN server: {}", stun_server);
            match self.query_stun_server(stun_server).await {
                Ok(external_ip) => {
                    log::info!("Detected external IP via STUN ({}): {}", stun_server, external_ip);
                    let listen_port = 4001; // Should come from config
                    let addr = format!("/ip4/{}/tcp/{}", external_ip, listen_port);
                    return addr.parse().map_err(|e| NetworkError::InvalidAddress {
                        address: format!("Failed to parse STUN-detected address: {}", e),
                    }.into());
                }
                Err(e) => {
                    log::debug!("STUN server {} failed: {}", stun_server, e);
                    continue;
                }
            }
        }
        
        log::warn!("All STUN servers failed, falling back to HTTP IP detection services");
        
        // Method 2: Try HTTP-based IP detection services (fallback)
        let http_services = [
            "https://api.ipify.org",
            "https://ipv4.icanhazip.com",
            "https://checkip.amazonaws.com",
            "https://ip4.seeip.org",
        ];
        
        let client = Client::builder()
            .timeout(Duration::from_secs(5))
            .build()
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to create HTTP client: {}", e),
            })?;
            
        for service in &http_services {
            log::debug!("Trying HTTP service: {}", service);
            match timeout(Duration::from_secs(10), client.get(*service).send()).await {
                Ok(Ok(response)) => {
                    if response.status().is_success() {
                        match response.text().await {
                            Ok(ip_text) => {
                                let ip_str = ip_text.trim();
                                match ip_str.parse::<IpAddr>() {
                                    Ok(ip) => {
                                        log::info!("Detected external IP via HTTP ({}): {}", service, ip);
                                        let listen_port = 4001; // Should come from config
                                        let addr = format!("/ip4/{}/tcp/{}", ip, listen_port);
                                        return addr.parse().map_err(|e| NetworkError::InvalidAddress {
                                            address: format!("Failed to parse HTTP-detected address: {}", e),
                                        }.into());
                                    }
                                    Err(e) => {
                                        log::debug!("Invalid IP format from {}: {} ({})", service, ip_str, e);
                                    }
                                }
                            }
                            Err(e) => {
                                log::debug!("Failed to read response from {}: {}", service, e);
                            }
                        }
                    } else {
                        log::debug!("HTTP service {} returned status: {}", service, response.status());
                    }
                }
                Ok(Err(e)) => {
                    log::debug!("HTTP request to {} failed: {}", service, e);
                }
                Err(_) => {
                    log::debug!("HTTP request to {} timed out", service);
                }
            }
        }
        
        log::error!("All external IP detection methods failed");
        Err(NetworkError::NatTraversal {
            reason: "Unable to detect external IP address using STUN or HTTP services".to_string(),
        }.into())
    }
    
    /// Query a STUN server to detect external IP and port
    async fn query_stun_server(&self, server_addr: &str) -> Result<IpAddr> {
        log::debug!("Querying STUN server: {}", server_addr);
        
        // Parse server address
        let server_socket: SocketAddr = server_addr.parse()
            .map_err(|e| NetworkError::InvalidAddress {
                address: format!("Invalid STUN server address '{}': {}", server_addr, e),
            })?;
            
        // Create UDP socket for STUN query
        let local_socket = tokio::net::UdpSocket::bind("0.0.0.0:0").await
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to bind UDP socket for STUN: {}", e),
            })?;
            
        // Build STUN binding request
        let mut message = stun::message::Message::new();
        message.set_type(stun::message::BINDING_REQUEST);
        message.new_transaction_id().map_err(|e| NetworkError::Transport {
            reason: format!("Failed to set STUN transaction ID: {}", e),
        })?;
        
        // Serialize STUN message
        let request_bytes = message.raw;
        
        // Send STUN request with timeout
        match timeout(
            Duration::from_secs(5),
            local_socket.send_to(&request_bytes, server_socket)
        ).await {
            Ok(Ok(_)) => {
                log::debug!("STUN request sent to {}", server_addr);
            }
            Ok(Err(e)) => {
                return Err(NetworkError::Transport {
                    reason: format!("Failed to send STUN request to {}: {}", server_addr, e),
                }.into());
            }
            Err(_) => {
                return Err(NetworkError::Timeout {
                    operation: format!("STUN request to {}", server_addr),
                }.into());
            }
        }
        
        // Receive STUN response with timeout
        let mut buffer = [0u8; 1024];
        let response_data = match timeout(
            Duration::from_secs(5),
            local_socket.recv(&mut buffer)
        ).await {
            Ok(Ok(size)) => &buffer[..size],
            Ok(Err(e)) => {
                return Err(NetworkError::Transport {
                    reason: format!("Failed to receive STUN response from {}: {}", server_addr, e),
                }.into());
            }
            Err(_) => {
                return Err(NetworkError::Timeout {
                    operation: format!("STUN response from {}", server_addr),
                }.into());
            }
        };
        
        // Parse STUN response manually since the stun crate API is complex
        // For now, we'll use a simplified approach and parse the raw response
        if response_data.len() < 20 {
            return Err(NetworkError::Transport {
                reason: format!("STUN response from {} too short", server_addr),
            }.into());
        }
        
        // Check STUN message type (first 2 bytes)
        let msg_type = u16::from_be_bytes([response_data[0], response_data[1]]);
        // Success response for binding request should be 0x0101
        if msg_type != 0x0101 {
            return Err(NetworkError::Transport {
                reason: format!("STUN server {} returned error response", server_addr),
            }.into());
        }
        
        // Extract mapped address (external IP and port) from response
        // For simplicity, we'll use a basic approach to parse the STUN response
        // In production, you might want to use a more robust STUN parsing library
        
        // Try to find the XOR-MAPPED-ADDRESS attribute (type 0x0020)
        // or MAPPED-ADDRESS attribute (type 0x0001) in the raw response
        if let Some(ip) = Self::extract_ip_from_stun_response(response_data) {
            log::debug!("STUN server {} returned mapped address: {}", server_addr, ip);
            return Ok(ip);
        }
        
        Err(NetworkError::Transport {
            reason: format!("STUN server {} did not return mapped address", server_addr),
        }.into())
    }
    
    /// Extract IP address from STUN response raw bytes
    /// This is a simplified implementation - in production use a proper STUN parser
    fn extract_ip_from_stun_response(response_data: &[u8]) -> Option<IpAddr> {
        // STUN message format: 
        // 0-1: Message Type
        // 2-3: Message Length  
        // 4-7: Magic Cookie (0x2112A442)
        // 8-19: Transaction ID
        // 20+: Attributes
        
        if response_data.len() < 20 {
            return None;
        }
        
        // Verify magic cookie
        let magic_cookie = u32::from_be_bytes([
            response_data[4], response_data[5], 
            response_data[6], response_data[7]
        ]);
        if magic_cookie != 0x2112A442 {
            return None;
        }
        
        let message_length = u16::from_be_bytes([response_data[2], response_data[3]]) as usize;
        let mut offset = 20;
        
        // Parse attributes
        while offset + 4 <= response_data.len() && offset < 20 + message_length {
            let attr_type = u16::from_be_bytes([response_data[offset], response_data[offset + 1]]);
            let attr_length = u16::from_be_bytes([response_data[offset + 2], response_data[offset + 3]]) as usize;
            
            if offset + 4 + attr_length > response_data.len() {
                break;
            }
            
            // Check for MAPPED-ADDRESS (0x0001) or XOR-MAPPED-ADDRESS (0x0020)
            if attr_type == 0x0001 || attr_type == 0x0020 {
                if attr_length >= 8 {
                    let attr_data = &response_data[offset + 4..offset + 4 + attr_length];
                    
                    // Parse address family (byte 1, should be 0x01 for IPv4)
                    if attr_data[1] == 0x01 && attr_length >= 8 {
                        // IPv4 address is at bytes 4-7
                        let mut ip_bytes = [attr_data[4], attr_data[5], attr_data[6], attr_data[7]];
                        
                        // If this is XOR-MAPPED-ADDRESS, XOR the IP with magic cookie
                        if attr_type == 0x0020 {
                            let magic_bytes = 0x2112A442u32.to_be_bytes();
                            for i in 0..4 {
                                ip_bytes[i] ^= magic_bytes[i];
                            }
                        }
                        
                        return Some(IpAddr::V4(Ipv4Addr::from(ip_bytes)));
                    }
                }
            }
            
            // Move to next attribute (attributes are padded to 4-byte boundaries)
            offset += 4 + ((attr_length + 3) & !3);
        }
        
        None
    }
    
    /// Validate relay addresses by attempting to connect to them
    async fn validate_relay_addresses(&self) -> Vec<Multiaddr> {
        let mut validated_relays = Vec::new();
        
        log::debug!("Validating {} relay addresses", self.relay_addresses.len());
        
        for relay_addr in &self.relay_addresses {
            log::debug!("Validating relay address: {}", relay_addr);
            
            // Test relay connectivity with timeout
            match timeout(Duration::from_secs(5), self.test_relay_connectivity(relay_addr)).await {
                Ok(Ok(_)) => {
                    log::info!("Relay {} is reachable", relay_addr);
                    validated_relays.push(relay_addr.clone());
                }
                Ok(Err(e)) => {
                    log::warn!("Relay {} failed validation: {}", relay_addr, e);
                }
                Err(_) => {
                    log::warn!("Relay {} validation timed out", relay_addr);
                }
            }
        }
        
        log::info!("Validated {}/{} relay addresses", validated_relays.len(), self.relay_addresses.len());
        validated_relays
    }
    
    /// Test connectivity to a relay server
    async fn test_relay_connectivity(&self, relay_addr: &Multiaddr) -> Result<()> {
        // Extract IP and port from multiaddr for TCP connectivity test
        let mut ip: Option<IpAddr> = None;
        let mut port: Option<u16> = None;
        
        for protocol in relay_addr.iter() {
            match protocol {
                libp2p::multiaddr::Protocol::Ip4(addr) => ip = Some(addr.into()),
                libp2p::multiaddr::Protocol::Ip6(addr) => ip = Some(addr.into()),
                libp2p::multiaddr::Protocol::Tcp(p) => port = Some(p),
                _ => {}
            }
        }
        
        let ip = ip.ok_or_else(|| NetworkError::InvalidAddress {
            address: format!("No IP address found in relay multiaddr: {}", relay_addr),
        })?;
        
        let port = port.ok_or_else(|| NetworkError::InvalidAddress {
            address: format!("No TCP port found in relay multiaddr: {}", relay_addr),
        })?;
        
        let socket_addr = SocketAddr::new(ip, port);
        
        // Attempt TCP connection to relay server
        log::debug!("Testing TCP connection to relay at {}", socket_addr);
        
        match timeout(
            Duration::from_secs(3),
            tokio::net::TcpStream::connect(socket_addr)
        ).await {
            Ok(Ok(stream)) => {
                log::debug!("Successfully connected to relay {}", socket_addr);
                drop(stream); // Close the test connection
                Ok(())
            }
            Ok(Err(e)) => {
                Err(NetworkError::ConnectionFailed {
                    peer: socket_addr.to_string(),
                    reason: format!("TCP connection failed: {}", e),
                }.into())
            }
            Err(_) => {
                Err(NetworkError::Timeout {
                    operation: format!("TCP connection to {}", socket_addr),
                }.into())
            }
        }
    }

    /// Check if NAT traversal is required
    pub fn needs_traversal(&self, local_addr: &Multiaddr) -> bool {
        // Check if the address is private/local
        if let Some(ip) = self.extract_ip_from_addr(local_addr) {
            match ip {
                std::net::IpAddr::V4(ipv4) => {
                    // Check for private IPv4 ranges
                    ipv4.is_private() || ipv4.is_loopback()
                }
                std::net::IpAddr::V6(ipv6) => {
                    // Check for private IPv6 ranges
                    ipv6.is_loopback() || ipv6.is_unicast_link_local()
                }
            }
        } else {
            false
        }
    }

    /// Extract IP address from multiaddr
    fn extract_ip_from_addr(&self, addr: &Multiaddr) -> Option<std::net::IpAddr> {
        for protocol in addr.iter() {
            match protocol {
                libp2p::multiaddr::Protocol::Ip4(ip) => return Some(ip.into()),
                libp2p::multiaddr::Protocol::Ip6(ip) => return Some(ip.into()),
                _ => continue,
            }
        }
        None
    }

    /// Get recommended connection strategies
    pub fn get_connection_strategies(&self, target_addr: &Multiaddr) -> Vec<ConnectionStrategy> {
        let mut strategies = Vec::new();

        // Always try direct connection first
        strategies.push(ConnectionStrategy::Direct);

        // If relay is enabled and available
        if self.relay_enabled && !self.relay_addresses.is_empty() {
            strategies.push(ConnectionStrategy::Relay);
        }

        // If UPnP is enabled
        if self.upnp_enabled {
            strategies.push(ConnectionStrategy::HolePunching);
        }

        strategies
    }

    /// Get relay addresses
    pub fn relay_addresses(&self) -> &[Multiaddr] {
        &self.relay_addresses
    }

    /// Check if relay is enabled
    pub fn is_relay_enabled(&self) -> bool {
        self.relay_enabled
    }

    /// Check if UPnP is enabled
    pub fn is_upnp_enabled(&self) -> bool {
        self.upnp_enabled
    }
}

/// Connection strategies for NAT traversal
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectionStrategy {
    /// Direct connection attempt
    Direct,
    /// Connection through relay
    Relay,
    /// NAT hole punching
    HolePunching,
}

/// Peer connectivity tester
pub struct ConnectivityTester;

impl ConnectivityTester {
    /// Test connectivity to a peer
    pub async fn test_peer_connectivity(
        peer_id: &PeerId,
        addresses: &[Multiaddr],
    ) -> Result<ConnectivityResult> {
        let start_time = Instant::now();

        // In a real implementation, this would attempt to connect to the peer
        // For now, we'll simulate a connectivity test
        tokio::time::sleep(Duration::from_millis(100)).await;

        let latency = start_time.elapsed();
        let success = !addresses.is_empty(); // Simple success criteria

        Ok(ConnectivityResult {
            peer_id: *peer_id,
            success,
            latency: if success { Some(latency) } else { None },
            tested_addresses: addresses.to_vec(),
            error: if success {
                None
            } else {
                Some("No addresses to test".to_string())
            },
        })
    }

    /// Test connectivity to multiple peers
    pub async fn test_multiple_peers(
        peers: &[(PeerId, Vec<Multiaddr>)],
    ) -> Vec<ConnectivityResult> {
        let mut results = Vec::new();

        for (peer_id, addresses) in peers {
            match Self::test_peer_connectivity(peer_id, addresses).await {
                Ok(result) => results.push(result),
                Err(e) => results.push(ConnectivityResult {
                    peer_id: *peer_id,
                    success: false,
                    latency: None,
                    tested_addresses: addresses.clone(),
                    error: Some(e.to_string()),
                }),
            }
        }

        results
    }
}

/// Connectivity test result
#[derive(Debug, Clone)]
pub struct ConnectivityResult {
    /// Tested peer ID
    pub peer_id: PeerId,
    /// Whether the test succeeded
    pub success: bool,
    /// Connection latency (if successful)
    pub latency: Option<Duration>,
    /// Addresses that were tested
    pub tested_addresses: Vec<Multiaddr>,
    /// Error message (if failed)
    pub error: Option<String>,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_discovery_manager_creation() {
        let config = MessengerConfig::default();
        let manager = DiscoveryManager::new(config);
        assert_eq!(manager.bootstrap_nodes().len(), 0);
        assert_eq!(manager.discovered_peers().len(), 0);
    }

    #[test]
    fn test_discovery_manager_bootstrap() {
        let mut config = MessengerConfig::default();
        config.network.bootstrap_nodes = vec![
            "/ip4/127.0.0.1/tcp/4001".to_string()
        ];
        
        let manager = DiscoveryManager::new(config);
        assert!(manager.bootstrap_nodes().len() > 0);
    }

    #[test]
    fn test_nat_traversal_creation() {
        let config = MessengerConfig::default();
        let nat_traversal = NatTraversal::new(&config);
        assert_eq!(nat_traversal.upnp_enabled, config.network.enable_upnp);
        assert_eq!(nat_traversal.relay_enabled, config.network.enable_relay);
    }

    #[tokio::test]
    async fn test_connectivity_tester() {
        let peer_id = PeerId::random();
        let addresses = vec![];
        
        let result = ConnectivityTester::test_peer_connectivity(&peer_id, &addresses).await;
        assert!(result.is_ok());
        
        let connectivity_result = result.unwrap();
        assert_eq!(connectivity_result.peer_id, peer_id);
    }

    #[test]
    fn test_discovery_stats() {
        let config = MessengerConfig::default();
        let manager = DiscoveryManager::new(config.clone());
        let stats = manager.stats();
        
        assert_eq!(stats.bootstrap_nodes, 0);
        assert_eq!(stats.discovered_peers, 0);
        assert_eq!(stats.mdns_enabled, config.network.enable_mdns);
        assert_eq!(stats.dht_enabled, config.network.enable_dht);
        assert_eq!(stats.relay_enabled, config.network.enable_relay);
    }
}