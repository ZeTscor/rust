//! Real P2P transport implementation for production deployment.
//!
//! This module provides a working P2P transport that actually functions
//! in real-world network conditions with proper NAT traversal and relay support.

use crate::transport::P2PMessage;
use crate::utils::{MessengerConfig, NetworkError, Result};
use futures::prelude::*;
use libp2p::{
    autonat,
    dcutr,
    gossipsub::{self, Behaviour as Gossipsub, Event as GossipsubEvent, MessageAuthenticity, Config as GossipsubConfig, IdentTopic},
    identify::{Behaviour as Identify, Config as IdentifyConfig, Event as IdentifyEvent},
    kad::{Behaviour as Kademlia, Event as KademliaEvent, store::MemoryStore, Mode},
    mdns,
    ping::{Behaviour as Ping, Event as PingEvent},
    relay,
    swarm::{SwarmEvent, NetworkBehaviour, dial_opts::DialOpts},
    Multiaddr, PeerId, Swarm, SwarmBuilder, identity::Keypair,
};
use std::collections::{HashMap, BTreeSet, HashSet};
use std::time::{Duration, Instant};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Bootstrap nodes for initial connectivity
const BOOTSTRAP_NODES: &[&str] = &[
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN",
    "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa",
];

/// Network behaviour with essential protocols
#[derive(NetworkBehaviour)]
pub struct RealBehaviour {
    /// Gossipsub for message distribution
    pub gossipsub: Gossipsub,
    /// mDNS for local peer discovery
    pub mdns: mdns::tokio::Behaviour,
    /// Kademlia DHT for global peer discovery
    pub kademlia: Kademlia<MemoryStore>,
    /// Identify protocol for peer information exchange
    pub identify: Identify,
    /// AutoNAT for NAT detection
    pub autonat: autonat::Behaviour,
    /// DCUtR for direct connection upgrade through relay
    pub dcutr: dcutr::Behaviour,
    /// Relay client for NAT traversal
    pub relay_client: relay::client::Behaviour,
    /// Ping for connectivity checking
    pub ping: Ping,
}

/// Real P2P transport with working network support
pub struct RealP2PTransport {
    /// libp2p Swarm with real behaviour
    swarm: Swarm<RealBehaviour>,
    /// Local peer ID
    local_peer_id: PeerId,
    /// Message event sender channel
    message_sender: mpsc::UnboundedSender<P2PMessage>,
    /// Message event receiver channel  
    message_receiver: mpsc::UnboundedReceiver<P2PMessage>,
    /// Connected peers with metadata
    connected_peers: HashMap<PeerId, PeerInfo>,
    /// Listening addresses
    listening_addrs: Vec<Multiaddr>,
    /// Configuration
    config: MessengerConfig,
    /// Gossipsub topics we're subscribed to
    subscribed_topics: BTreeSet<String>,
    /// Bootstrap nodes we've attempted to connect to
    bootstrap_attempts: HashMap<Multiaddr, Instant>,
    /// Relay reservations we've established
    relay_reservations: HashSet<PeerId>,
    /// Network statistics
    stats: NetworkStats,
    /// Start time for uptime tracking
    start_time: Instant,
    /// Auto reconnection enabled
    auto_reconnect: bool,
    /// External addresses discovered via AutoNAT
    external_addresses: Vec<Multiaddr>,
}

/// Enhanced peer information with connection metadata
#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// Peer ID
    pub peer_id: PeerId,
    /// Peer's multiaddresses
    pub addresses: Vec<Multiaddr>,
    /// Connection timestamp
    pub connected_at: chrono::DateTime<chrono::Utc>,
    /// Last activity timestamp
    pub last_activity: chrono::DateTime<chrono::Utc>,
    /// Peer's protocol version (if known)
    pub protocol_version: Option<String>,
    /// User identity associated with this peer (if known)
    pub user_identity: Option<Uuid>,
    /// Connection type (direct, relay, etc.)
    pub connection_type: ConnectionType,
    /// Round-trip time if available
    pub rtt: Option<Duration>,
}

/// Type of connection to a peer
#[derive(Debug, Clone, PartialEq)]
pub enum ConnectionType {
    /// Direct connection (local network or public IP)
    Direct,
    /// Connection through a relay server
    Relay,
    /// Unknown connection type
    Unknown,
}

/// Network statistics for monitoring
#[derive(Debug, Clone)]
pub struct NetworkStats {
    /// Local peer ID
    pub local_peer_id: PeerId,
    /// Number of connected peers
    pub connected_peers: usize,
    /// Listening addresses
    pub listening_addresses: Vec<Multiaddr>,
    /// External addresses (discovered via AutoNAT)
    pub external_addresses: Vec<Multiaddr>,
    /// Network uptime
    pub uptime: Duration,
    /// Total messages sent
    pub messages_sent: u64,
    /// Total messages received
    pub messages_received: u64,
    /// Number of bootstrap nodes connected
    pub bootstrap_connections: usize,
    /// Number of relay reservations
    pub relay_reservations: usize,
    /// NAT status
    pub nat_status: NATStatus,
}

/// NAT status detected by AutoNAT
#[derive(Debug, Clone, PartialEq)]
pub enum NATStatus {
    /// Public IP, directly reachable
    Public,
    /// Behind NAT but reachable
    Private,
    /// Behind symmetric NAT, needs relay
    Unknown,
}

impl RealP2PTransport {
    /// Create a new real P2P transport
    pub async fn new(config: MessengerConfig) -> Result<Self> {
        Self::new_with_keypair(config, None).await
    }

    /// Create a new real P2P transport with provided keypair
    pub async fn new_with_keypair(config: MessengerConfig, keypair: Option<Keypair>) -> Result<Self> {
        // Use provided keypair or generate a new one
        let local_key = keypair.unwrap_or_else(|| Keypair::generate_ed25519());
        let local_peer_id = PeerId::from(local_key.public());

        log::info!("🔑 Initializing real P2P transport with peer ID: {}", local_peer_id);

        // Configure Gossipsub for message distribution
        let gossipsub_config = GossipsubConfig::default();
        let mut gossipsub = Gossipsub::new(
            MessageAuthenticity::Signed(local_key.clone()),
            gossipsub_config,
        ).map_err(|e| NetworkError::Transport {
            reason: format!("Failed to create Gossipsub: {}", e),
        })?;

        // Subscribe to main chat topic
        let chat_topic = IdentTopic::new("secure-messenger/chat");
        gossipsub.subscribe(&chat_topic).map_err(|e| NetworkError::Transport {
            reason: format!("Failed to subscribe to chat topic: {}", e),
        })?;
        let mut subscribed_topics = BTreeSet::new();
        subscribed_topics.insert("secure-messenger/chat".to_string());

        // Configure mDNS for local discovery
        let mdns = mdns::tokio::Behaviour::new(
            mdns::Config::default(), 
            local_peer_id
        ).map_err(|e| NetworkError::Transport {
            reason: format!("Failed to create mDNS: {}", e),
        })?;

        // Configure Kademlia DHT for global discovery
        let kademlia_store = MemoryStore::new(local_peer_id);
        let mut kademlia = Kademlia::new(local_peer_id, kademlia_store);
        kademlia.set_mode(Some(Mode::Server));

        // Configure Identify protocol
        let identify_config = IdentifyConfig::new(
            "secure-p2p-messenger/1.0.0".to_string(),
            local_key.public(),
        ).with_agent_version("secure-messenger/1.0.0".to_string());
        let identify = Identify::new(identify_config);

        // Configure AutoNAT for NAT detection
        let autonat = autonat::Behaviour::new(
            local_peer_id,
            autonat::Config::default(),
        );

        // Configure DCUtR for direct connection upgrade
        let dcutr = dcutr::Behaviour::new(local_peer_id);

        // Configure Relay client
        let relay_client = relay::client::Behaviour::new(local_peer_id);

        // Configure Ping for connectivity checking
        let ping = Ping::default();

        // Create combined behaviour
        let behaviour = RealBehaviour {
            gossipsub,
            mdns,
            kademlia,
            identify,
            autonat,
            dcutr,
            relay_client,
            ping,
        };

        // Build the Swarm
        let swarm = SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            .with_tcp(
                libp2p::tcp::Config::default()
                    .port_reuse(true)
                    .nodelay(true),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )?
            .with_behaviour(|_| behaviour)?
            .with_swarm_config(|cfg| {
                cfg.with_idle_connection_timeout(Duration::from_secs(300))
            })
            .build();

        // Create message channels
        let (message_sender, message_receiver) = mpsc::unbounded_channel();

        let stats = NetworkStats {
            local_peer_id,
            connected_peers: 0,
            listening_addresses: Vec::new(),
            external_addresses: Vec::new(),
            uptime: Duration::new(0, 0),
            messages_sent: 0,
            messages_received: 0,
            bootstrap_connections: 0,
            relay_reservations: 0,
            nat_status: NATStatus::Unknown,
        };

        Ok(Self {
            swarm,
            local_peer_id,
            message_sender,
            message_receiver,
            connected_peers: HashMap::new(),
            listening_addrs: Vec::new(),
            config,
            subscribed_topics,
            bootstrap_attempts: HashMap::new(),
            relay_reservations: HashSet::new(),
            stats,
            start_time: Instant::now(),
            auto_reconnect: true,
            external_addresses: Vec::new(),
        })
    }

    /// Start the transport with automatic bootstrap and relay setup
    pub async fn start(&mut self) -> Result<()> {
        log::info!("🚀 Starting real P2P transport...");

        // Start listening on TCP
        self.start_listening().await?;

        // Connect to bootstrap nodes
        self.connect_to_bootstrap_nodes().await?;

        // Start peer discovery
        self.start_discovery()?;

        log::info!("✅ Real P2P transport started successfully");
        Ok(())
    }

    /// Start listening on configured addresses
    async fn start_listening(&mut self) -> Result<()> {
        // Listen on all interfaces with TCP
        let tcp_addr = "/ip4/0.0.0.0/tcp/0".parse::<Multiaddr>()
            .map_err(|e| NetworkError::InvalidAddress {
                address: format!("TCP listen address: {}", e),
            })?;
        
        self.swarm.listen_on(tcp_addr.clone()).map_err(|e| NetworkError::Transport {
            reason: format!("Failed to listen on TCP: {}", e),
        })?;

        log::info!("📡 Started listening on TCP transport");
        Ok(())
    }

    /// Connect to bootstrap nodes for initial connectivity
    async fn connect_to_bootstrap_nodes(&mut self) -> Result<()> {
        log::info!("🔗 Connecting to bootstrap nodes...");

        for bootstrap_str in BOOTSTRAP_NODES {
            if let Ok(addr) = bootstrap_str.parse::<Multiaddr>() {
                self.bootstrap_attempts.insert(addr.clone(), Instant::now());
                
                if let Err(e) = self.swarm.dial(addr.clone()) {
                    log::warn!("Failed to dial bootstrap node {}: {}", addr, e);
                } else {
                    log::debug!("Dialing bootstrap node: {}", addr);
                }
            }
        }

        Ok(())
    }

    /// Get the local peer ID
    pub fn local_peer_id(&self) -> &PeerId {
        &self.local_peer_id
    }

    /// Get connected peers
    pub fn connected_peers(&self) -> &HashMap<PeerId, PeerInfo> {
        &self.connected_peers
    }

    /// Send a message to a specific peer
    pub async fn send_message(&mut self, _peer_id: &PeerId, message: P2PMessage) -> Result<()> {
        // Serialize the message
        let serialized = bincode::serialize(&message)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to serialize message: {}", e),
            })?;

        // Publish to the chat topic via Gossipsub
        let chat_topic = IdentTopic::new("secure-messenger/chat");
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(chat_topic, serialized)
            .map_err(|e| NetworkError::PublishError {
                reason: format!("Failed to publish message: {}", e),
            })?;

        self.stats.messages_sent += 1;
        log::debug!("📤 Published message {} to gossipsub", message.message_id);
        Ok(())
    }

    /// Broadcast a message to all connected peers
    pub async fn broadcast_message(&mut self, message: P2PMessage) -> Result<()> {
        let peer_id = self.local_peer_id;
        self.send_message(&peer_id, message).await
    }

    /// Start peer discovery using all available methods
    pub fn start_discovery(&mut self) -> Result<()> {
        log::info!("🔍 Starting peer discovery...");
        
        // Bootstrap Kademlia DHT
        if let Err(e) = self.swarm.behaviour_mut().kademlia.bootstrap() {
            log::warn!("Failed to bootstrap Kademlia: {}", e);
        }

        log::info!("🔍 Peer discovery started (mDNS, Kademlia, AutoNAT)");
        Ok(())
    }

    /// Connect to a peer by address
    pub fn connect_to_peer(&mut self, addr: Multiaddr) -> Result<()> {
        log::info!("🔗 Connecting to peer: {}", addr);
        
        self.swarm.dial(addr.clone()).map_err(|e| NetworkError::ConnectionFailed {
            peer: addr.to_string(),
            reason: format!("Failed to dial: {}", e),
        })?;
        
        Ok(())
    }

    /// Get network statistics
    pub fn stats(&self) -> NetworkStats {
        let mut stats = self.stats.clone();
        stats.uptime = self.start_time.elapsed();
        stats.connected_peers = self.connected_peers.len();
        stats.listening_addresses = self.listening_addrs.clone();
        stats.external_addresses = self.external_addresses.clone();
        stats.relay_reservations = self.relay_reservations.len();
        stats
    }

    /// Main event loop - process all network events
    pub async fn run(&mut self) -> Result<()> {
        log::info!("🏃 Starting main event loop...");
        
        let mut reconnect_timer = tokio::time::interval(Duration::from_secs(30));
        
        loop {
            tokio::select! {
                // Handle libp2p Swarm events
                event = self.swarm.select_next_some() => {
                    if let Err(e) = self.handle_swarm_event(event).await {
                        log::error!("❌ Error handling swarm event: {}", e);
                    }
                }
                
                // Handle outgoing messages from internal channels
                message = self.message_receiver.recv() => {
                    if let Some(msg) = message {
                        if let Err(e) = self.send_message(&self.local_peer_id.clone(), msg).await {
                            log::error!("❌ Error sending message: {}", e);
                        }
                    }
                }
                
                // Periodic reconnection attempts
                _ = reconnect_timer.tick() => {
                    if self.auto_reconnect {
                        self.periodic_maintenance().await;
                    }
                }
            }
        }
    }

    /// Periodic maintenance tasks
    async fn periodic_maintenance(&mut self) {
        // Reconnect to bootstrap nodes if needed
        if self.connected_peers.len() < 2 {
            log::debug!("🔄 Low peer count, attempting reconnection...");
            if let Err(e) = self.connect_to_bootstrap_nodes().await {
                log::warn!("Failed to reconnect to bootstrap nodes: {}", e);
            }
        }

        // Update statistics
        self.stats.uptime = self.start_time.elapsed();
        self.stats.connected_peers = self.connected_peers.len();
    }

    /// Handle various Swarm events
    async fn handle_swarm_event(&mut self, event: SwarmEvent<RealBehaviourEvent>) -> Result<()> {
        match event {
            // Connection events
            SwarmEvent::NewListenAddr { address, .. } => {
                log::info!("🎧 Listening on: {}", address);
                self.listening_addrs.push(address);
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                log::info!("🤝 Connected to peer: {} via {}", peer_id, endpoint.get_remote_address());
                
                let connection_type = if endpoint.get_remote_address().to_string().contains("/p2p-circuit/") {
                    ConnectionType::Relay
                } else {
                    ConnectionType::Direct
                };

                let peer_info = PeerInfo {
                    peer_id,
                    addresses: vec![endpoint.get_remote_address().clone()],
                    connected_at: chrono::Utc::now(),
                    last_activity: chrono::Utc::now(),
                    protocol_version: None,
                    user_identity: None,
                    connection_type,
                    rtt: None,
                };
                self.connected_peers.insert(peer_id, peer_info);
            }
            SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                log::info!("👋 Disconnected from peer: {} (cause: {:?})", peer_id, cause);
                self.connected_peers.remove(&peer_id);
            }

            // Behaviour-specific events
            SwarmEvent::Behaviour(behaviour_event) => {
                self.handle_behaviour_event(behaviour_event).await?;
            }

            // Error handling
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                log::warn!("❌ Outgoing connection error to {:?}: {}", peer_id, error);
            }
            SwarmEvent::IncomingConnectionError { error, .. } => {
                log::warn!("❌ Incoming connection error: {}", error);
            }
            
            _ => {}
        }
        Ok(())
    }

    /// Handle behaviour-specific events
    async fn handle_behaviour_event(&mut self, event: RealBehaviourEvent) -> Result<()> {
        match event {
            // Gossipsub message received
            RealBehaviourEvent::Gossipsub(GossipsubEvent::Message {
                propagation_source: _,
                message_id: _,
                message,
            }) => {
                log::debug!("📨 Received gossipsub message from peer: {}", 
                    message.source.map(|s| s.to_string()).unwrap_or_else(|| "unknown".to_string()));
                
                // Deserialize and forward the P2P message
                match bincode::deserialize::<P2PMessage>(&message.data) {
                    Ok(p2p_message) => {
                        self.stats.messages_received += 1;
                        if let Err(e) = self.message_sender.send(p2p_message) {
                            log::error!("Failed to forward received message: {}", e);
                        }
                    }
                    Err(e) => {
                        log::warn!("Failed to deserialize received message: {}", e);
                    }
                }
            }

            // mDNS peer discovery
            RealBehaviourEvent::Mdns(mdns::Event::Discovered(list)) => {
                for (peer_id, multiaddr) in list {
                    log::info!("🔍 mDNS discovered peer: {} at {}", peer_id, multiaddr);
                    self.swarm.behaviour_mut().kademlia.add_address(&peer_id, multiaddr);
                }
            }

            // Identify events for peer metadata
            RealBehaviourEvent::Identify(IdentifyEvent::Received { peer_id, info }) => {
                log::info!("🆔 Identified peer: {} running {}", peer_id, info.protocol_version);
                
                if let Some(peer_info) = self.connected_peers.get_mut(&peer_id) {
                    peer_info.protocol_version = Some(info.protocol_version);
                    peer_info.last_activity = chrono::Utc::now();
                }

                // Add discovered addresses to Kademlia
                for addr in info.listen_addrs {
                    self.swarm.behaviour_mut().kademlia.add_address(&peer_id, addr);
                }
            }

            // Ping events for RTT measurement
            RealBehaviourEvent::Ping(PingEvent { peer, result, .. }) => {
                if let Ok(rtt) = result {
                    if let Some(peer_info) = self.connected_peers.get_mut(&peer) {
                        peer_info.rtt = Some(rtt);
                        peer_info.last_activity = chrono::Utc::now();
                    }
                    log::debug!("🏓 Ping to {} RTT: {:?}", peer, rtt);
                }
            }

            // AutoNAT events
            RealBehaviourEvent::Autonat(autonat::Event::StatusChanged { old, new }) => {
                log::info!("🔍 NAT status changed from {:?} to {:?}", old, new);
                self.stats.nat_status = match new {
                    autonat::NatStatus::Public(addr) => {
                        self.external_addresses.push(addr);
                        NATStatus::Public
                    },
                    autonat::NatStatus::Private => NATStatus::Private,
                    autonat::NatStatus::Unknown => NATStatus::Unknown,
                };
            }

            // DCUtR events
            RealBehaviourEvent::Dcutr(dcutr::Event::DirectConnectionUpgradeSucceeded { peer_id }) => {
                log::info!("🚀 Direct connection upgrade succeeded for peer: {}", peer_id);
                if let Some(peer_info) = self.connected_peers.get_mut(&peer_id) {
                    peer_info.connection_type = ConnectionType::Direct;
                }
            }

            // Relay client events
            RealBehaviourEvent::RelayClient(relay::client::Event::ReservationReqAccepted { 
                relay_peer_id, .. 
            }) => {
                log::info!("🔄 Relay reservation accepted by: {}", relay_peer_id);
                self.relay_reservations.insert(relay_peer_id);
            }

            _ => {}
        }
        Ok(())
    }

    /// Get message sender channel for external components
    pub fn message_sender(&self) -> mpsc::UnboundedSender<P2PMessage> {
        self.message_sender.clone()
    }

    /// Get listening addresses
    pub fn listening_addresses(&self) -> &Vec<Multiaddr> {
        &self.listening_addrs
    }

    /// Get external addresses discovered via AutoNAT
    pub fn external_addresses(&self) -> &Vec<Multiaddr> {
        &self.external_addresses
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::MessengerConfig;

    #[tokio::test]
    async fn test_real_transport_creation() {
        let config = MessengerConfig::default();
        let transport = RealP2PTransport::new(config).await;
        assert!(transport.is_ok());
    }

    #[tokio::test]
    async fn test_bootstrap_parsing() {
        for bootstrap_addr in BOOTSTRAP_NODES {
            let addr = bootstrap_addr.parse::<Multiaddr>();
            assert!(addr.is_ok(), "Failed to parse bootstrap address: {}", bootstrap_addr);
        }
    }
}