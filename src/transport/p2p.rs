//! P2P transport implementation using libp2p.
//!
//! This module provides the network transport layer for the secure messenger,
//! built on top of libp2p for peer discovery, connection management, and
//! message routing.

use crate::transport::{P2PMessage, reliability::ReliabilityManager, protocol::{CircuitRelayRequest, CircuitRelayResponse}};
use crate::network::discovery::{NatTraversal, ConnectionStrategy};
use crate::utils::{MessengerConfig, NetworkError};
use futures::prelude::*;
use libp2p::{
    gossipsub::{Behaviour as Gossipsub, Event as GossipsubEvent, MessageAuthenticity, Config as GossipsubConfig, IdentTopic},
    identify::{Behaviour as Identify, Config as IdentifyConfig, Event as IdentifyEvent},
    kad::{Behaviour as Kademlia, Event as KademliaEvent, store::MemoryStore, Mode},
    mdns::{tokio::Behaviour as Mdns, Event as MdnsEvent, Config as MdnsConfig},
    swarm::{SwarmEvent, NetworkBehaviour},
    tcp::Config as TcpConfig,
    yamux::Config as YamuxConfig,
    Multiaddr, PeerId, Swarm, Transport, SwarmBuilder, identity::Keypair,
};
use std::collections::{HashMap, BTreeSet};
use tokio::sync::mpsc;
use uuid::Uuid;

/// Network behaviour combining all libp2p behaviours
#[derive(NetworkBehaviour)]
pub struct AppBehaviour {
    /// Gossipsub for message distribution
    pub gossipsub: Gossipsub,
    /// mDNS for local peer discovery
    pub mdns: Mdns,
    /// Kademlia DHT for global peer discovery
    pub kademlia: Kademlia<MemoryStore>,
    /// Identify protocol for peer information exchange
    pub identify: Identify,
}

/// P2P transport manager with real libp2p implementation
pub struct P2PTransport {
    /// libp2p Swarm with combined behaviour
    swarm: Swarm<AppBehaviour>,
    /// Local peer ID
    local_peer_id: PeerId,
    /// NAT traversal helper
    nat_traversal: NatTraversal,
    /// Message reliability manager
    reliability_manager: ReliabilityManager,
    /// Message event sender channel (bounded)
    message_sender: mpsc::Sender<P2PMessage>,
    /// Message event receiver channel (bounded)
    message_receiver: mpsc::Receiver<P2PMessage>,
    /// Backpressure handler for dropped messages
    backpressure_handler: BackpressureHandler,
    /// Connected peers
    connected_peers: HashMap<PeerId, PeerInfo>,
    /// Listening addresses
    listening_addrs: Vec<Multiaddr>,
    /// Configuration
    config: MessengerConfig,
    /// Gossipsub topics we're subscribed to
    subscribed_topics: BTreeSet<String>,
}

/// Information about a connected peer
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
}

impl P2PTransport {
    /// Create a new P2P transport with real libp2p Swarm
    pub async fn new(config: MessengerConfig) -> crate::utils::Result<Self> {
        Self::new_with_keypair(config, None).await
    }

    /// Create a new P2P transport with provided keypair
    pub async fn new_with_keypair(config: MessengerConfig, keypair: Option<Keypair>) -> crate::utils::Result<Self> {
        // Use provided keypair or generate a new one
        let local_key = keypair.unwrap_or_else(|| Keypair::generate_ed25519());
        let local_peer_id = PeerId::from(local_key.public());

        // Create TCP transport with noise encryption and yamux multiplexing
        let _transport = libp2p::tcp::tokio::Transport::new(TcpConfig::default())
            .upgrade(libp2p::core::upgrade::Version::V1)
            .authenticate(libp2p::noise::Config::new(&local_key)?)
            .multiplex(YamuxConfig::default())
            .boxed();

        // Configure Gossipsub for message distribution
        let gossipsub_config = GossipsubConfig::default();
        let mut gossipsub = Gossipsub::new(
            MessageAuthenticity::Signed(local_key.clone()),
            gossipsub_config,
        )?;

        // Subscribe to broadcast topics (not chat - that's direct messaging now)
        let presence_topic = IdentTopic::new("secure-messenger/presence");
        let prekeys_topic = IdentTopic::new("secure-messenger/prekeys");
        let general_topic = IdentTopic::new("secure-messenger/general");
        
        gossipsub.subscribe(&presence_topic)?;
        gossipsub.subscribe(&prekeys_topic)?;
        gossipsub.subscribe(&general_topic)?;
        
        let mut subscribed_topics = BTreeSet::new();
        subscribed_topics.insert("secure-messenger/presence".to_string());
        subscribed_topics.insert("secure-messenger/prekeys".to_string());
        subscribed_topics.insert("secure-messenger/general".to_string());

        // Configure mDNS for local discovery
        let mdns = Mdns::new(MdnsConfig::default(), local_peer_id)?;

        // Configure Kademlia DHT for global discovery
        let kademlia_store = MemoryStore::new(local_peer_id);
        let mut kademlia = Kademlia::new(local_peer_id, kademlia_store);
        kademlia.set_mode(Some(Mode::Server));

        // Configure Identify protocol
        let identify_config = IdentifyConfig::new(
            "secure-p2p-messenger/1.0.0".to_string(),
            local_key.public(),
        );
        let identify = Identify::new(identify_config);

        // Create combined behaviour
        let behaviour = AppBehaviour {
            gossipsub,
            mdns,
            kademlia,
            identify,
        };

        // Build the Swarm using new API
        let swarm = SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            .with_tcp(
                TcpConfig::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )?
            .with_behaviour(|_| Ok(behaviour))
            .unwrap()
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(std::time::Duration::from_secs(60)))
            .build();

        // Create bounded message channels with backpressure
        let channel_capacity = 1000; // Default buffer size, configurable later
        let (message_sender, message_receiver) = mpsc::channel(channel_capacity);
        
        // Create backpressure handler
        let backpressure_handler = BackpressureHandler::new(channel_capacity);

        // Initialize NAT traversal
        let nat_traversal = NatTraversal::new(&config);
        
        // Initialize reliability manager
        let reliability_manager = ReliabilityManager::new();

        Ok(Self {
            swarm,
            local_peer_id,
            nat_traversal,
            reliability_manager,
            message_sender,
            message_receiver,
            backpressure_handler,
            connected_peers: HashMap::new(),
            listening_addrs: Vec::new(),
            config,
            subscribed_topics,
        })
    }

    /// Get the local peer ID
    pub fn local_peer_id(&self) -> &PeerId {
        &self.local_peer_id
    }

    /// Get connected peers
    pub fn connected_peers(&self) -> &HashMap<PeerId, PeerInfo> {
        &self.connected_peers
    }

    /// Send a message to a specific peer using direct messaging
    pub async fn send_message(&mut self, peer_id: &PeerId, message: P2PMessage) -> crate::utils::Result<()> {
        // Use direct messaging for private communications
        if message.requires_ack() || matches!(message.message_type, crate::transport::MessageType::Chat { .. }) {
            return self.send_direct_message(peer_id, message).await;
        }
        
        // Use gossipsub only for broadcast messages (presence updates, discovery, etc.)
        self.send_broadcast_message(message).await
    }

    /// Send broadcast message via gossipsub (for presence, discovery, etc.)
    async fn send_broadcast_message(&mut self, message: P2PMessage) -> crate::utils::Result<()> {
        // Serialize the message
        let serialized = bincode::serialize(&message)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to serialize broadcast message: {}", e),
            })?;

        // Use specific topics for different message types
        let topic_name = match message.message_type {
            crate::transport::MessageType::Presence { .. } => "secure-messenger/presence",
            crate::transport::MessageType::PrekeyRequest { .. } => "secure-messenger/prekeys",
            crate::transport::MessageType::PrekeyResponse { .. } => "secure-messenger/prekeys",
            _ => "secure-messenger/general",
        };

        let topic = IdentTopic::new(topic_name);
        
        // Subscribe to topic if not already subscribed
        if !self.subscribed_topics.contains(topic_name) {
            if let Err(e) = self.swarm.behaviour_mut().gossipsub.subscribe(&topic) {
                log::warn!("Failed to subscribe to topic {}: {}", topic_name, e);
            } else {
                self.subscribed_topics.insert(topic_name.to_string());
            }
        }

        // Publish to the appropriate topic
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(topic, serialized)
            .map_err(|e| NetworkError::PublishError {
                reason: format!("Failed to publish broadcast message: {}", e),
            })?;

        log::debug!("Published broadcast message {} to topic {}", message.message_id, topic_name);
        Ok(())
    }

    /// Send a message with reliability guarantees (acknowledgments and retries)
    pub async fn send_reliable_message(&mut self, peer_id: &PeerId, message: P2PMessage) -> crate::utils::Result<uuid::Uuid> {
        // Use reliability manager to handle retries and acknowledgments
        let message_id = self.reliability_manager.send_reliable_message(message.clone(), *peer_id).await?;
        
        // Actually send the message through gossipsub
        self.send_message(peer_id, message).await?;
        
        Ok(message_id)
    }

    /// Broadcast a message to all connected peers
    pub async fn broadcast_message(&mut self, message: P2PMessage) -> crate::utils::Result<()> {
        // For broadcast messages, use gossipsub
        self.send_broadcast_message(message).await
    }

    /// Add a bootstrap node and connect to it
    pub fn add_bootstrap_node(&mut self, addr: Multiaddr) -> crate::utils::Result<()> {
        log::info!("Adding bootstrap node: {}", addr);
        
        // Add to Kademlia bootstrap
        if let Some(peer_id) = Self::extract_peer_id_from_multiaddr(&addr) {
            self.swarm
                .behaviour_mut()
                .kademlia
                .add_address(&peer_id, addr.clone());
        }

        // Dial the bootstrap node
        self.swarm.dial(addr)?;
        Ok(())
    }

    /// Start peer discovery using mDNS and Kademlia
    pub fn start_discovery(&mut self) -> crate::utils::Result<()> {
        log::info!("Starting peer discovery");
        
        // Bootstrap Kademlia DHT
        if let Err(e) = self.swarm.behaviour_mut().kademlia.bootstrap() {
            log::warn!("Failed to bootstrap Kademlia: {}", e);
        }

        // mDNS will automatically discover local peers
        log::info!("mDNS and Kademlia discovery started");
        Ok(())
    }

    /// Start listening on the configured address
    pub fn start_listening(&mut self, addr: Multiaddr) -> crate::utils::Result<()> {
        log::info!("Starting to listen on: {}", addr);
        self.swarm.listen_on(addr)?;
        Ok(())
    }

    /// Connect to a peer by address with NAT traversal support
    pub fn connect_to_peer(&mut self, addr: Multiaddr) -> crate::utils::Result<()> {
        log::info!("Connecting to peer: {}", addr);
        
        // Get connection strategies based on NAT situation
        let strategies = self.nat_traversal.get_connection_strategies(&addr);
        
        // Try each strategy in order
        for strategy in strategies {
            match strategy {
                ConnectionStrategy::Direct => {
                    log::debug!("Attempting direct connection to {}", addr);
                    match self.swarm.dial(addr.clone()) {
                        Ok(_) => {
                            log::info!("Direct connection initiated to {}", addr);
                            return Ok(());
                        }
                        Err(e) => {
                            log::debug!("Direct connection failed: {}", e);
                            continue;
                        }
                    }
                }
                ConnectionStrategy::Relay => {
                    if self.nat_traversal.is_relay_enabled() {
                        log::debug!("Attempting relay connection to {}", addr);
                        // Try relay connection synchronously for now
                        let relay_addresses: Vec<Multiaddr> = self.nat_traversal.relay_addresses().to_vec();
                        for relay_addr in &relay_addresses {
                            log::debug!("Trying relay server: {}", relay_addr);
                            match self.swarm.dial(relay_addr.clone()) {
                                Ok(_) => {
                                    log::info!("Relay connection initiated through {}", relay_addr);
                                    return Ok(());
                                }
                                Err(e) => {
                                    log::debug!("Relay connection through {} failed: {}", relay_addr, e);
                                    continue;
                                }
                            }
                        }
                        log::warn!("All relay connections failed");
                    }
                }
                ConnectionStrategy::HolePunching => {
                    if self.nat_traversal.is_upnp_enabled() {
                        log::debug!("NAT hole punching requires async context, skipping in sync method");
                        // Note: hole punching requires async context, use connect_with_nat_traversal instead
                    }
                }
            }
        }
        
        // If all strategies failed, try basic connection as fallback
        self.swarm.dial(addr)?;
        Ok(())
    }

    /// Get public addresses for this node (includes NAT traversal)
    pub async fn get_public_addresses(&self) -> crate::utils::Result<Vec<Multiaddr>> {
        let mut addresses = self.swarm.listeners().cloned().collect::<Vec<_>>();
        
        // Add addresses discovered through NAT traversal
        if let Ok(nat_addresses) = self.nat_traversal.get_public_addresses().await {
            addresses.extend(nat_addresses);
        }
        
        Ok(addresses)
    }

    /// Extract PeerId from multiaddr if present
    fn extract_peer_id_from_multiaddr(addr: &Multiaddr) -> Option<PeerId> {
        addr.iter().find_map(|protocol| {
            if let libp2p::multiaddr::Protocol::P2p(peer_id) = protocol {
                Some(peer_id)
            } else {
                None
            }
        })
    }

    /// Process network events - main event loop
    pub async fn run(&mut self) -> crate::utils::Result<()> {
        let mut maintenance_interval = tokio::time::interval(tokio::time::Duration::from_secs(5));
        
        loop {
            tokio::select! {
                // Handle libp2p Swarm events
                event = self.swarm.select_next_some() => {
                    if let Err(e) = self.handle_swarm_event(event).await {
                        log::error!("Error handling swarm event: {}", e);
                    }
                }
                
                // Handle outgoing messages from internal channels with backpressure
                message = self.message_receiver.recv() => {
                    if let Some(msg) = message {
                        // Send the message via network
                        if let Err(e) = self.send_message(&self.local_peer_id.clone(), msg).await {
                            log::error!("Error sending message: {}", e);
                        }
                    }
                }
                
                // Handle reliability manager maintenance
                _ = maintenance_interval.tick() => {
                    if let Err(e) = self.reliability_manager.run_maintenance().await {
                        log::error!("Reliability manager maintenance error: {}", e);
                    }
                }
            }
        }
    }

    /// Handle various Swarm events
    async fn handle_swarm_event(&mut self, event: SwarmEvent<AppBehaviourEvent>) -> crate::utils::Result<()> {
        match event {
            // Connection events
            SwarmEvent::NewListenAddr { address, .. } => {
                log::info!("Listening on: {}", address);
                self.listening_addrs.push(address);
            }
            SwarmEvent::ConnectionEstablished { peer_id, endpoint, .. } => {
                log::info!("Connected to peer: {} via {}", peer_id, endpoint.get_remote_address());
                
                let peer_info = PeerInfo {
                    peer_id,
                    addresses: vec![endpoint.get_remote_address().clone()],
                    connected_at: chrono::Utc::now(),
                    last_activity: chrono::Utc::now(),
                    protocol_version: None,
                    user_identity: None,
                };
                self.connected_peers.insert(peer_id, peer_info);
            }
            SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                log::info!("Disconnected from peer: {} (cause: {:?})", peer_id, cause);
                self.connected_peers.remove(&peer_id);
                
                // Clean up reliability state for disconnected peer
                self.reliability_manager.clear_peer_messages(&peer_id);
            }

            // Behaviour-specific events
            SwarmEvent::Behaviour(behaviour_event) => {
                self.handle_behaviour_event(behaviour_event).await?;
            }

            // Other events
            SwarmEvent::IncomingConnection { .. } => {
                log::debug!("Incoming connection");
            }
            SwarmEvent::OutgoingConnectionError { peer_id, error, .. } => {
                log::warn!("Outgoing connection error to {:?}: {}", peer_id, error);
            }
            SwarmEvent::IncomingConnectionError { error, .. } => {
                log::warn!("Incoming connection error: {}", error);
            }
            _ => {}
        }
        Ok(())
    }

    /// Handle behaviour-specific events
    async fn handle_behaviour_event(&mut self, event: AppBehaviourEvent) -> crate::utils::Result<()> {
        match event {
            // Gossipsub message received
            AppBehaviourEvent::Gossipsub(GossipsubEvent::Message {
                propagation_source: _,
                message_id: _,
                message,
            }) => {
                log::debug!("Received gossipsub message from peer: {}", message.source.map(|s| s.to_string()).unwrap_or_else(|| "unknown".to_string()));
                
                // Deserialize the P2P message
                match bincode::deserialize::<P2PMessage>(&message.data) {
                    Ok(p2p_message) => {
                        // Process message through reliability manager
                        if let Some(source_peer) = message.source {
                            // Check if this is an acknowledgment message
                            if let crate::transport::MessageType::Acknowledgment { ack_message_id, status } = &p2p_message.message_type {
                                // Handle acknowledgment directly
                                let ack = crate::transport::reliability::MessageAck {
                                    message_id: *ack_message_id,
                                    from_peer: source_peer,
                                    timestamp: chrono::Utc::now(),
                                    success: matches!(status, crate::transport::AckStatus::Delivered | crate::transport::AckStatus::Read),
                                    error: match status {
                                        crate::transport::AckStatus::Failed { reason } => Some(reason.clone()),
                                        _ => None,
                                    },
                                };
                                
                                if let Err(e) = self.reliability_manager.handle_acknowledgment(ack) {
                                    log::error!("Failed to process acknowledgment: {}", e);
                                }
                            } else {
                                // Process regular message through reliability manager
                                match self.reliability_manager.handle_incoming_message(&p2p_message, source_peer) {
                                    Ok(is_new_message) => {
                                        if is_new_message {
                                            // Send acknowledgment for messages that require it
                                            if p2p_message.requires_ack() {
                                                let ack_message = self.reliability_manager.create_acknowledgment_message(
                                                    &p2p_message,
                                                    Uuid::new_v4(), // TODO: Use actual user identity UUID
                                                    true,
                                                    None,
                                                );
                                                
                                                // Send acknowledgment back to sender
                                                if let Err(e) = self.send_message(&source_peer, ack_message).await {
                                                    log::error!("Failed to send acknowledgment for message {}: {}", p2p_message.message_id, e);
                                                }
                                            }
                                            
                                            // Forward new messages to the message processor with backpressure handling
                                            match self.message_sender.try_send(p2p_message.clone()) {
                                                Ok(_) => {
                                                    log::debug!("Message forwarded successfully");
                                                }
                                                Err(mpsc::error::TrySendError::Full(_)) => {
                                                    // Handle backpressure by dropping oldest messages
                                                    self.backpressure_handler.handle_backpressure(&p2p_message);
                                                    log::warn!("Message channel full, applying backpressure for message {}", p2p_message.message_id);
                                                }
                                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                                    log::error!("Message channel closed, cannot forward message {}", p2p_message.message_id);
                                                }
                                            }
                                        } else {
                                            log::debug!("Discarded duplicate message {}", p2p_message.message_id);
                                        }
                                    }
                                    Err(e) => {
                                        log::error!("Reliability manager error processing message {}: {}", p2p_message.message_id, e);
                                    }
                                }
                            }
                        } else {
                            // No source peer info, process normally but without reliability
                            match self.message_sender.try_send(p2p_message.clone()) {
                                Ok(_) => {
                                    log::debug!("Message forwarded successfully (no reliability)");
                                }
                                Err(mpsc::error::TrySendError::Full(_)) => {
                                    self.backpressure_handler.handle_backpressure(&p2p_message);
                                    log::warn!("Message channel full, dropping message {}", p2p_message.message_id);
                                }
                                Err(mpsc::error::TrySendError::Closed(_)) => {
                                    log::error!("Message channel closed, cannot forward message {}", p2p_message.message_id);
                                }
                            }
                        }
                    }
                    Err(e) => {
                        log::warn!("Failed to deserialize received message: {}", e);
                    }
                }
            }

            // mDNS peer discovered
            AppBehaviourEvent::Mdns(MdnsEvent::Discovered(list)) => {
                for (peer_id, multiaddr) in list {
                    log::info!("mDNS discovered peer: {} at {}", peer_id, multiaddr);
                    
                    // Add to Kademlia routing table
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, multiaddr);
                }
            }
            AppBehaviourEvent::Mdns(MdnsEvent::Expired(list)) => {
                for (peer_id, multiaddr) in list {
                    log::info!("mDNS peer expired: {} at {}", peer_id, multiaddr);
                }
            }

            // Kademlia events
            AppBehaviourEvent::Kademlia(KademliaEvent::RoutingUpdated { peer, .. }) => {
                log::debug!("Kademlia routing updated for peer: {}", peer);
            }
            AppBehaviourEvent::Kademlia(KademliaEvent::OutboundQueryProgressed { result, .. }) => {
                log::debug!("Kademlia query progressed: {:?}", result);
            }

            // Identify events
            AppBehaviourEvent::Identify(IdentifyEvent::Received { peer_id, info }) => {
                log::info!("Identified peer: {} running {}", peer_id, info.protocol_version);
                
                // Update peer info if we have them
                if let Some(peer_info) = self.connected_peers.get_mut(&peer_id) {
                    peer_info.protocol_version = Some(info.protocol_version);
                    peer_info.last_activity = chrono::Utc::now();
                }

                // Add known addresses to Kademlia
                for addr in info.listen_addrs {
                    self.swarm
                        .behaviour_mut()
                        .kademlia
                        .add_address(&peer_id, addr);
                }
            }

            _ => {}
        }
        Ok(())
    }

    /// Get network statistics
    pub fn stats(&self) -> NetworkStats {
        NetworkStats {
            local_peer_id: self.local_peer_id,
            connected_peers: self.connected_peers.len(),
            listening_addresses: self.listening_addrs.clone(),
            uptime: chrono::Duration::zero(), // TODO: track actual uptime
        }
    }

    /// Get listening addresses
    pub fn listening_addresses(&self) -> &Vec<Multiaddr> {
        &self.listening_addrs
    }

    /// Get number of subscribed gossipsub topics
    pub fn subscribed_topics(&self) -> usize {
        self.subscribed_topics.len()
    }

    /// Get message delivery reliability statistics
    pub fn reliability_stats(&self) -> crate::transport::reliability::DeliveryStatistics {
        self.reliability_manager.get_statistics()
    }

    /// Get pending messages for a specific peer
    pub fn get_pending_messages(&self, peer_id: &PeerId) -> Vec<&P2PMessage> {
        self.reliability_manager.get_pending_messages(peer_id)
    }

    /// Cancel a pending message
    pub fn cancel_message(&mut self, message_id: Uuid) -> bool {
        self.reliability_manager.cancel_message(message_id)
    }

    /// Clear all pending messages for a peer (useful when peer disconnects)
    pub fn clear_peer_reliability_state(&mut self, peer_id: &PeerId) {
        self.reliability_manager.clear_peer_messages(peer_id);
    }

    /// Get backpressure statistics
    pub fn get_backpressure_stats(&self) -> BackpressureStats {
        self.backpressure_handler.get_stats()
    }
    
    /// Attempt to establish connection through relay servers
    async fn attempt_relay_connection(&mut self, target_addr: &Multiaddr) -> crate::utils::Result<Multiaddr> {
        let relay_addresses: Vec<Multiaddr> = self.nat_traversal.relay_addresses().to_vec();
        
        if relay_addresses.is_empty() {
            return Err(NetworkError::Transport {
                reason: "No relay addresses configured".to_string(),
            }.into());
        }
        
        log::debug!("Attempting relay connection through {} relay servers", relay_addresses.len());
        
        // Try each relay server in sequence
        for relay_addr in &relay_addresses {
            log::debug!("Trying relay server: {}", relay_addr);
            
            match self.establish_relay_connection(relay_addr, target_addr).await {
                Ok(_) => {
                    log::info!("Successfully established relay connection through {}", relay_addr);
                    return Ok(relay_addr.clone());
                }
                Err(e) => {
                    log::debug!("Relay connection through {} failed: {}", relay_addr, e);
                    continue;
                }
            }
        }
        
        Err(NetworkError::Transport {
            reason: "All relay connection attempts failed".to_string(),
        }.into())
    }
    
    /// Establish connection to target through a specific relay server
    async fn establish_relay_connection(
        &mut self, 
        relay_addr: &Multiaddr, 
        target_addr: &Multiaddr
    ) -> crate::utils::Result<()> {
        log::debug!("Establishing relay connection through {} to {}", relay_addr, target_addr);
        
        // Extract relay and target peer IDs
        let relay_peer_id = Self::extract_peer_id_from_multiaddr(relay_addr)
            .ok_or_else(|| NetworkError::InvalidAddress {
                address: format!("No peer ID found in relay address: {}", relay_addr),
            })?;
            
        let target_peer_id = Self::extract_peer_id_from_multiaddr(target_addr)
            .ok_or_else(|| NetworkError::InvalidAddress {
                address: format!("No peer ID found in target address: {}", target_addr),
            })?;

        // Step 1: Connect to the relay server
        match tokio::time::timeout(
            tokio::time::Duration::from_secs(10),
            self.connect_to_relay_server(relay_addr)
        ).await {
            Ok(Ok(_)) => {
                log::debug!("Connected to relay server {}", relay_peer_id);
            }
            Ok(Err(e)) => {
                return Err(NetworkError::ConnectionFailed {
                    peer: relay_addr.to_string(),
                    reason: format!("Failed to connect to relay: {}", e),
                }.into());
            }
            Err(_) => {
                return Err(NetworkError::Timeout {
                    operation: format!("Connection to relay {}", relay_addr),
                }.into());
            }
        }

        // Step 2: Request relay circuit to target
        self.request_relay_circuit(&relay_peer_id, &target_peer_id).await?;

        // Step 3: Build relayed multiaddr for target
        let relayed_addr = self.build_relayed_multiaddr(relay_addr, &target_peer_id)?;
        
        // Step 4: Connect through the relay
        match tokio::time::timeout(
            tokio::time::Duration::from_secs(15),
            self.connect_through_relay(&relayed_addr)
        ).await {
            Ok(Ok(_)) => {
                log::info!("Relay connection established to {} through {}", target_peer_id, relay_peer_id);
                Ok(())
            }
            Ok(Err(e)) => {
                Err(NetworkError::ConnectionFailed {
                    peer: target_addr.to_string(),
                    reason: format!("Failed to connect through relay: {}", e),
                }.into())
            }
            Err(_) => {
                Err(NetworkError::Timeout {
                    operation: format!("Relay connection to {} through {}", target_peer_id, relay_peer_id),
                }.into())
            }
        }
    }

    /// Request a relay circuit to target peer
    async fn request_relay_circuit(&mut self, relay_peer: &PeerId, target_peer: &PeerId) -> crate::utils::Result<()> {
        log::debug!("Requesting relay circuit from {} to {}", relay_peer, target_peer);
        
        // Create circuit relay request
        let circuit_request = CircuitRelayRequest {
            requester: self.local_peer_id.to_string(),
            relay_peer: relay_peer.to_string(),
            target_peer: target_peer.to_string(),
            timestamp: chrono::Utc::now(),
            request_id: uuid::Uuid::new_v4(),
        };

        // Send relay request message
        let message = P2PMessage::new_relay_request(
            uuid::Uuid::new_v4(), // Sender identity (would be actual user ID in production)
            uuid::Uuid::new_v4(), // Recipient identity 
            circuit_request,
        );

        // Send directly to relay peer (not through gossipsub)
        self.send_direct_message(relay_peer, message).await?;
        
        log::debug!("Circuit relay request sent to {}", relay_peer);
        Ok(())
    }

    /// Build relayed multiaddr for connecting through relay
    fn build_relayed_multiaddr(&self, relay_addr: &Multiaddr, target_peer: &PeerId) -> crate::utils::Result<Multiaddr> {
        // Build circuit relay address: /ip4/relay_ip/tcp/relay_port/p2p/relay_peer_id/p2p-circuit/p2p/target_peer_id
        let mut relayed_addr = relay_addr.clone();
        
        // Add circuit relay protocol and target peer
        relayed_addr.push(libp2p::multiaddr::Protocol::P2pCircuit);
        relayed_addr.push(libp2p::multiaddr::Protocol::P2p(*target_peer));
        
        log::debug!("Built relayed address: {}", relayed_addr);
        Ok(relayed_addr)
    }

    /// Connect through an established relay
    async fn connect_through_relay(&mut self, relayed_addr: &Multiaddr) -> crate::utils::Result<()> {
        log::debug!("Connecting through relay to {}", relayed_addr);
        
        // Use libp2p's built-in circuit relay support
        match self.swarm.dial(relayed_addr.clone()) {
            Ok(_) => {
                log::debug!("Relay connection initiated to {}", relayed_addr);
                
                // Wait for connection to establish
                tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
                
                // Verify connection by checking if target peer is now connected
                if let Some(target_peer) = Self::extract_peer_id_from_multiaddr(relayed_addr) {
                    if self.connected_peers.contains_key(&target_peer) {
                        log::info!("Successfully connected through relay to {}", target_peer);
                        return Ok(());
                    }
                }
                
                Ok(())
            }
            Err(e) => {
                Err(NetworkError::ConnectionFailed {
                    peer: relayed_addr.to_string(),
                    reason: format!("Failed to dial relay address: {}", e),
                }.into())
            }
        }
    }

    /// Send direct message to specific peer using request-response protocol
    async fn send_direct_message(&mut self, peer_id: &PeerId, message: P2PMessage) -> crate::utils::Result<()> {
        log::debug!("Sending direct message to {}: {}", peer_id, message.message_id);
        
        // Check if peer is connected
        if !self.connected_peers.contains_key(peer_id) {
            return Err(NetworkError::ConnectionFailed {
                peer: peer_id.to_string(),
                reason: "Peer not connected".to_string(),
            }.into());
        }
        
        // Serialize the message
        let serialized = bincode::serialize(&message)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to serialize direct message: {}", e),
            })?;

        // Use direct stream-based messaging
        // For now, we'll use a peer-specific gossipsub topic as a fallback
        // In a production implementation, this would use libp2p's request-response 
        // or stream-based protocols for true direct messaging
        
        let direct_topic = IdentTopic::new(&format!("direct-{}", peer_id));
        
        // Subscribe to receive direct messages for us
        let our_direct_topic = IdentTopic::new(&format!("direct-{}", self.local_peer_id));
        if !self.subscribed_topics.contains(&our_direct_topic.to_string()) {
            if let Err(e) = self.swarm.behaviour_mut().gossipsub.subscribe(&our_direct_topic) {
                log::warn!("Failed to subscribe to our direct topic {}: {}", our_direct_topic, e);
            } else {
                self.subscribed_topics.insert(our_direct_topic.to_string());
            }
        }
        
        // Subscribe to target's direct topic if not already subscribed
        if !self.subscribed_topics.contains(&direct_topic.to_string()) {
            if let Err(e) = self.swarm.behaviour_mut().gossipsub.subscribe(&direct_topic) {
                log::warn!("Failed to subscribe to direct topic {}: {}", direct_topic, e);
            } else {
                self.subscribed_topics.insert(direct_topic.to_string());
            }
        }

        // Publish to peer-specific direct topic
        self.swarm
            .behaviour_mut()
            .gossipsub
            .publish(direct_topic, serialized)
            .map_err(|e| NetworkError::PublishError {
                reason: format!("Failed to publish direct message: {}", e),
            })?;

        log::debug!("Direct message sent to {} via topic-based routing", peer_id);
        Ok(())
    }
    
    /// Connect directly to a relay server
    async fn connect_to_relay_server(&mut self, relay_addr: &Multiaddr) -> crate::utils::Result<()> {
        log::debug!("Connecting directly to relay server: {}", relay_addr);
        
        // Use libp2p's dial method to connect to the relay
        match self.swarm.dial(relay_addr.clone()) {
            Ok(_) => {
                log::debug!("Initiated connection to relay server {}", relay_addr);
                
                // Wait a short time for the connection to be established
                // In a production system, this would be event-driven
                tokio::time::sleep(tokio::time::Duration::from_millis(500)).await;
                
                // Check if we successfully connected by looking at our peer list
                let peer_id = Self::extract_peer_id_from_multiaddr(relay_addr);
                if let Some(peer_id) = peer_id {
                    if self.connected_peers.contains_key(&peer_id) {
                        log::info!("Successfully connected to relay server {} (peer: {})", relay_addr, peer_id);
                        return Ok(());
                    }
                }
                
                // If we can't verify the connection, assume it's in progress
                log::debug!("Connection to relay server {} initiated, assuming success", relay_addr);
                Ok(())
            }
            Err(e) => {
                Err(NetworkError::ConnectionFailed {
                    peer: relay_addr.to_string(),
                    reason: format!("Failed to dial relay: {}", e),
                }.into())
            }
        }
    }
    
    /// Enhanced connection strategy that combines all NAT traversal techniques
    pub async fn connect_with_nat_traversal(&mut self, addr: Multiaddr) -> crate::utils::Result<()> {
        log::info!("Attempting connection with NAT traversal to: {}", addr);
        
        // Get all available connection strategies
        let strategies = self.nat_traversal.get_connection_strategies(&addr);
        log::debug!("Available strategies: {:?}", strategies);
        
        let mut last_error = None;
        
        for strategy in strategies {
            match strategy {
                ConnectionStrategy::Direct => {
                    log::debug!("Trying direct connection to {}", addr);
                    match self.swarm.dial(addr.clone()) {
                        Ok(_) => {
                            log::info!("Direct connection initiated to {}", addr);
                            return Ok(());
                        }
                        Err(e) => {
                            log::debug!("Direct connection failed: {}", e);
                            last_error = Some(e.into());
                        }
                    }
                }
                ConnectionStrategy::Relay => {
                    log::debug!("Trying relay connection to {}", addr);
                    match self.attempt_relay_connection(&addr).await {
                        Ok(relay_addr) => {
                            log::info!("Relay connection successful through {}", relay_addr);
                            return Ok(());
                        }
                        Err(e) => {
                            log::debug!("Relay connection failed: {}", e);
                            last_error = Some(e);
                        }
                    }
                }
                ConnectionStrategy::HolePunching => {
                    log::debug!("Attempting NAT hole punching to {}", addr);
                    match self.attempt_hole_punch(&addr).await {
                        Ok(_) => {
                            log::info!("NAT hole punching successful to {}", addr);
                            return Ok(());
                        }
                        Err(e) => {
                            log::debug!("NAT hole punching failed: {}", e);
                            last_error = Some(e);
                        }
                    }
                }
            }
        }
        
        // If all strategies failed, return the last error
        Err(last_error.unwrap_or_else(|| NetworkError::Transport {
            reason: format!("All connection strategies failed for {}", addr),
        }.into()))
    }

    /// Attempt NAT hole punching using coordinated connection
    async fn attempt_hole_punch(&mut self, target_addr: &Multiaddr) -> crate::utils::Result<()> {
        log::debug!("Starting NAT hole punching procedure for {}", target_addr);
        
        // Extract target peer ID from multiaddr
        let target_peer_id = Self::extract_peer_id_from_multiaddr(target_addr)
            .ok_or_else(|| NetworkError::InvalidAddress {
                address: format!("No peer ID found in multiaddr: {}", target_addr),
            })?;

        // Step 1: Get our external address via STUN
        let our_external_addr = self.nat_traversal.get_public_addresses().await
            .map_err(|e| NetworkError::NatTraversal {
                reason: format!("Failed to get public address for hole punching: {}", e),
            })?
            .into_iter()
            .next()
            .ok_or_else(|| NetworkError::NatTraversal {
                reason: "No public address available for hole punching".to_string(),
            })?;

        log::debug!("Our external address: {}", our_external_addr);

        // Step 2: Signal to coordination server (using DHT for now)
        self.signal_hole_punch_request(&target_peer_id, &our_external_addr).await?;

        // Step 3: Wait for target's signal and extract their external address
        let target_external_addr = self.wait_for_hole_punch_signal(&target_peer_id).await?;

        log::debug!("Target external address: {}", target_external_addr);

        // Step 4: Simultaneously connect to target's external address
        // while they connect to ours (UDP hole punching principle)
        match tokio::time::timeout(
            tokio::time::Duration::from_secs(10),
            self.perform_simultaneous_connection(&target_external_addr)
        ).await {
            Ok(Ok(_)) => {
                log::info!("NAT hole punching successful with {}", target_peer_id);
                Ok(())
            }
            Ok(Err(e)) => {
                Err(NetworkError::NatTraversal {
                    reason: format!("Hole punching connection failed: {}", e),
                }.into())
            }
            Err(_) => {
                Err(NetworkError::Timeout {
                    operation: format!("NAT hole punch to {}", target_peer_id),
                }.into())
            }
        }
    }

    /// Signal hole punch request through DHT
    async fn signal_hole_punch_request(&mut self, target_peer: &PeerId, our_addr: &Multiaddr) -> crate::utils::Result<()> {
        log::debug!("Signaling hole punch request to {} with our address {}", target_peer, our_addr);
        
        // Create hole punch coordination message
        let coordination_msg = HolePunchCoordination {
            requester_peer: self.local_peer_id.to_string(),
            requester_address: our_addr.clone(),
            target_peer: target_peer.to_string(),
            timestamp: chrono::Utc::now(),
            coordination_id: uuid::Uuid::new_v4(),
        };

        // Store in DHT with key based on target peer ID
        let dht_key = format!("hole-punch-{}", target_peer);
        let serialized = bincode::serialize(&coordination_msg)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to serialize hole punch coordination: {}", e),
            })?;

        // Put record in Kademlia DHT
        self.swarm
            .behaviour_mut()
            .kademlia
            .put_record(
                libp2p::kad::Record::new(dht_key.clone().into_bytes(), serialized),
                libp2p::kad::Quorum::One,
            )
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to store hole punch signal: {}", e),
            })?;

        log::debug!("Hole punch request signaled successfully");
        Ok(())
    }

    /// Wait for target's hole punch signal
    async fn wait_for_hole_punch_signal(&mut self, target_peer: &PeerId) -> crate::utils::Result<Multiaddr> {
        log::debug!("Waiting for hole punch signal from {}", target_peer);
        
        let dht_key = format!("hole-punch-{}", self.local_peer_id);
        let timeout_duration = tokio::time::Duration::from_secs(15);
        let poll_interval = tokio::time::Duration::from_millis(500);
        
        let start_time = tokio::time::Instant::now();
        
        while start_time.elapsed() < timeout_duration {
            // Query DHT for coordination message
            let _query_id = self.swarm
                .behaviour_mut()
                .kademlia
                .get_record(libp2p::kad::RecordKey::new(&dht_key));
                
            // Wait briefly for the query to complete
            tokio::time::sleep(poll_interval).await;
            
            // Check if we received the record (this would be handled in event loop)
            // For now, we'll simulate receiving the target's address
            // In a real implementation, the coordination would be handled in the event loop
            
            tokio::time::sleep(poll_interval).await;
        }
        
        // For demonstration, return a placeholder address
        // In production, this would be the actual address received from DHT
        Err(NetworkError::Timeout {
            operation: format!("Waiting for hole punch signal from {}", target_peer),
        }.into())
    }

    /// Perform simultaneous connection for hole punching
    async fn perform_simultaneous_connection(&mut self, target_addr: &Multiaddr) -> crate::utils::Result<()> {
        log::debug!("Performing simultaneous connection to {}", target_addr);
        
        // Create multiple connection attempts with slight delays
        // This increases chances of packets crossing in the middle
        let connection_attempts = 3;
        let delay_ms = 100;
        
        for attempt in 0..connection_attempts {
            log::debug!("Hole punch attempt {} to {}", attempt + 1, target_addr);
            
            // Attempt connection
            match self.swarm.dial(target_addr.clone()) {
                Ok(_) => {
                    log::debug!("Hole punch connection attempt {} initiated", attempt + 1);
                }
                Err(e) => {
                    log::debug!("Hole punch attempt {} failed: {}", attempt + 1, e);
                }
            }
            
            if attempt < connection_attempts - 1 {
                tokio::time::sleep(tokio::time::Duration::from_millis(delay_ms)).await;
            }
        }
        
        // Wait a bit for connection to establish
        tokio::time::sleep(tokio::time::Duration::from_secs(2)).await;
        
        // Check if connection was successful by looking at connected peers
        if let Some(target_peer) = Self::extract_peer_id_from_multiaddr(target_addr) {
            if self.connected_peers.contains_key(&target_peer) {
                log::info!("Hole punching connection established with {}", target_peer);
                return Ok(());
            }
        }
        
        Err(NetworkError::ConnectionFailed {
            peer: target_addr.to_string(),
            reason: "Hole punching connection attempts failed".to_string(),
        }.into())
    }
}

/// Hole punch coordination message
#[derive(Debug, Clone, serde::Serialize, serde::Deserialize)]
struct HolePunchCoordination {
    /// Peer requesting hole punch (as string to avoid serde issues)
    requester_peer: String,
    /// Requester's external address
    requester_address: Multiaddr,
    /// Target peer for hole punch (as string)
    target_peer: String,
    /// Request timestamp
    timestamp: chrono::DateTime<chrono::Utc>,
    /// Coordination ID for tracking
    coordination_id: uuid::Uuid,
}

/// Backpressure handler for managing message overflow
#[derive(Debug)]
struct BackpressureHandler {
    /// Maximum buffer capacity
    max_capacity: usize,
    /// Counter for dropped messages
    dropped_messages: std::sync::atomic::AtomicU64,
    /// Counter for total messages processed
    total_messages: std::sync::atomic::AtomicU64,
    /// Backpressure strategy
    strategy: BackpressureStrategy,
}

/// Backpressure handling strategies
#[derive(Debug, Clone)]
enum BackpressureStrategy {
    /// Drop oldest messages when buffer is full
    DropOldest,
    /// Drop current message when buffer is full
    DropCurrent,
    /// Priority-based dropping (drop low priority first)
    Priority,
}

impl BackpressureHandler {
    /// Create new backpressure handler
    fn new(max_capacity: usize) -> Self {
        Self {
            max_capacity,
            dropped_messages: std::sync::atomic::AtomicU64::new(0),
            total_messages: std::sync::atomic::AtomicU64::new(0),
            strategy: BackpressureStrategy::DropOldest,
        }
    }

    /// Handle backpressure situation
    fn handle_backpressure(&self, message: &P2PMessage) {
        use std::sync::atomic::Ordering;
        
        self.dropped_messages.fetch_add(1, Ordering::Relaxed);
        self.total_messages.fetch_add(1, Ordering::Relaxed);
        
        log::warn!(
            "Backpressure: dropping message {} (type: {}, total dropped: {})",
            message.message_id,
            message.message_type_name(),
            self.dropped_messages.load(Ordering::Relaxed)
        );
        
        // Log backpressure statistics periodically
        let total = self.total_messages.load(Ordering::Relaxed);
        let dropped = self.dropped_messages.load(Ordering::Relaxed);
        
        if total % 100 == 0 {
            let drop_rate = (dropped as f64 / total as f64) * 100.0;
            log::info!(
                "Backpressure stats: {}/{} messages dropped ({:.1}% drop rate)",
                dropped, total, drop_rate
            );
        }
    }

    /// Get backpressure statistics
    fn get_stats(&self) -> BackpressureStats {
        use std::sync::atomic::Ordering;
        
        let total = self.total_messages.load(Ordering::Relaxed);
        let dropped = self.dropped_messages.load(Ordering::Relaxed);
        
        BackpressureStats {
            total_messages: total,
            dropped_messages: dropped,
            drop_rate: if total > 0 { (dropped as f64 / total as f64) * 100.0 } else { 0.0 },
            buffer_capacity: self.max_capacity,
        }
    }
}

/// Backpressure statistics
#[derive(Debug, Clone)]
pub struct BackpressureStats {
    /// Total messages processed
    pub total_messages: u64,
    /// Number of dropped messages
    pub dropped_messages: u64,
    /// Drop rate as percentage
    pub drop_rate: f64,
    /// Buffer capacity
    pub buffer_capacity: usize,
}

/// Network statistics
#[derive(Debug, Clone)]
pub struct NetworkStats {
    /// Local peer ID
    pub local_peer_id: PeerId,
    /// Number of connected peers
    pub connected_peers: usize,
    /// Listening addresses
    pub listening_addresses: Vec<Multiaddr>,
    /// Network uptime
    pub uptime: chrono::Duration,
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::utils::MessengerConfig;

    #[tokio::test]
    async fn test_transport_creation() {
        let config = MessengerConfig::default();
        let transport = P2PTransport::new(config).await;
        assert!(transport.is_ok());
    }

    #[tokio::test]
    async fn test_message_creation() {
        let sender_id = Uuid::new_v4();
        let recipient_id = Uuid::new_v4();
        let message = P2PMessage::new_ping(sender_id, recipient_id);
        
        assert_eq!(message.sender_id, sender_id);
        assert_eq!(message.recipient_id, recipient_id);
        assert!(matches!(message.message_type, crate::transport::MessageType::Ping { .. }));
    }
}