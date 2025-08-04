//! Simplified P2P transport implementation for getting basic networking working
//! 
//! This is a simplified version that focuses on getting actual network
//! connections working without the complex NetworkBehaviour setup.

use crate::transport::P2PMessage;
use crate::utils::{MessengerConfig, NetworkError, Result};
use futures::prelude::*;
use libp2p::{
    gossipsub::{Behaviour as Gossipsub, Event as GossipsubEvent, MessageAuthenticity, Config as GossipsubConfig, IdentTopic},
    swarm::{SwarmEvent},
    tcp::Config as TcpConfig,
    Multiaddr, PeerId, Swarm, SwarmBuilder, identity::Keypair,
};
use std::collections::HashMap;
use tokio::sync::mpsc;
use uuid::Uuid;

/// Simplified P2P transport that focuses on basic functionality
pub struct SimpleP2PTransport {
    /// libp2p Swarm with just Gossipsub
    swarm: Swarm<Gossipsub>,
    /// Local peer ID
    local_peer_id: PeerId,
    /// Message event sender channel
    message_sender: mpsc::UnboundedSender<P2PMessage>,
    /// Message event receiver channel  
    message_receiver: mpsc::UnboundedReceiver<P2PMessage>,
    /// Connected peers
    connected_peers: HashMap<PeerId, PeerInfo>,
    /// Listening addresses
    listening_addrs: Vec<Multiaddr>,
    /// Configuration
    config: MessengerConfig,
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
    /// User identity associated with this peer (if known)
    pub user_identity: Option<Uuid>,
}

impl SimpleP2PTransport {
    /// Create a new simplified P2P transport
    pub async fn new(config: MessengerConfig) -> Result<Self> {
        Self::new_with_keypair(config, None).await
    }

    /// Create a new P2P transport with provided keypair
    pub async fn new_with_keypair(config: MessengerConfig, keypair: Option<Keypair>) -> Result<Self> {
        // Use provided keypair or generate a new one
        let local_key = keypair.unwrap_or_else(|| Keypair::generate_ed25519());
        let local_peer_id = PeerId::from(local_key.public());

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
        gossipsub.subscribe(&chat_topic)?;

        // Build the Swarm with just Gossipsub
        let swarm = SwarmBuilder::with_existing_identity(local_key)
            .with_tokio()
            .with_tcp(
                TcpConfig::default(),
                libp2p::noise::Config::new,
                libp2p::yamux::Config::default,
            )?
            .with_behaviour(|_| Ok(gossipsub))
            .unwrap()
            .with_swarm_config(|cfg| cfg.with_idle_connection_timeout(std::time::Duration::from_secs(60)))
            .build();

        // Create message channels
        let (message_sender, message_receiver) = mpsc::unbounded_channel();

        Ok(Self {
            swarm,
            local_peer_id,
            message_sender,
            message_receiver,
            connected_peers: HashMap::new(),
            listening_addrs: Vec::new(),
            config,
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

    /// Send a message to a specific peer using Gossipsub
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
            .publish(chat_topic, serialized)
            .map_err(|e| NetworkError::PublishError {
                reason: format!("Failed to publish message: {}", e),
            })?;

        log::debug!("Published message {} to gossipsub", message.message_id);
        Ok(())
    }

    /// Broadcast a message to all connected peers using Gossipsub
    pub async fn broadcast_message(&mut self, message: P2PMessage) -> Result<()> {
        let peer_id = self.local_peer_id;
        self.send_message(&peer_id, message).await
    }

    /// Start listening on the configured address
    pub fn start_listening(&mut self, addr: Multiaddr) -> Result<()> {
        log::info!("Starting to listen on: {}", addr);
        self.swarm.listen_on(addr)?;
        Ok(())
    }

    /// Connect to a peer by address
    pub fn connect_to_peer(&mut self, addr: Multiaddr) -> Result<()> {
        log::info!("Connecting to peer: {}", addr);
        self.swarm.dial(addr)?;
        Ok(())
    }

    /// Add and connect to a bootstrap node
    pub fn add_bootstrap_node(&mut self, addr: Multiaddr) -> Result<()> {
        log::info!("Adding bootstrap node: {}", addr);
        self.swarm.dial(addr)?;
        Ok(())
    }

    /// Connect to multiple bootstrap nodes
    pub fn connect_to_bootstrap_nodes(&mut self, bootstrap_nodes: &[String]) -> Result<()> {
        for bootstrap in bootstrap_nodes {
            // Clean up the address in case Git Bash added prefixes on Windows
            let clean_address = if bootstrap.contains(":/") && bootstrap.starts_with("C:/") {
                // Remove Windows drive prefix that Git Bash sometimes adds
                bootstrap.split_once(":/").map(|(_, addr)| format!("/{}", addr)).unwrap_or_else(|| bootstrap.clone())
            } else {
                bootstrap.clone()
            };
            
            match clean_address.parse::<Multiaddr>() {
                Ok(addr) => {
                    if let Err(e) = self.add_bootstrap_node(addr) {
                        log::warn!("Failed to connect to bootstrap node {}: {}", clean_address, e);
                    } else {
                        log::info!("Successfully initiated connection to bootstrap node: {}", clean_address);
                    }
                }
                Err(e) => {
                    log::warn!("Invalid bootstrap address {} (cleaned from {}): {}", clean_address, bootstrap, e);
                }
            }
        }
        Ok(())
    }

    /// Process network events - main event loop
    pub async fn run(&mut self) -> Result<()> {
        loop {
            tokio::select! {
                // Handle libp2p Swarm events
                event = self.swarm.select_next_some() => {
                    if let Err(e) = self.handle_swarm_event(event).await {
                        log::error!("Error handling swarm event: {}", e);
                    }
                }
                
                // Handle outgoing messages from internal channels
                message = self.message_receiver.recv() => {
                    if let Some(msg) = message {
                        // Send the message via network
                        let peer_id = self.local_peer_id;
                        if let Err(e) = self.send_message(&peer_id, msg).await {
                            log::error!("Error sending message: {}", e);
                        }
                    }
                }
            }
        }
    }

    /// Handle various Swarm events
    async fn handle_swarm_event(&mut self, event: SwarmEvent<GossipsubEvent>) -> Result<()> {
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
                    user_identity: None,
                };
                self.connected_peers.insert(peer_id, peer_info);
            }
            SwarmEvent::ConnectionClosed { peer_id, cause, .. } => {
                log::info!("Disconnected from peer: {} (cause: {:?})", peer_id, cause);
                self.connected_peers.remove(&peer_id);
            }

            // Gossipsub message received
            SwarmEvent::Behaviour(GossipsubEvent::Message {
                propagation_source: _,
                message_id: _,
                message,
            }) => {
                log::debug!("Received gossipsub message from peer: {}", 
                    message.source.map(|s| s.to_string()).unwrap_or_else(|| "unknown".to_string()));
                
                // Deserialize the P2P message
                match bincode::deserialize::<P2PMessage>(&message.data) {
                    Ok(p2p_message) => {
                        // Forward to the message processor via internal channel
                        if let Err(e) = self.message_sender.send(p2p_message) {
                            log::error!("Failed to forward received message: {}", e);
                        }
                    }
                    Err(e) => {
                        log::warn!("Failed to deserialize received message: {}", e);
                    }
                }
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

    /// Get listening addresses
    pub fn listening_addresses(&self) -> &Vec<Multiaddr> {
        &self.listening_addrs
    }

    /// Set listening addresses (for sharing between transport instances)
    pub fn set_listening_addresses(&mut self, addresses: Vec<Multiaddr>) {
        self.listening_addrs = addresses;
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