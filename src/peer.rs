//! Peer management and connection handling.
//!
//! This module provides functionality for managing peer connections,
//! routing messages, and maintaining peer state in the P2P messenger.

use crate::utils::{MessengerError, NetworkError, Result};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;

/// Information about a connected peer
#[derive(Debug, Clone)]
pub struct PeerInfo {
    /// Peer's libp2p ID
    pub peer_id: PeerId,
    /// User-assigned display name
    pub display_name: Option<String>,
    /// User's identity ID (from messenger system)
    pub user_id: Option<Uuid>,
    /// Connection addresses
    pub addresses: Vec<String>,
    /// Connection status
    pub status: PeerStatus,
    /// Last seen timestamp
    pub last_seen: chrono::DateTime<chrono::Utc>,
    /// Connection established timestamp
    pub connected_at: chrono::DateTime<chrono::Utc>,
}

/// Peer connection status
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq)]
pub enum PeerStatus {
    /// Peer is connected and ready for messaging
    Connected,
    /// Peer is connecting (handshake in progress)
    Connecting,
    /// Peer is disconnected
    Disconnected,
    /// Connection failed
    Failed,
}

/// Manager for peer connections and routing
#[derive(Debug)]
pub struct PeerManager {
    /// Connected peers indexed by PeerId
    peers: HashMap<PeerId, PeerInfo>,
    /// User ID to PeerId mapping for easy lookup
    user_to_peer: HashMap<Uuid, PeerId>,
    /// Display name to PeerId mapping
    name_to_peer: HashMap<String, PeerId>,
}

impl PeerManager {
    /// Create a new peer manager
    pub fn new() -> Self {
        Self {
            peers: HashMap::new(),
            user_to_peer: HashMap::new(),
            name_to_peer: HashMap::new(),
        }
    }

    /// Add a new peer connection
    pub fn add_peer(
        &mut self,
        peer_id: PeerId,
        addresses: Vec<String>,
        display_name: Option<String>,
    ) -> Result<()> {
        let now = chrono::Utc::now();
        
        let peer_info = PeerInfo {
            peer_id,
            display_name: display_name.clone(),
            user_id: None, // Will be set during handshake
            addresses,
            status: PeerStatus::Connecting,
            last_seen: now,
            connected_at: now,
        };

        self.peers.insert(peer_id, peer_info);
        
        // Add name mapping if provided
        if let Some(name) = display_name {
            self.name_to_peer.insert(name, peer_id);
        }

        Ok(())
    }

    /// Update peer status
    pub fn update_peer_status(&mut self, peer_id: &PeerId, status: PeerStatus) -> Result<()> {
        if let Some(peer_info) = self.peers.get_mut(peer_id) {
            peer_info.status = status;
            peer_info.last_seen = chrono::Utc::now();
            Ok(())
        } else {
            Err(MessengerError::Network(NetworkError::PeerNotFound {
                peer_id: peer_id.to_string(),
            }))
        }
    }

    /// Set peer's user ID after successful handshake
    pub fn set_peer_user_id(&mut self, peer_id: &PeerId, user_id: Uuid) -> Result<()> {
        if let Some(peer_info) = self.peers.get_mut(peer_id) {
            peer_info.user_id = Some(user_id);
            self.user_to_peer.insert(user_id, *peer_id);
            Ok(())
        } else {
            Err(MessengerError::Network(NetworkError::PeerNotFound {
                peer_id: peer_id.to_string(),
            }))
        }
    }

    /// Remove a peer connection
    pub fn remove_peer(&mut self, peer_id: &PeerId) -> Option<PeerInfo> {
        if let Some(peer_info) = self.peers.remove(peer_id) {
            // Clean up mappings
            if let Some(user_id) = peer_info.user_id {
                self.user_to_peer.remove(&user_id);
            }
            if let Some(ref name) = peer_info.display_name {
                self.name_to_peer.remove(name);
            }
            Some(peer_info)
        } else {
            None
        }
    }

    /// Get peer info by PeerId
    pub fn get_peer(&self, peer_id: &PeerId) -> Option<&PeerInfo> {
        self.peers.get(peer_id)
    }

    /// Get peer by user ID
    pub fn get_peer_by_user_id(&self, user_id: &Uuid) -> Option<&PeerInfo> {
        self.user_to_peer
            .get(user_id)
            .and_then(|peer_id| self.peers.get(peer_id))
    }

    /// Get peer by display name
    pub fn get_peer_by_name(&self, name: &str) -> Option<&PeerInfo> {
        self.name_to_peer
            .get(name)
            .and_then(|peer_id| self.peers.get(peer_id))
    }

    /// Get PeerId by user ID
    pub fn get_peer_id_by_user_id(&self, user_id: &Uuid) -> Option<PeerId> {
        self.user_to_peer.get(user_id).copied()
    }

    /// Find PeerId by user ID (alias for web interface compatibility)
    pub fn find_peer_by_user_id(&self, user_id: &Uuid) -> Option<PeerId> {
        self.get_peer_id_by_user_id(user_id)
    }

    /// Get PeerId by display name or user ID string
    pub fn resolve_peer_identifier(&self, identifier: &str) -> Option<PeerId> {
        // Try as display name first
        if let Some(peer_id) = self.name_to_peer.get(identifier) {
            return Some(*peer_id);
        }

        // Try parsing as UUID
        if let Ok(user_id) = identifier.parse::<Uuid>() {
            return self.user_to_peer.get(&user_id).copied();
        }

        // Try parsing as PeerId
        if let Ok(peer_id) = identifier.parse::<PeerId>() {
            if self.peers.contains_key(&peer_id) {
                return Some(peer_id);
            }
        }

        None
    }

    /// List all connected peers
    pub fn connected_peers(&self) -> Vec<&PeerInfo> {
        self.peers
            .values()
            .filter(|peer| peer.status == PeerStatus::Connected)
            .collect()
    }

    /// List all peers
    pub fn all_peers(&self) -> Vec<&PeerInfo> {
        self.peers.values().collect()
    }

    /// Get peer statistics
    pub fn stats(&self) -> PeerStats {
        let connected = self.peers
            .values()
            .filter(|p| p.status == PeerStatus::Connected)
            .count();
        let connecting = self.peers
            .values()
            .filter(|p| p.status == PeerStatus::Connecting)
            .count();
        let total = self.peers.len();

        PeerStats {
            total_peers: total,
            connected_peers: connected,
            connecting_peers: connecting,
            failed_peers: total - connected - connecting,
        }
    }

    /// Clean up old disconnected peers
    pub fn cleanup_old_peers(&mut self, max_age_hours: u64) {
        let cutoff = chrono::Utc::now() - chrono::Duration::hours(max_age_hours as i64);
        
        let peers_to_remove: Vec<PeerId> = self
            .peers
            .iter()
            .filter(|(_, peer)| {
                peer.status == PeerStatus::Disconnected && peer.last_seen < cutoff
            })
            .map(|(peer_id, _)| *peer_id)
            .collect();

        for peer_id in peers_to_remove {
            self.remove_peer(&peer_id);
        }
    }
}

impl Default for PeerManager {
    fn default() -> Self {
        Self::new()
    }
}

/// Peer connection statistics
#[derive(Debug, Clone)]
pub struct PeerStats {
    /// Total number of known peers
    pub total_peers: usize,
    /// Number of connected peers
    pub connected_peers: usize,
    /// Number of peers in connecting state
    pub connecting_peers: usize,
    /// Number of failed/disconnected peers
    pub failed_peers: usize,
}

#[cfg(test)]
mod tests {
    use super::*;
    use libp2p::identity::Keypair;

    fn create_test_peer_id() -> PeerId {
        let keypair = Keypair::generate_ed25519();
        PeerId::from(keypair.public())
    }

    #[test]
    fn test_peer_manager_basic_operations() {
        let mut manager = PeerManager::new();
        let peer_id = create_test_peer_id();
        let addresses = vec!["127.0.0.1:4001".to_string()];

        // Add peer
        manager.add_peer(peer_id, addresses.clone(), Some("Alice".to_string())).unwrap();
        
        // Check peer was added
        let peer_info = manager.get_peer(&peer_id).unwrap();
        assert_eq!(peer_info.peer_id, peer_id);
        assert_eq!(peer_info.display_name, Some("Alice".to_string()));
        assert_eq!(peer_info.status, PeerStatus::Connecting);

        // Update status
        manager.update_peer_status(&peer_id, PeerStatus::Connected).unwrap();
        let peer_info = manager.get_peer(&peer_id).unwrap();
        assert_eq!(peer_info.status, PeerStatus::Connected);

        // Set user ID
        let user_id = Uuid::new_v4();
        manager.set_peer_user_id(&peer_id, user_id).unwrap();
        
        // Check user ID mapping
        let peer_by_user = manager.get_peer_by_user_id(&user_id).unwrap();
        assert_eq!(peer_by_user.peer_id, peer_id);

        // Check name mapping
        let peer_by_name = manager.get_peer_by_name("Alice").unwrap();
        assert_eq!(peer_by_name.peer_id, peer_id);

        // Remove peer
        let removed = manager.remove_peer(&peer_id).unwrap();
        assert_eq!(removed.peer_id, peer_id);
        assert!(manager.get_peer(&peer_id).is_none());
    }

    #[test]
    fn test_peer_identifier_resolution() {
        let mut manager = PeerManager::new();
        let peer_id = create_test_peer_id();
        let user_id = Uuid::new_v4();

        manager.add_peer(peer_id, vec![], Some("Bob".to_string())).unwrap();
        manager.set_peer_user_id(&peer_id, user_id).unwrap();

        // Resolve by name
        assert_eq!(manager.resolve_peer_identifier("Bob"), Some(peer_id));
        
        // Resolve by user ID
        assert_eq!(manager.resolve_peer_identifier(&user_id.to_string()), Some(peer_id));
        
        // Resolve by peer ID
        assert_eq!(manager.resolve_peer_identifier(&peer_id.to_string()), Some(peer_id));
        
        // Non-existent identifier
        assert_eq!(manager.resolve_peer_identifier("NonExistent"), None);
    }

    #[test]
    fn test_peer_stats() {
        let mut manager = PeerManager::new();
        
        // Add some test peers
        for i in 0..5 {
            let peer_id = create_test_peer_id();
            manager.add_peer(peer_id, vec![], Some(format!("Peer{}", i))).unwrap();
            
            if i < 3 {
                manager.update_peer_status(&peer_id, PeerStatus::Connected).unwrap();
            }
        }

        let stats = manager.stats();
        assert_eq!(stats.total_peers, 5);
        assert_eq!(stats.connected_peers, 3);
        assert_eq!(stats.connecting_peers, 2);
        assert_eq!(stats.failed_peers, 0);
    }
}