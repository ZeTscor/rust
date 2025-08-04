//! Privacy-preserving peer discovery system
//!
//! This module implements anonymous peer discovery mechanisms that protect
//! user privacy while enabling secure P2P connections.

use crate::utils::{Result, MessengerError, NetworkError};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;
use base64::Engine;
use libp2p::{
    Multiaddr, PeerId,
};
use std::time::Duration;

/// Privacy-preserving discovery methods
#[derive(Debug, Clone)]
pub enum PrivateDiscoveryMethod {
    /// Anonymous relay-based discovery
    RelayDiscovery {
        /// Relay server endpoints (public servers)
        relay_servers: Vec<String>,
        /// Anonymous connection token
        connection_token: String,
    },
    /// Local network mDNS (safe for LAN)
    LocalDiscovery {
        /// Network interface to use
        interface: Option<String>,
    },
    /// DHT-based discovery with onion routing
    OnionDiscovery {
        /// DHT bootstrap nodes
        bootstrap_nodes: Vec<String>,
        /// Number of routing hops
        routing_hops: u8,
    },
    /// QR Code based discovery (for trusted connections)
    QrCodeDiscovery {
        /// QR code data containing connection info
        qr_data: String,
    },
    /// Invite code system
    InviteCode {
        /// Short alphanumeric invite code
        invite_code: String,
        /// Expiration time
        expires_at: chrono::DateTime<chrono::Utc>,
    },
}

/// Anonymous connection information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct AnonymousConnectionInfo {
    /// Anonymous peer identifier (not the real PeerId)
    pub anonymous_id: String,
    /// Connection method
    pub connection_method: String,
    /// Encrypted connection parameters
    pub encrypted_params: Vec<u8>,
    /// Public key for initial handshake
    pub handshake_key: Vec<u8>,
    /// Relay information if needed
    pub relay_info: Option<RelayInfo>,
}

/// Relay server information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RelayInfo {
    /// Relay server address
    pub server_address: String,
    /// Relay room/channel identifier
    pub channel_id: String,
    /// Access token for relay
    pub access_token: String,
}

/// Privacy-preserving discovery manager
pub struct PrivateDiscoveryManager {
    /// Available discovery methods
    discovery_methods: Vec<PrivateDiscoveryMethod>,
    /// Known relay servers (IPFS bootstrap nodes)
    pub relay_servers: Vec<String>,
    /// Generated invite codes
    pub invite_codes: HashMap<String, InviteCodeInfo>,
    /// Path to the invite codes storage file
    storage_path: Option<std::path::PathBuf>,
    /// IPFS DHT integration status
    pub ipfs_dht_enabled: bool,
    /// Local peer ID for IPFS
    local_peer_id: Option<PeerId>,
}

/// Invite code information
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCodeInfo {
    /// Code identifier
    pub code: String,
    /// Associated connection info
    pub connection_info: AnonymousConnectionInfo,
    /// Creator user ID
    pub creator_id: Uuid,
    /// Creation timestamp
    pub created_at: chrono::DateTime<chrono::Utc>,
    /// Expiration timestamp
    pub expires_at: chrono::DateTime<chrono::Utc>,
    /// Usage count
    pub used_count: u32,
    /// Maximum usage limit
    pub max_uses: u32,
}

impl PrivateDiscoveryManager {
    /// Create a new privacy-preserving discovery manager
    pub fn new() -> Self {
        Self {
            discovery_methods: Vec::new(),
            relay_servers: vec![
                // IPFS bootstrap nodes as relay servers
                "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN".to_string(),
                "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa".to_string(),
                "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ".to_string(),
            ],
            invite_codes: HashMap::new(),
            storage_path: None,
            ipfs_dht_enabled: false,
            local_peer_id: None,
        }
    }

    /// Create a new privacy-preserving discovery manager with persistent storage
    pub fn with_storage<P: Into<std::path::PathBuf>>(storage_path: P) -> Result<Self> {
        let path = storage_path.into();
        let mut manager = Self {
            discovery_methods: Vec::new(),
            relay_servers: vec![
                "/dnsaddr/bootstrap.libp2p.io/p2p/QmNnooDu7bfjPFoTZYxMNLWUQJyrVwtbZg5gBMjTezGAJN".to_string(),
                "/dnsaddr/bootstrap.libp2p.io/p2p/QmQCU2EcMqAqQPR2i9bChDtGNJchTbq5TbXJJ16u19uLTa".to_string(),
                "/ip4/104.131.131.82/tcp/4001/p2p/QmaCpDMGvV2BGHeYERUEnRQAwe3N8SzbUtfsmvsqQLuvuJ".to_string(),
            ],
            invite_codes: HashMap::new(),
            storage_path: Some(path),
            ipfs_dht_enabled: false,
            local_peer_id: None,
        };
        
        // Load existing invite codes
        manager.load_invite_codes()?;
        Ok(manager)
    }

    /// Load invite codes from storage file
    fn load_invite_codes(&mut self) -> Result<()> {
        if let Some(ref path) = self.storage_path {
            if path.exists() {
                let content = std::fs::read_to_string(path)
                    .map_err(|_e| MessengerError::Config(crate::utils::ConfigError::FileNotFound {
                        path: path.display().to_string(),
                    }))?;
                
                if !content.trim().is_empty() {
                    let codes: HashMap<String, InviteCodeInfo> = serde_json::from_str(&content)
                        .map_err(|e| MessengerError::Config(crate::utils::ConfigError::ParseError {
                            reason: format!("Failed to parse invite codes: {}", e),
                        }))?;
                    
                    // Only load non-expired codes
                    let now = chrono::Utc::now();
                    for (code, info) in codes {
                        if now <= info.expires_at && info.used_count < info.max_uses {
                            self.invite_codes.insert(code, info);
                        }
                    }
                }
            }
        }
        Ok(())
    }

    /// Save invite codes to storage file
    fn save_invite_codes(&self) -> Result<()> {
        if let Some(ref path) = self.storage_path {
            // Create parent directory if it doesn't exist
            if let Some(parent) = path.parent() {
                std::fs::create_dir_all(parent)
                    .map_err(|_e| MessengerError::Config(crate::utils::ConfigError::DirectoryCreation {
                        path: parent.display().to_string(),
                    }))?;
            }

            let content = serde_json::to_string_pretty(&self.invite_codes)
                .map_err(|e| MessengerError::Config(crate::utils::ConfigError::ParseError {
                    reason: format!("Failed to serialize invite codes: {}", e),
                }))?;
            
            std::fs::write(path, content)
                .map_err(|e| MessengerError::Config(crate::utils::ConfigError::ParseError {
                    reason: format!("Failed to write invite codes: {}", e),
                }))?;
        }
        Ok(())
    }

    /// Generate an anonymous invite code for secure connection sharing
    pub fn generate_invite_code(&mut self, user_id: Uuid, max_uses: u32, expires_in_hours: u64) -> Result<String> {
        // Generate a short, human-readable invite code
        let invite_code = self.generate_short_code();
        
        // Generate actual cryptographic data
        let mut encrypted_params = vec![0u8; 32];
        let mut handshake_key = vec![0u8; 32];
        
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut encrypted_params);
        rng.fill_bytes(&mut handshake_key);
        
        // Create anonymous connection info
        let connection_info = AnonymousConnectionInfo {
            anonymous_id: Uuid::new_v4().to_string(),
            connection_method: "relay".to_string(),
            encrypted_params,
            handshake_key,
            relay_info: Some(RelayInfo {
                server_address: self.relay_servers[0].clone(),
                channel_id: Uuid::new_v4().to_string(),
                access_token: Uuid::new_v4().to_string(),
            }),
        };

        let expires_at = chrono::Utc::now() + chrono::Duration::hours(expires_in_hours as i64);
        
        let invite_info = InviteCodeInfo {
            code: invite_code.clone(),
            connection_info,
            creator_id: user_id,
            created_at: chrono::Utc::now(),
            expires_at,
            used_count: 0,
            max_uses,
        };

        self.invite_codes.insert(invite_code.clone(), invite_info);
        
        // Save to persistent storage
        self.save_invite_codes()?;
        
        Ok(invite_code)
    }

    /// Resolve an invite code to connection information
    pub fn resolve_invite_code(&mut self, invite_code: &str) -> Result<AnonymousConnectionInfo> {
        // Reload codes from storage to get latest state
        self.load_invite_codes()?;
        
        // Get connection info before borrowing mutably
        let connection_info = {
            let invite_info = self.invite_codes.get(invite_code)
                .ok_or_else(|| MessengerError::Network(NetworkError::PeerNotFound {
                    peer_id: format!("Invalid invite code: {}", invite_code),
                }))?;

            // Check if code is expired
            if chrono::Utc::now() > invite_info.expires_at {
                return Err(MessengerError::Network(NetworkError::Timeout {
                    operation: "Invite code expired".to_string(),
                }));
            }

            // Check usage limit
            if invite_info.used_count >= invite_info.max_uses {
                return Err(MessengerError::Network(NetworkError::ConnectionFailed {
                    peer: invite_code.to_string(),
                    reason: "Invite code usage limit exceeded".to_string(),
                }));
            }

            invite_info.connection_info.clone()
        };

        // Now increment usage count
        if let Some(invite_info) = self.invite_codes.get_mut(invite_code) {
            invite_info.used_count += 1;
        }

        // Save updated state to persistent storage
        self.save_invite_codes()?;

        Ok(connection_info)
    }

    /// Generate QR code data for secure connection sharing
    pub fn generate_qr_connection(&self, _user_id: Uuid) -> Result<String> {
        // Generate actual cryptographic data
        let mut encrypted_params = vec![0u8; 32];
        let mut handshake_key = vec![0u8; 32];
        
        use rand::RngCore;
        let mut rng = rand::thread_rng();
        rng.fill_bytes(&mut encrypted_params);
        rng.fill_bytes(&mut handshake_key);
        
        let connection_info = AnonymousConnectionInfo {
            anonymous_id: Uuid::new_v4().to_string(),
            connection_method: "qr".to_string(),
            encrypted_params,
            handshake_key,
            relay_info: Some(RelayInfo {
                server_address: self.relay_servers[0].clone(),
                channel_id: Uuid::new_v4().to_string(),
                access_token: Uuid::new_v4().to_string(),
            }),
        };

        // Serialize connection info to JSON
        let connection_json = serde_json::to_string(&connection_info)
            .map_err(|e| MessengerError::Config(crate::utils::ConfigError::ParseError {
                reason: format!("Failed to serialize connection info: {}", e),
            }))?;

        // In a real implementation, this would generate actual QR code data
        Ok(format!("QR:{}", base64::prelude::BASE64_STANDARD.encode(connection_json)))
    }

    /// Enable local network discovery (safe for LAN environments)
    pub fn enable_local_discovery(&mut self, interface: Option<String>) {
        self.discovery_methods.push(PrivateDiscoveryMethod::LocalDiscovery { interface });
    }

    /// List active invite codes
    pub fn list_invite_codes(&self) -> Vec<&InviteCodeInfo> {
        self.invite_codes.values()
            .filter(|info| chrono::Utc::now() <= info.expires_at && info.used_count < info.max_uses)
            .collect()
    }

    /// Revoke an invite code
    pub fn revoke_invite_code(&mut self, invite_code: &str) -> Result<()> {
        self.invite_codes.remove(invite_code)
            .ok_or_else(|| MessengerError::Network(NetworkError::PeerNotFound {
                peer_id: format!("Invite code not found: {}", invite_code),
            }))?;
        Ok(())
    }

    /// Generate a short, human-readable code
    fn generate_short_code(&self) -> String {
        use rand::Rng;
        let mut rng = rand::thread_rng();
        
        // Generate 6-character alphanumeric code (like Discord invite codes)
        const CHARS: &[u8] = b"ABCDEFGHIJKLMNPQRSTUVWXYZ123456789"; // Removed confusing chars
        let code: String = (0..6)
            .map(|_| {
                let idx = rng.gen_range(0..CHARS.len());
                CHARS[idx] as char
            })
            .collect();
        
        code
    }

    /// Initialize IPFS DHT integration (placeholder for future implementation)
    pub fn init_ipfs_dht(&mut self, local_keypair: &libp2p::identity::Keypair) -> Result<()> {
        let local_peer_id = local_keypair.public().to_peer_id();
        self.local_peer_id = Some(local_peer_id);
        self.ipfs_dht_enabled = true;
        
        println!("🌐 IPFS DHT integration initialized (demo mode)");
        println!("📍 Local Peer ID: {}", local_peer_id);
        println!("🔗 Bootstrap nodes: {}", self.relay_servers.len());
        
        Ok(())
    }

    /// Publish invite code to IPFS DHT for global discovery (demo implementation with global storage)
    pub async fn publish_to_ipfs_dht(&mut self, invite_code: &str, connection_info: &AnonymousConnectionInfo) -> Result<()> {
        if self.ipfs_dht_enabled {
            // Simulate publishing to IPFS DHT
            let record_key = format!("/secure-messenger/v1/invite/{}", invite_code);
            
            println!("📢 Publishing invite code '{}' to IPFS DHT", invite_code);
            println!("🔑 DHT Key: {}", record_key);
            println!("🔗 Anonymous ID: {}", &connection_info.anonymous_id[..8]);
            println!("📡 Method: {}", connection_info.connection_method);
            
            // Save to global DHT storage (demo implementation using shared file)
            let global_dht_dir = std::env::temp_dir().join("secure-p2p-messenger-dht");
            std::fs::create_dir_all(&global_dht_dir)
                .map_err(|_e| MessengerError::Config(crate::utils::ConfigError::DirectoryCreation {
                    path: global_dht_dir.display().to_string(),
                }))?;
            
            let dht_record_path = global_dht_dir.join(format!("{}.json", invite_code));
            let connection_json = serde_json::to_string_pretty(connection_info)
                .map_err(|e| MessengerError::Config(crate::utils::ConfigError::ParseError {
                    reason: format!("Failed to serialize connection info: {}", e),
                }))?;
            
            std::fs::write(&dht_record_path, connection_json)
                .map_err(|e| MessengerError::Config(crate::utils::ConfigError::ParseError {
                    reason: format!("Failed to write DHT record: {}", e),
                }))?;
            
            println!("💾 Saved to global DHT storage: {}", dht_record_path.display());
            println!("🌐 Invite code now discoverable globally");
            
            Ok(())
        } else {
            Err(MessengerError::Network(NetworkError::ConnectionFailed {
                peer: "IPFS DHT".to_string(),
                reason: "DHT not initialized. Call init_ipfs_dht() first".to_string(),
            }))
        }
    }

    /// Search for invite code in IPFS DHT (demo implementation with global storage)
    pub async fn search_ipfs_dht(&mut self, invite_code: &str) -> Result<AnonymousConnectionInfo> {
        if self.ipfs_dht_enabled {
            let record_key = format!("/secure-messenger/v1/invite/{}", invite_code);

            println!("🔍 Searching IPFS DHT for invite code: {}", invite_code);
            println!("🔑 DHT Key: {}", record_key);
            println!("🌐 Querying {} bootstrap nodes...", self.relay_servers.len());
            
            // Simulate DHT lookup delay
            tokio::time::sleep(Duration::from_millis(500)).await;
            
            // Check global DHT storage (demo implementation using shared file)
            let global_dht_dir = std::env::temp_dir().join("secure-p2p-messenger-dht");
            std::fs::create_dir_all(&global_dht_dir).ok();
            let dht_record_path = global_dht_dir.join(format!("{}.json", invite_code));
            
            if dht_record_path.exists() {
                match std::fs::read_to_string(&dht_record_path) {
                    Ok(content) => {
                        match serde_json::from_str::<AnonymousConnectionInfo>(&content) {
                            Ok(connection_info) => {
                                println!("✅ Found invite code in global DHT storage");
                                return Ok(connection_info);
                            }
                            Err(e) => {
                                println!("⚠️ Failed to parse DHT record: {}", e);
                            }
                        }
                    }
                    Err(e) => {
                        println!("⚠️ Failed to read DHT record: {}", e);
                    }
                }
            }
            
            println!("❌ Invite code '{}' not found in IPFS DHT", invite_code);
            Err(MessengerError::Network(NetworkError::PeerNotFound {
                peer_id: format!("Invalid invite code: {}", invite_code),
            }))
        } else {
            Err(MessengerError::Network(NetworkError::ConnectionFailed {
                peer: "IPFS DHT".to_string(),
                reason: "DHT not initialized. Call init_ipfs_dht() first".to_string(),
            }))
        }
    }

    /// Bootstrap DHT connection to IPFS network (demo implementation)
    pub async fn bootstrap_ipfs_dht(&mut self) -> Result<()> {
        if self.ipfs_dht_enabled {
            println!("🚀 Starting IPFS DHT bootstrap...");
            println!("📡 Connecting to {} bootstrap nodes", self.relay_servers.len());
            
            // Simulate bootstrap process
            for (i, node) in self.relay_servers.iter().enumerate() {
                println!("🔗 Connecting to node {}: {}", i + 1, &node[..50]);
                tokio::time::sleep(Duration::from_millis(300)).await;
            }
            
            println!("✅ IPFS DHT bootstrap completed (demo mode)");
            println!("🌐 Ready for global invite code discovery");
            Ok(())
        } else {
            Err(MessengerError::Network(NetworkError::ConnectionFailed {
                peer: "IPFS DHT".to_string(),
                reason: "DHT not initialized. Call init_ipfs_dht() first".to_string(),
            }))
        }
    }
}

/// Extract peer ID from multiaddr (simplified for demo)
fn extract_peer_id_from_multiaddr(_addr: &Multiaddr) -> Option<PeerId> {
    // Simplified implementation for demo purposes
    // In real implementation, this would parse the P2p protocol from multiaddr
    None
}

impl Default for PrivateDiscoveryManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_invite_code_generation() {
        let mut manager = PrivateDiscoveryManager::new();
        let user_id = Uuid::new_v4();
        
        let invite_code = manager.generate_invite_code(user_id, 5, 24).unwrap();
        assert_eq!(invite_code.len(), 6);
        
        // Test resolution
        let connection_info = manager.resolve_invite_code(&invite_code).unwrap();
        assert!(!connection_info.anonymous_id.is_empty());
    }

    #[test]
    fn test_invite_code_expiry() {
        let mut manager = PrivateDiscoveryManager::new();
        let user_id = Uuid::new_v4();
        
        // Create expired code (0 hours = immediate expiry)
        let invite_code = manager.generate_invite_code(user_id, 1, 0).unwrap();
        
        // Should fail due to expiry
        let result = manager.resolve_invite_code(&invite_code);
        assert!(result.is_err());
    }

    #[test]
    fn test_qr_code_generation() {
        let manager = PrivateDiscoveryManager::new();
        let user_id = Uuid::new_v4();
        
        let qr_data = manager.generate_qr_connection(user_id).unwrap();
        assert!(qr_data.starts_with("QR:"));
    }
}