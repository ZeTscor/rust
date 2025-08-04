//! Secure invite code system with cryptographic validation.
//!
//! This module provides a production-ready invite code system with:
//! - Cryptographically secure invite generation using HMAC
//! - Time-based expiration with proper validation
//! - Usage limits and single-use enforcement
//! - Consistent format between CLI and web interfaces

use crate::utils::{MessengerConfig, CryptoError, Result};
use base64::{Engine as _, engine::general_purpose::URL_SAFE_NO_PAD};
use chrono::{DateTime, Duration, Utc};
use rand::{rngs::OsRng, RngCore};
use serde::{Deserialize, Serialize};
use sha2::Sha256;
use std::collections::HashMap;
use uuid::Uuid;

/// Size of the random invite nonce
const INVITE_NONCE_SIZE: usize = 16;

/// Size of the HMAC tag
const HMAC_TAG_SIZE: usize = 32;

/// Secure invite code with cryptographic validation
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteCode {
    /// Unique invite identifier
    pub id: Uuid,
    /// Random nonce for uniqueness
    pub nonce: [u8; INVITE_NONCE_SIZE],
    /// Network addresses for connection
    pub addresses: Vec<String>,
    /// Peer ID of the invite creator
    pub peer_id: String,
    /// Maximum number of uses (0 = unlimited)
    pub max_uses: u32,
    /// Current usage count
    pub current_uses: u32,
    /// Creation timestamp
    pub created_at: DateTime<Utc>,
    /// Expiration timestamp
    pub expires_at: DateTime<Utc>,
    /// HMAC authentication tag
    pub hmac_tag: [u8; HMAC_TAG_SIZE],
}

/// Invite code manager with secure storage and validation
#[derive(Debug)]
pub struct InviteManager {
    /// HMAC key for invite authentication
    hmac_key: [u8; 32],
    /// Active invite codes
    active_invites: HashMap<String, InviteCode>,
    /// Configuration
    config: MessengerConfig,
}

impl InviteManager {
    /// Create a new invite manager with a random HMAC key
    pub fn new(config: MessengerConfig) -> Self {
        let mut hmac_key = [0u8; 32];
        OsRng.fill_bytes(&mut hmac_key);
        
        Self {
            hmac_key,
            active_invites: HashMap::new(),
            config,
        }
    }

    /// Create a new invite manager with a provided HMAC key
    pub fn with_key(config: MessengerConfig, hmac_key: [u8; 32]) -> Self {
        Self {
            hmac_key,
            active_invites: HashMap::new(),
            config,
        }
    }

    /// Generate a secure invite code
    pub fn generate_invite(
        &mut self,
        addresses: Vec<String>,
        peer_id: String,
        max_uses: u32,
        expires_hours: u32,
    ) -> Result<String> {
        // Generate random nonce
        let mut nonce = [0u8; INVITE_NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce);

        let id = Uuid::new_v4();
        let created_at = Utc::now();
        let expires_at = created_at + Duration::hours(expires_hours as i64);

        // Create invite code structure
        let mut invite = InviteCode {
            id,
            nonce,
            addresses,
            peer_id,
            max_uses,
            current_uses: 0,
            created_at,
            expires_at,
            hmac_tag: [0u8; HMAC_TAG_SIZE], // Will be filled by compute_hmac
        };

        // Compute HMAC authentication tag
        invite.hmac_tag = self.compute_hmac(&invite)?;

        // Serialize and encode the invite
        let invite_bytes = bincode::serialize(&invite)
            .map_err(|e| CryptoError::InvalidParameters {
                reason: format!("Failed to serialize invite: {}", e),
            })?;

        // Use base64 URL-safe encoding for the invite code
        let invite_code = URL_SAFE_NO_PAD.encode(invite_bytes);

        // Store the invite
        self.active_invites.insert(invite_code.clone(), invite);

        Ok(invite_code)
    }

    /// Validate and consume an invite code
    pub fn validate_invite(&mut self, invite_code: &str) -> Result<InviteCode> {
        // Decode the invite code
        let invite_bytes = URL_SAFE_NO_PAD.decode(invite_code)
            .map_err(|_| CryptoError::InvalidParameters {
                reason: "Invalid invite code format".to_string(),
            })?;

        // Deserialize the invite
        let invite: InviteCode = bincode::deserialize(&invite_bytes)
            .map_err(|e| CryptoError::InvalidParameters {
                reason: format!("Failed to deserialize invite: {}", e),
            })?;

        // Verify HMAC authentication tag
        let expected_hmac = self.compute_hmac(&invite)?;
        if !self.constant_time_compare(&invite.hmac_tag, &expected_hmac) {
            return Err(CryptoError::SignatureVerification.into());
        }

        // Check expiration
        if Utc::now() > invite.expires_at {
            return Err(CryptoError::InvalidParameters {
                reason: "Invite code has expired".to_string(),
            }
            .into());
        }

        // Check usage limits
        if invite.max_uses > 0 && invite.current_uses >= invite.max_uses {
            return Err(CryptoError::InvalidParameters {
                reason: "Invite code usage limit exceeded".to_string(),
            }
            .into());
        }

        // Check if invite is still active (if max_uses > 0, it must be in storage)
        if invite.max_uses > 0 {
            if !self.active_invites.contains_key(invite_code) {
                return Err(CryptoError::InvalidParameters {
                    reason: "Invite code has been consumed or is no longer active".to_string(),
                }
                .into());
            }
            
            if let Some(stored_invite) = self.active_invites.get(invite_code) {
                if stored_invite.current_uses >= stored_invite.max_uses {
                    return Err(CryptoError::InvalidParameters {
                        reason: "Invite code usage limit exceeded".to_string(),
                    }
                    .into());
                }
            }
        }

        // Increment usage count
        if let Some(stored_invite) = self.active_invites.get_mut(invite_code) {
            stored_invite.current_uses += 1;
            
            // Remove invite if it's reached max uses
            if stored_invite.max_uses > 0 && stored_invite.current_uses >= stored_invite.max_uses {
                let consumed_invite = self.active_invites.remove(invite_code).unwrap();
                return Ok(consumed_invite);
            }
            
            // Return the updated invite
            return Ok(stored_invite.clone());
        }

        // If invite not found in storage, return the original but increment its count
        let mut updated_invite = invite;
        updated_invite.current_uses += 1;
        Ok(updated_invite)
    }

    /// Revoke an invite code
    pub fn revoke_invite(&mut self, invite_code: &str) -> bool {
        self.active_invites.remove(invite_code).is_some()
    }

    /// List all active invite codes
    pub fn list_active_invites(&self) -> Vec<String> {
        self.active_invites.keys().cloned().collect()
    }

    /// Clean up expired invite codes
    pub fn cleanup_expired(&mut self) {
        let now = Utc::now();
        self.active_invites.retain(|_, invite| invite.expires_at > now);
    }

    /// Compute HMAC authentication tag for an invite
    fn compute_hmac(&self, invite: &InviteCode) -> Result<[u8; HMAC_TAG_SIZE]> {
        use hmac::{Hmac, Mac};
        type HmacSha256 = Hmac<Sha256>;

        // Create HMAC instance
        let mut mac = HmacSha256::new_from_slice(&self.hmac_key)
            .map_err(|_| CryptoError::KeyGeneration {
                reason: "Invalid HMAC key".to_string(),
            })?;

        // Add invite data to HMAC (excluding the hmac_tag field)
        mac.update(invite.id.as_bytes());
        mac.update(&invite.nonce);
        for addr in &invite.addresses {
            mac.update(addr.as_bytes());
        }
        mac.update(invite.peer_id.as_bytes());
        mac.update(&invite.max_uses.to_be_bytes());
        mac.update(&invite.created_at.timestamp().to_be_bytes());
        mac.update(&invite.expires_at.timestamp().to_be_bytes());

        // Finalize HMAC
        let result = mac.finalize();
        let code_bytes = result.into_bytes();
        
        let mut hmac_tag = [0u8; HMAC_TAG_SIZE];
        hmac_tag.copy_from_slice(&code_bytes);
        
        Ok(hmac_tag)
    }

    /// Constant-time comparison to prevent timing attacks
    fn constant_time_compare(&self, a: &[u8], b: &[u8]) -> bool {
        if a.len() != b.len() {
            return false;
        }
        
        let mut result = 0u8;
        for i in 0..a.len() {
            result |= a[i] ^ b[i];
        }
        
        result == 0
    }

    /// Export HMAC key for persistence
    pub fn export_hmac_key(&self) -> [u8; 32] {
        self.hmac_key
    }

    /// Get statistics about invite usage
    pub fn stats(&self) -> InviteStats {
        let now = Utc::now();
        let expired_count = self.active_invites.values()
            .filter(|invite| invite.expires_at <= now)
            .count();
        
        InviteStats {
            active_invites: self.active_invites.len() - expired_count,
            expired_invites: expired_count,
            total_invites: self.active_invites.len(),
        }
    }
}

/// Statistics about invite code usage
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct InviteStats {
    /// Number of active (non-expired) invites
    pub active_invites: usize,
    /// Number of expired invites
    pub expired_invites: usize,
    /// Total number of invites in memory
    pub total_invites: usize,
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_invite_generation_and_validation() {
        let config = MessengerConfig::default();
        let mut manager = InviteManager::new(config);

        let addresses = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];
        let peer_id = "12D3KooWGRjQ8Qm8Z5s5Q5s5Q5s5Q5s5Q5s5Q5s5Q5s5Q5s5Q5s5Q".to_string();

        // Generate invite
        let invite_code = manager.generate_invite(addresses.clone(), peer_id.clone(), 3, 24).unwrap();
        assert!(!invite_code.is_empty());

        // Validate invite
        let invite = manager.validate_invite(&invite_code).unwrap();
        assert_eq!(invite.addresses, addresses);
        assert_eq!(invite.peer_id, peer_id);
        assert_eq!(invite.max_uses, 3);
        assert_eq!(invite.current_uses, 1);
    }

    #[test]
    fn test_invite_usage_limits() {
        let config = MessengerConfig::default();
        let mut manager = InviteManager::new(config);

        let addresses = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];
        let peer_id = "test".to_string();

        // Generate single-use invite
        let invite_code = manager.generate_invite(addresses.clone(), peer_id.clone(), 1, 24).unwrap();

        // First use should succeed
        let result1 = manager.validate_invite(&invite_code);
        assert!(result1.is_ok());

        // Second use should fail
        let result2 = manager.validate_invite(&invite_code);
        assert!(result2.is_err());
    }

    #[test]
    fn test_invite_expiration() {
        let config = MessengerConfig::default();
        let mut manager = InviteManager::new(config);

        let addresses = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];
        let peer_id = "test".to_string();

        // Generate expired invite (0 hours = expired)
        let invite_code = manager.generate_invite(addresses, peer_id, 1, 0).unwrap();

        // Should fail due to expiration
        let result = manager.validate_invite(&invite_code);
        assert!(result.is_err());
    }

    #[test]
    fn test_hmac_tampering_detection() {
        let config = MessengerConfig::default();
        let mut manager1 = InviteManager::new(config.clone());
        let mut manager2 = InviteManager::new(config);

        let addresses = vec!["/ip4/127.0.0.1/tcp/4001".to_string()];
        let peer_id = "test".to_string();

        // Generate invite with manager1
        let invite_code = manager1.generate_invite(addresses, peer_id, 1, 24).unwrap();

        // Try to validate with manager2 (different HMAC key) - should fail
        let result = manager2.validate_invite(&invite_code);
        assert!(result.is_err());
    }
}