//! Encrypted transport layer for secure P2P messaging.
//!
//! This module provides end-to-end encryption for the request-response protocol,
//! adding an additional layer of security on top of libp2p's noise protocol.

use crate::crypto::{IdentityKeyPair, Identity};
use crate::transport::request_response::{MessengerRequest, MessengerResponse, RequestMetadata};
use crate::utils::{NetworkError, Result};
use chacha20poly1305::{ChaCha20Poly1305, Key, Nonce, AeadInPlace, KeyInit};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use uuid::Uuid;
use x25519_dalek::{EphemeralSecret, PublicKey, SharedSecret};

/// Size of ChaCha20-Poly1305 key (32 bytes)
const KEY_SIZE: usize = 32;

/// Size of ChaCha20-Poly1305 nonce (12 bytes)  
const NONCE_SIZE: usize = 12;

/// Size of Poly1305 authentication tag (16 bytes)
const TAG_SIZE: usize = 16;

/// Maximum age for ephemeral keys before rotation (5 minutes)
const KEY_ROTATION_INTERVAL_SECS: u64 = 300;

/// Encrypted message envelope
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedEnvelope {
    /// Version of encryption protocol
    pub version: u32,
    /// Sender's ephemeral public key for ECDH
    pub ephemeral_public_key: [u8; 32],
    /// Encrypted payload with authentication tag
    pub ciphertext: Vec<u8>,
    /// Nonce used for encryption
    pub nonce: [u8; NONCE_SIZE],
    /// Message timestamp for replay protection
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Optional additional authenticated data
    pub aad: Option<Vec<u8>>,
}

/// Encrypted request wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedRequest {
    /// Unique request ID
    pub request_id: Uuid,
    /// Encrypted envelope containing the actual request
    pub envelope: EncryptedEnvelope,
    /// Request metadata (not encrypted)
    pub metadata: Option<RequestMetadata>,
}

/// Encrypted response wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct EncryptedResponse {
    /// Request ID this responds to
    pub request_id: Uuid,
    /// Encrypted envelope containing the actual response  
    pub envelope: EncryptedEnvelope,
    /// Response timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
}

/// Key management for encrypted transport
struct KeyManager {
    /// Our long-term identity keypair
    identity_keypair: IdentityKeyPair,
    /// Current ephemeral keypair for ECDH
    current_ephemeral: Option<(EphemeralSecret, PublicKey)>,
    /// When the current ephemeral key was created
    ephemeral_created_at: chrono::DateTime<chrono::Utc>,
    /// Cached shared secrets with peers
    shared_secrets: HashMap<[u8; 32], (SharedSecret, chrono::DateTime<chrono::Utc>)>,
    /// Known peer public keys
    peer_identities: HashMap<libp2p::PeerId, Identity>,
}

/// Encrypted transport manager
pub struct EncryptedTransport {
    /// Key management
    key_manager: KeyManager,
    /// Encryption statistics
    stats: EncryptionStats,
    /// Protocol version
    version: u32,
}

/// Encryption statistics
#[derive(Debug, Clone, Default)]
pub struct EncryptionStats {
    /// Messages encrypted
    pub messages_encrypted: u64,
    /// Messages decrypted  
    pub messages_decrypted: u64,
    /// Encryption failures
    pub encryption_failures: u64,
    /// Decryption failures
    pub decryption_failures: u64,
    /// Key rotations performed
    pub key_rotations: u64,
    /// Cache hits for shared secrets
    pub cache_hits: u64,
    /// Cache misses for shared secrets
    pub cache_misses: u64,
}

impl EncryptedTransport {
    /// Create a new encrypted transport
    pub fn new(identity_keypair: IdentityKeyPair) -> Self {
        Self {
            key_manager: KeyManager {
                identity_keypair,
                current_ephemeral: None,
                ephemeral_created_at: chrono::Utc::now(),
                shared_secrets: HashMap::new(),
                peer_identities: HashMap::new(),
            },
            stats: EncryptionStats::default(),
            version: 1,
        }
    }

    /// Register a peer's identity for encryption
    pub fn register_peer_identity(&mut self, peer_id: libp2p::PeerId, identity: Identity) {
        self.key_manager.peer_identities.insert(peer_id, identity);
        log::debug!("Registered identity for peer {}", peer_id);
    }

    /// Encrypt a request for transmission
    pub fn encrypt_request(
        &mut self, 
        request: MessengerRequest, 
        target_peer: libp2p::PeerId
    ) -> Result<EncryptedRequest> {
        log::debug!("Encrypting request {} for peer {}", request.request_id, target_peer);

        // Get or create ephemeral keypair
        self.ensure_ephemeral_key()?;
        let (_ephemeral_secret, ephemeral_public) = self.key_manager.current_ephemeral
            .as_ref()
            .ok_or_else(|| NetworkError::CryptoError { 
                reason: "No ephemeral key available".to_string() 
            })?;

        // Get target peer's identity public key
        let peer_identity = self.key_manager.peer_identities.get(&target_peer)
            .ok_or_else(|| NetworkError::CryptoError {
                reason: format!("No identity found for peer {}", target_peer),
            })?;

        // Perform ECDH key exchange - need to clone the EphemeralSecret or use it directly
        // Create a new secret from the same bytes if we need to reuse it later
        let shared_secret = {
            // Use proper cryptographic conversion for ECDH
            let secret_key = self.key_manager.identity_keypair.private_key_x25519()
                .map_err(|e| NetworkError::CryptoError { 
                    reason: format!("Failed to get X25519 private key: {}", e) 
                })?;
            let peer_public_key = peer_identity.public_key_x25519()
                .map_err(|e| NetworkError::CryptoError { 
                    reason: format!("Failed to get peer X25519 public key: {}", e) 
                })?;
            secret_key.diffie_hellman(&peer_public_key)
        };
        
        // Derive encryption key using HKDF
        let peer_public_key = peer_identity.public_key_x25519()
            .map_err(|e| NetworkError::CryptoError { 
                reason: format!("Failed to get peer X25519 public key for key derivation: {}", e) 
            })?;
        let encryption_key = self.derive_encryption_key(&shared_secret, ephemeral_public, &peer_public_key)?;

        // Serialize the request
        let plaintext = bincode::serialize(&request)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to serialize request: {}", e),
            })?;

        // Encrypt the request
        let mut envelope = self.encrypt_data(&plaintext, &encryption_key, None)?;
        envelope.ephemeral_public_key = ephemeral_public.to_bytes();

        self.stats.messages_encrypted += 1;

        Ok(EncryptedRequest {
            request_id: request.request_id,
            envelope,
            metadata: request.metadata,
        })
    }

    /// Decrypt a received request
    pub fn decrypt_request(
        &mut self, 
        encrypted_request: EncryptedRequest, 
        from_peer: libp2p::PeerId
    ) -> Result<MessengerRequest> {
        log::debug!("Decrypting request {} from peer {}", encrypted_request.request_id, from_peer);

        // Get sender's identity
        let _peer_identity = self.key_manager.peer_identities.get(&from_peer)
            .ok_or_else(|| NetworkError::CryptoError {
                reason: format!("No identity found for peer {}", from_peer),
            })?;

        // Reconstruct sender's ephemeral public key
        let sender_ephemeral_public = PublicKey::from(encrypted_request.envelope.ephemeral_public_key);

        // Use our identity private key for ECDH
        let our_private_key = self.key_manager.identity_keypair.private_key_x25519()
            .map_err(|e| NetworkError::CryptoError { 
                reason: format!("Failed to get X25519 private key for request decryption: {}", e) 
            })?;
        let shared_secret = our_private_key.diffie_hellman(&sender_ephemeral_public);

        // Derive the same encryption key
        let our_public = PublicKey::from(&our_private_key);
        let encryption_key = self.derive_encryption_key(&shared_secret, &sender_ephemeral_public, &our_public)?;

        // Decrypt the envelope
        let plaintext = self.decrypt_data(&encrypted_request.envelope, &encryption_key)?;

        // Deserialize the request
        let mut request: MessengerRequest = bincode::deserialize(&plaintext)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to deserialize decrypted request: {}", e),
            })?;

        // Restore metadata if it was stored separately
        if request.metadata.is_none() {
            request.metadata = encrypted_request.metadata;
        }

        self.stats.messages_decrypted += 1;

        Ok(request)
    }

    /// Encrypt a response for transmission
    pub fn encrypt_response(
        &mut self,
        response: MessengerResponse,
        target_peer: libp2p::PeerId,
        original_ephemeral_key: [u8; 32], // From the original request
    ) -> Result<EncryptedResponse> {
        log::debug!("Encrypting response {} for peer {}", response.request_id, target_peer);

        // Get target peer's identity
        let _peer_identity = self.key_manager.peer_identities.get(&target_peer)
            .ok_or_else(|| NetworkError::CryptoError {
                reason: format!("No identity found for peer {}", target_peer),
            })?;

        // Use the original ephemeral key from the request for the response
        let sender_ephemeral_public = PublicKey::from(original_ephemeral_key);
        
        // Use our identity private key for ECDH
        let our_private_key = self.key_manager.identity_keypair.private_key_x25519()
            .map_err(|e| NetworkError::CryptoError { 
                reason: format!("Failed to get X25519 private key for decryption: {}", e) 
            })?;
        let shared_secret = our_private_key.diffie_hellman(&sender_ephemeral_public);

        // Derive encryption key (same as used for the request)
        let our_public = PublicKey::from(&our_private_key);
        let encryption_key = self.derive_encryption_key(&shared_secret, &sender_ephemeral_public, &our_public)?;

        // Serialize the response
        let plaintext = bincode::serialize(&response)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to serialize response: {}", e),
            })?;

        // Encrypt the response
        let mut envelope = self.encrypt_data(&plaintext, &encryption_key, None)?;
        envelope.ephemeral_public_key = our_public.to_bytes();

        self.stats.messages_encrypted += 1;

        Ok(EncryptedResponse {
            request_id: response.request_id,
            envelope,
            timestamp: chrono::Utc::now(),
        })
    }

    /// Decrypt a received response
    pub fn decrypt_response(
        &mut self,
        encrypted_response: EncryptedResponse,
        from_peer: libp2p::PeerId,
    ) -> Result<MessengerResponse> {
        log::debug!("Decrypting response {} from peer {}", encrypted_response.request_id, from_peer);

        // Get our current ephemeral keypair
        let (ephemeral_secret, _) = self.key_manager.current_ephemeral
            .as_ref()
            .ok_or_else(|| NetworkError::CryptoError {
                reason: "No ephemeral key available for decryption".to_string(),
            })?;

        // Reconstruct peer's public key from envelope
        let peer_public = PublicKey::from(encrypted_response.envelope.ephemeral_public_key);

        // Perform ECDH using our identity private key
        let our_secret_key = self.key_manager.identity_keypair.private_key_x25519()
            .map_err(|e| NetworkError::CryptoError { 
                reason: format!("Failed to get X25519 private key: {}", e) 
            })?;
        let shared_secret = our_secret_key.diffie_hellman(&peer_public);

        // Get our ephemeral public key
        let our_ephemeral_public = PublicKey::from(ephemeral_secret);

        // Derive encryption key
        let encryption_key = self.derive_encryption_key(&shared_secret, &our_ephemeral_public, &peer_public)?;

        // Decrypt the envelope
        let plaintext = self.decrypt_data(&encrypted_response.envelope, &encryption_key)?;

        // Deserialize the response
        let response: MessengerResponse = bincode::deserialize(&plaintext)
            .map_err(|e| NetworkError::SerializationError {
                reason: format!("Failed to deserialize decrypted response: {}", e),
            })?;

        self.stats.messages_decrypted += 1;

        Ok(response)
    }

    /// Ensure we have a current ephemeral key (rotate if needed)
    fn ensure_ephemeral_key(&mut self) -> Result<()> {
        let now = chrono::Utc::now();
        let should_rotate = self.key_manager.current_ephemeral.is_none() || 
            (now - self.key_manager.ephemeral_created_at).num_seconds() > KEY_ROTATION_INTERVAL_SECS as i64;

        if should_rotate {
            log::debug!("Rotating ephemeral key");
            
            let ephemeral_secret = EphemeralSecret::random_from_rng(&mut rand::rngs::OsRng);
            let ephemeral_public = PublicKey::from(&ephemeral_secret);
            
            self.key_manager.current_ephemeral = Some((ephemeral_secret, ephemeral_public));
            self.key_manager.ephemeral_created_at = now;
            self.stats.key_rotations += 1;

            // Clear cached shared secrets on key rotation
            self.key_manager.shared_secrets.clear();
        }

        Ok(())
    }

    /// Derive encryption key from shared secret using HKDF
    fn derive_encryption_key(
        &self,
        shared_secret: &SharedSecret,
        public_key_a: &PublicKey,
        public_key_b: &PublicKey,
    ) -> Result<[u8; KEY_SIZE]> {
        use hkdf::Hkdf;
        use sha2::Sha256;

        // Create salt from both public keys for key derivation
        let mut salt = Vec::new();
        salt.extend_from_slice(public_key_a.as_bytes());
        salt.extend_from_slice(public_key_b.as_bytes());

        // Use HKDF to derive the encryption key
        let hkdf = Hkdf::<Sha256>::new(Some(&salt), shared_secret.as_bytes());
        let mut key = [0u8; KEY_SIZE];
        hkdf.expand(b"messenger-encryption-key", &mut key)
            .map_err(|e| NetworkError::CryptoError {
                reason: format!("Key derivation failed: {}", e),
            })?;

        Ok(key)
    }

    /// Encrypt data with ChaCha20-Poly1305
    fn encrypt_data(
        &self,
        plaintext: &[u8],
        key: &[u8; KEY_SIZE],
        additional_data: Option<&[u8]>,
    ) -> Result<EncryptedEnvelope> {
        use rand::RngCore;

        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        
        // Generate random nonce
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        // Prepare the data for in-place encryption
        let mut ciphertext = plaintext.to_vec();
        ciphertext.extend_from_slice(&[0u8; TAG_SIZE]); // Space for the tag

        // Encrypt in place
        cipher.encrypt_in_place(nonce, additional_data.unwrap_or(b""), &mut ciphertext)
            .map_err(|e| NetworkError::CryptoError {
                reason: format!("Encryption failed: {}", e),
            })?;

        Ok(EncryptedEnvelope {
            version: self.version,
            ephemeral_public_key: [0u8; 32], // Will be set by caller
            ciphertext,
            nonce: nonce_bytes,
            timestamp: chrono::Utc::now(),
            aad: additional_data.map(|data| data.to_vec()),
        })
    }

    /// Decrypt data with ChaCha20-Poly1305
    fn decrypt_data(
        &self,
        envelope: &EncryptedEnvelope,
        key: &[u8; KEY_SIZE],
    ) -> Result<Vec<u8>> {
        // Check version compatibility
        if envelope.version != self.version {
            return Err(NetworkError::CryptoError {
                reason: format!("Unsupported encryption version: {}", envelope.version),
            }.into());
        }

        // Check timestamp for replay protection (allow 5 minute window)
        let now = chrono::Utc::now();
        let message_age = now - envelope.timestamp;
        if message_age.num_minutes() > 5 {
            return Err(NetworkError::CryptoError {
                reason: "Message too old (possible replay attack)".to_string(),
            }.into());
        }
        if message_age.num_seconds() < -60 {
            return Err(NetworkError::CryptoError {
                reason: "Message from future (clock skew or attack)".to_string(),
            }.into());
        }

        let cipher = ChaCha20Poly1305::new(Key::from_slice(key));
        let nonce = Nonce::from_slice(&envelope.nonce);

        // Decrypt in place  
        let mut plaintext = envelope.ciphertext.clone();
        cipher.decrypt_in_place(
            nonce, 
            envelope.aad.as_deref().unwrap_or(b""), 
            &mut plaintext
        ).map_err(|e| NetworkError::CryptoError {
            reason: format!("Decryption failed: {}", e),
        })?;

        // Remove the authentication tag (last 16 bytes)
        plaintext.truncate(plaintext.len() - TAG_SIZE);

        Ok(plaintext)
    }

    /// Get encryption statistics
    pub fn get_stats(&self) -> &EncryptionStats {
        &self.stats
    }

    /// Clean up old cached keys and secrets
    pub fn cleanup_cache(&mut self) {
        let cutoff = chrono::Utc::now() - chrono::Duration::minutes(10);
        
        // Remove old shared secrets
        self.key_manager.shared_secrets.retain(|_, (_, timestamp)| {
            *timestamp > cutoff
        });
        
        log::debug!("Cleaned up encryption cache, {} entries remain", 
                   self.key_manager.shared_secrets.len());
    }

    /// Force key rotation
    pub fn rotate_keys(&mut self) -> Result<()> {
        self.key_manager.current_ephemeral = None;
        self.ensure_ephemeral_key()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::crypto::UserProfile;

    #[test]
    fn test_encrypted_transport_creation() {
        let profile = UserProfile::new("Test User".to_string());
        let transport = EncryptedTransport::new(profile.keypair);
        
        assert_eq!(transport.version, 1);
        assert_eq!(transport.stats.messages_encrypted, 0);
    }

    #[test]
    fn test_key_derivation() {
        let profile = UserProfile::new("Test User".to_string());
        let transport = EncryptedTransport::new(profile.keypair);
        
        let secret = SharedSecret::from([1u8; 32]);
        let key_a = PublicKey::from([2u8; 32]);
        let key_b = PublicKey::from([3u8; 32]);
        
        let derived_key = transport.derive_encryption_key(&secret, &key_a, &key_b);
        assert!(derived_key.is_ok());
        
        let key = derived_key.unwrap();
        assert_eq!(key.len(), KEY_SIZE);
    }

    #[test]
    fn test_encrypt_decrypt_roundtrip() {
        let profile = UserProfile::new("Test User".to_string());
        let transport = EncryptedTransport::new(profile.keypair);
        
        let plaintext = b"Hello, encrypted world!";
        let key = [42u8; KEY_SIZE];
        
        let encrypted = transport.encrypt_data(plaintext, &key, None);
        assert!(encrypted.is_ok());
        
        let envelope = encrypted.unwrap();
        assert!(!envelope.ciphertext.is_empty());
        
        let decrypted = transport.decrypt_data(&envelope, &key);
        assert!(decrypted.is_ok());
        
        let decrypted_text = decrypted.unwrap();
        assert_eq!(decrypted_text, plaintext);
    }

    #[test] 
    fn test_version_compatibility() {
        let profile = UserProfile::new("Test User".to_string());
        let transport = EncryptedTransport::new(profile.keypair);
        
        let key = [42u8; KEY_SIZE];
        let mut envelope = transport.encrypt_data(b"test", &key, None).unwrap();
        
        // Modify version to incompatible value
        envelope.version = 999;
        
        let result = transport.decrypt_data(&envelope, &key);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Unsupported encryption version"));
    }

    #[test]
    fn test_replay_protection() {
        let profile = UserProfile::new("Test User".to_string());
        let transport = EncryptedTransport::new(profile.keypair);
        
        let key = [42u8; KEY_SIZE];
        let mut envelope = transport.encrypt_data(b"test", &key, None).unwrap();
        
        // Set timestamp to old value (over 5 minutes ago)
        envelope.timestamp = chrono::Utc::now() - chrono::Duration::minutes(10);
        
        let result = transport.decrypt_data(&envelope, &key);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("Message too old"));
    }
}