//! Centralized coordination server for NAT hole punching.
//!
//! This module provides a centralized server that helps coordinate NAT hole punching
//! between peers by exchanging their external addresses and synchronizing connection attempts.

use crate::utils::{NetworkError, Result};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::net::SocketAddr;
use std::sync::Arc;
use tokio::sync::RwLock;
use tokio::time::{Duration, Instant};
use uuid::Uuid;

/// Maximum time to keep coordination sessions alive
const SESSION_TIMEOUT_SECS: u64 = 300; // 5 minutes

/// Coordination request from a peer
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoordinationRequest {
    /// ID of the requesting peer
    pub peer_id: String,
    /// External address of the requesting peer
    pub external_address: SocketAddr,
    /// ID of the target peer to connect to
    pub target_peer_id: String,
    /// Timestamp of the request
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Unique session ID for this hole punching attempt
    pub session_id: Uuid,
}

/// Coordination response to a peer  
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoordinationResponse {
    /// Status of the coordination request
    pub status: CoordinationStatus,
    /// Target peer's external address (if available)
    pub target_address: Option<SocketAddr>,
    /// Session ID for tracking
    pub session_id: Uuid,
    /// Estimated time until hole punching should begin
    pub punch_time: Option<chrono::DateTime<chrono::Utc>>,
    /// Error message if coordination failed
    pub error: Option<String>,
}

/// Status of coordination attempt
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum CoordinationStatus {
    /// Waiting for target peer to join the session
    WaitingForPeer,
    /// Both peers are ready, hole punching can begin
    Ready,
    /// Target peer not found or unavailable
    PeerNotFound,
    /// Coordination failed due to error
    Failed,
    /// Session expired or timed out
    Expired,
}

/// Information about a peer in a coordination session
#[derive(Debug, Clone)]
struct PeerInfo {
    /// Peer's external address
    external_address: SocketAddr,
    /// When this peer joined the session
    joined_at: Instant,
    /// Last activity timestamp
    last_activity: Instant,
}

/// Active coordination session between two peers
#[derive(Debug, Clone)]
struct CoordinationSession {
    /// Session ID
    session_id: Uuid,
    /// First peer (initiator)
    peer_a: Option<PeerInfo>,
    /// Second peer (target)
    peer_b: Option<PeerInfo>,
    /// When the session was created
    created_at: Instant,
    /// When hole punching should begin (synchronized)
    punch_time: Option<chrono::DateTime<chrono::Utc>>,
}

/// Centralized coordination server for NAT hole punching
pub struct CoordinationServer {
    /// Active coordination sessions
    sessions: Arc<RwLock<HashMap<String, CoordinationSession>>>,
    /// Peer lookup table (peer_id -> active sessions)
    peer_sessions: Arc<RwLock<HashMap<String, Vec<Uuid>>>>,
    /// Server configuration
    config: CoordinationConfig,
}

/// Configuration for the coordination server
#[derive(Debug, Clone)]
pub struct CoordinationConfig {
    /// Maximum number of active sessions
    pub max_sessions: usize,
    /// Session timeout duration
    pub session_timeout: Duration,
    /// How often to clean up expired sessions
    pub cleanup_interval: Duration,
    /// Hole punching synchronization offset (time to wait after both peers ready)
    pub punch_delay: Duration,
}

impl Default for CoordinationConfig {
    fn default() -> Self {
        Self {
            max_sessions: 10000,
            session_timeout: Duration::from_secs(SESSION_TIMEOUT_SECS),
            cleanup_interval: Duration::from_secs(60),
            punch_delay: Duration::from_secs(2),
        }
    }
}

impl CoordinationServer {
    /// Create a new coordination server
    pub fn new(config: CoordinationConfig) -> Self {
        Self {
            sessions: Arc::new(RwLock::new(HashMap::new())),
            peer_sessions: Arc::new(RwLock::new(HashMap::new())),
            config,
        }
    }

    /// Start the coordination server with automatic cleanup
    pub async fn start(&self) -> Result<()> {
        log::info!("Starting coordination server with config: {:?}", self.config);
        
        // Start cleanup task
        let sessions = Arc::clone(&self.sessions);
        let peer_sessions = Arc::clone(&self.peer_sessions);
        let cleanup_interval = self.config.cleanup_interval;
        let session_timeout = self.config.session_timeout;
        
        tokio::spawn(async move {
            let mut interval = tokio::time::interval(cleanup_interval);
            loop {
                interval.tick().await;
                Self::cleanup_expired_sessions(&sessions, &peer_sessions, session_timeout).await;
            }
        });
        
        log::info!("Coordination server started successfully");
        Ok(())
    }

    /// Handle a coordination request from a peer
    pub async fn handle_coordination_request(&self, request: CoordinationRequest) -> Result<CoordinationResponse> {
        log::debug!("Handling coordination request: {:?}", request);
        
        // Validate request
        if request.peer_id == request.target_peer_id {
            return Ok(CoordinationResponse {
                status: CoordinationStatus::Failed,
                target_address: None,
                session_id: request.session_id,
                punch_time: None,
                error: Some("Cannot coordinate with self".to_string()),
            });
        }

        // Create session key based on both peer IDs (normalized order)
        let session_key = if request.peer_id < request.target_peer_id {
            format!("{}-{}", request.peer_id, request.target_peer_id)
        } else {
            format!("{}-{}", request.target_peer_id, request.peer_id)
        };

        let mut sessions = self.sessions.write().await;
        let mut peer_sessions = self.peer_sessions.write().await;

        // Check if we're at session limit
        if sessions.len() >= self.config.max_sessions {
            return Ok(CoordinationResponse {
                status: CoordinationStatus::Failed,
                target_address: None,
                session_id: request.session_id,
                punch_time: None,
                error: Some("Server at capacity".to_string()),
            });
        }

        // Get or create coordination session
        let session = sessions.entry(session_key.clone()).or_insert_with(|| {
            log::debug!("Creating new coordination session: {}", session_key);
            CoordinationSession {
                session_id: Uuid::new_v4(),
                peer_a: None,
                peer_b: None,
                created_at: Instant::now(),
                punch_time: None,
            }
        });

        let peer_info = PeerInfo {
            external_address: request.external_address,
            joined_at: Instant::now(),
            last_activity: Instant::now(),
        };

        // Add peer to session
        let is_peer_a = request.peer_id < request.target_peer_id;
        let (our_slot, other_slot) = if is_peer_a {
            (&mut session.peer_a, &session.peer_b)
        } else {
            (&mut session.peer_b, &session.peer_a)
        };

        *our_slot = Some(peer_info);

        // Track this session for the peer
        peer_sessions.entry(request.peer_id.clone())
            .or_insert_with(Vec::new)
            .push(session.session_id);

        // Check if both peers are now ready
        if let Some(other_peer) = other_slot {
            // Both peers are ready - set punch time
            let punch_time = chrono::Utc::now() + chrono::Duration::from_std(self.config.punch_delay).unwrap();
            session.punch_time = Some(punch_time);

            log::info!("Coordination session {} ready - both peers present. Punch time: {}", 
                session_key, punch_time);

            Ok(CoordinationResponse {
                status: CoordinationStatus::Ready,
                target_address: Some(other_peer.external_address),
                session_id: session.session_id,
                punch_time: Some(punch_time),
                error: None,
            })
        } else {
            log::debug!("Coordination session {} waiting for target peer", session_key);
            
            Ok(CoordinationResponse {
                status: CoordinationStatus::WaitingForPeer,
                target_address: None,
                session_id: session.session_id,
                punch_time: None,
                error: None,
            })
        }
    }

    /// Get the status of a coordination session
    pub async fn get_session_status(&self, session_id: Uuid) -> Result<Option<CoordinationResponse>> {
        let sessions = self.sessions.read().await;
        
        // Find session by ID
        let session = sessions.values().find(|s| s.session_id == session_id);
        
        match session {
            Some(session) => {
                let status = if session.peer_a.is_some() && session.peer_b.is_some() {
                    CoordinationStatus::Ready
                } else {
                    CoordinationStatus::WaitingForPeer
                };

                let target_address = if let (Some(_), Some(peer_b)) = (&session.peer_a, &session.peer_b) {
                    Some(peer_b.external_address)
                } else if let (Some(peer_a), Some(_)) = (&session.peer_a, &session.peer_b) {
                    Some(peer_a.external_address)
                } else {
                    None
                };

                Ok(Some(CoordinationResponse {
                    status,
                    target_address,
                    session_id,
                    punch_time: session.punch_time,
                    error: None,
                }))
            }
            None => Ok(None),
        }
    }

    /// Clean up expired sessions
    async fn cleanup_expired_sessions(
        sessions: &Arc<RwLock<HashMap<String, CoordinationSession>>>,
        peer_sessions: &Arc<RwLock<HashMap<String, Vec<Uuid>>>>,
        session_timeout: Duration,
    ) {
        let now = Instant::now();
        let mut sessions_guard = sessions.write().await;
        let mut peer_sessions_guard = peer_sessions.write().await;
        
        let initial_count = sessions_guard.len();
        
        // Remove expired sessions
        sessions_guard.retain(|session_key, session| {
            let is_expired = now.duration_since(session.created_at) > session_timeout;
            if is_expired {
                log::debug!("Cleaning up expired coordination session: {}", session_key);
            }
            !is_expired
        });

        // Clean up peer session references
        let remaining_session_ids: std::collections::HashSet<_> = sessions_guard.values()
            .map(|s| s.session_id)
            .collect();

        for (_, session_ids) in peer_sessions_guard.iter_mut() {
            session_ids.retain(|id| remaining_session_ids.contains(id));
        }

        // Remove empty peer entries
        peer_sessions_guard.retain(|_, session_ids| !session_ids.is_empty());

        let cleaned_count = initial_count - sessions_guard.len();
        if cleaned_count > 0 {
            log::info!("Cleaned up {} expired coordination sessions", cleaned_count);
        }
    }

    /// Get server statistics
    pub async fn get_stats(&self) -> CoordinationStats {
        let sessions = self.sessions.read().await;
        let peer_sessions = self.peer_sessions.read().await;
        
        let active_sessions = sessions.len();
        let ready_sessions = sessions.values()
            .filter(|s| s.peer_a.is_some() && s.peer_b.is_some())
            .count();
        let waiting_sessions = active_sessions - ready_sessions;
        let active_peers = peer_sessions.len();

        CoordinationStats {
            active_sessions,
            ready_sessions,
            waiting_sessions,
            active_peers,
            max_sessions: self.config.max_sessions,
        }
    }
}

/// Server statistics
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct CoordinationStats {
    /// Number of active coordination sessions
    pub active_sessions: usize,
    /// Number of sessions with both peers ready
    pub ready_sessions: usize,
    /// Number of sessions waiting for second peer
    pub waiting_sessions: usize,
    /// Number of active peers
    pub active_peers: usize,
    /// Maximum allowed sessions
    pub max_sessions: usize,
}

/// Client for interacting with coordination server
#[derive(Clone)]
pub struct CoordinationClient {
    /// Server endpoint
    server_endpoint: String,
    /// HTTP client
    client: reqwest::Client,
}

impl CoordinationClient {
    /// Create a new coordination client
    pub fn new(server_endpoint: String) -> Self {
        Self {
            server_endpoint,
            client: reqwest::Client::builder()
                .timeout(Duration::from_secs(10))
                .build()
                .expect("Failed to create HTTP client"),
        }
    }

    /// Send coordination request to server
    pub async fn request_coordination(&self, request: CoordinationRequest) -> Result<CoordinationResponse> {
        let url = format!("{}/coordinate", self.server_endpoint);
        
        log::debug!("Sending coordination request to {}", url);
        
        let response = self.client
            .post(&url)
            .json(&request)
            .send()
            .await
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to send coordination request: {}", e),
            })?;

        if response.status().is_success() {
            response.json().await.map_err(|e| NetworkError::Transport {
                reason: format!("Failed to parse coordination response: {}", e),
            }.into())
        } else {
            Err(NetworkError::Transport {
                reason: format!("Coordination server returned error: {}", response.status()),
            }.into())
        }
    }

    /// Poll for session status updates
    pub async fn get_session_status(&self, session_id: Uuid) -> Result<Option<CoordinationResponse>> {
        let url = format!("{}/session/{}", self.server_endpoint, session_id);
        
        let response = self.client
            .get(&url)
            .send()
            .await
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to get session status: {}", e),
            })?;

        if response.status() == reqwest::StatusCode::NOT_FOUND {
            Ok(None)
        } else if response.status().is_success() {
            let coordination_response = response.json().await.map_err(|e| NetworkError::Transport {
                reason: format!("Failed to parse session status: {}", e),
            })?;
            Ok(Some(coordination_response))
        } else {
            Err(NetworkError::Transport {
                reason: format!("Server returned error: {}", response.status()),
            }.into())
        }
    }

    /// Get server statistics
    pub async fn get_stats(&self) -> Result<CoordinationStats> {
        let url = format!("{}/stats", self.server_endpoint);
        
        let response = self.client
            .get(&url)
            .send()
            .await
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to get server stats: {}", e),
            })?;

        if response.status().is_success() {
            response.json().await.map_err(|e| NetworkError::Transport {
                reason: format!("Failed to parse server stats: {}", e),
            }.into())
        } else {
            Err(NetworkError::Transport {
                reason: format!("Server returned error: {}", response.status()),
            }.into())
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tokio_test;

    #[tokio::test]
    async fn test_coordination_server_creation() {
        let config = CoordinationConfig::default();
        let server = CoordinationServer::new(config);
        
        let stats = server.get_stats().await;
        assert_eq!(stats.active_sessions, 0);
        assert_eq!(stats.active_peers, 0);
    }

    #[tokio::test]
    async fn test_coordination_request_handling() {
        let config = CoordinationConfig::default();
        let server = CoordinationServer::new(config);
        
        let request = CoordinationRequest {
            peer_id: "peer1".to_string(),
            external_address: "192.168.1.1:4001".parse().unwrap(),
            target_peer_id: "peer2".to_string(),
            timestamp: chrono::Utc::now(),
            session_id: Uuid::new_v4(),
        };

        let response = server.handle_coordination_request(request).await.unwrap();
        assert!(matches!(response.status, CoordinationStatus::WaitingForPeer));
        assert!(response.target_address.is_none());
    }

    #[tokio::test]
    async fn test_coordination_session_completion() {
        let config = CoordinationConfig::default();
        let server = CoordinationServer::new(config);
        
        // First peer joins
        let request1 = CoordinationRequest {
            peer_id: "peer1".to_string(),
            external_address: "192.168.1.1:4001".parse().unwrap(),
            target_peer_id: "peer2".to_string(),
            timestamp: chrono::Utc::now(),
            session_id: Uuid::new_v4(),
        };

        let response1 = server.handle_coordination_request(request1).await.unwrap();
        assert!(matches!(response1.status, CoordinationStatus::WaitingForPeer));

        // Second peer joins
        let request2 = CoordinationRequest {
            peer_id: "peer2".to_string(),
            external_address: "192.168.1.2:4001".parse().unwrap(),
            target_peer_id: "peer1".to_string(),
            timestamp: chrono::Utc::now(),
            session_id: Uuid::new_v4(),
        };

        let response2 = server.handle_coordination_request(request2).await.unwrap();
        assert!(matches!(response2.status, CoordinationStatus::Ready));
        assert_eq!(response2.target_address.unwrap().ip().to_string(), "192.168.1.1");
    }
}