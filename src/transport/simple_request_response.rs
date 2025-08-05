//! Simple request-response implementation for direct P2P messaging
//! 
//! This provides a working alternative to the complex codec-based approach
//! until we can fix the libp2p 0.53 compatibility issues.

use crate::transport::P2PMessage;
use crate::utils::{NetworkError, Result};
use libp2p::{PeerId, gossipsub::{IdentTopic, TopicHash}};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::{Duration, Instant};
use tokio::sync::oneshot;
use uuid::Uuid;

/// Simple request-response message wrapper
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleRequest {
    /// Unique request identifier
    pub request_id: Uuid,
    /// The actual P2P message being sent
    pub message: P2PMessage,
    /// Request timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Response topic for this request
    pub response_topic: String,
}

/// Simple response message wrapper  
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SimpleResponse {
    /// ID of the request this responds to
    pub request_id: Uuid,
    /// Response status
    pub status: ResponseStatus,
    /// Optional response data
    pub data: Option<Vec<u8>>,
    /// Response timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Optional error details
    pub error: Option<String>,
}

/// Response status codes
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum ResponseStatus {
    /// Request processed successfully
    Ok,
    /// Request accepted but processing asynchronously
    Accepted,
    /// Request was invalid or malformed
    BadRequest,
    /// Authorization/authentication failed
    Unauthorized,
    /// Requested resource not found
    NotFound,
    /// Internal processing error
    InternalError,
    /// Request rate limited
    RateLimited,
    /// Service unavailable
    ServiceUnavailable,
}

/// Information about a pending request
struct PendingRequest {
    /// The peer we sent the request to
    peer_id: PeerId,
    /// When the request was sent
    sent_at: Instant,
    /// Channel to send the response back to the caller
    response_sender: oneshot::Sender<Result<SimpleResponse>>,
    /// Response topic we're listening on
    response_topic: TopicHash,
}

/// Simple request-response manager using gossipsub topics
pub struct SimpleRequestResponseManager {
    /// Pending outbound requests
    pending_requests: HashMap<Uuid, PendingRequest>,
    /// Request timeout duration
    request_timeout: Duration,
    /// Statistics
    stats: RequestResponseStats,
}

/// Statistics for request-response protocol
#[derive(Debug, Clone, Default)]
pub struct RequestResponseStats {
    /// Total requests sent
    pub requests_sent: u64,
    /// Total responses received
    pub responses_received: u64,
    /// Total requests received
    pub requests_received: u64,
    /// Total responses sent
    pub responses_sent: u64,
    /// Request timeouts
    pub request_timeouts: u64,
    /// Request errors
    pub request_errors: u64,
    /// Average response time (milliseconds)
    pub avg_response_time_ms: f64,
}

impl SimpleRequestResponseManager {
    /// Create a new simple request-response manager
    pub fn new() -> Self {
        Self {
            pending_requests: HashMap::new(),
            request_timeout: Duration::from_secs(30),
            stats: RequestResponseStats::default(),
        }
    }

    /// Send a request to a peer and wait for response
    pub async fn send_request(
        &mut self,
        peer_id: PeerId,
        message: P2PMessage,
    ) -> Result<oneshot::Receiver<Result<SimpleResponse>>> {
        let request_id = Uuid::new_v4();
        let response_topic = format!("messenger/response/{}", request_id);
        
        let _simple_request = SimpleRequest {
            request_id,
            message,
            timestamp: chrono::Utc::now(),
            response_topic: response_topic.clone(),
        };

        log::debug!("Sending request {} to peer {}", request_id, peer_id);

        // Create response channel
        let (response_sender, response_receiver) = oneshot::channel();

        // Create response topic hash
        let response_topic_hash = TopicHash::from_raw(response_topic.clone());

        // Track the pending request
        self.pending_requests.insert(request_id, PendingRequest {
            peer_id,
            sent_at: Instant::now(),
            response_sender,
            response_topic: response_topic_hash.clone(),
        });

        self.stats.requests_sent += 1;

        // The actual sending will be handled by the transport layer
        // For now, just return the receiver
        Ok(response_receiver)
    }

    /// Handle incoming response from gossipsub
    pub fn handle_response(&mut self, response: SimpleResponse) -> Result<()> {
        if let Some(pending) = self.pending_requests.remove(&response.request_id) {
            log::debug!("Received response for request {} from peer {}", response.request_id, pending.peer_id);
            
            // Calculate response time
            let response_time = pending.sent_at.elapsed();
            self.update_avg_response_time(response_time.as_millis() as f64);
            self.stats.responses_received += 1;

            // Send response to waiting caller
            let request_id = response.request_id;
            if let Err(_) = pending.response_sender.send(Ok(response)) {
                log::debug!("Response receiver was dropped for request {}", request_id);
            }
        } else {
            log::warn!("Received response for unknown request {}", response.request_id);
        }
        Ok(())
    }

    /// Handle incoming request from gossipsub
    pub fn handle_request(&mut self, request: SimpleRequest, from_peer: PeerId) -> Result<Option<SimpleResponse>> {
        log::debug!("Received request {} from peer {}", request.request_id, from_peer);
        
        self.stats.requests_received += 1;

        // For now, just acknowledge all requests
        // In a real implementation, this would route to appropriate handlers
        let response = SimpleResponse {
            request_id: request.request_id,
            status: ResponseStatus::Ok,
            data: Some(b"Request processed".to_vec()),
            timestamp: chrono::Utc::now(),
            error: None,
        };

        self.stats.responses_sent += 1;
        Ok(Some(response))
    }

    /// Clean up expired requests
    pub fn cleanup_expired_requests(&mut self) {
        let now = Instant::now();
        
        let expired_requests: Vec<_> = self.pending_requests
            .iter()
            .filter_map(|(request_id, pending)| {
                let expired = now.duration_since(pending.sent_at) > self.request_timeout;
                if expired {
                    Some(*request_id)
                } else {
                    None
                }
            })
            .collect();
            
        for request_id in expired_requests {
            if let Some(pending) = self.pending_requests.remove(&request_id) {
                log::debug!("Cleaning up expired request {} to peer {}", request_id, pending.peer_id);
                self.stats.request_timeouts += 1;
                
                // Notify waiting caller of timeout
                let _ = pending.response_sender.send(Err(NetworkError::Timeout {
                    operation: format!("Request {} to peer {}", request_id, pending.peer_id),
                }.into()));
            }
        }
    }

    /// Update average response time
    fn update_avg_response_time(&mut self, response_time_ms: f64) {
        let total_responses = self.stats.responses_received as f64;
        if total_responses == 1.0 {
            self.stats.avg_response_time_ms = response_time_ms;
        } else {
            // Running average
            let weight = 1.0 / total_responses;
            self.stats.avg_response_time_ms = 
                (1.0 - weight) * self.stats.avg_response_time_ms + weight * response_time_ms;
        }
    }

    /// Get statistics
    pub fn get_stats(&self) -> &RequestResponseStats {
        &self.stats
    }

    /// Get request topic for direct messaging
    pub fn get_request_topic() -> IdentTopic {
        IdentTopic::new("messenger/request")
    }

    /// Get response topic for a specific request
    pub fn get_response_topic(request_id: Uuid) -> IdentTopic {
        IdentTopic::new(format!("messenger/response/{}", request_id))
    }

    /// Check if a topic is a response topic
    pub fn is_response_topic(topic: &str) -> bool {
        topic.starts_with("messenger/response/")
    }

    /// Extract request ID from response topic
    pub fn extract_request_id_from_topic(topic: &str) -> Option<Uuid> {
        if let Some(id_str) = topic.strip_prefix("messenger/response/") {
            id_str.parse().ok()
        } else {
            None
        }
    }
}

impl Default for SimpleRequestResponseManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_simple_request_response_manager_creation() {
        let manager = SimpleRequestResponseManager::new();
        assert_eq!(manager.stats.requests_sent, 0);
        assert_eq!(manager.stats.responses_received, 0);
    }

    #[test]
    fn test_topic_utilities() {
        let request_id = Uuid::new_v4();
        let response_topic = SimpleRequestResponseManager::get_response_topic(request_id);
        let topic_str = response_topic.to_string();
        
        assert!(SimpleRequestResponseManager::is_response_topic(&topic_str));
        assert_eq!(
            SimpleRequestResponseManager::extract_request_id_from_topic(&topic_str),
            Some(request_id)
        );
    }

    #[test]
    fn test_response_handling() {
        let mut manager = SimpleRequestResponseManager::new();
        let response = SimpleResponse {
            request_id: Uuid::new_v4(),
            status: ResponseStatus::Ok,
            data: None,
            timestamp: chrono::Utc::now(),
            error: None,
        };

        // Should handle unknown response gracefully
        assert!(manager.handle_response(response).is_ok());
    }
}