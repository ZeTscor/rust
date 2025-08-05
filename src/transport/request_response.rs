//! Request-Response protocol implementation for P2P messaging.
//!
//! This module provides a structured request-response protocol using libp2p's
//! request-response behavior, replacing the gossipsub-based direct messaging
//! with encrypted, authenticated point-to-point communication.

use crate::transport::P2PMessage;
use crate::utils::{NetworkError, Result};
use futures::prelude::*;
use futures::{AsyncRead, AsyncWrite, AsyncReadExt, AsyncWriteExt};
use std::io;
use libp2p::request_response::{Event as RequestResponseEvent, Message as RequestResponseMessage, ResponseChannel, OutboundRequestId, InboundRequestId};
use libp2p::{PeerId, Swarm};
use serde::{Deserialize, Serialize};
use std::collections::HashMap;
use std::time::Duration;
use tokio::sync::oneshot;
use uuid::Uuid;

/// Maximum request/response payload size (10MB)
const MAX_REQUEST_SIZE: usize = 10 * 1024 * 1024;
const MAX_RESPONSE_SIZE: usize = 10 * 1024 * 1024;

/// Request timeout duration
const REQUEST_TIMEOUT: Duration = Duration::from_secs(30);

/// Request-Response protocol codec
#[derive(Debug, Clone, Default)]
pub struct MessengerCodec;

/// Request message in the protocol
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessengerRequest {
    /// Unique request identifier
    pub request_id: Uuid,
    /// The actual P2P message being sent
    pub message: P2PMessage,
    /// Request timestamp
    pub timestamp: chrono::DateTime<chrono::Utc>,
    /// Optional request metadata
    pub metadata: Option<RequestMetadata>,
}

/// Response message in the protocol
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MessengerResponse {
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

/// Request metadata for additional context
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RequestMetadata {
    /// Priority level of the request
    pub priority: RequestPriority,
    /// Whether a response is expected
    pub expects_response: bool,
    /// Custom headers/tags
    pub headers: HashMap<String, String>,
}

/// Request priority levels
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum RequestPriority {
    Low,
    Normal,
    High,
    Critical,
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

impl Default for RequestMetadata {
    fn default() -> Self {
        Self {
            priority: RequestPriority::Normal,
            expects_response: true,
            headers: HashMap::new(),
        }
    }
}

/// Implement the libp2p codec for our messenger protocol
/// TODO: Fix libp2p 0.53 compatibility issues  
/*
impl libp2p::request_response::Codec for MessengerCodec {
    type Protocol = MessengerProtocol;
    type Request = MessengerRequest;
    type Response = MessengerResponse;

    async fn read_request<T>(&mut self, _: &MessengerProtocol, io: &mut T) -> std::io::Result<Self::Request>
    where
        T: AsyncRead + Unpin + Send,
    {
        // Read length prefix (4 bytes)
        let mut length_buf = [0u8; 4];
        io.read_exact(&mut length_buf).await?;
        let length = u32::from_be_bytes(length_buf) as usize;

        if length > MAX_REQUEST_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Request size {} exceeds maximum {}", length, MAX_REQUEST_SIZE),
            ));
        }

        // Read the request data
        let mut data = vec![0u8; length];
        io.read_exact(&mut data).await?;

        // Deserialize the request
        bincode::deserialize(&data).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to deserialize request: {}", e),
            )
        })
    }

    async fn read_response<T>(&mut self, _: &MessengerProtocol, io: &mut T) -> std::io::Result<Self::Response>
    where
        T: AsyncRead + Unpin + Send,
    {
        // Read length prefix (4 bytes)
        let mut length_buf = [0u8; 4];
        io.read_exact(&mut length_buf).await?;
        let length = u32::from_be_bytes(length_buf) as usize;

        if length > MAX_RESPONSE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Response size {} exceeds maximum {}", length, MAX_RESPONSE_SIZE),
            ));
        }

        // Read the response data
        let mut data = vec![0u8; length];
        io.read_exact(&mut data).await?;

        // Deserialize the response
        bincode::deserialize(&data).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to deserialize response: {}", e),
            )
        })
    }

    async fn write_request<T>(&mut self, _: &MessengerProtocol, io: &mut T, req: Self::Request) -> std::io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // Serialize the request
        let data = bincode::serialize(&req).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to serialize request: {}", e),
            )
        })?;

        if data.len() > MAX_REQUEST_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Request size {} exceeds maximum {}", data.len(), MAX_REQUEST_SIZE),
            ));
        }

        // Write length prefix
        let length = data.len() as u32;
        io.write_all(&length.to_be_bytes()).await?;

        // Write the request data
        io.write_all(&data).await?;
        io.flush().await?;

        Ok(())
    }

    async fn write_response<T>(&mut self, _: &MessengerProtocol, io: &mut T, resp: Self::Response) -> std::io::Result<()>
    where
        T: AsyncWrite + Unpin + Send,
    {
        // Serialize the response
        let data = bincode::serialize(&resp).map_err(|e| {
            io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Failed to serialize response: {}", e),
            )
        })?;

        if data.len() > MAX_RESPONSE_SIZE {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                format!("Response size {} exceeds maximum {}", data.len(), MAX_RESPONSE_SIZE),
            ));
        }

        // Write length prefix
        let length = data.len() as u32;
        io.write_all(&length.to_be_bytes()).await?;

        // Write the response data
        io.write_all(&data).await?;
        io.flush().await?;

        Ok(())
    }
}
*/

/// Protocol identifier for our messenger request-response protocol
#[derive(Debug, Clone)]
pub struct MessengerProtocol;

impl AsRef<str> for MessengerProtocol {
    fn as_ref(&self) -> &str {
        "/messenger/req-resp/1.0.0"
    }
}

// TODO: Fix protocol name implementation for libp2p 0.53
// impl libp2p::StreamProtocol for MessengerProtocol {
//     fn protocol_name(&self) -> &str {
//         "/messenger/req-resp/1.0.0"
//     }
// }

/// Request-Response manager for handling P2P messaging
pub struct RequestResponseManager {
    /// Pending outbound requests
    pending_requests: HashMap<OutboundRequestId, PendingRequest>,
    /// Request handlers by message type
    handlers: HashMap<String, Box<dyn RequestHandler>>,
    /// Rate limiting
    rate_limiter: RateLimiter,
    /// Statistics
    stats: RequestResponseStats,
}

/// Information about a pending outbound request
struct PendingRequest {
    /// The peer we sent the request to
    peer_id: PeerId,
    /// When the request was sent
    sent_at: std::time::Instant,
    /// Channel to send the response back to the caller
    response_sender: oneshot::Sender<Result<MessengerResponse>>,
    /// Request metadata
    metadata: Option<RequestMetadata>,
}

/// Trait for handling incoming requests
pub trait RequestHandler: Send + Sync {
    /// Handle an incoming request and return a response
    fn handle_request(&self, request: MessengerRequest, from_peer: PeerId) -> std::pin::Pin<Box<dyn Future<Output = MessengerResponse> + Send>>;
}

/// Rate limiter for request-response
struct RateLimiter {
    /// Requests per peer per window
    requests_per_peer: HashMap<PeerId, u32>,
    /// Window start time
    window_start: std::time::Instant,
    /// Window duration
    window_duration: Duration,
    /// Max requests per window per peer
    max_requests_per_window: u32,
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

impl RequestResponseManager {
    /// Create a new request-response manager
    pub fn new() -> Self {
        Self {
            pending_requests: HashMap::new(),
            handlers: HashMap::new(),
            rate_limiter: RateLimiter::new(Duration::from_secs(60), 100), // 100 requests per minute per peer
            stats: RequestResponseStats::default(),
        }
    }

    /// Register a handler for a specific message type
    pub fn register_handler<H: RequestHandler + 'static>(&mut self, message_type: String, handler: H) {
        self.handlers.insert(message_type, Box::new(handler));
    }

    /// Send a request to a peer and wait for response
    /// TODO: Re-implement when codec is fixed
    /*
    pub async fn send_request<T>(
        &mut self,
        swarm: &mut Swarm<T>,
        peer_id: PeerId,
        message: P2PMessage,
        metadata: Option<RequestMetadata>,
    ) -> Result<MessengerResponse>
    where
        T: libp2p::swarm::NetworkBehaviour,
        T: AsMut<RequestResponse<MessengerCodec>>,
    {
        let request = MessengerRequest {
            request_id: Uuid::new_v4(),
            message,
            timestamp: chrono::Utc::now(),
            metadata,
        };

        log::debug!("Sending request {} to peer {}", request.request_id, peer_id);

        // Create response channel
        let (response_sender, response_receiver) = oneshot::channel();

        // Send the request
        let request_id = swarm.behaviour_mut().as_mut().send_request(&peer_id, request.clone());

        // Track the pending request
        self.pending_requests.insert(request_id, PendingRequest {
            peer_id,
            sent_at: std::time::Instant::now(),
            response_sender,
            metadata: request.metadata,
        });

        self.stats.requests_sent += 1;

        // Wait for response
        match tokio::time::timeout(REQUEST_TIMEOUT, response_receiver).await {
            Ok(Ok(response)) => {
                self.stats.responses_received += 1;
                response
            }
            Ok(Err(_)) => {
                // Channel was dropped
                self.stats.request_errors += 1;
                Err(NetworkError::Transport {
                    reason: "Request cancelled".to_string(),
                }.into())
            }
            Err(_) => {
                // Timeout
                self.stats.request_timeouts += 1;
                self.pending_requests.remove(&request_id);
                Err(NetworkError::Timeout {
                    operation: format!("Request {} to peer {}", request.request_id, peer_id),
                }.into())
            }
        }
    }
    */

    /// Handle incoming request-response events
    /// TODO: Re-implement when codec is fixed
    /*
    pub fn handle_event(&mut self, event: RequestResponseEvent<MessengerRequest, MessengerResponse>) {
        match event {
            RequestResponseEvent::Message { peer, message } => {
                match message {
                    RequestResponseMessage::Request { request_id, request, channel } => {
                        self.handle_incoming_request(peer, request_id, request, channel);
                    }
                    RequestResponseMessage::Response { request_id, response } => {
                        self.handle_incoming_response(request_id, response);
                    }
                }
            }
            RequestResponseEvent::OutboundFailure { peer, request_id, error } => {
                log::warn!("Outbound request failure to {}: {:?}", peer, error);
                self.handle_request_failure(request_id, NetworkError::Transport {
                    reason: format!("Request failure: {:?}", error),
                });
                self.stats.request_errors += 1;
            }
            RequestResponseEvent::InboundFailure { peer, request_id: _, error } => {
                log::warn!("Inbound request failure from {}: {:?}", peer, error);
                self.stats.request_errors += 1;
            }
            RequestResponseEvent::ResponseSent { peer, request_id } => {
                log::debug!("Response sent to {} for request {:?}", peer, request_id);
                self.stats.responses_sent += 1;
            }
        }
    }
    */

    /// Handle incoming request
    fn handle_incoming_request(
        &mut self,
        peer_id: PeerId,
        _request_id: InboundRequestId,
        request: MessengerRequest,
        _channel: ResponseChannel<MessengerResponse>,
    ) {
        log::debug!("Received request {} from peer {}", request.request_id, peer_id);

        // Rate limiting
        if !self.rate_limiter.allow_request(&peer_id) {
            let _response = MessengerResponse {
                request_id: request.request_id,
                status: ResponseStatus::RateLimited,
                data: None,
                timestamp: chrono::Utc::now(),
                error: Some("Request rate limit exceeded".to_string()),
            };

            // TODO: Fix ResponseChannel usage - API might be different in this libp2p version
            log::warn!("Rate limited request from peer {}", peer_id);
            return;
        }

        self.stats.requests_received += 1;

        // Find appropriate handler
        let message_type = request.message.message_type_name();
        if self.handlers.contains_key(message_type) {
            // TODO: For now, just log that we would handle the request
            // The handler system needs to be redesigned to avoid lifetime issues
            log::debug!("Would handle request type: {}", message_type);
        } else {
            // No handler found
            let _response = MessengerResponse {
                request_id: request.request_id,
                status: ResponseStatus::NotFound,
                data: None,
                timestamp: chrono::Utc::now(),
                error: Some(format!("No handler for message type: {}", message_type)),
            };

            // TODO: Fix ResponseChannel usage - API might be different in this libp2p version
            log::debug!("No handler found for message type: {}", message_type);
        }
    }

    /// Handle incoming response
    fn handle_incoming_response(&mut self, request_id: OutboundRequestId, response: MessengerResponse) {
        if let Some(pending) = self.pending_requests.remove(&request_id) {
            log::debug!("Received response for request {} from peer {}", response.request_id, pending.peer_id);
            
            // Calculate response time
            let response_time = pending.sent_at.elapsed();
            self.update_avg_response_time(response_time.as_millis() as f64);

            // Send response to waiting caller
            if let Err(_) = pending.response_sender.send(Ok(response)) {
                log::debug!("Response receiver was dropped for request {:?}", request_id);
            }
        } else {
            log::warn!("Received response for unknown request {:?}", request_id);
        }
    }

    /// Handle request failure
    fn handle_request_failure(&mut self, request_id: OutboundRequestId, error: NetworkError) {
        if let Some(pending) = self.pending_requests.remove(&request_id) {
            log::warn!("Request failed to peer {}: {}", pending.peer_id, error);
            
            if let Err(_) = pending.response_sender.send(Err(error.into())) {
                log::debug!("Response receiver was dropped for failed request {:?}", request_id);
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

    /// Clean up expired requests
    pub fn cleanup_expired_requests(&mut self) {
        let now = std::time::Instant::now();
        let timeout = REQUEST_TIMEOUT;

        self.pending_requests.retain(|_, pending| {
            let expired = now.duration_since(pending.sent_at) > timeout;
            if expired {
                log::debug!("Cleaning up expired request to peer {}", pending.peer_id);
                self.stats.request_timeouts += 1;
            }
            !expired
        });
    }
}

impl RateLimiter {
    fn new(window_duration: Duration, max_requests_per_window: u32) -> Self {
        Self {
            requests_per_peer: HashMap::new(),
            window_start: std::time::Instant::now(),
            window_duration,
            max_requests_per_window,
        }
    }

    fn allow_request(&mut self, peer_id: &PeerId) -> bool {
        let now = std::time::Instant::now();
        
        // Reset window if expired
        if now.duration_since(self.window_start) > self.window_duration {
            self.requests_per_peer.clear();
            self.window_start = now;
        }

        // Check peer request count
        let count = self.requests_per_peer.entry(*peer_id).or_insert(0);
        if *count >= self.max_requests_per_window {
            false
        } else {
            *count += 1;
            true
        }
    }
}

impl Default for RequestResponseManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_request_response_manager_creation() {
        let manager = RequestResponseManager::new();
        assert_eq!(manager.stats.requests_sent, 0);
        assert_eq!(manager.stats.responses_received, 0);
    }

    #[test]
    fn test_rate_limiter() {
        let mut rate_limiter = RateLimiter::new(Duration::from_secs(60), 2);
        let peer_id = PeerId::random();

        assert!(rate_limiter.allow_request(&peer_id));
        assert!(rate_limiter.allow_request(&peer_id));
        assert!(!rate_limiter.allow_request(&peer_id)); // Should be rate limited
    }

    #[test]
    fn test_request_creation() {
        let message = P2PMessage::new_ping(uuid::Uuid::new_v4(), uuid::Uuid::new_v4());
        let request = MessengerRequest {
            request_id: Uuid::new_v4(),
            message,
            timestamp: chrono::Utc::now(),
            metadata: Some(RequestMetadata::default()),
        };

        assert!(matches!(request.metadata.unwrap().priority, RequestPriority::Normal));
    }

    #[test]
    fn test_response_status() {
        let response = MessengerResponse {
            request_id: Uuid::new_v4(),
            status: ResponseStatus::Ok,
            data: None,
            timestamp: chrono::Utc::now(),
            error: None,
        };

        assert!(matches!(response.status, ResponseStatus::Ok));
        assert!(response.error.is_none());
    }
}