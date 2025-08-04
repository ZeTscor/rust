//! Message delivery reliability mechanisms.
//!
//! This module provides acknowledgment-based message delivery with retry logic,
//! deduplication, and ordering guarantees for reliable P2P messaging.

use crate::transport::{P2PMessage, AckStatus};
use crate::utils::{NetworkError, Result};
use chrono::{DateTime, Duration, Utc};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use tokio::time::{Duration as TokioDuration, Instant};
use uuid::Uuid;

/// Maximum number of retry attempts for a message
const MAX_RETRY_ATTEMPTS: u32 = 5;

/// Initial retry delay in milliseconds
const INITIAL_RETRY_DELAY_MS: u64 = 1000;

/// Maximum retry delay in milliseconds (30 seconds)
const MAX_RETRY_DELAY_MS: u64 = 30000;

/// Minimum retry delay in milliseconds 
const MIN_RETRY_DELAY_MS: u64 = 500;

/// Time to wait for acknowledgment before considering message lost
const ACK_TIMEOUT_SECONDS: i64 = 60;

/// Maximum number of pending messages per peer
const MAX_PENDING_MESSAGES: usize = 1000;

/// Backoff multiplier for exponential backoff
const BACKOFF_MULTIPLIER: f64 = 1.5;

/// Jitter range (percentage) to add randomness to retry delays
const JITTER_RANGE: f64 = 0.1;

/// Message delivery status
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum DeliveryStatus {
    /// Message is pending delivery
    Pending,
    /// Message has been sent and waiting for acknowledgment
    Sent,
    /// Message delivery was acknowledged
    Acknowledged,
    /// Message delivery failed after all retries
    Failed(FailureReason),
    /// Message was deduplicated (already received)
    Duplicate,
    /// Message delivery was cancelled
    Cancelled,
}

/// Reasons why message delivery failed
#[derive(Debug, Clone, PartialEq, Serialize, Deserialize)]
pub enum FailureReason {
    /// Maximum retry attempts exceeded
    MaxRetriesExceeded,
    /// Message timed out
    Timeout,
    /// Peer disconnected
    PeerDisconnected,
    /// Network error occurred
    NetworkError(String),
    /// Message was rejected by peer
    Rejected(String),
    /// Invalid message format or content
    InvalidMessage(String),
}

/// Retry strategy for message delivery
#[derive(Debug, Clone)]
pub enum RetryStrategy {
    /// Fixed delay between retries
    Fixed(TokioDuration),
    /// Exponential backoff with jitter
    ExponentialBackoff {
        base_delay: TokioDuration,
        max_delay: TokioDuration,
        multiplier: f64,
        jitter: bool,
    },
    /// Linear backoff
    Linear {
        initial_delay: TokioDuration,
        increment: TokioDuration,
        max_delay: TokioDuration,
    },
}

/// Message acknowledgment
#[derive(Debug, Clone)]
pub struct MessageAck {
    /// ID of the message being acknowledged
    pub message_id: Uuid,
    /// Peer that is acknowledging
    pub from_peer: PeerId,
    /// Acknowledgment timestamp
    pub timestamp: DateTime<Utc>,
    /// Whether the acknowledgment is positive or negative
    pub success: bool,
    /// Optional error message for negative acknowledgments  
    pub error: Option<String>,
}

/// Pending message awaiting acknowledgment
#[derive(Debug, Clone)]
struct PendingMessage {
    /// The message content
    message: P2PMessage,
    /// Target peer
    peer_id: PeerId,
    /// Number of attempts made
    attempts: u32,
    /// When the message was first sent
    first_sent: Instant,
    /// When the message was last sent
    last_sent: Instant,
    /// Next retry time
    next_retry: Instant,
    /// Current retry delay
    retry_delay: TokioDuration,
    /// Delivery status
    status: DeliveryStatus,
}

/// Message delivery reliability manager
pub struct ReliabilityManager {
    /// Pending messages awaiting acknowledgment
    pending_messages: HashMap<Uuid, PendingMessage>,
    /// Messages received from peers (for deduplication)
    received_messages: HashMap<PeerId, VecDeque<Uuid>>,
    /// Per-peer message sequence numbers for ordering
    peer_sequences: HashMap<PeerId, u64>,
    /// Our sequence number for outgoing messages
    outgoing_sequence: u64,
    /// Configuration
    max_pending_per_peer: usize,
    ack_timeout: Duration,
    max_retries: u32,
    /// Retry strategy to use
    retry_strategy: RetryStrategy,
    /// Per-peer error counters for adaptive behavior
    peer_error_counts: HashMap<PeerId, u32>,
    /// Last error time per peer for circuit breaker logic
    peer_last_error: HashMap<PeerId, Instant>,
}

impl ReliabilityManager {
    /// Create a new reliability manager
    pub fn new() -> Self {
        Self {
            pending_messages: HashMap::new(),
            received_messages: HashMap::new(),
            peer_sequences: HashMap::new(),
            outgoing_sequence: 0,
            max_pending_per_peer: MAX_PENDING_MESSAGES,
            ack_timeout: Duration::seconds(ACK_TIMEOUT_SECONDS),
            max_retries: MAX_RETRY_ATTEMPTS,
            retry_strategy: RetryStrategy::ExponentialBackoff {
                base_delay: TokioDuration::from_millis(INITIAL_RETRY_DELAY_MS),
                max_delay: TokioDuration::from_millis(MAX_RETRY_DELAY_MS),
                multiplier: BACKOFF_MULTIPLIER,
                jitter: true,
            },
            peer_error_counts: HashMap::new(),
            peer_last_error: HashMap::new(),
        }
    }

    /// Set custom retry strategy
    pub fn set_retry_strategy(&mut self, strategy: RetryStrategy) {
        self.retry_strategy = strategy;
    }

    /// Send a message with reliability guarantees
    /// Returns the message ID and the message that needs to be sent
    pub fn send_reliable_message(
        &mut self,
        mut message: P2PMessage,
        peer_id: PeerId,
    ) -> Result<(Uuid, P2PMessage, PeerId)> {
        // Check if we have too many pending messages for this peer
        let pending_count = self.pending_messages.values()
            .filter(|pending| pending.peer_id == peer_id)
            .count();
            
        if pending_count >= self.max_pending_per_peer {
            return Err(NetworkError::Transport {
                reason: format!("Too many pending messages for peer {}", peer_id),
            }.into());
        }

        // Add sequence number for ordering
        self.outgoing_sequence += 1;
        message.sequence_number = Some(self.outgoing_sequence);

        let message_id = message.message_id;
        let now = Instant::now();
        
        // Create pending message entry
        let pending = PendingMessage {
            message: message.clone(),
            peer_id,
            attempts: 1, // Start with attempt 1
            first_sent: now,
            last_sent: now,
            next_retry: now + TokioDuration::from_millis(INITIAL_RETRY_DELAY_MS),
            retry_delay: TokioDuration::from_millis(INITIAL_RETRY_DELAY_MS),
            status: DeliveryStatus::Sent,
        };

        self.pending_messages.insert(message_id, pending);
        
        log::debug!(
            "Prepared reliable message {} for sending to {} (attempt 1)", 
            message_id, peer_id
        );
        
        Ok((message_id, message, peer_id))
    }

    /// Check if a message needs retry and prepare retry data
    /// Returns Some((message, peer_id, attempt_number)) if retry needed, None otherwise
    pub fn get_retry_message(&mut self, message_id: Uuid) -> Option<(P2PMessage, PeerId, u32)> {
        // First, check if message exists and get peer_id for checks
        let (peer_id, attempts) = {
            let pending = match self.pending_messages.get(&message_id) {
                Some(p) => p,
                None => return None, // Message no longer pending
            };
            (pending.peer_id.clone(), pending.attempts)
        };

        // Check if peer has too many recent errors (circuit breaker logic)
        if self.should_skip_peer(&peer_id) {
            log::debug!("Skipping retry for message {} due to peer circuit breaker", message_id);
            return None;
        }

        if attempts >= self.max_retries {
            if let Some(pending) = self.pending_messages.get_mut(&message_id) {
                pending.status = DeliveryStatus::Failed(FailureReason::MaxRetriesExceeded);
                log::warn!("Message {} failed after {} attempts to {}", message_id, pending.attempts, pending.peer_id);
            }
            return None;
        }

        // Calculate retry delay first
        let attempts = attempts + 1;
        let retry_delay = self.calculate_retry_delay(attempts);
        
        // Now we can safely get mutable reference to update the pending message
        let pending = self.pending_messages.get_mut(&message_id)?;
        pending.attempts = attempts;
        pending.last_sent = Instant::now();
        pending.status = DeliveryStatus::Sent;
        pending.retry_delay = retry_delay;
        pending.next_retry = pending.last_sent + pending.retry_delay;

        log::debug!(
            "Preparing retry for message {} to {} (attempt {}, delay: {:?})", 
            message_id, pending.peer_id, pending.attempts, pending.retry_delay
        );

        Some((pending.message.clone(), pending.peer_id, pending.attempts))
    }

    /// Calculate retry delay based on the configured strategy
    fn calculate_retry_delay(&self, attempt_number: u32) -> TokioDuration {
        match &self.retry_strategy {
            RetryStrategy::Fixed(delay) => *delay,
            RetryStrategy::ExponentialBackoff { base_delay, max_delay, multiplier, jitter } => {
                let mut delay = base_delay.as_millis() as f64 * multiplier.powi(attempt_number as i32 - 1);
                
                if *jitter {
                    // Add jitter: ±10% random variation
                    let jitter_amount = delay * JITTER_RANGE;
                    let random_factor = (rand::random::<f64>() - 0.5) * 2.0; // -1.0 to 1.0
                    delay += jitter_amount * random_factor;
                }
                
                let delay_ms = delay.max(MIN_RETRY_DELAY_MS as f64).min(max_delay.as_millis() as f64) as u64;
                TokioDuration::from_millis(delay_ms)
            }
            RetryStrategy::Linear { initial_delay, increment, max_delay } => {
                let delay_ms = initial_delay.as_millis() + (increment.as_millis() * (attempt_number as u128 - 1));
                let delay_ms = delay_ms.min(max_delay.as_millis()) as u64;
                TokioDuration::from_millis(delay_ms)
            }
        }
    }

    /// Check if a peer should be skipped due to circuit breaker logic
    fn should_skip_peer(&self, peer_id: &PeerId) -> bool {
        const MAX_ERRORS_BEFORE_BREAK: u32 = 10;
        const CIRCUIT_BREAK_DURATION: TokioDuration = TokioDuration::from_secs(60);

        if let Some(&error_count) = self.peer_error_counts.get(peer_id) {
            if error_count >= MAX_ERRORS_BEFORE_BREAK {
                if let Some(&last_error_time) = self.peer_last_error.get(peer_id) {
                    return Instant::now().duration_since(last_error_time) < CIRCUIT_BREAK_DURATION;
                }
            }
        }
        false
    }

    /// Record an error for a peer
    pub fn record_peer_error(&mut self, peer_id: &PeerId, error: &str) {
        let error_count = self.peer_error_counts.entry(*peer_id).or_insert(0);
        *error_count += 1;
        self.peer_last_error.insert(*peer_id, Instant::now());
        
        log::debug!("Recorded error for peer {}: {} (total errors: {})", peer_id, error, error_count);
    }

    /// Record successful operation for a peer (reduces error count)
    pub fn record_peer_success(&mut self, peer_id: &PeerId) {
        if let Some(error_count) = self.peer_error_counts.get_mut(peer_id) {
            *error_count = error_count.saturating_sub(1);
            if *error_count == 0 {
                self.peer_error_counts.remove(peer_id);
                self.peer_last_error.remove(peer_id);
            }
        }
    }

    /// Process incoming acknowledgment
    pub fn handle_acknowledgment(&mut self, ack: MessageAck) -> Result<()> {
        if let Some(pending) = self.pending_messages.get_mut(&ack.message_id) {
            if ack.success {
                pending.status = DeliveryStatus::Acknowledged;
                self.record_peer_success(&ack.from_peer);
                log::debug!("Message {} acknowledged by {}", ack.message_id, ack.from_peer);
            } else {
                let error_msg = ack.error.as_deref().unwrap_or("No reason provided");
                pending.status = DeliveryStatus::Failed(FailureReason::Rejected(error_msg.to_string()));
                self.record_peer_error(&ack.from_peer, error_msg);
                log::warn!(
                    "Message {} rejected by {}: {}", 
                    ack.message_id, 
                    ack.from_peer,
                    error_msg
                );
            }
        } else {
            log::debug!("Received acknowledgment for unknown message {}", ack.message_id);
        }
        
        Ok(())
    }

    /// Process incoming message and check for duplicates
    /// Returns (is_new_message, acknowledgment_message_if_needed)
    pub fn handle_incoming_message(&mut self, message: &P2PMessage, from_peer: PeerId) -> Result<bool> {
        // Check for duplicates
        let received_list = self.received_messages.entry(from_peer).or_insert_with(VecDeque::new);
        
        if received_list.contains(&message.message_id) {
            log::debug!("Duplicate message {} from {}", message.message_id, from_peer);
            return Ok(false); // Message is duplicate
        }

        // Add to received list
        received_list.push_back(message.message_id);
        
        // Keep only recent messages for deduplication (limit memory usage)
        if received_list.len() > 1000 {
            received_list.pop_front();
        }

        // Check message ordering if sequence number is present
        if let Some(sequence) = message.sequence_number {
            let last_sequence = self.peer_sequences.entry(from_peer).or_insert(0);
            
            if sequence <= *last_sequence {
                log::warn!(
                    "Out-of-order message {} from {} (sequence {} <= {})", 
                    message.message_id, from_peer, sequence, last_sequence
                );
                // Could implement reordering logic here
            } else {
                *last_sequence = sequence;
            }
        }

        log::debug!("Processing new message {} from {}", message.message_id, from_peer);
        Ok(true) // Message is new and valid
    }

    /// Generate an acknowledgment message for a received message
    pub fn create_acknowledgment_message(
        &self,
        original_message: &P2PMessage,
        our_peer_id: uuid::Uuid,
        success: bool,
        error: Option<String>,
    ) -> P2PMessage {
        let status = if success {
            AckStatus::Delivered
        } else {
            AckStatus::Failed {
                reason: error.unwrap_or_else(|| "Unknown error".to_string()),
            }
        };

        P2PMessage::new_acknowledgment(
            our_peer_id,
            original_message.sender_id,
            original_message.message_id,
            status,
        )
    }

    /// Run periodic maintenance (retry failed messages, cleanup)
    /// Returns list of messages that need to be retried: (message, peer_id, attempt_number)
    pub fn run_maintenance(&mut self) -> Vec<(P2PMessage, PeerId, u32)> {
        let now = Instant::now();
        let mut messages_to_retry = Vec::new();
        let mut messages_to_cleanup = Vec::new();
        let mut retry_list = Vec::new();

        // Check for messages that need retry or cleanup
        let mut messages_needing_timeout_update = Vec::new();
        
        for (message_id, pending) in &self.pending_messages {
            match pending.status {
                DeliveryStatus::Sent => {
                    // Check if message has timed out
                    let elapsed = now.duration_since(pending.first_sent);
                    if elapsed > TokioDuration::from_secs(ACK_TIMEOUT_SECONDS as u64) {
                        log::warn!("Message {} timed out after {:?}", message_id, elapsed);
                        messages_needing_timeout_update.push(*message_id);
                        messages_to_cleanup.push(*message_id);
                    } else if now >= pending.next_retry {
                        // Check if it's time to retry
                        messages_to_retry.push(*message_id);
                    }
                }
                DeliveryStatus::Acknowledged | DeliveryStatus::Failed(_) | DeliveryStatus::Cancelled => {
                    messages_to_cleanup.push(*message_id);
                }
                _ => {}
            }
        }
        
        // Update timed out messages
        for message_id in messages_needing_timeout_update {
            if let Some(pending_mut) = self.pending_messages.get_mut(&message_id) {
                pending_mut.status = DeliveryStatus::Failed(FailureReason::Timeout);
            }
        }

        // Prepare retry messages
        for message_id in messages_to_retry {
            if let Some((message, peer_id, attempts)) = self.get_retry_message(message_id) {
                retry_list.push((message, peer_id, attempts));
            }
        }

        // Clean up completed messages
        let cleanup_count = messages_to_cleanup.len();
        for message_id in messages_to_cleanup {
            self.pending_messages.remove(&message_id);
        }

        log::debug!("Maintenance: {} retries needed, {} messages cleaned up", 
                   retry_list.len(), cleanup_count);

        retry_list
    }

    /// Get delivery statistics
    pub fn get_statistics(&self) -> DeliveryStatistics {
        let mut stats = DeliveryStatistics::default();
        
        for pending in self.pending_messages.values() {
            match &pending.status {
                DeliveryStatus::Pending => stats.pending_messages += 1,
                DeliveryStatus::Sent => stats.sent_messages += 1,
                DeliveryStatus::Acknowledged => stats.acknowledged_messages += 1,
                DeliveryStatus::Failed(_) => stats.failed_messages += 1,
                DeliveryStatus::Duplicate => stats.duplicate_messages += 1,
                DeliveryStatus::Cancelled => stats.cancelled_messages += 1,
            }
            
            stats.total_attempts += pending.attempts;
        }
        
        stats.active_peers = self.peer_sequences.len();
        stats.total_messages = self.pending_messages.len();
        stats.peers_with_errors = self.peer_error_counts.len();
        
        stats
    }

    /// Get pending messages for a specific peer
    pub fn get_pending_messages(&self, peer_id: &PeerId) -> Vec<&P2PMessage> {
        self.pending_messages
            .values()
            .filter(|pending| &pending.peer_id == peer_id)
            .map(|pending| &pending.message)
            .collect()
    }

    /// Cancel a pending message
    pub fn cancel_message(&mut self, message_id: Uuid) -> bool {
        if let Some(pending) = self.pending_messages.get_mut(&message_id) {
            pending.status = DeliveryStatus::Cancelled;
            log::debug!("Message {} cancelled", message_id);
            true
        } else {
            false
        }
    }

    /// Clear all pending messages for a peer (e.g., when peer disconnects)
    pub fn clear_peer_messages(&mut self, peer_id: &PeerId) {
        // Mark all pending messages for this peer as failed due to disconnection
        for (message_id, pending) in &mut self.pending_messages {
            if &pending.peer_id == peer_id {
                pending.status = DeliveryStatus::Failed(FailureReason::PeerDisconnected);
                log::debug!("Message {} marked as failed due to peer {} disconnection", message_id, peer_id);
            }
        }
        
        // Clean up peer-specific data
        self.received_messages.remove(peer_id);
        self.peer_sequences.remove(peer_id);
        self.peer_error_counts.remove(peer_id);
        self.peer_last_error.remove(peer_id);
        
        log::debug!("Cleared all state for disconnected peer {}", peer_id);
    }
}

/// Message delivery statistics
#[derive(Debug, Default, Clone)]
pub struct DeliveryStatistics {
    /// Number of pending messages
    pub pending_messages: usize,
    /// Number of sent messages awaiting acknowledgment
    pub sent_messages: usize,
    /// Number of acknowledged messages
    pub acknowledged_messages: usize,
    /// Number of failed messages
    pub failed_messages: usize,
    /// Number of duplicate messages received
    pub duplicate_messages: usize,
    /// Number of cancelled messages
    pub cancelled_messages: usize,
    /// Total number of delivery attempts
    pub total_attempts: u32,
    /// Number of active peers
    pub active_peers: usize,
    /// Total messages in system
    pub total_messages: usize,
    /// Number of peers with recorded errors
    pub peers_with_errors: usize,
}

impl Default for ReliabilityManager {
    fn default() -> Self {
        Self::new()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::transport::MessageType;

    #[tokio::test]
    async fn test_reliable_message_sending() {
        let mut manager = ReliabilityManager::new();
        let peer_id = PeerId::random();
        
        let message = P2PMessage {
            version: crate::transport::PROTOCOL_VERSION,
            message_id: Uuid::new_v4(),
            sender_id: Uuid::new_v4(),
            recipient_id: Uuid::new_v4(),
            message_type: MessageType::Ping {
                timestamp: Utc::now(),
            },
            timestamp: Utc::now(),
            sequence_number: None,
            signature: None,
        };

        let message_id = manager.send_reliable_message(message, peer_id).await.unwrap();
        
        let stats = manager.get_statistics();
        assert_eq!(stats.sent_messages, 1);
        assert_eq!(stats.total_messages, 1);
    }

    #[test]
    fn test_message_deduplication() {
        let mut manager = ReliabilityManager::new();
        let peer_id = PeerId::random();
        let message_id = Uuid::new_v4();
        
        let message = P2PMessage {
            version: crate::transport::PROTOCOL_VERSION,
            message_id,
            sender_id: Uuid::new_v4(),
            recipient_id: Uuid::new_v4(),
            message_type: MessageType::Ping {
                timestamp: Utc::now(),
            },
            timestamp: Utc::now(),
            sequence_number: Some(1),
            signature: None,
        };

        // First message should be accepted
        let result1 = manager.handle_incoming_message(&message, peer_id).unwrap();
        assert!(result1);

        // Second identical message should be rejected as duplicate
        let result2 = manager.handle_incoming_message(&message, peer_id).unwrap();
        assert!(!result2);
    }

    #[test]
    fn test_acknowledgment_handling() {
        let mut manager = ReliabilityManager::new();
        let message_id = Uuid::new_v4();
        let peer_id = PeerId::random();

        // Add a pending message
        let now = Instant::now();
        let pending = PendingMessage {
            message: P2PMessage {
                version: crate::transport::PROTOCOL_VERSION,
                message_id,
                sender_id: Uuid::new_v4(),
                recipient_id: Uuid::new_v4(),
                message_type: MessageType::Ping {
                    timestamp: Utc::now(),
                },
                timestamp: Utc::now(),
                sequence_number: None,
                signature: None,
            },
            peer_id,
            attempts: 1,
            first_sent: now,
            last_sent: now,
            next_retry: now,
            retry_delay: TokioDuration::from_millis(1000),
            status: DeliveryStatus::Sent,
        };
        
        manager.pending_messages.insert(message_id, pending);

        // Send positive acknowledgment
        let ack = MessageAck {
            message_id,
            from_peer: peer_id,
            timestamp: Utc::now(),
            success: true,
            error: None,
        };

        manager.handle_acknowledgment(ack).unwrap();
        
        let pending = manager.pending_messages.get(&message_id).unwrap();
        assert_eq!(pending.status, DeliveryStatus::Acknowledged);
    }
}