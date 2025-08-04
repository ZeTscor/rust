//! Message delivery reliability mechanisms.
//!
//! This module provides acknowledgment-based message delivery with retry logic,
//! deduplication, and ordering guarantees for reliable P2P messaging.

use crate::transport::{P2PMessage, MessageType, AckStatus};
use crate::utils::{NetworkError, Result};
use chrono::{DateTime, Duration, Utc};
use libp2p::PeerId;
use serde::{Deserialize, Serialize};
use std::collections::{HashMap, VecDeque};
use tokio::time::{interval, Duration as TokioDuration, Instant};
use uuid::Uuid;

/// Maximum number of retry attempts for a message
const MAX_RETRY_ATTEMPTS: u32 = 3;

/// Initial retry delay in milliseconds
const INITIAL_RETRY_DELAY_MS: u64 = 1000;

/// Maximum retry delay in milliseconds
const MAX_RETRY_DELAY_MS: u64 = 30000;

/// Time to wait for acknowledgment before considering message lost
const ACK_TIMEOUT_SECONDS: i64 = 30;

/// Maximum number of pending messages per peer
const MAX_PENDING_MESSAGES: usize = 1000;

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
    Failed,
    /// Message was deduplicated (already received)
    Duplicate,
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
        }
    }

    /// Send a message with reliability guarantees
    pub async fn send_reliable_message(
        &mut self,
        mut message: P2PMessage,
        peer_id: PeerId,
    ) -> Result<Uuid> {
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
            attempts: 0,
            first_sent: now,
            last_sent: now,
            next_retry: now + TokioDuration::from_millis(INITIAL_RETRY_DELAY_MS),
            retry_delay: TokioDuration::from_millis(INITIAL_RETRY_DELAY_MS),
            status: DeliveryStatus::Pending,
        };

        self.pending_messages.insert(message_id, pending);
        
        // Mark as sent and trigger first attempt
        self.attempt_send_message(message_id).await?;
        
        Ok(message_id)
    }

    /// Attempt to send or retry a message
    async fn attempt_send_message(&mut self, message_id: Uuid) -> Result<()> {
        let pending = match self.pending_messages.get_mut(&message_id) {
            Some(p) => p,
            None => return Ok(()), // Message no longer pending
        };

        if pending.attempts >= self.max_retries {
            pending.status = DeliveryStatus::Failed;
            log::warn!("Message {} failed after {} attempts", message_id, pending.attempts);
            return Ok(());
        }

        pending.attempts += 1;
        pending.last_sent = Instant::now();
        pending.status = DeliveryStatus::Sent;
        
        // Calculate next retry delay with exponential backoff
        pending.retry_delay = std::cmp::min(
            pending.retry_delay * 2,
            TokioDuration::from_millis(MAX_RETRY_DELAY_MS),
        );
        pending.next_retry = pending.last_sent + pending.retry_delay;

        log::debug!(
            "Attempting to send message {} to {} (attempt {})", 
            message_id, pending.peer_id, pending.attempts
        );

        // TODO: Actually send message through transport layer
        // This would integrate with the P2P transport's send_message method
        
        Ok(())
    }

    /// Process incoming acknowledgment
    pub fn handle_acknowledgment(&mut self, ack: MessageAck) -> Result<()> {
        if let Some(pending) = self.pending_messages.get_mut(&ack.message_id) {
            if ack.success {
                pending.status = DeliveryStatus::Acknowledged;
                log::debug!("Message {} acknowledged by {}", ack.message_id, ack.from_peer);
            } else {
                pending.status = DeliveryStatus::Failed;
                log::warn!(
                    "Message {} rejected by {}: {}", 
                    ack.message_id, 
                    ack.from_peer,
                    ack.error.as_deref().unwrap_or("No reason provided")
                );
            }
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
    pub async fn run_maintenance(&mut self) -> Result<()> {
        let now = Instant::now();
        let mut messages_to_retry = Vec::new();
        let mut messages_to_cleanup = Vec::new();

        // Check for messages that need retry or cleanup
        for (message_id, pending) in &self.pending_messages {
            match pending.status {
                DeliveryStatus::Sent => {
                    // Check if it's time to retry
                    if now >= pending.next_retry {
                        messages_to_retry.push(*message_id);
                    }
                    
                    // Check if message has timed out
                    let elapsed = now.duration_since(pending.first_sent);
                    if elapsed > TokioDuration::from_secs(ACK_TIMEOUT_SECONDS as u64) {
                        log::warn!("Message {} timed out after {:?}", message_id, elapsed);
                        messages_to_cleanup.push(*message_id);
                    }
                }
                DeliveryStatus::Acknowledged | DeliveryStatus::Failed => {
                    messages_to_cleanup.push(*message_id);
                }
                _ => {}
            }
        }

        // Retry messages
        for message_id in messages_to_retry {
            if let Err(e) = self.attempt_send_message(message_id).await {
                log::error!("Failed to retry message {}: {}", message_id, e);
            }
        }

        // Clean up completed messages
        for message_id in messages_to_cleanup {
            self.pending_messages.remove(&message_id);
        }

        Ok(())
    }

    /// Get delivery statistics
    pub fn get_statistics(&self) -> DeliveryStatistics {
        let mut stats = DeliveryStatistics::default();
        
        for pending in self.pending_messages.values() {
            match pending.status {
                DeliveryStatus::Pending => stats.pending_messages += 1,
                DeliveryStatus::Sent => stats.sent_messages += 1,
                DeliveryStatus::Acknowledged => stats.acknowledged_messages += 1,
                DeliveryStatus::Failed => stats.failed_messages += 1,
                DeliveryStatus::Duplicate => stats.duplicate_messages += 1,
            }
            
            stats.total_attempts += pending.attempts;
        }
        
        stats.active_peers = self.peer_sequences.len();
        stats.total_messages = self.pending_messages.len();
        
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
        self.pending_messages.remove(&message_id).is_some()
    }

    /// Clear all pending messages for a peer (e.g., when peer disconnects)
    pub fn clear_peer_messages(&mut self, peer_id: &PeerId) {
        self.pending_messages.retain(|_, pending| &pending.peer_id != peer_id);
        self.received_messages.remove(peer_id);
        self.peer_sequences.remove(peer_id);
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
    /// Total number of delivery attempts
    pub total_attempts: u32,
    /// Number of active peers
    pub active_peers: usize,
    /// Total messages in system
    pub total_messages: usize,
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