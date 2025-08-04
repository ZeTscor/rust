//! Message storage and retrieval system.
//!
//! This module provides persistent storage for chat messages, conversation history,
//! and other user data using the Sled embedded database.

use crate::utils::{Result};
use crate::utils::MessengerError;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sled::Db;
use std::path::Path;
use uuid::Uuid;

/// A stored chat message
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct StoredMessage {
    /// Unique message ID
    pub id: Uuid,
    /// Sender's user ID
    pub sender_id: Uuid,
    /// Recipient's user ID
    pub recipient_id: Uuid,
    /// Message content (decrypted)
    pub content: String,
    /// Message timestamp
    pub timestamp: DateTime<Utc>,
    /// Whether this message was sent (true) or received (false)
    pub is_outgoing: bool,
    /// Delivery status
    pub status: MessageStatus,
}

/// Message delivery status
#[derive(Debug, Clone, Serialize, Deserialize)]
pub enum MessageStatus {
    /// Message pending delivery
    Pending,
    /// Message sent successfully
    Sent,
    /// Message delivered to recipient
    Delivered,
    /// Message read by recipient
    Read,
    /// Message failed to send
    Failed(String),
}

/// Message storage interface
pub struct MessageStore {
    db: Db,
    messages_tree: sled::Tree,
    conversations_tree: sled::Tree,
}

impl MessageStore {
    /// Create a new message store
    pub fn new<P: AsRef<Path>>(data_dir: P) -> Result<Self> {
        let db_path = data_dir.as_ref().join("messages.db");
        let db = sled::open(db_path)
            .map_err(|e| MessengerError::unexpected(format!("Failed to open database: {}", e)))?;

        let messages_tree = db.open_tree("messages")
            .map_err(|e| MessengerError::unexpected(format!("Failed to open messages tree: {}", e)))?;
            
        let conversations_tree = db.open_tree("conversations")
            .map_err(|e| MessengerError::unexpected(format!("Failed to open conversations tree: {}", e)))?;

        Ok(Self {
            db,
            messages_tree,
            conversations_tree,
        })
    }

    /// Store a new message
    pub fn store_message(&self, message: &StoredMessage) -> Result<()> {
        let key = message.id.as_bytes();
        let value = bincode::serialize(message)
            .map_err(|e| MessengerError::unexpected(format!("Failed to serialize message: {}", e)))?;

        self.messages_tree.insert(key, value)
            .map_err(|e| MessengerError::unexpected(format!("Failed to store message: {}", e)))?;

        // Update conversation index
        let conversation_key = if message.is_outgoing {
            format!("{}:{}", message.sender_id, message.recipient_id)
        } else {
            format!("{}:{}", message.recipient_id, message.sender_id)
        };
        
        self.conversations_tree.insert(
            format!("{}:{}", conversation_key, message.timestamp.timestamp_nanos_opt().unwrap_or_default()),
            message.id.as_bytes()
        )
        .map_err(|e| MessengerError::unexpected(format!("Failed to update conversation index: {}", e)))?;

        self.db.flush()
            .map_err(|e| MessengerError::unexpected(format!("Failed to flush database: {}", e)))?;

        Ok(())
    }

    /// Retrieve a message by ID
    pub fn get_message(&self, message_id: Uuid) -> Result<Option<StoredMessage>> {
        let key = message_id.as_bytes();
        
        if let Some(value) = self.messages_tree.get(key)
            .map_err(|e| MessengerError::unexpected(format!("Failed to retrieve message: {}", e)))? {
            
            let message: StoredMessage = bincode::deserialize(&value)
                .map_err(|e| MessengerError::unexpected(format!("Failed to deserialize message: {}", e)))?;
            
            Ok(Some(message))
        } else {
            Ok(None)
        }
    }

    /// Get conversation history between two users
    pub fn get_conversation(&self, user_id: Uuid, peer_id: Uuid, limit: Option<usize>) -> Result<Vec<StoredMessage>> {
        let conversation_key1 = format!("{}:{}", user_id, peer_id);
        let conversation_key2 = format!("{}:{}", peer_id, user_id);
        
        let mut messages = Vec::new();
        
        // Collect messages from both conversation directions
        for conversation_key in [conversation_key1, conversation_key2] {
            for result in self.conversations_tree.scan_prefix(&conversation_key) {
                let (_key, message_id_bytes) = result
                    .map_err(|e| MessengerError::unexpected(format!("Failed to scan conversations: {}", e)))?;
                
                let message_id = Uuid::from_slice(&message_id_bytes)
                    .map_err(|e| MessengerError::unexpected(format!("Invalid message ID: {}", e)))?;
                
                if let Some(message) = self.get_message(message_id)? {
                    messages.push(message);
                }
            }
        }
        
        // Sort by timestamp
        messages.sort_by(|a, b| a.timestamp.cmp(&b.timestamp));
        
        // Apply limit if specified
        if let Some(limit) = limit {
            messages.truncate(limit);
        }
        
        Ok(messages)
    }

    /// Get recent messages for all conversations
    pub fn get_recent_messages(&self, user_id: Uuid, limit: usize) -> Result<Vec<StoredMessage>> {
        let mut messages = Vec::new();
        
        for result in self.messages_tree.iter() {
            let (_key, value) = result
                .map_err(|e| MessengerError::unexpected(format!("Failed to iterate messages: {}", e)))?;
            
            let message: StoredMessage = bincode::deserialize(&value)
                .map_err(|e| MessengerError::unexpected(format!("Failed to deserialize message: {}", e)))?;
            
            // Include messages where user is sender or recipient
            if message.sender_id == user_id || message.recipient_id == user_id {
                messages.push(message);
            }
        }
        
        // Sort by timestamp (newest first)
        messages.sort_by(|a, b| b.timestamp.cmp(&a.timestamp));
        messages.truncate(limit);
        
        Ok(messages)
    }

    /// Update message status
    pub fn update_message_status(&self, message_id: Uuid, status: MessageStatus) -> Result<()> {
        if let Some(mut message) = self.get_message(message_id)? {
            message.status = status;
            self.store_message(&message)?;
        }
        Ok(())
    }

    /// Delete a message
    pub fn delete_message(&self, message_id: Uuid) -> Result<()> {
        let key = message_id.as_bytes();
        self.messages_tree.remove(key)
            .map_err(|e| MessengerError::unexpected(format!("Failed to delete message: {}", e)))?;
        
        self.db.flush()
            .map_err(|e| MessengerError::unexpected(format!("Failed to flush database: {}", e)))?;
        
        Ok(())
    }

    /// Clear all messages (for testing/reset)
    pub fn clear_all(&self) -> Result<()> {
        self.messages_tree.clear()
            .map_err(|e| MessengerError::unexpected(format!("Failed to clear messages: {}", e)))?;
        
        self.conversations_tree.clear()
            .map_err(|e| MessengerError::unexpected(format!("Failed to clear conversations: {}", e)))?;
        
        self.db.flush()
            .map_err(|e| MessengerError::unexpected(format!("Failed to flush database: {}", e)))?;
        
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_message_storage() {
        let temp_dir = TempDir::new().unwrap();
        let store = MessageStore::new(temp_dir.path()).unwrap();
        
        let message = StoredMessage {
            id: Uuid::new_v4(),
            sender_id: Uuid::new_v4(),
            recipient_id: Uuid::new_v4(),
            content: "Test message".to_string(),
            timestamp: Utc::now(),
            is_outgoing: true,
            status: MessageStatus::Sent,
        };
        
        // Store message
        store.store_message(&message).unwrap();
        
        // Retrieve message
        let retrieved = store.get_message(message.id).unwrap().unwrap();
        assert_eq!(retrieved.content, message.content);
        assert_eq!(retrieved.sender_id, message.sender_id);
    }

    #[test]
    fn test_conversation_retrieval() {
        let temp_dir = TempDir::new().unwrap();
        let store = MessageStore::new(temp_dir.path()).unwrap();
        
        let user_id = Uuid::new_v4();
        let peer_id = Uuid::new_v4();
        
        // Store multiple messages
        for i in 0..5 {
            let message = StoredMessage {
                id: Uuid::new_v4(),
                sender_id: if i % 2 == 0 { user_id } else { peer_id },
                recipient_id: if i % 2 == 0 { peer_id } else { user_id },
                content: format!("Message {}", i),
                timestamp: Utc::now(),
                is_outgoing: i % 2 == 0,
                status: MessageStatus::Sent,
            };
            store.store_message(&message).unwrap();
        }
        
        // Retrieve conversation
        let conversation = store.get_conversation(user_id, peer_id, None).unwrap();
        assert_eq!(conversation.len(), 5);
    }
}