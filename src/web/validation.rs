//! Input validation for API request structures
//!
//! This module provides comprehensive validation for all API request types
//! using the validator crate for production-ready input validation.

use serde::{Deserialize, Serialize};
use validator::{Validate, ValidationError};
use uuid::Uuid;

/// Validated request for sending messages
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct ValidatedSendMessageRequest {
    #[validate(custom(function = "validate_peer_id"))]
    pub peer_id: String,
    
    #[validate(length(min = 1, max = 1000, message = "Message content must be between 1 and 1000 characters"))]
    #[validate(custom(function = "validate_message_content"))]
    pub content: String,
}

/// Validated request for generating invites
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct ValidatedGenerateInviteRequest {
    #[validate(range(min = 1, max = 100, message = "Max uses must be between 1 and 100"))]
    pub max_uses: Option<u32>,
    
    #[validate(range(min = 1, max = 8760, message = "Expires hours must be between 1 and 8760 (1 year)"))]
    pub expires_hours: Option<u32>,
}

/// Validated request for connecting to peers
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct ValidatedConnectPeerRequest {
    #[validate(custom(function = "validate_invite_code"))]
    pub invite_code: String,
}

/// Validated request for disconnecting peers
#[derive(Debug, Clone, Serialize, Deserialize, Validate)]
pub struct ValidatedDisconnectPeerRequest {
    #[validate(custom(function = "validate_peer_id"))]
    pub peer_id: String,
}

/// Custom validator for peer IDs (UUIDs)
fn validate_peer_id(peer_id: &str) -> Result<(), ValidationError> {
    if peer_id.is_empty() {
        return Err(ValidationError::new("peer_id cannot be empty"));
    }

    // Validate UUID format
    if let Err(_) = Uuid::parse_str(peer_id) {
        return Err(ValidationError::new("peer_id must be a valid UUID"));
    }

    Ok(())
}

/// Custom validator for message content
fn validate_message_content(content: &str) -> Result<(), ValidationError> {
    // Check for potentially dangerous content
    let dangerous_patterns = [
        "<script",
        "javascript:",
        "onclick=",
        "onerror=",
        "onload=",
        "eval(",
        "document.cookie",
        "window.location",
    ];

    let content_lower = content.to_lowercase();
    for pattern in &dangerous_patterns {
        if content_lower.contains(pattern) {
            return Err(ValidationError::new("Message content contains potentially dangerous content"));
        }
    }

    // Check for control characters (except common whitespace)
    for ch in content.chars() {
        if ch.is_control() && ch != '\n' && ch != '\r' && ch != '\t' {
            return Err(ValidationError::new("Message content contains invalid control characters"));
        }
    }

    // Basic profanity filter (can be expanded)
    let profanity_words = [
        // Add appropriate words for your use case
        "spam", "phishing", "malware", "virus"
    ];

    for word in &profanity_words {
        if content_lower.contains(word) {
            return Err(ValidationError::new("Message content contains prohibited words"));
        }
    }

    Ok(())
}

/// Custom validator for invite codes
fn validate_invite_code(invite_code: &str) -> Result<(), ValidationError> {
    if invite_code.is_empty() {
        return Err(ValidationError::new("invite_code cannot be empty"));
    }

    // Expected format: invite_[32 hex characters]
    if !invite_code.starts_with("invite_") {
        return Err(ValidationError::new("invite_code must start with 'invite_'"));
    }

    let hex_part = &invite_code[7..]; // Remove "invite_" prefix
    if hex_part.len() != 32 {
        return Err(ValidationError::new("invite_code must have 32 hex characters after 'invite_'"));
    }

    // Validate that it's all hex characters
    if !hex_part.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err(ValidationError::new("invite_code must contain only hexadecimal characters"));
    }

    Ok(())
}

/// Validation result type
pub type ValidationResult<T> = Result<T, validator::ValidationErrors>;

/// Trait for validating and converting request types
pub trait ValidatedRequest: Sized {
    type Input;
    
    fn validate_from(input: Self::Input) -> ValidationResult<Self>;
}

impl ValidatedRequest for ValidatedSendMessageRequest {
    type Input = crate::web::SendMessageRequest;
    
    fn validate_from(input: Self::Input) -> ValidationResult<Self> {
        let validated = Self {
            peer_id: input.peer_id,
            content: input.content,
        };
        
        validated.validate()?;
        Ok(validated)
    }
}

impl ValidatedRequest for ValidatedGenerateInviteRequest {
    type Input = crate::web::GenerateInviteRequest;
    
    fn validate_from(input: Self::Input) -> ValidationResult<Self> {
        let validated = Self {
            max_uses: input.max_uses,
            expires_hours: input.expires_hours,
        };
        
        validated.validate()?;
        Ok(validated)
    }
}

impl ValidatedRequest for ValidatedConnectPeerRequest {
    type Input = crate::web::ConnectPeerRequest;
    
    fn validate_from(input: Self::Input) -> ValidationResult<Self> {
        let validated = Self {
            invite_code: input.invite_code,
        };
        
        validated.validate()?;
        Ok(validated)
    }
}

impl ValidatedRequest for ValidatedDisconnectPeerRequest {
    type Input = crate::web::DisconnectPeerRequest;
    
    fn validate_from(input: Self::Input) -> ValidationResult<Self> {
        let validated = Self {
            peer_id: input.peer_id,
        };
        
        validated.validate()?;
        Ok(validated)
    }
}

/// Helper function to convert validation errors to user-friendly messages
pub fn validation_errors_to_string(errors: &validator::ValidationErrors) -> String {
    let mut messages = Vec::new();
    
    for (field, field_errors) in errors.field_errors() {
        for error in field_errors {
            if let Some(message) = &error.message {
                messages.push(format!("{}: {}", field, message));
            } else {
                messages.push(format!("{}: validation failed", field));
            }
        }
    }
    
    if messages.is_empty() {
        "Validation failed".to_string()
    } else {
        messages.join(", ")
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::web::{SendMessageRequest, GenerateInviteRequest, ConnectPeerRequest, DisconnectPeerRequest};

    #[test]
    fn test_valid_send_message_request() {
        let request = SendMessageRequest {
            peer_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            content: "Hello, world!".to_string(),
        };
        
        let validated = ValidatedSendMessageRequest::validate_from(request);
        assert!(validated.is_ok());
    }

    #[test]
    fn test_invalid_send_message_request_uuid() {
        let request = SendMessageRequest {
            peer_id: "invalid-uuid".to_string(),
            content: "Hello, world!".to_string(),
        };
        
        let validated = ValidatedSendMessageRequest::validate_from(request);
        assert!(validated.is_err());
    }

    #[test]
    fn test_invalid_send_message_request_content() {
        let request = SendMessageRequest {
            peer_id: "550e8400-e29b-41d4-a716-446655440000".to_string(),
            content: "<script>alert('xss')</script>".to_string(),
        };
        
        let validated = ValidatedSendMessageRequest::validate_from(request);
        assert!(validated.is_err());
    }

    #[test]
    fn test_valid_generate_invite_request() {
        let request = GenerateInviteRequest {
            max_uses: Some(5),
            expires_hours: Some(24),
        };
        
        let validated = ValidatedGenerateInviteRequest::validate_from(request);
        assert!(validated.is_ok());
    }

    #[test]
    fn test_invalid_generate_invite_request_range() {
        let request = GenerateInviteRequest {
            max_uses: Some(999),  // Too high
            expires_hours: Some(24),
        };
        
        let validated = ValidatedGenerateInviteRequest::validate_from(request);
        assert!(validated.is_err());
    }

    #[test]
    fn test_valid_connect_peer_request() {
        let request = ConnectPeerRequest {
            invite_code: "invite_abcdef1234567890abcdef1234567890".to_string(),
        };
        
        let validated = ValidatedConnectPeerRequest::validate_from(request);
        assert!(validated.is_ok());
    }

    #[test]
    fn test_invalid_connect_peer_request() {
        let request = ConnectPeerRequest {
            invite_code: "invalid-code".to_string(),
        };
        
        let validated = ValidatedConnectPeerRequest::validate_from(request);
        assert!(validated.is_err());
    }
}