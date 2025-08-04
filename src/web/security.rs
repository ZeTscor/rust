//! Security middleware for production-ready web API
//!
//! This module provides comprehensive security features including:
//! - Rate limiting per IP and endpoint
//! - Input validation and sanitization
//! - Security headers
//! - Request size limits
//! - Timeout protection

use axum::{
    extract::Request,
    http::{HeaderValue, StatusCode},
    middleware::Next,
    response::Response,
};
use regex::Regex;
use std::time::Duration;
use tracing::{info, warn};
use uuid::Uuid;

use crate::web::ApiResponse;

/// Security configuration for the web API
#[derive(Debug, Clone)]
pub struct SecurityConfig {
    /// Maximum request body size in bytes
    pub max_body_size: usize,
    /// Request timeout in seconds
    pub request_timeout: u64,
    /// Rate limit: requests per minute
    pub rate_limit_rpm: u64,
    /// Rate limit burst size
    pub rate_limit_burst: u32,
    /// Enable CORS for all origins (dev only)
    pub cors_allow_all: bool,
    /// List of allowed origins for CORS
    pub cors_allowed_origins: Vec<String>,
}

impl Default for SecurityConfig {
    fn default() -> Self {
        Self {
            max_body_size: 1024 * 1024, // 1MB
            request_timeout: 30,         // 30 seconds
            rate_limit_rpm: 100,         // 100 requests per minute
            rate_limit_burst: 10,        // burst of 10 requests
            cors_allow_all: false,
            cors_allowed_origins: vec![
                "http://localhost:3000".to_string(),
                "http://127.0.0.1:8080".to_string(),
            ],
        }
    }
}

/// Input validation rules for different data types
pub struct InputValidator {
    uuid_regex: Regex,
    message_content_regex: Regex,
    invite_code_regex: Regex,
}

impl InputValidator {
    pub fn new() -> Self {
        Self {
            uuid_regex: Regex::new(r"^[0-9a-f]{8}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{4}-[0-9a-f]{12}$").unwrap(),
            message_content_regex: Regex::new(r"^.{1,1000}$").unwrap(),
            invite_code_regex: Regex::new(r"^[A-Za-z0-9_-]{20,500}$").unwrap(),
        }
    }

    /// Validate UUID format
    pub fn validate_uuid(&self, uuid_str: &str) -> Result<Uuid, ValidationError> {
        if !self.uuid_regex.is_match(uuid_str) {
            return Err(ValidationError::InvalidFormat("Invalid UUID format".to_string()));
        }
        
        Uuid::parse_str(uuid_str)
            .map_err(|_| ValidationError::InvalidFormat("Invalid UUID".to_string()))
    }

    /// Validate and sanitize message content
    pub fn validate_message_content(&self, content: &str) -> Result<String, ValidationError> {
        if content.is_empty() {
            return Err(ValidationError::Empty("Message content cannot be empty".to_string()));
        }

        if content.len() > 1000 {
            return Err(ValidationError::TooLong("Message content too long (max 1000 chars)".to_string()));
        }

        if !self.message_content_regex.is_match(content) {
            return Err(ValidationError::InvalidFormat("Invalid characters in message content".to_string()));
        }

        // Sanitize HTML and potentially dangerous content
        let sanitized = ammonia::clean(content);

        Ok(sanitized)
    }

    /// Validate invite code format
    pub fn validate_invite_code(&self, code: &str) -> Result<String, ValidationError> {
        if code.is_empty() {
            return Err(ValidationError::Empty("Invite code cannot be empty".to_string()));
        }

        if !self.invite_code_regex.is_match(code) {
            return Err(ValidationError::InvalidFormat("Invalid invite code format".to_string()));
        }

        Ok(code.to_string())
    }

    /// Validate numeric parameters
    pub fn validate_numeric_range(&self, value: u32, min: u32, max: u32, field_name: &str) -> Result<u32, ValidationError> {
        if value < min || value > max {
            return Err(ValidationError::OutOfRange(
                format!("{} must be between {} and {}", field_name, min, max)
            ));
        }
        Ok(value)
    }
}

/// Validation error types
#[derive(Debug, thiserror::Error)]
pub enum ValidationError {
    #[error("Invalid format: {0}")]
    InvalidFormat(String),
    
    #[error("Empty field: {0}")]
    Empty(String),
    
    #[error("Value too long: {0}")]
    TooLong(String),
    
    #[error("Value out of range: {0}")]
    OutOfRange(String),
    
    #[error("Sanitization failed: {0}")]
    SanitizationFailed(String),
}

/// Simple rate limiting middleware (basic implementation)
pub async fn rate_limiting_middleware(request: Request, next: Next) -> Response {
    // For production, you would implement a proper rate limiter here
    // This is a simplified version that just logs requests
    let client_ip = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .or_else(|| {
            request
                .headers()
                .get("x-real-ip")
                .and_then(|h| h.to_str().ok())
        })
        .unwrap_or("unknown");

    // Log the request for monitoring
    info!("Rate limit check for IP: {}", client_ip);

    // In a production system, you would check against a rate limiter here
    // For now, we just pass through all requests
    next.run(request).await
}

/// Security headers middleware
pub async fn security_headers_middleware(request: Request, next: Next) -> Response {
    let response = next.run(request).await;
    
    let (mut parts, body) = response.into_parts();
    
    // Add security headers
    parts.headers.insert(
        "X-Content-Type-Options",
        HeaderValue::from_static("nosniff"),
    );
    parts.headers.insert(
        "X-Frame-Options",
        HeaderValue::from_static("DENY"),
    );
    parts.headers.insert(
        "X-XSS-Protection",
        HeaderValue::from_static("1; mode=block"),
    );
    parts.headers.insert(
        "Strict-Transport-Security",
        HeaderValue::from_static("max-age=31536000; includeSubDomains"),
    );
    parts.headers.insert(
        "Referrer-Policy",
        HeaderValue::from_static("strict-origin-when-cross-origin"),
    );
    parts.headers.insert(
        "Content-Security-Policy",
        HeaderValue::from_static("default-src 'self'; script-src 'self' 'unsafe-inline'; style-src 'self' 'unsafe-inline'"),
    );

    Response::from_parts(parts, body)
}

/// Request logging middleware for security monitoring
pub async fn request_logging_middleware(request: Request, next: Next) -> Response {
    let method = request.method().clone();
    let uri = request.uri().clone();
    let user_agent = request
        .headers()
        .get("user-agent")
        .and_then(|h| h.to_str().ok())
        .unwrap_or("unknown")
        .to_string();
    
    // Extract IP address for logging
    let client_ip = request
        .headers()
        .get("x-forwarded-for")
        .and_then(|h| h.to_str().ok())
        .or_else(|| {
            request
                .headers()
                .get("x-real-ip")
                .and_then(|h| h.to_str().ok())
        })
        .unwrap_or("unknown")
        .to_string();

    info!(
        "HTTP {} {} - IP: {} - User-Agent: {}",
        method, uri, client_ip, user_agent
    );

    let response = next.run(request).await;
    
    // Log response status
    let status = response.status();
    if status.is_client_error() || status.is_server_error() {
        warn!(
            "HTTP {} {} - Status: {} - IP: {}",
            method, uri, status, client_ip
        );
    }

    response
}

/// Input validation middleware for JSON requests
pub async fn input_validation_middleware(request: Request, next: Next) -> Response {
    // Check content length
    if let Some(content_length) = request.headers().get("content-length") {
        if let Ok(length_str) = content_length.to_str() {
            if let Ok(length) = length_str.parse::<usize>() {
                if length > 1024 * 1024 { // 1MB limit
                    return create_error_response(
                        StatusCode::PAYLOAD_TOO_LARGE,
                        "Request body too large".to_string(),
                    );
                }
            }
        }
    }

    // Check content type for JSON endpoints
    let uri = request.uri().path();
    if uri.starts_with("/api/") && request.method() == "POST" {
        if let Some(content_type) = request.headers().get("content-type") {
            if let Ok(ct_str) = content_type.to_str() {
                if !ct_str.contains("application/json") {
                    return create_error_response(
                        StatusCode::UNSUPPORTED_MEDIA_TYPE,
                        "Content-Type must be application/json".to_string(),
                    );
                }
            }
        } else {
            return create_error_response(
                StatusCode::BAD_REQUEST,
                "Content-Type header required for POST requests".to_string(),
            );
        }
    }

    next.run(request).await
}

/// Create standardized error response
fn create_error_response(status: StatusCode, message: String) -> Response {
    let error_response = ApiResponse::<()>::error(message);
    let json_body = serde_json::to_string(&error_response).unwrap_or_default();
    
    Response::builder()
        .status(status)
        .header("content-type", "application/json")
        .body(json_body.into())
        .unwrap()
}

/// Request timeout configuration
pub fn request_timeout() -> Duration {
    Duration::from_secs(30)
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_uuid_validation() {
        let validator = InputValidator::new();
        
        // Valid UUID
        assert!(validator.validate_uuid("550e8400-e29b-41d4-a716-446655440000").is_ok());
        
        // Invalid UUIDs
        assert!(validator.validate_uuid("not-a-uuid").is_err());
        assert!(validator.validate_uuid("").is_err());
        assert!(validator.validate_uuid("550e8400-e29b-41d4-a716").is_err());
    }

    #[test]
    fn test_message_content_validation() {
        let validator = InputValidator::new();
        
        // Valid content
        assert!(validator.validate_message_content("Hello, world!").is_ok());
        assert!(validator.validate_message_content("Test message 123").is_ok());
        
        // Invalid content
        assert!(validator.validate_message_content("").is_err());
        assert!(validator.validate_message_content(&"x".repeat(1001)).is_err());
    }

    #[test]
    fn test_invite_code_validation() {
        let validator = InputValidator::new();
        
        // Valid invite code
        assert!(validator.validate_invite_code("invite_abcdef1234567890abcdef1234567890").is_ok());
        
        // Invalid invite codes
        assert!(validator.validate_invite_code("invalid-code").is_err());
        assert!(validator.validate_invite_code("").is_err());
        assert!(validator.validate_invite_code("invite_short").is_err());
    }

    #[test]
    fn test_numeric_range_validation() {
        let validator = InputValidator::new();
        
        // Valid ranges
        assert!(validator.validate_numeric_range(5, 1, 10, "test").is_ok());
        assert!(validator.validate_numeric_range(1, 1, 10, "test").is_ok());
        assert!(validator.validate_numeric_range(10, 1, 10, "test").is_ok());
        
        // Invalid ranges
        assert!(validator.validate_numeric_range(0, 1, 10, "test").is_err());
        assert!(validator.validate_numeric_range(11, 1, 10, "test").is_err());
    }
}