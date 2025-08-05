//! HTTP server implementation for the centralized coordination server.
//!
//! This module provides a REST API server that handles NAT hole punching
//! coordination requests from P2P peers.

use crate::network::coordination_server::{
    CoordinationServer, CoordinationRequest, CoordinationResponse, CoordinationConfig, CoordinationStats
};
use crate::utils::{NetworkError, Result};
use axum::{
    extract::{Path, State},
    http::StatusCode,
    response::{Json, IntoResponse},
    routing::{get, post},
    Router,
};
use std::sync::Arc;
use tokio::net::TcpListener;
use tower::ServiceBuilder;
use tower_http::{
    cors::{Any, CorsLayer},
    timeout::TimeoutLayer,
};
use uuid::Uuid;

/// HTTP server for coordination service
pub struct CoordinationHttpServer {
    /// The coordination server instance
    coordination_server: Arc<CoordinationServer>,
    /// Server listening address
    bind_address: std::net::SocketAddr,
}

impl CoordinationHttpServer {
    /// Create a new HTTP server for coordination
    pub fn new(bind_address: std::net::SocketAddr, config: CoordinationConfig) -> Self {
        let coordination_server = Arc::new(CoordinationServer::new(config));
        
        Self {
            coordination_server,
            bind_address,
        }
    }

    /// Start the HTTP server
    pub async fn start(&self) -> Result<()> {
        // Start the coordination server
        self.coordination_server.start().await?;

        // Create the router with all endpoints
        let app = self.create_router();

        // Start the HTTP server
        let listener = TcpListener::bind(self.bind_address)
            .await
            .map_err(|e| NetworkError::Transport {
                reason: format!("Failed to bind HTTP server to {}: {}", self.bind_address, e),
            })?;

        log::info!("Coordination HTTP server listening on {}", self.bind_address);

        axum::serve(listener, app)
            .await
            .map_err(|e| NetworkError::Transport {
                reason: format!("HTTP server error: {}", e),
            })?;

        Ok(())
    }

    /// Create the Axum router with all endpoints
    fn create_router(&self) -> Router {
        Router::new()
            // Coordination endpoints
            .route("/coordinate", post(handle_coordination_request))
            .route("/session/:session_id", get(handle_session_status))
            .route("/stats", get(handle_get_stats))
            
            // Health check endpoint
            .route("/health", get(handle_health_check))
            
            // Add shared state
            .with_state(Arc::clone(&self.coordination_server))
            
            // Add middleware
            .layer(
                ServiceBuilder::new()
                    .layer(TimeoutLayer::new(std::time::Duration::from_secs(30)))
                    .layer(
                        CorsLayer::new()
                            .allow_origin(Any)
                            .allow_methods(Any)
                            .allow_headers(Any)
                    )
            )
    }
}

/// Handle coordination requests
async fn handle_coordination_request(
    State(server): State<Arc<CoordinationServer>>,
    Json(request): Json<CoordinationRequest>,
) -> impl axum::response::IntoResponse {
    log::debug!("Received coordination request: {:?}", request);
    
    match server.handle_coordination_request(request).await {
        Ok(response) => {
            log::debug!("Coordination response: {:?}", response);
            Json(response).into_response()
        }
        Err(e) => {
            log::error!("Coordination request failed: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response()
        }
    }
}

/// Handle session status requests
async fn handle_session_status(
    State(server): State<Arc<CoordinationServer>>,
    Path(session_id): Path<Uuid>,
) -> impl axum::response::IntoResponse {
    log::debug!("Session status request for: {}", session_id);
    
    match server.get_session_status(session_id).await {
        Ok(status) => {
            log::debug!("Session status: {:?}", status);
            match status {
                Some(response) => Json(response).into_response(),
                None => (StatusCode::NOT_FOUND, Json(serde_json::json!({"error": "Session not found"}))).into_response()
            }
        }
        Err(e) => {
            log::error!("Session status request failed: {}", e);
            (StatusCode::INTERNAL_SERVER_ERROR, Json(serde_json::json!({"error": e.to_string()}))).into_response()
        }
    }
}

/// Handle statistics requests
async fn handle_get_stats(
    State(server): State<Arc<CoordinationServer>>,
) -> impl axum::response::IntoResponse {
    log::debug!("Statistics request");
    
    let stats = server.get_stats().await;
    log::debug!("Server stats: {:?}", stats);
    Json(stats)
}

/// Handle health check requests
async fn handle_health_check() -> impl axum::response::IntoResponse {
    Json(serde_json::json!({
        "status": "healthy",
        "service": "coordination-server",
        "timestamp": chrono::Utc::now()
    }))
}

/// Run a standalone coordination server
pub async fn run_coordination_server(bind_address: std::net::SocketAddr) -> Result<()> {
    // Initialize logging
    env_logger::init();
    
    // Create and start the coordination HTTP server
    let config = CoordinationConfig::default();
    let server = CoordinationHttpServer::new(bind_address, config);
    
    log::info!("Starting coordination server on {}", bind_address);
    
    // Start the server (this will block)
    server.start().await
}

#[cfg(test)]
mod tests {
    use super::*;
    use crate::network::coordination_server::CoordinationStatus;
    use std::net::SocketAddr;
    use tokio_test;

    #[tokio::test]
    async fn test_coordination_http_server_creation() {
        let bind_addr: SocketAddr = "127.0.0.1:0".parse().unwrap();
        let config = CoordinationConfig::default();
        let _server = CoordinationHttpServer::new(bind_addr, config);
        
        // Server creation should succeed
        assert!(true);
    }

    #[tokio::test]
    async fn test_health_check_endpoint() {
        let response = handle_health_check().await.unwrap();
        let json_value = response.0;
        
        assert_eq!(json_value["status"], "healthy");
        assert_eq!(json_value["service"], "coordination-server");
        assert!(json_value["timestamp"].is_string());
    }

    #[tokio::test]
    async fn test_coordination_request_handling() {
        let config = CoordinationConfig::default();
        let server = Arc::new(CoordinationServer::new(config));
        
        let request = CoordinationRequest {
            peer_id: "test-peer-1".to_string(),
            external_address: "192.168.1.100:4001".parse().unwrap(),
            target_peer_id: "test-peer-2".to_string(),
            timestamp: chrono::Utc::now(),
            session_id: Uuid::new_v4(),
        };

        let response = handle_coordination_request(
            State(server),
            Json(request),
        ).await.unwrap();

        assert!(matches!(response.0.status, CoordinationStatus::WaitingForPeer));
    }
}