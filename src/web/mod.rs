use axum::{
    middleware,
    routing::{get, post},
    Router,
};
use serde::{Deserialize, Serialize};
use std::{sync::Arc, time::Duration};
use tokio::sync::Mutex;
use tower::ServiceBuilder;
use tower_http::{
    cors::CorsLayer,
    limit::RequestBodyLimitLayer,
    timeout::TimeoutLayer,
};

use crate::{
    app::App,
    utils::{MessengerConfig, Result},
};

pub mod handlers;
pub mod static_files;
pub mod security;
pub mod validation;

#[derive(Clone)]
pub struct WebState {
    pub app: Arc<Mutex<App>>,
    pub config: MessengerConfig,
}

pub struct WebInterface {
    state: WebState,
}

impl WebInterface {
    pub fn new(app: App, config: MessengerConfig) -> Self {
        let state = WebState {
            app: Arc::new(Mutex::new(app)),
            config,
        };
        Self { state }
    }

    pub async fn run(self, port: u16) -> Result<()> {
        let app = self.create_router();
        let addr = format!("0.0.0.0:{}", port);
        tracing::info!("🌐 Web interface starting on http://0.0.0.0:{}", port);
        tracing::info!("💡 Access from mobile devices: http://[YOUR_PC_IP]:{}", port);

        let listener = tokio::net::TcpListener::bind(addr).await?;
        axum::serve(listener, app).await?;
        Ok(())
    }

    fn create_router(self) -> Router {
        // Create security configuration
        let security_config = security::SecurityConfig::default();
        
        // Create CORS layer with proper configuration
        let cors = if security_config.cors_allow_all {
            CorsLayer::permissive()
        } else {
            CorsLayer::new()
                .allow_origin(security_config.cors_allowed_origins
                    .iter()
                    .map(|origin| origin.parse().unwrap())
                    .collect::<Vec<_>>())
                .allow_methods([
                    axum::http::Method::GET,
                    axum::http::Method::POST,
                    axum::http::Method::OPTIONS,
                ])
                .allow_headers([
                    axum::http::header::CONTENT_TYPE,
                    axum::http::header::AUTHORIZATION,
                ])
        };

        // Create the main API router
        let api_router = Router::new()
            .route("/status", get(handlers::get_status))
            .route("/profile", get(handlers::get_profile))
            .route("/peers", get(handlers::get_peers))
            .route("/messages", get(handlers::get_messages))
            .route("/messages", post(handlers::send_message))
            // .route("/invite", get(handlers::generate_invite_get))
            // .route("/invite", post(handlers::generate_invite_post))
            .route("/connect", post(handlers::connect_peer))
            .route("/disconnect", post(handlers::disconnect_peer))
            // Bootstrap and network management endpoints
            .route("/network/bootstrap", get(handlers::get_bootstrap_info))
            .route("/network/discover", post(handlers::trigger_discovery))
            .route("/network/stats", get(handlers::get_network_stats))
            // Apply middleware layers individually to avoid type complexity
            .layer(middleware::from_fn(security::request_logging_middleware))
            .layer(middleware::from_fn(security::input_validation_middleware))
            .layer(RequestBodyLimitLayer::new(security_config.max_body_size))
            .layer(TimeoutLayer::new(Duration::from_secs(security_config.request_timeout)))
            .layer(middleware::from_fn(security::rate_limiting_middleware));

        // Main router with security layers
        Router::new()
            .nest("/api", api_router)
            .route("/", get(static_files::index))
            .route("/static/*path", get(static_files::static_files))
            .layer(
                ServiceBuilder::new()
                    // CORS (outermost layer)
                    .layer(cors)
                    // Security headers
                    .layer(middleware::from_fn(security::security_headers_middleware))
            )
            .with_state(self.state)
    }
}

#[derive(Serialize)]
pub struct ApiResponse<T> {
    pub success: bool,
    pub data: Option<T>,
    pub error: Option<String>,
}

impl<T> ApiResponse<T> {
    pub fn success(data: T) -> Self {
        Self {
            success: true,
            data: Some(data),
            error: None,
        }
    }
    pub fn error(error: String) -> Self {
        Self {
            success: false,
            data: None,
            error: Some(error),
        }
    }
}

#[derive(Serialize)]
pub struct StatusInfo {
    pub version: String,
    pub peer_count: usize,
    pub uptime: u64,
    pub network_stats: Option<serde_json::Value>,
}

#[derive(Deserialize)]
pub struct SendMessageRequest {
    pub peer_id: String,
    pub content: String,
}

#[derive(Deserialize)]
pub struct GenerateInviteRequest {
    pub max_uses: Option<u32>,
    pub expires_hours: Option<u32>,
}

#[derive(Deserialize)]
pub struct ConnectPeerRequest {
    pub invite_code: String,
}

#[derive(Deserialize)]
pub struct DisconnectPeerRequest {
    pub peer_id: String,
}
