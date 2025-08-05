use axum::{
    extract::{State, Json},
    http::StatusCode,
    response::IntoResponse,
};
use uuid::Uuid;

use super::{
    ApiResponse, ConnectPeerRequest, DisconnectPeerRequest, GenerateInviteRequest,
    SendMessageRequest, StatusInfo, WebState,
    validation::{
        ValidatedSendMessageRequest, ValidatedGenerateInviteRequest,
        ValidatedConnectPeerRequest, ValidatedDisconnectPeerRequest,
        ValidatedRequest, validation_errors_to_string,
    },
};

/// GET /api/status
pub async fn get_status(State(state): State<WebState>) -> impl IntoResponse {
    let app = state.app.lock().await;
    let peer_manager = app.peer_manager.read().await;

    let peer_count = peer_manager.all_peers().len();
    let uptime_secs = app.get_stats().uptime;
    
    // Get network statistics including bootstrap info
    let network_stats = app.transport().stats();
    
    let status = StatusInfo {
        version: env!("CARGO_PKG_VERSION").to_string(),
        peer_count,
        uptime: uptime_secs,
        network_stats: Some(serde_json::json!({
            "local_peer_id": network_stats.local_peer_id.to_string(),
            "connected_peers": network_stats.connected_peers,
            "listening_addresses": network_stats.listening_addresses.iter().map(|addr| addr.to_string()).collect::<Vec<_>>(),
            "bootstrap_nodes": network_stats.bootstrap_nodes,
            "healthy_bootstrap_nodes": network_stats.healthy_bootstrap_nodes,
            "bootstrap_connections": network_stats.bootstrap_connections,
            "bootstrap_health": if network_stats.bootstrap_nodes > 0 {
                (network_stats.healthy_bootstrap_nodes as f32 / network_stats.bootstrap_nodes as f32 * 100.0)
            } else { 0.0 }
        })),
    };

    Json(ApiResponse::success(status))
}

/// GET /api/profile
pub async fn get_profile(State(state): State<WebState>) -> impl IntoResponse {
    let app = state.app.lock().await;
    let profile = app.get_user_profile();

    let profile_json = serde_json::json!({
        "user_id": profile.identity.id.to_string(),
        "short_id": profile.identity.short_id(),
        "display_name": profile.identity.display_name,
        "created_at": profile.identity.created_at.to_rfc3339(),
        "public_key": hex::encode(profile.identity.public_key),
        "peer_id": app.transport().local_peer_id().to_string()
    });

    Json(ApiResponse::success(profile_json))
}

/// GET /api/peers
pub async fn get_peers(State(state): State<WebState>) -> impl IntoResponse {
    let app = state.app.lock().await;
    let peer_manager = app.peer_manager.read().await;

    let peers: Vec<_> = peer_manager
        .all_peers()
        .iter()
        .map(|p| serde_json::json!({
            "peer_id": p.peer_id.to_string(),
            "display_name": p.display_name,
            "status": format!("{:?}", p.status),
            "last_seen": p.last_seen.to_rfc3339(),
            "connected_at": p.connected_at.to_rfc3339(),
        }))
        .collect();

    Json(ApiResponse::success(peers))
}

/// GET /api/messages
pub async fn get_messages(State(state): State<WebState>) -> impl IntoResponse {
    let app = state.app.lock().await;
    
    match app.get_recent_messages(50) {
        Ok(messages) => {
            let message_data: Vec<_> = messages
                .iter()
                .map(|msg| serde_json::json!({
                    "id": msg.id.to_string(),
                    "sender_id": msg.sender_id.to_string(),
                    "recipient_id": msg.recipient_id.to_string(),
                    "content": msg.content,
                    "timestamp": msg.timestamp.to_rfc3339(),
                    "is_outgoing": msg.is_outgoing,
                    "status": format!("{:?}", msg.status)
                }))
                .collect();
            Json(ApiResponse::success(message_data))
        }
        Err(err) => Json(ApiResponse::<Vec<serde_json::Value>>::error(err.to_string())),
    }
}

/// POST /api/messages
pub async fn send_message(
    State(state): State<WebState>,
    Json(req): Json<SendMessageRequest>,
) -> impl IntoResponse {
    // Validate input
    let validated_req = match ValidatedSendMessageRequest::validate_from(req) {
        Ok(req) => req,
        Err(validation_errors) => {
            tracing::warn!("Invalid send message request: {}", validation_errors_to_string(&validation_errors));
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<()>::error(format!("Validation failed: {}", validation_errors_to_string(&validation_errors))))
            ).into_response();
        }
    };

    let mut app = state.app.lock().await;
    let recipient_id = match Uuid::parse_str(&validated_req.peer_id) {
        Ok(id) => id,
        Err(e) => {
            tracing::warn!("Invalid UUID format for peer_id: {}", e);
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<()>::error(format!("Invalid peer_id format: {}", e)))
            ).into_response();
        }
    };

    // Store the message in the database first
    let message_id = match app.store_message(
        app.get_user_profile().identity.id,
        recipient_id,
        &validated_req.content,
        true, // is_outgoing
    ) {
        Ok(id) => id,
        Err(e) => {
            tracing::error!("Failed to store message: {}", e);
            return (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<()>::error("Failed to store message".to_string()))
            ).into_response();
        }
    };

    // Send the message
    match app.send_message(recipient_id, &validated_req.content).await {
        Ok(_) => {
            // Update message status to sent
            if let Err(e) = app.update_message_status(message_id, crate::storage::MessageStatus::Sent) {
                tracing::warn!("Failed to update message status: {}", e);
            }
            tracing::info!("Message sent successfully to peer {}", recipient_id);
            Json(ApiResponse::success(())).into_response()
        }
        Err(err) => {
            // Update message status to failed
            if let Err(e) = app.update_message_status(
                message_id, 
                crate::storage::MessageStatus::Failed(err.to_string())
            ) {
                tracing::warn!("Failed to update message status: {}", e);
            }
            tracing::error!("Failed to send message: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<()>::error("Failed to send message".to_string()))
            ).into_response()
        }
    }
}

/// GET /api/invite  
pub async fn generate_invite_get(State(state): State<WebState>) -> axum::response::Response {
    let app = state.app.lock().await;
    
    match app.generate_invite_code_with_params(5, 24).await {
        Ok(invite_code) => {
            let expires_at = chrono::Utc::now() + chrono::Duration::hours(24);
            
            let invite_data = serde_json::json!({
                "code": invite_code,
                "max_uses": 5,
                "expires_at": expires_at.to_rfc3339(),
                "created_at": chrono::Utc::now().to_rfc3339()
            });
            
            Json(ApiResponse::success(invite_data)).into_response()
        }
        Err(err) => {
            tracing::error!("Failed to generate invite code: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<serde_json::Value>::error("Failed to generate invite code".to_string()))
            ).into_response()
        }
    }
}

/// POST /api/invite
pub async fn generate_invite_post(
    State(state): State<WebState>,
    Json(req): Json<GenerateInviteRequest>,
) -> axum::response::Response {
    // Validate input
    let validated_req = match ValidatedGenerateInviteRequest::validate_from(req) {
        Ok(req) => req,
        Err(validation_errors) => {
            tracing::warn!("Invalid generate invite request: {}", validation_errors_to_string(&validation_errors));
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<serde_json::Value>::error(format!("Validation failed: {}", validation_errors_to_string(&validation_errors))))
            ).into_response();
        }
    };

    let max_uses = validated_req.max_uses.unwrap_or(5);
    let expires_hours = validated_req.expires_hours.unwrap_or(24);
    
    tracing::info!("Generating invite with max_uses: {}, expires_hours: {}", max_uses, expires_hours);
    
    let app = state.app.lock().await;
    
    match app.generate_invite_code_with_params(max_uses, expires_hours).await {
        Ok(invite_code) => {
            let expires_at = chrono::Utc::now() + chrono::Duration::hours(expires_hours as i64);
            
            let invite_data = serde_json::json!({
                "code": invite_code,
                "max_uses": max_uses,
                "expires_at": expires_at.to_rfc3339(),
                "created_at": chrono::Utc::now().to_rfc3339()
            });
            
            Json(ApiResponse::success(invite_data)).into_response()
        }
        Err(err) => {
            tracing::error!("Failed to generate invite code: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<serde_json::Value>::error("Failed to generate invite code".to_string()))
            ).into_response()
        }
    }
}


/// POST /api/connect
pub async fn connect_peer(
    State(state): State<WebState>,
    Json(req): Json<ConnectPeerRequest>,
) -> impl IntoResponse {
    // Validate input
    let validated_req = match ValidatedConnectPeerRequest::validate_from(req) {
        Ok(req) => req,
        Err(validation_errors) => {
            tracing::warn!("Invalid connect peer request: {}", validation_errors_to_string(&validation_errors));
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<()>::error(format!("Validation failed: {}", validation_errors_to_string(&validation_errors))))
            ).into_response();
        }
    };

    let mut app = state.app.lock().await;
    
    tracing::info!("Attempting to connect to peer with invite: {}", validated_req.invite_code);
    let result = app.connect_with_invite_code(&validated_req.invite_code).await;

    match result {
        Ok(_) => {
            tracing::info!("Successfully connected to peer");
            Json(ApiResponse::<()>::success(())).into_response()
        }
        Err(err) => {
            tracing::error!("Failed to connect to peer: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<()>::error("Failed to connect to peer".to_string()))
            ).into_response()
        }
    }
}

/// POST /api/disconnect
pub async fn disconnect_peer(
    State(state): State<WebState>,
    Json(req): Json<DisconnectPeerRequest>,
) -> impl IntoResponse {
    // Validate input
    let validated_req = match ValidatedDisconnectPeerRequest::validate_from(req) {
        Ok(req) => req,
        Err(validation_errors) => {
            tracing::warn!("Invalid disconnect peer request: {}", validation_errors_to_string(&validation_errors));
            return (
                StatusCode::BAD_REQUEST,
                Json(ApiResponse::<()>::error(format!("Validation failed: {}", validation_errors_to_string(&validation_errors))))
            ).into_response();
        }
    };

    let mut app = state.app.lock().await;
    
    tracing::info!("Attempting to disconnect from peer: {}", validated_req.peer_id);
    let result = app.disconnect_from_peer(&validated_req.peer_id).await;

    match result {
        Ok(_) => {
            tracing::info!("Successfully disconnected from peer");
            Json(ApiResponse::<()>::success(())).into_response()
        }
        Err(err) => {
            tracing::error!("Failed to disconnect from peer: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<()>::error("Failed to disconnect from peer".to_string()))
            ).into_response()
        }
    }
}

/// GET /api/network/bootstrap
pub async fn get_bootstrap_info(State(state): State<WebState>) -> impl IntoResponse {
    let app = state.app.lock().await;
    let network_stats = app.transport().stats();
    
    let bootstrap_info = serde_json::json!({
        "total_nodes": network_stats.bootstrap_nodes,
        "healthy_nodes": network_stats.healthy_bootstrap_nodes,
        "active_connections": network_stats.bootstrap_connections,
        "health_percentage": if network_stats.bootstrap_nodes > 0 {
            (network_stats.healthy_bootstrap_nodes as f32 / network_stats.bootstrap_nodes as f32 * 100.0)
        } else { 0.0 },
        "status": if network_stats.bootstrap_connections >= 2 {
            "healthy"
        } else if network_stats.bootstrap_connections >= 1 {
            "degraded"
        } else {
            "disconnected"
        }
    });
    
    Json(ApiResponse::success(bootstrap_info))
}

/// POST /api/network/discover
pub async fn trigger_discovery(State(state): State<WebState>) -> impl IntoResponse {
    let mut app = state.app.lock().await;
    
    tracing::info!("Triggering manual network discovery");
    
    match app.transport_mut().start_discovery().await {
        Ok(_) => {
            tracing::info!("Network discovery triggered successfully");
            Json(ApiResponse::success(serde_json::json!({
                "message": "Discovery process initiated",
                "timestamp": chrono::Utc::now().to_rfc3339()
            }))).into_response()
        }
        Err(err) => {
            tracing::error!("Failed to trigger discovery: {}", err);
            (
                StatusCode::INTERNAL_SERVER_ERROR,
                Json(ApiResponse::<serde_json::Value>::error("Failed to trigger discovery".to_string()))
            ).into_response()
        }
    }
}

/// GET /api/network/stats
pub async fn get_network_stats(State(state): State<WebState>) -> impl IntoResponse {
    let app = state.app.lock().await;
    let network_stats = app.transport().stats();
    let reliability_stats = app.transport().reliability_stats();
    
    let detailed_stats = serde_json::json!({
        "network": {
            "local_peer_id": network_stats.local_peer_id.to_string(),
            "connected_peers": network_stats.connected_peers,
            "listening_addresses": network_stats.listening_addresses.iter().map(|addr| addr.to_string()).collect::<Vec<_>>(),
            "uptime_seconds": network_stats.uptime.num_seconds(),
        },
        "bootstrap": {
            "total_nodes": network_stats.bootstrap_nodes,
            "healthy_nodes": network_stats.healthy_bootstrap_nodes,
            "active_connections": network_stats.bootstrap_connections,
            "health_percentage": if network_stats.bootstrap_nodes > 0 {
                (network_stats.healthy_bootstrap_nodes as f32 / network_stats.bootstrap_nodes as f32 * 100.0)
            } else { 0.0 }
        },
        "reliability": {
            "pending_messages": reliability_stats.pending_messages,
            "sent_messages": reliability_stats.sent_messages,
            "acknowledged_messages": reliability_stats.acknowledged_messages,
            "failed_messages": reliability_stats.failed_messages,
            "duplicate_messages": reliability_stats.duplicate_messages,
            "cancelled_messages": reliability_stats.cancelled_messages,
            "total_attempts": reliability_stats.total_attempts,
            "success_rate": if reliability_stats.sent_messages > 0 {
                reliability_stats.acknowledged_messages as f32 / reliability_stats.sent_messages as f32
            } else { 0.0 }
        }
    });
    
    Json(ApiResponse::success(detailed_stats))
}
