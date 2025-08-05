//! Standalone coordination server for NAT hole punching.
//!
//! This binary runs a centralized coordination server that helps P2P peers
//! coordinate NAT hole punching by exchanging their external addresses
//! and synchronizing connection attempts.

use secure_p2p_messenger::network::coordination_http_server::run_coordination_server;
use std::net::SocketAddr;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    // Initialize logging
    env_logger::Builder::from_default_env()
        .filter_level(log::LevelFilter::Info)
        .init();

    // Default bind address
    let bind_address: SocketAddr = std::env::var("BIND_ADDRESS")
        .unwrap_or_else(|_| "127.0.0.1:8080".to_string())
        .parse()
        .expect("Invalid bind address");

    println!("Starting coordination server on {}", bind_address);
    
    // Run the coordination server
    run_coordination_server(bind_address).await?;
    
    Ok(())
}