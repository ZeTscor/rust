//! Network layer for peer discovery and connectivity.
//!
//! This module provides network-level functionality including peer discovery,
//! NAT traversal, and connectivity testing.

pub mod discovery;
pub mod stun_client;
pub mod coordination_server;
pub mod coordination_http_server;
pub mod bootstrap;

pub use discovery::*;
pub use stun_client::*;
pub use coordination_server::*;
pub use coordination_http_server::*;
pub use bootstrap::*;