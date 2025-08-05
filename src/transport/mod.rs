//! Transport layer for P2P messaging.
//!
//! This module provides the network transport capabilities for the secure
//! messenger, including message protocols and libp2p-based networking.

pub mod p2p; // Re-enabled for fixing
//pub mod production_p2p; // Keep disabled for now
//pub mod real_p2p; // Keep disabled for now
pub mod p2p_simple;
pub mod protocol;
pub mod reliability;
pub mod request_response;
pub mod simple_request_response;
// pub mod real_request_response; // Disabled due to libp2p 0.53 compatibility issues
pub mod working_request_response;
pub mod encrypted_transport;
pub mod simple;

pub use protocol::*;
pub use p2p::P2PTransport;
//pub use production_p2p::ProductionP2PTransport;
//pub use real_p2p::RealP2PTransport;
pub use p2p_simple::SimpleP2PTransport;