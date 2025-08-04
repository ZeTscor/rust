//! Interactive CLI interface for the secure P2P messenger.
//!
//! This module provides a real-time command-line interface that allows users
//! to send messages, manage peers, and control the messenger interactively.

pub mod interactive;
pub mod commands;
pub mod privacy_discovery;

pub use interactive::InteractiveCLI;
pub use commands::{CliCommand, CommandResult};
pub use privacy_discovery::PrivateDiscoveryManager;