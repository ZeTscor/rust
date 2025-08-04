//! Command definitions and parsing for the interactive CLI.

use std::str::FromStr;

/// Interactive CLI commands
#[derive(Debug, Clone, PartialEq)]
pub enum CliCommand {
    /// Send a message to a peer
    Send {
        /// Recipient peer ID or display name
        recipient: String,
        /// Message content
        message: String,
    },
    /// Connect to a peer by address
    Connect {
        /// Peer address (multiaddr format)
        address: String,
        /// Optional display name for the peer
        name: Option<String>,
    },
    /// List connected peers
    Peers,
    /// Show active sessions
    Sessions,
    /// Create a new session with a peer
    NewSession {
        /// Peer ID to create session with
        peer_id: String,
    },
    /// Show message history
    History {
        /// Optional peer ID to filter messages
        peer_id: Option<String>,
        /// Number of messages to show
        limit: Option<usize>,
    },
    /// Show current user profile
    Profile,
    /// Set/create user profile with custom name
    SetProfile {
        /// Display name for the profile
        name: String,
    },
    /// Generate anonymous invite code for secure connection
    GenerateInvite {
        /// Maximum number of uses (default: 1)
        max_uses: Option<u32>,
        /// Expiration time in hours (default: 24)
        expires_hours: Option<u64>,
    },
    /// Connect using an invite code
    ConnectInvite {
        /// Invite code to use for connection
        invite_code: String,
    },
    /// Generate QR code for connection sharing
    GenerateQr,
    /// List active invite codes
    ListInvites,
    /// Revoke an invite code
    RevokeInvite {
        /// Invite code to revoke
        invite_code: String,
    },
    /// Publish invite code to IPFS DHT for global discovery
    PublishGlobal {
        /// Invite code to publish globally
        invite_code: String,
    },
    /// Search for invite code in IPFS DHT network
    SearchGlobal {
        /// Invite code to search for
        invite_code: String,
    },
    /// Show IPFS DHT network status
    NetworkStatus,
    /// Disconnect from a peer
    Disconnect {
        /// Peer ID to disconnect from
        peer_id: String,
    },
    /// Show help information
    Help,
    /// Clear the screen
    Clear,
    /// Show network statistics
    Stats,
    /// Quit the application
    Quit,
}

/// Result of executing a CLI command
#[derive(Debug)]
pub enum CommandResult {
    /// Command executed successfully with optional message
    Success(Option<String>),
    /// Command failed with error message
    Error(String),
    /// Request to quit the application
    Quit,
}

impl FromStr for CliCommand {
    type Err = String;

    fn from_str(input: &str) -> Result<Self, Self::Err> {
        let input = input.trim();
        
        if input.is_empty() {
            return Err("Empty command".to_string());
        }

        // Handle regular messages (not starting with /)
        if !input.starts_with('/') {
            return Err("Messages must be sent using /send command. Type /help for usage.".to_string());
        }

        let parts: Vec<&str> = input[1..].split_whitespace().collect();
        if parts.is_empty() {
            return Err("Invalid command".to_string());
        }

        match parts[0].to_lowercase().as_str() {
            "send" => {
                if parts.len() < 3 {
                    return Err("Usage: /send <peer> <message>".to_string());
                }
                let recipient = parts[1].to_string();
                let message = parts[2..].join(" ");
                Ok(CliCommand::Send { recipient, message })
            }
            "connect" => {
                if parts.len() < 2 {
                    return Err("Usage: /connect <address> [name]".to_string());
                }
                let address = parts[1].to_string();
                let name = if parts.len() > 2 {
                    Some(parts[2..].join(" "))
                } else {
                    None
                };
                Ok(CliCommand::Connect { address, name })
            }
            "peers" => Ok(CliCommand::Peers),
            "sessions" => Ok(CliCommand::Sessions),
            "newsession" | "new-session" => {
                if parts.len() < 2 {
                    return Err("Usage: /newsession <peer_id>".to_string());
                }
                let peer_id = parts[1].to_string();
                Ok(CliCommand::NewSession { peer_id })
            }
            "history" => {
                let peer_id = if parts.len() > 1 && !parts[1].starts_with('-') {
                    Some(parts[1].to_string())
                } else {
                    None
                };
                
                let limit = parts.iter()
                    .position(|&p| p == "-n" || p == "--limit")
                    .and_then(|i| parts.get(i + 1))
                    .and_then(|s| s.parse().ok());
                
                Ok(CliCommand::History { peer_id, limit })
            }
            "profile" => Ok(CliCommand::Profile),
            "setprofile" | "set-profile" => {
                if parts.len() < 2 {
                    return Err("Usage: /setprofile <name>".to_string());
                }
                let name = parts[1..].join(" "); // Allow names with spaces
                Ok(CliCommand::SetProfile { name })
            },
            "invite" | "generate-invite" => {
                let max_uses = if parts.len() > 1 {
                    parts[1].parse().ok()
                } else {
                    Some(1)
                };
                let expires_hours = if parts.len() > 2 {
                    parts[2].parse().ok()
                } else {
                    Some(24)
                };
                Ok(CliCommand::GenerateInvite { max_uses, expires_hours })
            },
            "join" | "connect-invite" => {
                if parts.len() < 2 {
                    return Err("Usage: /join <invite_code>".to_string());
                }
                let invite_code = parts[1].to_string();
                Ok(CliCommand::ConnectInvite { invite_code })
            },
            "qr" | "generate-qr" => Ok(CliCommand::GenerateQr),
            "invites" | "list-invites" => Ok(CliCommand::ListInvites),
            "revoke" | "revoke-invite" => {
                if parts.len() < 2 {
                    return Err("Usage: /revoke <invite_code>".to_string());
                }
                let invite_code = parts[1].to_string();
                Ok(CliCommand::RevokeInvite { invite_code })
            },
            "publish" | "publish-global" => {
                if parts.len() < 2 {
                    return Err("Usage: /publish <invite_code>".to_string());
                }
                let invite_code = parts[1].to_string();
                Ok(CliCommand::PublishGlobal { invite_code })
            },
            "search" | "search-global" => {
                if parts.len() < 2 {
                    return Err("Usage: /search <invite_code>".to_string());
                }
                let invite_code = parts[1].to_string();
                Ok(CliCommand::SearchGlobal { invite_code })
            },
            "network" | "net-status" => Ok(CliCommand::NetworkStatus),
            "disconnect" => {
                if parts.len() < 2 {
                    return Err("Usage: /disconnect <peer_id>".to_string());
                }
                let peer_id = parts[1].to_string();
                Ok(CliCommand::Disconnect { peer_id })
            }
            "help" => Ok(CliCommand::Help),
            "clear" => Ok(CliCommand::Clear),
            "stats" => Ok(CliCommand::Stats),
            "quit" | "exit" => Ok(CliCommand::Quit),
            _ => Err(format!("Unknown command: {}. Type /help for available commands.", parts[0])),
        }
    }
}

impl CliCommand {
    /// Get help text for all commands
    pub fn help_text() -> &'static str {
        r#"
Available Commands:
==================

Messaging:
  /send <peer> <message>    Send a message to a peer
  /history [peer] [-n N]    Show message history (optionally filtered by peer)

Peer Management:
  /connect <address> [name] Connect to a peer by address (NOT RECOMMENDED)
  /peers                    List all connected peers
  /disconnect <peer_id>     Disconnect from a peer

🔒 PRIVACY-PRESERVING CONNECTION (RECOMMENDED):
  /invite [uses] [hours]    Generate anonymous invite code (default: 1 use, 24h)
  /join <invite_code>       Connect using invite code (safe & anonymous)
  /qr                       Generate QR code for connection sharing
  /invites                  List your active invite codes
  /revoke <invite_code>     Revoke an invite code

🌐 GLOBAL DISCOVERY (IPFS DHT):
  /publish <invite_code>    Publish invite code to IPFS DHT for global discovery
  /search <invite_code>     Search for invite code in IPFS DHT network
  /network                  Show IPFS DHT network status and peer count

Sessions:
  /sessions                 Show active Double Ratchet sessions
  /newsession <peer_id>     Create a new session with a peer

Information:
  /profile                  Show your user profile
  /setprofile <name>        Create/update profile with custom name
  /stats                    Show network statistics
  /clear                    Clear the screen
  /help                     Show this help message
  /quit                     Exit the application

Examples:
  /setprofile John Doe
  /invite 5 48                # Create invite code for 5 uses, expires in 48 hours
  /join ABC123               # Connect using invite code (PRIVACY-SAFE)
  /qr                        # Generate QR code for easy sharing
  /send Alice Hello there!
  /history Alice -n 10

⚠️  AVOID: /connect /ip4/192.168.1.100/tcp/4001/p2p/12D3... (EXPOSES IP!)
"#
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_send_command_parsing() {
        let cmd = "/send Alice Hello world!".parse::<CliCommand>().unwrap();
        match cmd {
            CliCommand::Send { recipient, message } => {
                assert_eq!(recipient, "Alice");
                assert_eq!(message, "Hello world!");
            }
            _ => panic!("Expected Send command"),
        }
    }

    #[test]
    fn test_connect_command_parsing() {
        let cmd = "/connect /ip4/127.0.0.1/tcp/4001 Bob".parse::<CliCommand>().unwrap();
        match cmd {
            CliCommand::Connect { address, name } => {
                assert_eq!(address, "/ip4/127.0.0.1/tcp/4001");
                assert_eq!(name, Some("Bob".to_string()));
            }
            _ => panic!("Expected Connect command"),
        }
    }

    #[test]
    fn test_invalid_command() {
        let result = "/invalid".parse::<CliCommand>();
        assert!(result.is_err());
    }

    #[test]
    fn test_help_command() {
        let cmd = "/help".parse::<CliCommand>().unwrap();
        assert_eq!(cmd, CliCommand::Help);
    }
}