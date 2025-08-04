//! Interactive CLI implementation with real-time messaging.

use crate::cli::{CliCommand, CommandResult};
use crate::app::{App, AppEvent};
use crate::utils::{MessengerConfig, Result};
use crossterm::{
    cursor,
    event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers},
    execute,
    style::{Color, Print, ResetColor, SetForegroundColor},
    terminal::{self, ClearType},
};
use std::io::{self, Write};
use std::sync::Arc;
use tokio::sync::{mpsc, Mutex};
use tokio::time::{timeout, Duration};

/// Interactive CLI for real-time messaging
pub struct InteractiveCLI {
    /// Application reference
    app: Arc<Mutex<App>>,
    /// Command input buffer
    input_buffer: String,
    /// Current cursor position in input
    cursor_pos: usize,
    /// Message history for display
    message_history: Vec<DisplayMessage>,
    /// Maximum number of messages to keep in history
    max_history: usize,
    /// Application event receiver
    event_receiver: mpsc::UnboundedReceiver<AppEvent>,
}

/// Message for display in the CLI
#[derive(Debug, Clone)]
struct DisplayMessage {
    /// Timestamp of the message
    timestamp: chrono::DateTime<chrono::Utc>,
    /// Sender information
    sender: String,
    /// Message content
    content: String,
    /// Message type (incoming, outgoing, system)
    message_type: MessageType,
}

/// Type of message for display formatting
#[derive(Debug, Clone, PartialEq)]
enum MessageType {
    /// Incoming message from another peer
    Incoming,
    /// Outgoing message to another peer
    Outgoing,
    /// System message (status, error, etc.)
    System,
}

impl InteractiveCLI {
    /// Create a new interactive CLI
    pub async fn new(config: MessengerConfig) -> Result<Self> {
        let (event_sender, event_receiver) = mpsc::unbounded_channel();
        let app = App::new_with_events(config.clone(), event_sender).await?;
        
        Ok(Self {
            app: Arc::new(Mutex::new(app)),
            input_buffer: String::new(),
            cursor_pos: 0,
            message_history: Vec::new(),
            max_history: 100,
            event_receiver,
        })
    }

    /// Start the interactive CLI
    pub async fn run(&mut self) -> Result<()> {
        // Enable raw mode for terminal
        terminal::enable_raw_mode()?;
        
        // Clear screen and setup
        execute!(
            io::stdout(),
            terminal::Clear(ClearType::All),
            cursor::MoveTo(0, 0)
        )?;

        // Start the transport in background
        self.start_transport_background().await?;

        self.show_welcome().await?;
        self.draw_interface().await?;

        // Main event loop
        log::info!("Interactive CLI: Starting main event loop");
        loop {
            // Handle terminal input events with a short timeout
            if let Err(_) = timeout(Duration::from_millis(10), self.handle_input()).await {
                // Timeout is expected, continue
            }
            
            // Handle application events with a short timeout
            if let Ok(Some(app_event)) = timeout(Duration::from_millis(10), self.event_receiver.recv()).await {
                log::debug!("Interactive CLI: Received app event: {:?}", app_event);
                self.handle_app_event(app_event).await?;
            }
            
            // Small delay to prevent busy waiting
            tokio::time::sleep(Duration::from_millis(50)).await;
        }
    }

    /// Start the transport in background task
    async fn start_transport_background(&mut self) -> Result<()> {
        // Simplified: Just start the app's transport without complex sync
        // The invite generation now uses fallback addresses, so this is mainly for networking
        let config = {
            let app = self.app.lock().await;
            app.config.clone()
        };
        
        // Start the app's transport in background
        let app_ref = self.app.clone();
        tokio::spawn(async move {
            let listen_addr = "/ip4/0.0.0.0/tcp/0".parse()
                .map_err(|_| crate::utils::MessengerError::Network(crate::utils::NetworkError::InvalidAddress {
                    address: "/ip4/0.0.0.0/tcp/0".to_string(),
                }));
            
            if let Ok(addr) = listen_addr {
                let mut app = app_ref.lock().await;
                if let Err(e) = app.transport_mut().start_listening(addr) {
                    log::error!("Failed to start listening: {}", e);
                    return;
                }
                
                // Connect to bootstrap nodes
                if !config.network.bootstrap_nodes.is_empty() {
                    log::info!("Interactive CLI: Connecting to {} bootstrap nodes...", config.network.bootstrap_nodes.len());
                    if let Err(e) = app.transport_mut().connect_to_bootstrap_nodes(&config.network.bootstrap_nodes) {
                        log::error!("Failed to connect to bootstrap nodes: {}", e);
                    }
                }
                
                log::info!("Interactive CLI: Transport setup completed");
            }
        });
        
        Ok(())
    }

    /// Show welcome message
    async fn show_welcome(&mut self) -> Result<()> {
        let display_name = {
            let app = self.app.lock().await;
            let profile = app.get_user_profile();
            (
                profile.identity.display_name.clone(),
                profile.identity.short_id(),
                profile.identity.id,
            )
        };
        
        self.add_system_message(format!(
            "🚀 Secure P2P Messenger - Welcome {}!",
            display_name.0
        )).await;
        
        self.add_system_message(format!(
            "👤 Your ID: {} ({})",
            display_name.1,
            display_name.2
        )).await;
        
        self.add_system_message(
            "💡 Type /help for available commands or /connect <address> to connect to a peer"
                .to_string(),
        ).await;
        
        Ok(())
    }

    /// Draw the main interface
    async fn draw_interface(&self) -> Result<()> {
        let (cols, rows) = terminal::size()?;
        
        // Clear screen
        execute!(io::stdout(), terminal::Clear(ClearType::All))?;
        
        // Draw message area (top part)
        let message_area_height = rows.saturating_sub(3);
        self.draw_messages(message_area_height).await?;
        
        // Draw separator line
        execute!(
            io::stdout(),
            cursor::MoveTo(0, message_area_height),
            SetForegroundColor(Color::DarkGrey),
            Print("─".repeat(cols as usize)),
            ResetColor
        )?;
        
        // Draw input area (bottom part)
        self.draw_input_area(rows - 2).await?;
        
        io::stdout().flush()?;
        Ok(())
    }

    /// Draw message history
    async fn draw_messages(&self, height: u16) -> Result<()> {
        let start_line = height.saturating_sub(self.message_history.len() as u16);
        
        for (i, msg) in self.message_history.iter().enumerate() {
            let line = start_line + i as u16;
            if line >= height {
                break;
            }
            
            execute!(io::stdout(), cursor::MoveTo(0, line))?;
            
            match msg.message_type {
                MessageType::Incoming => {
                    execute!(
                        io::stdout(),
                        SetForegroundColor(Color::Green),
                        Print(format!("[{}] {}: {}", 
                            msg.timestamp.format("%H:%M:%S"),
                            msg.sender, 
                            msg.content
                        )),
                        ResetColor
                    )?;
                }
                MessageType::Outgoing => {
                    execute!(
                        io::stdout(),
                        SetForegroundColor(Color::Blue),
                        Print(format!("[{}] You → {}: {}", 
                            msg.timestamp.format("%H:%M:%S"),
                            msg.sender, 
                            msg.content
                        )),
                        ResetColor
                    )?;
                }
                MessageType::System => {
                    execute!(
                        io::stdout(),
                        SetForegroundColor(Color::Yellow),
                        Print(format!("[{}] * {}", 
                            msg.timestamp.format("%H:%M:%S"),
                            msg.content
                        )),
                        ResetColor
                    )?;
                }
            }
        }
        
        Ok(())
    }

    /// Draw input area
    async fn draw_input_area(&self, line: u16) -> Result<()> {
        
        execute!(
            io::stdout(),
            cursor::MoveTo(0, line),
            // Clear the entire line first
            terminal::Clear(terminal::ClearType::CurrentLine),
            Print("> "),
            Print(&self.input_buffer),
            cursor::MoveTo(2 + self.cursor_pos as u16, line)
        )?;
        
        Ok(())
    }

    /// Handle terminal input events
    async fn handle_input(&mut self) -> Result<()> {
        if event::poll(Duration::from_millis(10))? {
            if let Event::Key(key_event) = event::read()? {
                log::debug!("Interactive CLI: Key event: {:?}", key_event);
                match key_event {
                    KeyEvent {
                        code: KeyCode::Char('c'),
                        modifiers: KeyModifiers::CONTROL,
                        ..
                    } => {
                        self.quit().await?;
                    }
                    KeyEvent {
                        code: KeyCode::Enter,
                        kind: KeyEventKind::Press,
                        ..
                    } => {
                        self.handle_command_input().await?;
                    }
                    KeyEvent {
                        code: KeyCode::Char(c),
                        kind: crossterm::event::KeyEventKind::Press,
                        ..
                    } => {
                        self.input_buffer.insert(self.cursor_pos, c);
                        self.cursor_pos += 1;
                        self.draw_interface().await?;
                    }
                    KeyEvent {
                        code: KeyCode::Backspace,
                        kind: KeyEventKind::Press,
                        ..
                    } => {
                        if self.cursor_pos > 0 {
                            self.cursor_pos -= 1;
                            self.input_buffer.remove(self.cursor_pos);
                            self.draw_interface().await?;
                        }
                    }
                    KeyEvent {
                        code: KeyCode::Left,
                        kind: KeyEventKind::Press,
                        ..
                    } => {
                        if self.cursor_pos > 0 {
                            self.cursor_pos -= 1;
                            self.draw_interface().await?;
                        }
                    }
                    KeyEvent {
                        code: KeyCode::Right,
                        kind: KeyEventKind::Press,
                        ..
                    } => {
                        if self.cursor_pos < self.input_buffer.len() {
                            self.cursor_pos += 1;
                            self.draw_interface().await?;
                        }
                    }
                    _ => {}
                }
            }
        }
        Ok(())
    }

    /// Handle command input
    async fn handle_command_input(&mut self) -> Result<()> {
        let input = self.input_buffer.trim().to_string();
        
        // Clear input buffer and reset cursor position
        self.input_buffer.clear();
        self.cursor_pos = 0;

        if input.is_empty() {
            self.draw_interface().await?;
            io::stdout().flush()?;
            return Ok(());
        }

        // Log the input command for debugging
        log::info!("Interactive CLI: Processing command: '{}'", input);

        // Parse and execute command
        match input.parse::<CliCommand>() {
            Ok(command) => {
                log::info!("Interactive CLI: Parsed command: {:?}", command);
                let result = self.execute_command(command).await;
                match result {
                    CommandResult::Success(msg) => {
                        if let Some(message) = msg {
                            self.add_system_message(message).await;
                        }
                    }
                    CommandResult::Error(err) => {
                        self.add_system_message(format!("Error: {}", err)).await;
                    }
                    CommandResult::Quit => {
                        self.quit().await?;
                        return Ok(());
                    }
                }
            }
            Err(err) => {
                self.add_system_message(format!("Error: {}", err)).await;
            }
        }

        self.draw_interface().await?;
        io::stdout().flush()?;
        Ok(())
    }

    /// Execute a CLI command
    async fn execute_command(&mut self, command: CliCommand) -> CommandResult {
        match command {
            CliCommand::Send { recipient, message } => {
                let mut app = self.app.lock().await;
                match app.send_message_to_peer(&recipient, &message).await {
                    Ok(message_id) => {
                        // Add outgoing message to display
                        drop(app); // Release the lock before calling add_message
                        self.add_message(
                            recipient.clone(),
                            message.clone(),
                            MessageType::Outgoing,
                        ).await;
                        CommandResult::Success(Some(format!("Message sent (ID: {})", message_id.to_string()[..8].to_string())))
                    }
                    Err(e) => CommandResult::Error(format!("Failed to send message: {}", e)),
                }
            }
            CliCommand::Connect { address, name } => {
                let mut app = self.app.lock().await;
                match app.connect_to_peer(&address, name.clone()).await {
                    Ok(()) => {
                        let display_name = name.as_deref().unwrap_or("Unknown");
                        CommandResult::Success(Some(format!("Connecting to {} at {}", display_name, address)))
                    }
                    Err(e) => CommandResult::Error(format!("Failed to connect: {}", e)),
                }
            }
            CliCommand::Peers => {
                let app = self.app.lock().await;
                let peers = app.get_all_peers().await;
                drop(app);
                
                if peers.is_empty() {
                    CommandResult::Success(Some("No peers connected".to_string()))
                } else {
                    let mut output = String::from("Connected Peers:\n");
                    for peer in peers {
                        let name = peer.display_name.as_deref().unwrap_or("Unknown");
                        let status_emoji = match peer.status {
                            crate::peer::PeerStatus::Connected => "🟢",
                            crate::peer::PeerStatus::Connecting => "🟡",
                            crate::peer::PeerStatus::Disconnected => "🔴",
                            crate::peer::PeerStatus::Failed => "❌",
                        };
                        output.push_str(&format!(
                            "  {} {} ({})\n    ID: {}\n    Addresses: {:?}\n",
                            status_emoji,
                            name,
                            peer.status as u8,
                            peer.peer_id.to_string()[..16].to_string(),
                            peer.addresses
                        ));
                    }
                    CommandResult::Success(Some(output))
                }
            }
            CliCommand::Sessions => {
                let app = self.app.lock().await;
                let session_manager = app.session_manager.read().await;
                let session_ids = session_manager.session_ids();
                drop(session_manager);
                drop(app);
                
                if session_ids.is_empty() {
                    CommandResult::Success(Some("No active sessions".to_string()))
                } else {
                    let mut output = String::from("Active Sessions:\n");
                    for (index, session_id) in session_ids.iter().enumerate() {
                        output.push_str(&format!(
                            "  {}: {} (Session {})\n",
                            index + 1,
                            session_id.to_string()[..16].to_string(),
                            session_id.to_string()[..8].to_string()
                        ));
                    }
                    CommandResult::Success(Some(output))
                }
            }
            CliCommand::NewSession { peer_id } => {
                let mut app = self.app.lock().await;
                
                // Check if peer exists
                let peer_manager = app.peer_manager.read().await;
                let resolved_peer_id = peer_manager.resolve_peer_identifier(&peer_id);
                drop(peer_manager);
                
                match resolved_peer_id {
                    Some(libp2p_peer_id) => {
                        match app.create_simple_session_for_peer(&libp2p_peer_id).await {
                            Ok(session_id) => {
                                CommandResult::Success(Some(format!(
                                    "Created new session {} with peer {}",
                                    session_id.to_string()[..8].to_string(),
                                    peer_id
                                )))
                            }
                            Err(e) => CommandResult::Error(format!("Failed to create session: {}", e))
                        }
                    }
                    None => CommandResult::Error(format!("Peer '{}' not found", peer_id))
                }
            }
            CliCommand::History { peer_id: _, limit: _ } => {
                // TODO: Show message history
                CommandResult::Success(Some("Message history feature coming soon".to_string()))
            }
            CliCommand::Profile => {
                let profile_info = {
                    let app = self.app.lock().await;
                    let profile = app.get_user_profile();
                    format!(
                        "Profile: {} ({})\nID: {}\nCreated: {}",
                        profile.identity.display_name,
                        profile.identity.short_id(),
                        profile.identity.id,
                        profile.identity.created_at.format("%Y-%m-%d %H:%M:%S UTC")
                    )
                };
                CommandResult::Success(Some(profile_info))
            }
            CliCommand::SetProfile { name } => {
                match self.create_or_update_profile(name).await {
                    Ok(message) => CommandResult::Success(Some(message)),
                    Err(e) => CommandResult::Error(format!("Failed to update profile: {}", e))
                }
            }
            CliCommand::GenerateInvite { max_uses: _, expires_hours: _ } => {
                log::info!("Interactive CLI: Executing GenerateInvite command");
                let app = self.app.lock().await;
                log::info!("Interactive CLI: Got app lock, calling generate_invite_code");
                match app.generate_invite_code().await {
                    Ok(invite_code) => {
                        log::info!("Interactive CLI: Successfully generated invite code: {}", invite_code);
                        let listening_addrs = app.transport().listening_addresses();
                        CommandResult::Success(Some(format!(
                            "🎟️ Real network invite code generated: {}\n🌐 Listening on: {:?}\n\n💡 Share this code with your contact: /join {}",
                            invite_code, listening_addrs, invite_code
                        )))
                    }
                    Err(e) => {
                        log::error!("Interactive CLI: Failed to generate invite: {}", e);
                        CommandResult::Error(format!("Failed to generate invite: {}", e))
                    }
                }
            }
            CliCommand::ConnectInvite { invite_code } => {
                let mut app = self.app.lock().await;
                match app.connect_with_invite_code(&invite_code).await {
                    Ok(()) => {
                        CommandResult::Success(Some(format!(
                            "🔗 Connected using invite code: {}\n✅ Real P2P connection established!",
                            &invite_code[..8]
                        )))
                    }
                    Err(e) => CommandResult::Error(format!("Failed to connect with invite: {}", e))
                }
            }
            CliCommand::GenerateQr => {
                let app = self.app.lock().await;
                match app.generate_invite_code().await {
                    Ok(invite_code) => {
                        CommandResult::Success(Some(format!(
                            "📱 QR Code invite: {}\n🌐 Real network connection\n\n💡 Share this code for direct P2P connection",
                            invite_code
                        )))
                    }
                    Err(e) => CommandResult::Error(format!("Failed to generate QR code: {}", e))
                }
            }
            CliCommand::ListInvites => {
                CommandResult::Success(Some("📭 Invite list not implemented yet (using real transport now)".to_string()))
            }
            CliCommand::RevokeInvite { invite_code: _ } => {
                CommandResult::Success(Some("🗑️ Revoke not implemented yet (using real transport now)".to_string()))
            }
            CliCommand::Disconnect { peer_id } => {
                let mut app = self.app.lock().await;
                match app.disconnect_from_peer(&peer_id).await {
                    Ok(()) => CommandResult::Success(Some(format!("Disconnected from {}", peer_id))),
                    Err(e) => CommandResult::Error(format!("Failed to disconnect: {}", e)),
                }
            }
            CliCommand::Help => {
                CommandResult::Success(Some(CliCommand::help_text().to_string()))
            }
            CliCommand::Clear => {
                self.message_history.clear();
                CommandResult::Success(None)
            }
            CliCommand::Stats => {
                let app = self.app.lock().await;
                let stats = {
                    let peer_manager = app.peer_manager.read().await;
                    peer_manager.stats()
                };
                drop(app);
                
                let output = format!(
                    "Network Statistics:\n\
                     ==================\n\
                     Total Peers: {}\n\
                     Connected: {}\n\
                     Connecting: {}\n\
                     Disconnected: {}\n\
                     Message History: {} messages",
                    stats.total_peers,
                    stats.connected_peers,
                    stats.connecting_peers,
                    stats.failed_peers,
                    self.message_history.len()
                );
                CommandResult::Success(Some(output))
            }
            CliCommand::PublishGlobal { invite_code: _ } => {
                CommandResult::Success(Some("📢 Global publish not implemented yet (using real transport now)".to_string()))
            }
            CliCommand::SearchGlobal { invite_code: _ } => {
                CommandResult::Success(Some("🔍 Global search not implemented yet (using real transport now)".to_string()))
            }
            CliCommand::NetworkStatus => {
                let (stats, listening_addrs) = {
                    let app = self.app.lock().await;
                    let stats = app.transport().stats();
                    let listening_addrs = app.transport().listening_addresses().clone();
                    (stats, listening_addrs)
                };
                
                CommandResult::Success(Some(format!(
                    "🌐 Real P2P Network Status\n\
                     =========================\n\
                     Local Peer ID: {}\n\
                     Connected Peers: {}\n\
                     Listening Addresses: {:?}\n\
                     💡 Use /generate to create invite codes for direct P2P connections",
                    stats.local_peer_id.to_string()[..16].to_string(),
                    stats.connected_peers,
                    listening_addrs
                )))
            }
            CliCommand::Quit => CommandResult::Quit,
        }
    }

    /// Handle application events
    async fn handle_app_event(&mut self, event: AppEvent) -> Result<()> {
        match event {
            AppEvent::MessageReceived { sender_id, content, .. } => {
                self.add_message(
                    format!("User_{}", sender_id.to_string()[..8].to_string()),
                    String::from_utf8_lossy(&content).to_string(),
                    MessageType::Incoming,
                ).await;
            }
            AppEvent::MessageSent { recipient_id, message_id, .. } => {
                self.add_system_message(format!(
                    "Message sent to {} (ID: {})",
                    recipient_id.to_string()[..8].to_string(),
                    message_id.to_string()[..8].to_string()
                )).await;
            }
            AppEvent::PeerDiscovered { peer_id, addresses } => {
                self.add_system_message(format!(
                    "Peer discovered: {} at {:?}",
                    peer_id[..8.min(peer_id.len())].to_string(),
                    addresses
                )).await;
            }
            AppEvent::PeerConnected { peer_id, addresses } => {
                self.add_system_message(format!(
                    "Peer connected: {} at {:?}",
                    peer_id[..8.min(peer_id.len())].to_string(),
                    addresses
                )).await;
            }
            AppEvent::PeerDisconnected { peer_id } => {
                self.add_system_message(format!(
                    "Peer disconnected: {}",
                    peer_id[..8.min(peer_id.len())].to_string()
                )).await;
            }
            AppEvent::SessionEstablished { peer_id, session_id } => {
                self.add_system_message(format!(
                    "Secure session established with {} (Session: {})",
                    peer_id.to_string()[..8].to_string(),
                    session_id.to_string()[..8].to_string()
                )).await;
            }
            AppEvent::Error { error } => {
                self.add_system_message(format!("Error: {}", error)).await;
            }
        }
        
        self.draw_interface().await?;
        Ok(())
    }

    /// Add a message to the display history
    async fn add_message(&mut self, sender: String, content: String, message_type: MessageType) {
        let msg = DisplayMessage {
            timestamp: chrono::Utc::now(),
            sender,
            content,
            message_type,
        };

        self.message_history.push(msg);
        
        // Keep only the last max_history messages
        if self.message_history.len() > self.max_history {
            self.message_history.drain(0..self.message_history.len() - self.max_history);
        }
    }

    /// Add a system message
    async fn add_system_message(&mut self, content: String) {
        self.add_message("System".to_string(), content, MessageType::System).await;
    }

    /// Create or update user profile with custom name
    async fn create_or_update_profile(&mut self, name: String) -> anyhow::Result<String> {
        use crate::crypto::UserProfile;
        use std::fs;
        
        // Create new profile with custom name
        let new_profile = UserProfile::new(name.clone());
        
        // Get config from the app
        let config = {
            let app = self.app.lock().await;
            app.config.clone()
        };
        
        // Save profile to disk
        let profile_path = config.storage.keys_dir.join("profile.json");
        let private_key_path = config.storage.keys_dir.join("private_key");
        
        // Ensure keys directory exists
        fs::create_dir_all(&config.storage.keys_dir)
            .map_err(|e| anyhow::anyhow!("Failed to create keys directory: {}", e))?;
        
        // Save identity
        let identity_json = new_profile.identity.to_json()?;
        fs::write(&profile_path, identity_json)
            .map_err(|e| anyhow::anyhow!("Failed to write profile: {}", e))?;
        
        // Save private key
        let private_key_bytes = new_profile.keypair.secret_key_bytes();
        fs::write(&private_key_path, private_key_bytes)
            .map_err(|e| anyhow::anyhow!("Failed to write private key: {}", e))?;
        
        Ok(format!(
            "✓ Profile created/updated: {}\n  ID: {}\n  Saved to: {}",
            new_profile.identity.display_name,
            new_profile.identity.short_id(),
            profile_path.display()
        ))
    }

    /// Quit the application
    async fn quit(&self) -> Result<()> {
        terminal::disable_raw_mode()?;
        execute!(
            io::stdout(),
            terminal::Clear(ClearType::All),
            cursor::MoveTo(0, 0),
            Print("Goodbye! 👋\n")
        )?;
        std::process::exit(0);
    }
}

impl Drop for InteractiveCLI {
    fn drop(&mut self) {
        let _ = terminal::disable_raw_mode();
    }
}