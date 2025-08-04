//! Web interface main entry point for Secure P2P Messenger

use clap::{Parser, Subcommand};
use secure_p2p_messenger::{
    app::App,
    utils::{MessengerConfig, Result},
    web::WebInterface,
};
use std::path::PathBuf;
use tracing_subscriber::{layer::SubscriberExt, util::SubscriberInitExt};

#[derive(Parser)]
#[command(name = "secure-p2p-messenger-web")]
#[command(about = "Secure P2P Messenger Web Interface")]
struct Cli {
    /// Configuration file path
    #[arg(short, long, value_name = "FILE")]
    config: Option<PathBuf>,

    /// Web server port
    #[arg(short, long, default_value = "8080")]
    port: u16,

    /// Data directory for storing keys and messages
    #[arg(short, long, value_name = "DIR")]
    data_dir: Option<PathBuf>,

    /// Verbose logging
    #[arg(short, long)]
    verbose: bool,

    #[command(subcommand)]
    command: Option<Commands>,
}

#[derive(Subcommand)]
enum Commands {
    /// Generate a default configuration file
    Config {
        /// Output file path
        #[arg(short, long)]
        output: Option<PathBuf>,
    },
}

#[tokio::main]
async fn main() -> Result<()> {
    let cli = Cli::parse();

    // Initialize logging
    if cli.verbose {
        tracing_subscriber::registry()
            .with(tracing_subscriber::EnvFilter::new(
                std::env::var("RUST_LOG").unwrap_or_else(|_| "info".into()),
            ))
            .with(tracing_subscriber::fmt::layer())
            .init();
    } else {
        tracing_subscriber::fmt::init();
    }

    tracing::info!("🚀 Starting Secure P2P Messenger Web Interface...");

    // Handle subcommands
    if let Some(command) = cli.command {
        match command {
            Commands::Config { output } => {
                let default_config = MessengerConfig::default();
                let output_path = output.unwrap_or_else(|| PathBuf::from("messenger.toml"));
                
                default_config.save(&output_path)?;
                println!("✅ Configuration generated: {}", output_path.display());
                return Ok(());
            }
        }
    }

    // Load configuration
    let mut config = MessengerConfig::load(cli.config.as_deref())?;
    tracing::info!("✅ Configuration loaded");

    // Override data directory if provided
    if let Some(data_dir) = cli.data_dir {
        config.storage.data_dir = data_dir;
        config.storage.keys_dir = config.storage.data_dir.join("keys");
        config.storage.messages_dir = config.storage.data_dir.join("messages");
        config.storage.sessions_dir = config.storage.data_dir.join("sessions");
        tracing::info!("✅ Data directory overridden: {}", config.storage.data_dir.display());
    }

    // Ensure directories exist
    config.ensure_directories()?;
    tracing::info!("✅ Directories ensured");

    // Ensure data directories exist (data generation is handled in App::new)
    tracing::info!("✅ Data directories initialized");

    // Create and start the app
    let app = App::new(config.clone()).await?;
    tracing::info!("✅ App created successfully");

    // Transport is automatically started in background by App creation
    tracing::info!("✅ Transport started in background");

    // Create web interface
    let web_interface = WebInterface::new(app, config);
    tracing::info!("✅ Web interface created");

    // Start web server
    tracing::info!("🌐 Starting web server on port {}", cli.port);
    web_interface.run(cli.port).await?;

    Ok(())
} 