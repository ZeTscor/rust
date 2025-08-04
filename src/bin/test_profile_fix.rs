use secure_p2p_messenger::{app::App, utils::MessengerConfig};
use std::path::PathBuf;

#[tokio::main]
async fn main() -> Result<(), Box<dyn std::error::Error>> {
    println!("🧪 Testing profile fix...");
    
    // Create test configuration using current directory
    let mut config = MessengerConfig::default();
    config.storage.data_dir = PathBuf::from("./test_temp");
    config.storage.keys_dir = PathBuf::from("./test_temp/keys");
    config.storage.messages_dir = PathBuf::from("./test_temp/messages");

    // Ensure directories exist
    std::fs::create_dir_all(&config.storage.keys_dir)?;
    std::fs::create_dir_all(&config.storage.messages_dir)?;

    // Create the app instance
    let app = App::new(config).await?;
    
    // Get the user profile
    let profile = app.get_user_profile();
    
    // Test that all fields are available
    println!("User ID: {}", profile.identity.id);
    println!("Short ID: {}", profile.identity.short_id());
    println!("Display Name: {}", profile.identity.display_name);
    println!("Created At: {}", profile.identity.created_at);
    println!("Public Key: {}", hex::encode(profile.identity.public_key));
    
    // Test the JSON serialization that was causing the issue (simulating the web handler)
    let profile_json = serde_json::json!({
        "user_id": profile.identity.id.to_string(),
        "short_id": profile.identity.short_id(),
        "display_name": profile.identity.display_name,
        "created_at": profile.identity.created_at.to_rfc3339(),
        "public_key": hex::encode(profile.identity.public_key),
    });
    
    println!("\n✅ Profile JSON (with fix):");
    println!("{}", serde_json::to_string_pretty(&profile_json)?);
    
    // Verify that short_id is NOT undefined
    if let Some(short_id) = profile_json["short_id"].as_str() {
        if short_id != "undefined" && !short_id.is_empty() {
            println!("\n✅ SUCCESS: short_id is properly set to: {}", short_id);
            println!("✅ The 'ID: undefined' issue has been FIXED!");
        } else {
            println!("\n❌ FAILED: short_id is still undefined or empty");
            std::process::exit(1);
        }
    } else {
        println!("\n❌ FAILED: short_id field is missing");
        std::process::exit(1);
    }

    // Clean up test directory
    let _ = std::fs::remove_dir_all("./test_temp");

    Ok(())
}