pub mod extract_features;
pub mod keygen;
pub mod quarantine;
pub mod scan;
pub mod sign;
pub mod status;
pub mod train;
pub mod update;
pub mod watch;

use rustguard_core::Config;
use std::path::Path;

/// Load and resolve config, with a fallback to defaults if the file is missing.
pub fn load_config(config_path: &Path) -> rustguard_core::Result<Config> {
    let mut config = if config_path.exists() {
        Config::load(config_path)?
    } else {
        tracing::warn!(?config_path, "Config file not found, using defaults");
        Config::default()
    };

    // Resolve relative paths against the config file's parent directory,
    // or the current directory if no parent.
    let base = config_path
        .parent()
        .and_then(|p| p.parent()) // go up from config/ to project root
        .unwrap_or_else(|| Path::new("."));
    config.resolve_paths(base);

    Ok(config)
}
