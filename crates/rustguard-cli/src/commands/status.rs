use crate::commands::load_config;
use console::style;
use rustguard_core::{QuarantineVault, Result, SignatureDb};
use std::path::Path;

pub fn run(config_path: &Path) -> Result<()> {
    let config = load_config(config_path)?;

    println!("{}", style("RustGuard Status").cyan().bold());
    println!("{}", style("─".repeat(40)).dim());

    // Version
    println!(
        "  {} {}",
        style("Version:").dim(),
        env!("CARGO_PKG_VERSION")
    );

    // Signature database
    let sig_path = &config.database.signature_path;
    if sig_path.exists() {
        match SignatureDb::open(sig_path) {
            Ok(db) => {
                let meta = db.metadata();
                println!(
                    "  {} {} signatures",
                    style("Database:").dim(),
                    style(db.len()).green()
                );
                if meta.sig_version > 0 {
                    println!(
                        "  {} v{}",
                        style("Sig version:").dim(),
                        meta.sig_version
                    );
                }
                if meta.created_at > 0 {
                    let dt = chrono::DateTime::from_timestamp(meta.created_at as i64, 0)
                        .map(|d| d.format("%Y-%m-%d %H:%M UTC").to_string())
                        .unwrap_or_else(|| meta.created_at.to_string());
                    println!(
                        "  {} {}",
                        style("DB built:").dim(),
                        dt
                    );
                }
            }
            Err(e) => {
                println!(
                    "  {} {}",
                    style("Database:").dim(),
                    style(format!("error: {e}")).red()
                );
            }
        }
    } else {
        println!(
            "  {} {}",
            style("Database:").dim(),
            style("not found").yellow()
        );
    }

    // Quarantine
    let vault_path = &config.quarantine.vault_path;
    if vault_path.exists() {
        match QuarantineVault::open(vault_path) {
            Ok(vault) => match vault.load_manifest() {
                Ok(manifest) => {
                    let count = manifest.entries.len();
                    let total_size: u64 =
                        manifest.entries.iter().map(|e| e.file_size).sum();
                    println!(
                        "  {} {} file(s), {} bytes",
                        style("Quarantine:").dim(),
                        count,
                        total_size
                    );
                }
                Err(e) => {
                    println!(
                        "  {} {}",
                        style("Quarantine:").dim(),
                        style(format!("error: {e}")).red()
                    );
                }
            },
            Err(e) => {
                println!(
                    "  {} {}",
                    style("Quarantine:").dim(),
                    style(format!("error: {e}")).red()
                );
            }
        }
    } else {
        println!(
            "  {} {}",
            style("Quarantine:").dim(),
            style("empty").green()
        );
    }

    // Config
    println!(
        "  {} {}",
        style("Config:").dim(),
        if config_path.exists() {
            config_path.display().to_string()
        } else {
            "defaults (no config file)".to_string()
        }
    );

    println!(
        "  {} {} threads",
        style("Scan threads:").dim(),
        config.scan.max_threads
    );

    println!(
        "  {} {}",
        style("Auto-quarantine:").dim(),
        if config.quarantine.auto_quarantine {
            style("enabled").green()
        } else {
            style("disabled").yellow()
        }
    );

    println!("{}", style("─".repeat(40)).dim());

    Ok(())
}
