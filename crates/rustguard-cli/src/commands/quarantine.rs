use crate::commands::load_config;
use console::style;
use rustguard_core::{QuarantineVault, Result};
use std::path::Path;

pub fn list(config_path: &Path) -> Result<()> {
    let config = load_config(config_path)?;
    let vault = QuarantineVault::open(&config.quarantine.vault_path)?;
    let manifest = vault.load_manifest()?;

    if manifest.entries.is_empty() {
        println!("{} Quarantine is empty.", style("✓").green().bold());
        return Ok(());
    }

    println!(
        "{} {} quarantined file(s):\n",
        style("Quarantine").cyan().bold(),
        manifest.entries.len()
    );

    for entry in &manifest.entries {
        println!(
            "  {} {}",
            style("ID:").dim(),
            style(&entry.id[..8]).yellow()
        );
        println!(
            "  {} {}",
            style("File:").dim(),
            entry.file_name
        );
        println!(
            "  {} {}",
            style("Original:").dim(),
            entry.original_path.display()
        );
        println!(
            "  {} {}",
            style("Threat:").dim(),
            style(&entry.threat_name).red()
        );
        println!(
            "  {} {} bytes",
            style("Size:").dim(),
            entry.file_size
        );
        println!(
            "  {} {}",
            style("Date:").dim(),
            entry.quarantined_at.format("%Y-%m-%d %H:%M:%S UTC")
        );
        println!(
            "  {} {}",
            style("SHA-256:").dim(),
            &entry.sha256
        );
        println!();
    }

    println!(
        "Use `rustguard quarantine restore <id>` or `rustguard quarantine delete <id>`"
    );

    Ok(())
}

pub fn restore(config_path: &Path, id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let vault = QuarantineVault::open(&config.quarantine.vault_path)?;

    // Support short IDs
    let full_id = resolve_id(&vault, id)?;

    let restored = vault.restore(&full_id)?;
    println!(
        "{} Restored to {}",
        style("✓").green().bold(),
        restored.display()
    );

    Ok(())
}

pub fn delete(config_path: &Path, id: &str) -> Result<()> {
    let config = load_config(config_path)?;
    let vault = QuarantineVault::open(&config.quarantine.vault_path)?;

    let full_id = resolve_id(&vault, id)?;

    vault.delete(&full_id)?;
    println!(
        "{} Permanently deleted quarantined file.",
        style("✓").green().bold()
    );

    Ok(())
}

/// Resolve a possibly-short ID to the full UUID.
fn resolve_id(vault: &QuarantineVault, id: &str) -> Result<String> {
    let manifest = vault.load_manifest()?;
    let matches: Vec<_> = manifest
        .entries
        .iter()
        .filter(|e| e.id.starts_with(id))
        .collect();

    match matches.len() {
        0 => Err(rustguard_core::RustGuardError::Quarantine(format!(
            "no entry matching '{id}'"
        ))),
        1 => Ok(matches[0].id.clone()),
        _ => Err(rustguard_core::RustGuardError::Quarantine(format!(
            "ambiguous ID '{id}', {} matches — use more characters",
            matches.len()
        ))),
    }
}
