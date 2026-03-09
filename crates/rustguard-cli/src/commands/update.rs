use crate::commands::load_config;
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use rustguard_core::{Result, SignatureDb, UpdateOptions, update_from_remote_verified};
use std::path::{Path, PathBuf};

pub fn run(
    config_path: &Path,
    source: Option<&PathBuf>,
    url: Option<&str>,
    merge: bool,
    skip_verify: bool,
    force: bool,
) -> Result<()> {
    let config = load_config(config_path)?;
    let db_path = &config.database.signature_path;

    if let Some(source) = source {
        // Local import — never verify signature
        println!(
            "{} Importing signatures from {}",
            style("RustGuard Update").cyan().bold(),
            source.display()
        );

        let count = SignatureDb::build(source, db_path)?;

        println!(
            "{} Built signature database with {count} entries at {}",
            style("✓").green().bold(),
            db_path.display()
        );
    } else {
        // Remote download
        let effective_url = url.unwrap_or(&config.update.url);

        let spinner = ProgressBar::new_spinner();
        spinner.set_style(
            ProgressStyle::default_spinner()
                .template("{spinner:.cyan} {msg}")
                .unwrap(),
        );
        spinner.set_message(format!("Downloading signatures from {effective_url}..."));
        spinner.enable_steady_tick(std::time::Duration::from_millis(100));

        if skip_verify {
            println!(
                "{} Signature verification skipped (--skip-verify)",
                style("⚠").yellow().bold()
            );
        }

        if force {
            println!(
                "{} Anti-rollback bypassed (--force)",
                style("⚠").yellow().bold()
            );
        }

        let opts = UpdateOptions {
            url: effective_url,
            db_path,
            merge,
            skip_verify,
            force,
            public_key_override: config.update.public_key.as_deref(),
            signature_url_override: config.update.signature_url.as_deref(),
        };

        let result = update_from_remote_verified(&opts)?;

        spinner.finish_and_clear();

        if merge && result.previous_count > 0 {
            println!(
                "{} Merged {} remote + {} existing → {} total signatures at {}",
                style("✓").green().bold(),
                result.new_count.saturating_sub(result.previous_count),
                result.previous_count,
                result.new_count,
                db_path.display()
            );
        } else {
            println!(
                "{} Downloaded and built signature database with {} entries at {}",
                style("✓").green().bold(),
                result.new_count,
                db_path.display()
            );
        }

        if result.new_count == 0 {
            println!(
                "{} Warning: remote source returned 0 signatures",
                style("⚠").yellow().bold()
            );
        }
    }

    Ok(())
}
