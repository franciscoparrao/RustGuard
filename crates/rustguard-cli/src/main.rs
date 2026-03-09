mod commands;

use clap::{Parser, Subcommand};
use std::path::PathBuf;
use tracing_subscriber::EnvFilter;

#[derive(Parser)]
#[command(
    name = "rustguard",
    version,
    about = "RustGuard - Lightweight antivirus for Windows"
)]
struct Cli {
    /// Path to configuration file
    #[arg(short, long, default_value = "config/rustguard.toml")]
    config: PathBuf,

    #[command(subcommand)]
    command: Commands,
}

#[derive(Subcommand)]
enum Commands {
    /// Scan a file or directory for threats
    Scan {
        /// Path to scan
        path: PathBuf,
        /// Automatically quarantine detected threats
        #[arg(long)]
        auto_quarantine: bool,
    },
    /// Manage quarantined files
    Quarantine {
        #[command(subcommand)]
        action: QuarantineAction,
    },
    /// Update signature database (from local file or remote URL)
    Update {
        /// Path to local text file with hex-encoded SHA-256 hashes (one per line)
        #[arg(long)]
        source: Option<PathBuf>,
        /// Remote URL to download signatures from (overrides config)
        #[arg(long)]
        url: Option<String>,
        /// Merge with existing signatures instead of replacing
        #[arg(long)]
        merge: bool,
        /// Skip ed25519 signature verification
        #[arg(long)]
        skip_verify: bool,
        /// Force update even if remote version is older (bypass anti-rollback)
        #[arg(long)]
        force: bool,
    },
    /// Show RustGuard system status
    Status,
    /// Watch a directory for new/modified files and scan in real-time
    Watch {
        /// Directory to watch
        path: PathBuf,
        /// Automatically quarantine detected threats
        #[arg(long)]
        auto_quarantine: bool,
    },
    /// Generate a new ed25519 keypair for signing signature files
    Keygen,
    /// Sign a file with an ed25519 private key
    Sign {
        /// File to sign
        file: PathBuf,
        /// Private key as hex string (or set RUSTGUARD_SIGNING_KEY env var)
        #[arg(long)]
        key: Option<String>,
        /// Output path for the .sig file (default: <file>.sig)
        #[arg(long)]
        output: Option<PathBuf>,
    },
    /// Extract PE features from a directory into a CSV file
    ExtractFeatures {
        /// Directory to scan for PE files
        path: PathBuf,
        /// Output CSV file path
        #[arg(long, default_value = "features.csv")]
        output: PathBuf,
        /// Label for all samples (0=benign, 1=malware)
        #[arg(long, default_value = "0")]
        label: u8,
    },
    /// Train a Random Forest ML model from labelled data
    Train {
        /// CSV file with benign samples (label=0)
        #[arg(long)]
        benign: Option<PathBuf>,
        /// CSV file with malware samples (label=1)
        #[arg(long)]
        malware: Option<PathBuf>,
        /// EMBER .jsonl or .jsonl.gz files (can be specified multiple times)
        #[arg(long)]
        ember: Vec<PathBuf>,
        /// Output model JSON path
        #[arg(long, default_value = "model.json")]
        output: PathBuf,
        /// Number of trees
        #[arg(long, default_value = "100")]
        trees: usize,
        /// Maximum tree depth
        #[arg(long, default_value = "10")]
        depth: usize,
        /// Random seed
        #[arg(long, default_value = "42")]
        seed: u64,
    },
}

#[derive(Subcommand)]
enum QuarantineAction {
    /// List all quarantined files
    List,
    /// Restore a quarantined file to its original location
    Restore {
        /// Quarantine entry ID
        id: String,
    },
    /// Permanently delete a quarantined file
    Delete {
        /// Quarantine entry ID
        id: String,
    },
}

fn main() {
    let cli = Cli::parse();

    // Resolve config path relative to current directory
    let config_path = if cli.config.is_relative() {
        std::env::current_dir()
            .unwrap_or_default()
            .join(&cli.config)
    } else {
        cli.config.clone()
    };

    // Initialize logging: RUST_LOG env > config file > "info" default
    let log_level = rustguard_core::Config::load(&config_path)
        .map(|c| c.logging.level)
        .unwrap_or_else(|_| "info".to_string());

    tracing_subscriber::fmt()
        .with_env_filter(
            EnvFilter::try_from_default_env()
                .unwrap_or_else(|_| EnvFilter::new(&log_level)),
        )
        .with_target(false)
        .init();

    let result = match cli.command {
        Commands::Scan {
            path,
            auto_quarantine,
        } => commands::scan::run(&config_path, &path, auto_quarantine),
        Commands::Quarantine { action } => match action {
            QuarantineAction::List => commands::quarantine::list(&config_path),
            QuarantineAction::Restore { id } => {
                commands::quarantine::restore(&config_path, &id)
            }
            QuarantineAction::Delete { id } => {
                commands::quarantine::delete(&config_path, &id)
            }
        },
        Commands::Update {
            source,
            url,
            merge,
            skip_verify,
            force,
        } => commands::update::run(&config_path, source.as_ref(), url.as_deref(), merge, skip_verify, force),
        Commands::Status => commands::status::run(&config_path),
        Commands::Watch {
            path,
            auto_quarantine,
        } => commands::watch::run(&config_path, &path, auto_quarantine),
        Commands::Keygen => {
            commands::keygen::run();
            Ok(())
        }
        Commands::Sign { file, key, output } => {
            commands::sign::run(&file, key.as_deref(), output.as_deref())
        }
        Commands::ExtractFeatures {
            path,
            output,
            label,
        } => commands::extract_features::run(&path, &output, label),
        Commands::Train {
            benign,
            malware,
            ember,
            output,
            trees,
            depth,
            seed,
        } => commands::train::run(
            benign.as_deref(),
            malware.as_deref(),
            &ember,
            &output,
            trees,
            depth,
            seed,
        ),
    };

    if let Err(e) = result {
        eprintln!("{} {e}", console::style("Error:").red().bold());
        std::process::exit(1);
    }
}
