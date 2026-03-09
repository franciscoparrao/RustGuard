use crate::commands::load_config;
use console::style;
use rustguard_core::scanner::hash::HashDetector;
use rustguard_core::watcher::{WatchCallback, WatchEvent};
use rustguard_core::{
    FileWatcher, MlDetector, PeHeuristicDetector, QuarantineVault, Result, ScanOrchestrator,
    SignatureDb, YaraDetector,
};
use std::path::Path;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;

pub fn run(config_path: &Path, watch_path: &Path, auto_quarantine: bool) -> Result<()> {
    let config = load_config(config_path)?;

    // Open signature database
    let sig_path = &config.database.signature_path;
    if !sig_path.exists() {
        println!(
            "{} No signature database found at {}",
            style("Warning:").yellow().bold(),
            sig_path.display()
        );
        println!("Run `rustguard update --source <file>` to create one.");
        return Ok(());
    }

    let db = Arc::new(SignatureDb::open(sig_path)?);

    // Create orchestrator with detectors
    let mut orchestrator = ScanOrchestrator::new(config.clone());
    orchestrator.add_detector(Box::new(HashDetector::new(db.clone())));

    let mut detector_info = vec![format!("{} signatures", db.len())];

    if config.yara.enabled {
        if let Some(yd) = YaraDetector::new(&config.yara.rules_dir) {
            detector_info.push(format!("{} YARA rules", yd.rule_count()));
            orchestrator.add_detector(Box::new(yd));
        }
    }

    if config.heuristics.enabled {
        detector_info.push(format!("heuristics(threshold={})", config.heuristics.threshold));
        orchestrator.add_detector(Box::new(PeHeuristicDetector::new(
            config.heuristics.threshold,
        )));
    }

    if config.ml.enabled {
        let ml_detector = if let Some(ref model_path) = config.ml.model_path {
            MlDetector::from_file(model_path).ok()
        } else {
            Some(MlDetector::default_model())
        };
        if let Some(mut d) = ml_detector {
            if let Some(t) = config.ml.threshold {
                d.set_threshold(t);
            }
            detector_info.push(format!("ml({})", d.model_version()));
            orchestrator.add_detector(Box::new(d));
        }
    }

    // Open quarantine vault if auto-quarantine is requested
    let vault = if auto_quarantine || config.quarantine.auto_quarantine {
        Some(QuarantineVault::open(&config.quarantine.vault_path)?)
    } else {
        None
    };

    // Print header
    println!(
        "\n{} {}",
        style("RustGuard Watch").cyan().bold(),
        style(watch_path.display()).white()
    );
    println!(
        "  {} {}",
        style("Detectors:").dim(),
        detector_info.join(", ")
    );
    println!(
        "  {} debounce={}ms, recursive={}, auto_quarantine={}",
        style("Config:").dim(),
        config.watch.debounce_ms,
        config.watch.recursive,
        vault.is_some(),
    );
    println!(
        "  {} {}",
        style("Status:").dim(),
        style("Watching for changes... (Ctrl+C to stop)").green()
    );
    println!();

    // Set up Ctrl+C handler
    let shutdown = Arc::new(AtomicBool::new(false));
    let shutdown_clone = shutdown.clone();
    ctrlc::set_handler(move || {
        shutdown_clone.store(true, Ordering::Relaxed);
    })
    .map_err(|e| rustguard_core::RustGuardError::Watch(format!("Failed to set Ctrl+C handler: {e}")))?;

    // Build callback for console output
    let callback: WatchCallback = Box::new(|event, stats| match event {
        WatchEvent::FileClean(path) => {
            println!(
                "  {} {} ({} scanned)",
                style("OK").green().bold(),
                path.display(),
                stats.files_scanned,
            );
        }
        WatchEvent::ThreatDetected {
            path,
            detections,
            sha256,
        } => {
            println!(
                "  {} {} [{}]",
                style("THREAT").red().bold(),
                path.display(),
                style(sha256).dim(),
            );
            for det in detections {
                println!(
                    "    {} {} | {} ({:?})",
                    style("->").red(),
                    style(&det.detector_name).yellow(),
                    det.threat.name,
                    det.threat.severity,
                );
            }
        }
        WatchEvent::FileQuarantined {
            path,
            quarantine_id,
        } => {
            println!(
                "  {} {} -> quarantine ({})",
                style("QUARANTINED").yellow().bold(),
                path.display(),
                &quarantine_id[..quarantine_id.len().min(8)],
            );
        }
        WatchEvent::ScanError { path, error } => {
            println!(
                "  {} {} — {}",
                style("ERROR").red(),
                path.display(),
                error,
            );
        }
        WatchEvent::WatchError(msg) => {
            println!("  {} {}", style("WATCH ERROR").red().bold(), msg);
        }
    });

    // Run watcher (blocks until shutdown)
    let watcher = FileWatcher::new(orchestrator, config, vault);
    let stats = watcher.run(watch_path, shutdown, callback)?;

    // Print summary
    let uptime = stats.started_at.elapsed();
    let mins = uptime.as_secs() / 60;
    let secs = uptime.as_secs() % 60;

    println!();
    println!("{}", style("── Watch Summary ──").cyan().bold());
    println!("  Uptime:       {}m {}s", mins, secs);
    println!("  Files scanned: {}", stats.files_scanned);
    println!("  Threats found: {}", stats.threats_found);
    println!("  Quarantined:   {}", stats.files_quarantined);
    println!("  Errors:        {}", stats.errors);

    Ok(())
}
