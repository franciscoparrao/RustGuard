use crate::commands::load_config;
use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use rustguard_core::scanner::hash::HashDetector;
use rustguard_core::{MlDetector, PeHeuristicDetector, QuarantineVault, Result, ScanOrchestrator, SignatureDb, YaraDetector};
use std::path::Path;
use std::sync::Arc;

pub fn run(config_path: &Path, target: &Path, auto_quarantine: bool) -> Result<()> {
    let config = load_config(config_path)?;

    println!(
        "{} {}",
        style("RustGuard Scan").cyan().bold(),
        style(target.display()).white()
    );
    println!();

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
    println!(
        "  {} {} signatures loaded",
        style("Database:").dim(),
        db.len()
    );

    // Create orchestrator with detectors
    let mut orchestrator = ScanOrchestrator::new(config.clone());
    orchestrator.add_detector(Box::new(HashDetector::new(db)));

    // Register YARA detector (graceful degradation)
    if config.yara.enabled {
        match YaraDetector::new(&config.yara.rules_dir) {
            Some(yd) => {
                println!(
                    "  {} {} YARA rules loaded",
                    style("YARA:").dim(),
                    yd.rule_count()
                );
                orchestrator.add_detector(Box::new(yd));
            }
            None => {
                println!("  {} No YARA rules found", style("YARA:").dim());
            }
        }
    }

    // Register PE heuristic detector
    if config.heuristics.enabled {
        println!(
            "  {} threshold = {}",
            style("Heuristics:").dim(),
            config.heuristics.threshold
        );
        orchestrator.add_detector(Box::new(PeHeuristicDetector::new(
            config.heuristics.threshold,
        )));
    }

    // Register ML detector
    if config.ml.enabled {
        let ml_detector = if let Some(ref model_path) = config.ml.model_path {
            match MlDetector::from_file(model_path) {
                Ok(d) => {
                    println!(
                        "  {} model={} ({})",
                        style("ML:").dim(),
                        d.model_version(),
                        model_path.display()
                    );
                    Some(d)
                }
                Err(e) => {
                    println!(
                        "  {} failed to load model: {e}",
                        style("ML:").dim()
                    );
                    None
                }
            }
        } else {
            let d = MlDetector::default_model();
            println!(
                "  {} model={} (built-in)",
                style("ML:").dim(),
                d.model_version()
            );
            Some(d)
        };
        if let Some(mut d) = ml_detector {
            if let Some(t) = config.ml.threshold {
                d.set_threshold(t);
            }
            orchestrator.add_detector(Box::new(d));
        }
    }

    // Set up progress bar
    let pb = Arc::new(ProgressBar::new(0));
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  {spinner:.green} [{bar:40.cyan/dim}] {pos}/{len} files ({eta})")
            .unwrap()
            .progress_chars("=> "),
    );

    let pb_clone = pb.clone();
    let progress = Arc::new(move |done: u64, total: u64| {
        pb_clone.set_length(total);
        pb_clone.set_position(done);
    });

    // Run scan
    let results = orchestrator.scan(target, Some(progress))?;
    pb.finish_and_clear();

    if results.is_empty() {
        println!(
            "\n  {} No threats detected.",
            style("✓").green().bold()
        );
        return Ok(());
    }

    // Display threats
    println!(
        "\n  {} {} threat(s) detected!\n",
        style("⚠").red().bold(),
        results.len()
    );

    for result in &results {
        println!(
            "  {} {}",
            style("THREAT:").red().bold(),
            result.path.display()
        );
        println!(
            "    SHA-256: {}",
            style(&result.sha256).dim()
        );
        for det in &result.detections {
            println!(
                "    Detector: {} | {} ({:?})",
                style(&det.detector_name).yellow(),
                det.threat.name,
                det.threat.severity,
            );
        }
        println!();
    }

    // Auto-quarantine if requested
    let should_quarantine = auto_quarantine || config.quarantine.auto_quarantine;
    if should_quarantine {
        let vault = QuarantineVault::open(&config.quarantine.vault_path)?;
        let mut quarantined = 0u32;

        for result in &results {
            let threat_name = result
                .detections
                .first()
                .map(|d| d.threat.name.as_str())
                .unwrap_or("Unknown");

            match vault.quarantine(&result.path, &result.sha256, threat_name) {
                Ok(id) => {
                    println!(
                        "  {} {} -> quarantine ({})",
                        style("⬇").yellow(),
                        result.path.display(),
                        &id[..8]
                    );
                    quarantined += 1;
                }
                Err(e) => {
                    println!(
                        "  {} Failed to quarantine {}: {e}",
                        style("✗").red(),
                        result.path.display()
                    );
                }
            }
        }

        if quarantined > 0 {
            println!(
                "\n  {} {quarantined} file(s) quarantined.",
                style("✓").green().bold()
            );
        }
    }

    Ok(())
}
