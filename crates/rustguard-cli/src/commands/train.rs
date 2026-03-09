use console::style;
use rustguard_core::scanner::ml_model::RandomForest;
use rustguard_core::training::{
    evaluate, load_csv, load_ember_gz, load_ember_jsonl, train_forest, train_test_split,
    ForestParams,
};
use rustguard_core::{Result, RustGuardError};
use std::path::{Path, PathBuf};

pub fn run(
    benign: Option<&Path>,
    malware: Option<&Path>,
    ember: &[PathBuf],
    output: &Path,
    trees: usize,
    depth: usize,
    seed: u64,
) -> Result<()> {
    println!(
        "{} Training Random Forest model",
        style("RustGuard").cyan().bold()
    );

    let mut samples = Vec::new();

    // Load benign CSV samples.
    if let Some(path) = benign {
        println!("  Loading benign samples from {}", path.display());
        let benign_samples = load_csv(path)?;
        println!("    {} benign samples loaded", benign_samples.len());
        samples.extend(benign_samples);
    }

    // Load malware CSV samples.
    if let Some(path) = malware {
        println!("  Loading malware samples from {}", path.display());
        let malware_samples = load_csv(path)?;
        println!("    {} malware samples loaded", malware_samples.len());
        samples.extend(malware_samples);
    }

    // Load EMBER samples (.jsonl or .jsonl.gz).
    for path in ember {
        println!("  Loading EMBER samples from {}", path.display());
        let ember_samples = if path
            .to_string_lossy()
            .ends_with(".gz")
        {
            load_ember_gz(path, None)?
        } else {
            load_ember_jsonl(path, None)?
        };
        println!("    {} EMBER samples loaded", ember_samples.len());
        samples.extend(ember_samples);
    }

    if samples.is_empty() {
        return Err(RustGuardError::Config(
            "no training samples loaded — provide --benign, --malware, or --ember".into(),
        ));
    }

    // Count classes.
    let benign_n = samples.iter().filter(|s| s.label == 0).count();
    let malware_n = samples.iter().filter(|s| s.label == 1).count();
    println!(
        "\n  {} {} total samples ({} benign, {} malware)",
        style("Dataset:").dim(),
        samples.len(),
        benign_n,
        malware_n
    );

    // Train/test split.
    let (train_data, test_data) = train_test_split(&samples, 0.2, seed);
    println!(
        "  {} {} train / {} test",
        style("Split:").dim(),
        train_data.len(),
        test_data.len()
    );

    // Train.
    let params = ForestParams {
        n_estimators: trees,
        max_depth: depth,
        min_samples_leaf: 5,
        max_features: 4,
        seed,
        threshold: 0.5,
    };

    println!(
        "\n  {} trees={}, depth={}, seed={}",
        style("Training:").yellow().bold(),
        trees,
        depth,
        seed
    );

    let start = std::time::Instant::now();
    let forest = train_forest(&train_data, &params)?;
    let elapsed = start.elapsed();

    println!(
        "  {} Trained in {:.2}s",
        style("Done:").green().bold(),
        elapsed.as_secs_f64()
    );

    // Evaluate on test set.
    if !test_data.is_empty() {
        let metrics = evaluate(&forest, &test_data);
        println!("\n  {}", style("Evaluation on test set:").yellow().bold());
        println!("    Accuracy:  {:.2}%", metrics.accuracy * 100.0);
        println!("    Precision: {:.2}%", metrics.precision * 100.0);
        println!("    Recall:    {:.2}%", metrics.recall * 100.0);
        println!("    F1 Score:  {:.4}", metrics.f1);
        println!("    Samples:   {}", metrics.total);
    } else {
        println!("  {} test set empty, skipping evaluation", style("Warning:").yellow());
    }

    // Save model.
    forest.save(output)?;
    println!(
        "\n  {} Model saved to {}",
        style("Saved:").green().bold(),
        output.display()
    );

    // Quick check: can we reload it?
    let reloaded = RandomForest::load(output)?;
    println!(
        "  {} Verified: {} trees, version={}",
        style("OK:").green(),
        reloaded.trees.len(),
        reloaded.version
    );

    Ok(())
}
