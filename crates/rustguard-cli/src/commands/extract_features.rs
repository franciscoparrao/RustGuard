use console::style;
use indicatif::{ProgressBar, ProgressStyle};
use rustguard_core::scanner::features::{extract_features, FEATURE_NAMES};
use rustguard_core::training::TrainingSample;
use rustguard_core::Result;
use std::io::Write;
use std::path::Path;
use walkdir::WalkDir;

pub fn run(target: &Path, output: &Path, label: u8) -> Result<()> {
    println!(
        "{} Extracting PE features from {}",
        style("RustGuard").cyan().bold(),
        style(target.display()).white()
    );

    // Collect all files first for the progress bar.
    let files: Vec<_> = WalkDir::new(target)
        .into_iter()
        .filter_map(|e| e.ok())
        .filter(|e| e.file_type().is_file())
        .collect();

    let total = files.len();
    println!("  Found {} files to analyze", total);

    let pb = ProgressBar::new(total as u64);
    pb.set_style(
        ProgressStyle::default_bar()
            .template("  {spinner:.green} [{bar:40.cyan/dim}] {pos}/{len} ({eta})")
            .unwrap()
            .progress_chars("=> "),
    );

    let mut samples = Vec::new();
    let mut pe_count = 0u32;
    let mut error_count = 0u32;

    for entry in &files {
        pb.inc(1);
        let path = entry.path();

        let data = match std::fs::read(path) {
            Ok(d) => d,
            Err(_) => {
                error_count += 1;
                continue;
            }
        };

        let fv = extract_features(&data);
        if !fv.is_pe {
            continue;
        }

        pe_count += 1;
        samples.push(TrainingSample {
            features: fv.features,
            label,
        });
    }

    pb.finish_and_clear();

    // Write CSV output.
    let mut file =
        std::fs::File::create(output).map_err(|e| rustguard_core::RustGuardError::io(output, e))?;

    // Header
    let header = FEATURE_NAMES.join(",") + ",label\n";
    file.write_all(header.as_bytes())
        .map_err(|e| rustguard_core::RustGuardError::io(output, e))?;

    for sample in &samples {
        let line: String = sample
            .features
            .iter()
            .map(|f| format!("{:.6}", f))
            .collect::<Vec<_>>()
            .join(",")
            + &format!(",{}\n", sample.label);
        file.write_all(line.as_bytes())
            .map_err(|e| rustguard_core::RustGuardError::io(output, e))?;
    }

    println!(
        "\n  {} Extracted features from {} PE files (of {} total, {} errors)",
        style("Done:").green().bold(),
        pe_count,
        total,
        error_count
    );
    println!("  Output: {}", output.display());

    Ok(())
}
