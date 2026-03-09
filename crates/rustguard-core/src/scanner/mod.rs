pub mod features;
pub mod hash;
pub mod heuristic;
pub mod ml;
pub mod ml_model;
pub mod pe_analysis;
pub mod yara;

use crate::config::Config;
use crate::database::{Detection, ScanResult};
use crate::error::{Result, RustGuardError};
use rayon::prelude::*;
use sha2::{Digest, Sha256};
use std::path::{Path, PathBuf};
use std::sync::Arc;
use tracing::{debug, info, warn};
use walkdir::WalkDir;

/// Context passed to each detector for a single file.
pub struct ScanContext<'a> {
    pub path: &'a Path,
    pub data: &'a [u8],
    pub sha256: [u8; 32],
    pub file_size: u64,
}

/// Trait implemented by each detection technique.
pub trait Detector: Send + Sync {
    fn name(&self) -> &str;
    fn scan(&self, ctx: &ScanContext) -> Option<Detection>;
}

/// Callback for scan progress updates.
pub type ProgressCallback = Box<dyn Fn(u64, u64) + Send + Sync>;

/// Orchestrates scanning by running files through registered detectors.
pub struct ScanOrchestrator {
    detectors: Vec<Box<dyn Detector>>,
    config: Config,
}

impl ScanOrchestrator {
    pub fn new(config: Config) -> Self {
        Self {
            detectors: Vec::new(),
            config,
        }
    }

    /// Register a detector to be used during scanning.
    pub fn add_detector(&mut self, detector: Box<dyn Detector>) {
        info!(detector = detector.name(), "Registered detector");
        self.detectors.push(detector);
    }

    /// Scan a single file against all registered detectors.
    pub fn scan_file(&self, path: &Path) -> Result<ScanResult> {
        let metadata = std::fs::metadata(path).map_err(|e| RustGuardError::io(path, e))?;
        let file_size = metadata.len();

        // Read file contents
        let data = std::fs::read(path).map_err(|e| RustGuardError::io(path, e))?;

        // Compute SHA-256
        let sha256: [u8; 32] = Sha256::digest(&data).into();

        let ctx = ScanContext {
            path,
            data: &data,
            sha256,
            file_size,
        };

        let mut detections = Vec::new();
        for detector in &self.detectors {
            if let Some(detection) = detector.scan(&ctx) {
                detections.push(detection);
            }
        }

        Ok(ScanResult {
            path: path.to_path_buf(),
            file_size,
            sha256: hex::encode(sha256),
            detections,
        })
    }

    /// Collect files to scan from a directory, respecting config filters.
    fn collect_files(&self, target: &Path) -> Vec<PathBuf> {
        if target.is_file() {
            return vec![target.to_path_buf()];
        }

        let max_size = self.config.scan.max_file_size;
        let extensions = &self.config.scan.extensions;
        let exclusions = &self.config.scan.exclusions;

        WalkDir::new(target)
            .follow_links(false)
            .into_iter()
            .filter_map(|entry| {
                let entry = match entry {
                    Ok(e) => e,
                    Err(e) => {
                        debug!("Skipping inaccessible entry: {e}");
                        return None;
                    }
                };

                if !entry.file_type().is_file() {
                    return None;
                }

                let path = entry.path();

                // Check exclusions
                let path_str = path.to_string_lossy();
                for excl in exclusions {
                    if path_str.starts_with(excl.as_str()) {
                        debug!(?path, "Excluded by config");
                        return None;
                    }
                }

                // Check file size
                if max_size > 0 {
                    if let Ok(meta) = entry.metadata() {
                        if meta.len() > max_size {
                            debug!(?path, "Skipping: exceeds max file size");
                            return None;
                        }
                    }
                }

                // Check extensions
                if !extensions.is_empty() {
                    let ext = path
                        .extension()
                        .and_then(|e| e.to_str())
                        .unwrap_or("");
                    if !extensions.iter().any(|e| e.eq_ignore_ascii_case(ext)) {
                        return None;
                    }
                }

                Some(path.to_path_buf())
            })
            .collect()
    }

    /// Scan a target path (file or directory) and return results for threats found.
    pub fn scan(
        &self,
        target: &Path,
        progress: Option<Arc<dyn Fn(u64, u64) + Send + Sync>>,
    ) -> Result<Vec<ScanResult>> {
        let files = self.collect_files(target);
        let total = files.len() as u64;

        info!(total_files = total, ?target, "Starting scan");

        if let Some(ref cb) = progress {
            cb(0, total);
        }

        let scanned = std::sync::atomic::AtomicU64::new(0);

        // Configure rayon thread pool
        let num_threads = if self.config.scan.max_threads > 0 {
            self.config.scan.max_threads
        } else {
            rayon::current_num_threads().min(4)
        };

        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(num_threads)
            .build()
            .map_err(|e| RustGuardError::Scan(e.to_string()))?;

        let results: Vec<ScanResult> = pool.install(|| {
            files
                .par_iter()
                .filter_map(|path| {
                    let result = match self.scan_file(path) {
                        Ok(r) => r,
                        Err(e) => {
                            warn!(?path, "Scan error: {e}");
                            return None;
                        }
                    };

                    let done = scanned.fetch_add(1, std::sync::atomic::Ordering::Relaxed) + 1;
                    if let Some(ref cb) = progress {
                        cb(done, total);
                    }

                    if result.is_threat() {
                        Some(result)
                    } else {
                        None
                    }
                })
                .collect()
        });

        info!(
            threats = results.len(),
            scanned = total,
            "Scan complete"
        );

        Ok(results)
    }
}
