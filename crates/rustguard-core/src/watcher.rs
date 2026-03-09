use crate::config::Config;
use crate::error::RustGuardError;
use crate::quarantine::QuarantineVault;
use crate::scanner::ScanOrchestrator;
use notify::{EventKind, RecursiveMode, Watcher};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::Arc;
use std::time::{Duration, Instant};
use tracing::{debug, info, warn};

/// Statistics accumulated during a watch session.
#[derive(Clone)]
pub struct WatchStats {
    pub files_scanned: u64,
    pub threats_found: u64,
    pub files_quarantined: u64,
    pub errors: u64,
    pub started_at: Instant,
}

impl WatchStats {
    fn new() -> Self {
        Self {
            files_scanned: 0,
            threats_found: 0,
            files_quarantined: 0,
            errors: 0,
            started_at: Instant::now(),
        }
    }
}

/// Events emitted by the watcher for each file processed.
#[derive(Clone)]
pub enum WatchEvent {
    FileClean(PathBuf),
    ThreatDetected {
        path: PathBuf,
        detections: Vec<crate::database::Detection>,
        sha256: String,
    },
    FileQuarantined {
        path: PathBuf,
        quarantine_id: String,
    },
    ScanError {
        path: PathBuf,
        error: String,
    },
    WatchError(String),
}

/// Callback invoked for each watch event.
pub type WatchCallback = Box<dyn Fn(&WatchEvent, &WatchStats) + Send>;

/// Real-time filesystem watcher that scans new/modified files.
pub struct FileWatcher {
    orchestrator: ScanOrchestrator,
    config: Config,
    vault: Option<QuarantineVault>,
}

impl FileWatcher {
    pub fn new(
        orchestrator: ScanOrchestrator,
        config: Config,
        vault: Option<QuarantineVault>,
    ) -> Self {
        Self {
            orchestrator,
            config,
            vault,
        }
    }

    /// Run the watcher loop. Blocks until `shutdown` is set to true.
    pub fn run(
        &self,
        watch_path: &Path,
        shutdown: Arc<AtomicBool>,
        callback: WatchCallback,
    ) -> crate::error::Result<WatchStats> {
        let mut stats = WatchStats::new();
        let debounce_ms = self.config.watch.debounce_ms;
        let recursive = if self.config.watch.recursive {
            RecursiveMode::Recursive
        } else {
            RecursiveMode::NonRecursive
        };

        // Resolve quarantine dir for exclusion (avoid feedback loop)
        let quarantine_dir = self.config.quarantine.vault_path.canonicalize().ok();

        // Set up notify watcher with std mpsc channel
        let (tx, rx) = std::sync::mpsc::channel();
        let mut watcher = notify::recommended_watcher(move |res| {
            let _ = tx.send(res);
        })
        .map_err(|e| RustGuardError::Watch(e.to_string()))?;

        watcher
            .watch(watch_path, recursive)
            .map_err(|e| RustGuardError::Watch(e.to_string()))?;

        info!(?watch_path, "Filesystem watcher started");

        // Debounce map: path -> last event time
        let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
        let debounce_dur = Duration::from_millis(debounce_ms);
        let poll_dur = Duration::from_millis(100);

        loop {
            if shutdown.load(Ordering::Relaxed) {
                break;
            }

            // Drain events from the channel
            match rx.recv_timeout(poll_dur) {
                Ok(Ok(event)) => {
                    self.handle_event(&event, &mut pending, &quarantine_dir);
                }
                Ok(Err(e)) => {
                    let event = WatchEvent::WatchError(e.to_string());
                    stats.errors += 1;
                    callback(&event, &stats);
                }
                Err(std::sync::mpsc::RecvTimeoutError::Timeout) => {}
                Err(std::sync::mpsc::RecvTimeoutError::Disconnected) => {
                    warn!("Watcher channel disconnected");
                    break;
                }
            }

            // Process any paths whose debounce timer has expired
            let now = Instant::now();
            let ready: Vec<PathBuf> = pending
                .iter()
                .filter(|(_, &ts)| now.duration_since(ts) >= debounce_dur)
                .map(|(p, _)| p.clone())
                .collect();

            for path in ready {
                pending.remove(&path);
                self.process_file(&path, &mut stats, &callback);
            }
        }

        // Flush remaining pending files
        for (path, _) in pending.drain() {
            self.process_file(&path, &mut stats, &callback);
        }

        info!(
            files_scanned = stats.files_scanned,
            threats_found = stats.threats_found,
            "Watcher stopped"
        );

        Ok(stats)
    }

    /// Filter an event and register it in the debounce map.
    fn handle_event(
        &self,
        event: &notify::Event,
        pending: &mut HashMap<PathBuf, Instant>,
        quarantine_dir: &Option<PathBuf>,
    ) {
        // Only care about Create and Modify events
        match event.kind {
            EventKind::Create(_) | EventKind::Modify(_) => {}
            _ => return,
        }

        for path in &event.paths {
            // Skip directories
            if path.is_dir() {
                continue;
            }

            // Skip hidden files if configured
            if self.config.watch.ignore_hidden {
                if let Some(name) = path.file_name().and_then(|n| n.to_str()) {
                    if name.starts_with('.') {
                        debug!(?path, "Skipping hidden file");
                        continue;
                    }
                }
            }

            // Skip files in quarantine directory
            if let Some(ref q_dir) = quarantine_dir {
                if let Ok(canonical) = path.canonicalize() {
                    if canonical.starts_with(q_dir) {
                        debug!(?path, "Skipping quarantine dir file");
                        continue;
                    }
                }
            }

            // Check exclusions
            let path_str = path.to_string_lossy();
            let excluded = self
                .config
                .scan
                .exclusions
                .iter()
                .any(|excl| path_str.starts_with(excl.as_str()));
            if excluded {
                debug!(?path, "Excluded by config");
                continue;
            }

            // Check extensions filter
            if !self.config.scan.extensions.is_empty() {
                let ext = path
                    .extension()
                    .and_then(|e| e.to_str())
                    .unwrap_or("");
                if !self
                    .config
                    .scan
                    .extensions
                    .iter()
                    .any(|e| e.eq_ignore_ascii_case(ext))
                {
                    continue;
                }
            }

            // Check file size (skip if too large)
            let max_size = self.config.scan.max_file_size;
            if max_size > 0 {
                if let Ok(meta) = std::fs::metadata(path) {
                    if meta.len() > max_size {
                        debug!(?path, "Skipping: exceeds max file size");
                        continue;
                    }
                }
            }

            // Register/update in debounce map
            pending.insert(path.clone(), Instant::now());
        }
    }

    /// Scan a single file and invoke the callback with the result.
    fn process_file(
        &self,
        path: &Path,
        stats: &mut WatchStats,
        callback: &WatchCallback,
    ) {
        // File may have been deleted between event and processing
        if !path.exists() {
            debug!(?path, "File no longer exists, skipping");
            return;
        }

        match self.orchestrator.scan_file(path) {
            Ok(result) => {
                stats.files_scanned += 1;

                if result.is_threat() {
                    stats.threats_found += 1;

                    let event = WatchEvent::ThreatDetected {
                        path: result.path.clone(),
                        detections: result.detections.clone(),
                        sha256: result.sha256.clone(),
                    };
                    callback(&event, stats);

                    // Auto-quarantine if vault is available
                    if let Some(ref vault) = self.vault {
                        let threat_name = result
                            .detections
                            .first()
                            .map(|d| d.threat.name.as_str())
                            .unwrap_or("Unknown");

                        match vault.quarantine(&result.path, &result.sha256, threat_name) {
                            Ok(id) => {
                                stats.files_quarantined += 1;
                                let event = WatchEvent::FileQuarantined {
                                    path: result.path.clone(),
                                    quarantine_id: id,
                                };
                                callback(&event, stats);
                            }
                            Err(e) => {
                                stats.errors += 1;
                                let event = WatchEvent::ScanError {
                                    path: result.path.clone(),
                                    error: format!("Quarantine failed: {e}"),
                                };
                                callback(&event, stats);
                            }
                        }
                    }
                } else {
                    let event = WatchEvent::FileClean(result.path.clone());
                    callback(&event, stats);
                }
            }
            Err(e) => {
                stats.errors += 1;
                let event = WatchEvent::ScanError {
                    path: path.to_path_buf(),
                    error: e.to_string(),
                };
                callback(&event, stats);
            }
        }
    }
}
