use std::fs::OpenOptions;
use std::io::Write;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{mpsc, Arc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

use tray_icon::TrayIcon;
use tracing::{error, info, warn};

use rustguard_core::database::ScanResult;
use rustguard_core::scanner::hash::HashDetector;
use rustguard_core::watcher::{WatchCallback, WatchEvent};
use rustguard_core::{
    Config, FileWatcher, MlDetector, PeHeuristicDetector, QuarantineVault, ScanOrchestrator,
    SignatureDb, YaraDetector,
};

use crate::icons::IconSet;
use crate::menu::{self, MenuItems};
use crate::notify;

/// Application state displayed via the tray icon.
#[derive(Debug, Clone, PartialEq)]
pub enum AppState {
    Protected,
    Scanning,
    ThreatFound,
    Paused,
}

/// Messages sent from background threads to the main loop.
pub enum TrayCommand {
    WatchEvent {
        event: WatchEventSummary,
        files_scanned: u64,
        threats_found: u64,
    },
    ScanStarted,
    ScanProgress {
        done: u64,
        total: u64,
    },
    ScanComplete {
        results: Vec<ScanResult>,
        elapsed: Duration,
        total_files: u64,
    },
    ScanError(String),
    UpdateComplete {
        count: usize,
    },
    UpdateError(String),
}

/// Simplified watch event for cross-thread communication.
#[derive(Clone)]
pub enum WatchEventSummary {
    FileClean,
    ThreatDetected {
        path: String,
        threat_name: String,
        quarantined: bool,
    },
    ScanError {
        path: String,
        error: String,
    },
    WatchError(String),
}

pub struct TrayApp {
    pub state: AppState,
    config: Config,
    config_path: PathBuf,
    log_path: PathBuf,
    icons: IconSet,
    tray: TrayIcon,
    pub menu_items: MenuItems,
    cmd_tx: mpsc::Sender<TrayCommand>,
    cmd_rx: mpsc::Receiver<TrayCommand>,
    watcher_shutdown: Arc<AtomicBool>,
    watcher_handle: Option<JoinHandle<()>>,
    scan_handle: Option<JoinHandle<()>>,
    files_scanned: u64,
    threats_found: u64,
    threat_clear_at: Option<Instant>,
}

impl TrayApp {
    pub fn new(config: Config, config_path: PathBuf) -> Self {
        let icons = IconSet::new();
        let (menu, menu_items) = menu::build_menu();

        let initial_icon = icons.icon_for_state(&AppState::Protected);
        let tray = tray_icon::TrayIconBuilder::new()
            .with_tooltip("RustGuard | Protected")
            .with_icon(initial_icon)
            .with_menu(Box::new(menu))
            .build()
            .expect("failed to create tray icon");

        let (cmd_tx, cmd_rx) = mpsc::channel();
        let watcher_shutdown = Arc::new(AtomicBool::new(false));

        // Log file next to config
        let log_path = config_path
            .parent()
            .unwrap_or(Path::new("."))
            .join("rustguard-tray.log");

        let mut app = Self {
            state: AppState::Protected,
            config,
            config_path,
            log_path,
            icons,
            tray,
            menu_items,
            cmd_tx,
            cmd_rx,
            watcher_shutdown,
            watcher_handle: None,
            scan_handle: None,
            files_scanned: 0,
            threats_found: 0,
            threat_clear_at: None,
        };

        app.log_event("RustGuard Tray started");
        app.spawn_watcher();
        app
    }

    // --- Logging ---

    fn log_event(&self, message: &str) {
        let timestamp = chrono::Local::now().format("%Y-%m-%d %H:%M:%S");
        let line = format!("[{timestamp}] {message}\n");

        if let Ok(mut file) = OpenOptions::new()
            .create(true)
            .append(true)
            .open(&self.log_path)
        {
            let _ = file.write_all(line.as_bytes());
        }
    }

    fn log_threat(&self, path: &str, threat_name: &str, detector: &str) {
        self.log_event(&format!("THREAT  {threat_name} ({detector}) → {path}"));
    }

    fn log_scan_result(&self, results: &[ScanResult], total_files: u64, elapsed: &Duration) {
        self.log_event(&format!(
            "SCAN    {} files in {}s — {} threat(s)",
            total_files,
            elapsed.as_secs(),
            results.len()
        ));
        for r in results {
            for d in &r.detections {
                self.log_threat(
                    &r.path.display().to_string(),
                    &d.threat.name,
                    &d.detector_name,
                );
            }
        }
    }

    fn open_log(&self) {
        let _ = std::process::Command::new("notepad.exe")
            .arg(&self.log_path)
            .spawn();
    }

    /// Drain the command channel and process each message.
    pub fn poll_channels(&mut self) {
        // Auto-clear threat state after 30s
        if self.state == AppState::ThreatFound {
            if let Some(clear_at) = self.threat_clear_at {
                if Instant::now() >= clear_at {
                    self.set_state(AppState::Protected);
                    self.threat_clear_at = None;
                }
            }
        }

        while let Ok(cmd) = self.cmd_rx.try_recv() {
            match cmd {
                TrayCommand::WatchEvent {
                    event,
                    files_scanned,
                    threats_found,
                } => {
                    self.files_scanned = files_scanned;
                    self.threats_found = threats_found;
                    self.update_stats_display();

                    match event {
                        WatchEventSummary::ThreatDetected {
                            path,
                            threat_name,
                            quarantined,
                        } => {
                            self.log_event(&format!(
                                "WATCH   {} — {} (quarantined={})",
                                threat_name, path, quarantined
                            ));
                            notify::notify_threat(&path, &threat_name, quarantined);
                            self.set_state(AppState::ThreatFound);
                            self.threat_clear_at =
                                Some(Instant::now() + Duration::from_secs(30));
                        }
                        WatchEventSummary::WatchError(msg) => {
                            self.log_event(&format!("ERROR   Watch: {msg}"));
                            notify::notify_error("Watch error", &msg);
                        }
                        WatchEventSummary::ScanError { path, error } => {
                            self.log_event(&format!("ERROR   {path}: {error}"));
                        }
                        WatchEventSummary::FileClean => {}
                    }
                }
                TrayCommand::ScanStarted => {
                    self.log_event("SCAN    Started");
                    self.set_state(AppState::Scanning);
                    self.menu_items.scan_now.set_enabled(false);
                }
                TrayCommand::ScanProgress { done, total } => {
                    let _ = self.tray.set_tooltip(Some(&format!(
                        "RustGuard | Scanning... {done}/{total}"
                    )));
                }
                TrayCommand::ScanComplete {
                    results,
                    elapsed,
                    total_files,
                } => {
                    self.log_scan_result(&results, total_files, &elapsed);

                    // Build threat details for the toast
                    let threat_details: Vec<(String, String)> = results
                        .iter()
                        .flat_map(|r| {
                            r.detections.iter().map(move |d| {
                                (r.path.display().to_string(), d.threat.name.clone())
                            })
                        })
                        .collect();

                    notify::notify_scan_complete(total_files, &threat_details, elapsed.as_secs());

                    self.scan_handle = None;
                    self.menu_items.scan_now.set_enabled(true);

                    if !results.is_empty() {
                        self.set_state(AppState::ThreatFound);
                        self.threat_clear_at =
                            Some(Instant::now() + Duration::from_secs(30));
                    } else if self.state != AppState::Paused {
                        self.set_state(AppState::Protected);
                    }
                }
                TrayCommand::ScanError(msg) => {
                    self.log_event(&format!("ERROR   Scan: {msg}"));
                    notify::notify_error("Scan failed", &msg);
                    self.scan_handle = None;
                    self.menu_items.scan_now.set_enabled(true);
                    if self.state == AppState::Scanning {
                        self.set_state(if self.watcher_handle.is_some() {
                            AppState::Protected
                        } else {
                            AppState::Paused
                        });
                    }
                }
                TrayCommand::UpdateComplete { count } => {
                    self.log_event(&format!("UPDATE  {count} signatures loaded"));
                    notify::notify_update(count);
                    self.menu_items.update_sigs.set_enabled(true);
                }
                TrayCommand::UpdateError(msg) => {
                    self.log_event(&format!("ERROR   Update: {msg}"));
                    notify::notify_error("Update failed", &msg);
                    self.menu_items.update_sigs.set_enabled(true);
                }
            }
        }
    }

    /// Handle a menu click by its ID string.
    pub fn handle_menu_event(&mut self, id: &str) {
        match id {
            menu::ID_SCAN => self.start_scan(),
            menu::ID_TOGGLE => self.toggle_protection(),
            menu::ID_UPDATE => self.start_update(),
            menu::ID_VIEW_LOG => self.open_log(),
            menu::ID_AUTOSTART => self.toggle_autostart(),
            menu::ID_SETTINGS => self.open_settings(),
            menu::ID_EXIT => self.request_exit(),
            _ => {}
        }
    }

    fn set_state(&mut self, state: AppState) {
        self.state = state;
        let icon = self.icons.icon_for_state(&self.state);
        let _ = self.tray.set_icon(Some(icon));

        let tooltip = self.tooltip_text();
        let _ = self.tray.set_tooltip(Some(&tooltip));

        let status_text = match &self.state {
            AppState::Protected => "Status: Protected",
            AppState::Scanning => "Status: Scanning...",
            AppState::ThreatFound => "Status: THREAT DETECTED",
            AppState::Paused => "Status: Paused",
        };
        self.menu_items.status_line.set_text(status_text);
    }

    fn tooltip_text(&self) -> String {
        let state_str = match &self.state {
            AppState::Protected => "Protected",
            AppState::Scanning => "Scanning...",
            AppState::ThreatFound => "THREAT DETECTED",
            AppState::Paused => "Paused",
        };
        let tip = format!(
            "RustGuard | {} | {} files scanned",
            state_str, self.files_scanned
        );
        // Windows tooltip max ~127 chars
        if tip.len() > 127 {
            tip[..127].to_string()
        } else {
            tip
        }
    }

    fn update_stats_display(&self) {
        self.menu_items
            .stats_line
            .set_text(&format!("Files scanned: {}", self.files_scanned));
    }

    // --- Watcher ---

    fn spawn_watcher(&mut self) {
        let watch_path = self.resolve_watch_path();
        if !watch_path.exists() {
            warn!(?watch_path, "Watch path does not exist");
            notify::notify_error(
                "Watch path not found",
                &format!("{}", watch_path.display()),
            );
            self.set_state(AppState::Paused);
            return;
        }

        self.log_event(&format!("WATCH   Monitoring {}", watch_path.display()));

        let config = self.config.clone();
        let cmd_tx = self.cmd_tx.clone();
        let shutdown = self.watcher_shutdown.clone();
        shutdown.store(false, Ordering::Relaxed);

        let handle = thread::spawn(move || {
            match Self::run_watcher(config, &watch_path, shutdown, cmd_tx) {
                Ok(()) => info!("Watcher thread exited cleanly"),
                Err(e) => error!("Watcher thread error: {e}"),
            }
        });

        self.watcher_handle = Some(handle);
        info!("Watcher thread spawned");
    }

    fn run_watcher(
        config: Config,
        watch_path: &Path,
        shutdown: Arc<AtomicBool>,
        cmd_tx: mpsc::Sender<TrayCommand>,
    ) -> rustguard_core::Result<()> {
        let orchestrator = Self::build_orchestrator(&config);

        let vault = if config.tray.auto_quarantine || config.quarantine.auto_quarantine {
            QuarantineVault::open(&config.quarantine.vault_path).ok()
        } else {
            None
        };

        let tx = cmd_tx.clone();
        let callback: WatchCallback = Box::new(move |event, stats| {
            let summary = match event {
                WatchEvent::FileClean(_) => WatchEventSummary::FileClean,
                WatchEvent::ThreatDetected {
                    path, detections, ..
                } => {
                    let threat_name = detections
                        .first()
                        .map(|d| d.threat.name.clone())
                        .unwrap_or_else(|| "Unknown".into());
                    WatchEventSummary::ThreatDetected {
                        path: path.display().to_string(),
                        threat_name,
                        quarantined: false,
                    }
                }
                WatchEvent::FileQuarantined { path, .. } => {
                    WatchEventSummary::ThreatDetected {
                        path: path.display().to_string(),
                        threat_name: "Quarantined".into(),
                        quarantined: true,
                    }
                }
                WatchEvent::ScanError { path, error } => WatchEventSummary::ScanError {
                    path: path.display().to_string(),
                    error: error.clone(),
                },
                WatchEvent::WatchError(msg) => WatchEventSummary::WatchError(msg.clone()),
            };
            let _ = tx.send(TrayCommand::WatchEvent {
                event: summary,
                files_scanned: stats.files_scanned,
                threats_found: stats.threats_found,
            });
        });

        let watcher = FileWatcher::new(orchestrator, config, vault);
        let _stats = watcher.run(watch_path, shutdown, callback)?;
        Ok(())
    }

    pub fn toggle_protection(&mut self) {
        if self.watcher_handle.is_some() {
            // Pause
            self.watcher_shutdown.store(true, Ordering::Relaxed);
            if let Some(h) = self.watcher_handle.take() {
                let _ = h.join();
            }
            self.set_state(AppState::Paused);
            self.menu_items
                .toggle_protection
                .set_text("Resume Protection");
            self.log_event("PAUSE   Protection paused");
            info!("Protection paused");
        } else {
            // Resume
            self.spawn_watcher();
            self.set_state(AppState::Protected);
            self.menu_items
                .toggle_protection
                .set_text("Pause Protection");
            self.log_event("RESUME  Protection resumed");
            info!("Protection resumed");
        }
    }

    // --- On-demand scan ---

    pub fn start_scan(&mut self) {
        if self.scan_handle.is_some() {
            return; // scan already running
        }

        let folder = rfd::FileDialog::new()
            .set_title("RustGuard — Select folder to scan")
            .pick_folder();

        let folder = match folder {
            Some(f) => f,
            None => return, // user cancelled
        };

        let config = self.config.clone();
        let cmd_tx = self.cmd_tx.clone();

        let handle = thread::spawn(move || {
            let _ = cmd_tx.send(TrayCommand::ScanStarted);

            let orchestrator = Self::build_orchestrator(&config);
            let start = Instant::now();

            let total_scanned = Arc::new(std::sync::atomic::AtomicU64::new(0));
            let total_clone = total_scanned.clone();
            let tx_progress = cmd_tx.clone();
            let progress: Arc<dyn Fn(u64, u64) + Send + Sync> =
                Arc::new(move |done, total| {
                    total_clone.store(total, Ordering::Relaxed);
                    let _ = tx_progress.send(TrayCommand::ScanProgress { done, total });
                });

            match orchestrator.scan(&folder, Some(progress)) {
                Ok(results) => {
                    let elapsed = start.elapsed();
                    let total_files = total_scanned.load(Ordering::Relaxed);
                    let _ = cmd_tx.send(TrayCommand::ScanComplete {
                        total_files,
                        results,
                        elapsed,
                    });
                }
                Err(e) => {
                    let _ = cmd_tx.send(TrayCommand::ScanError(e.to_string()));
                }
            }
        });

        self.scan_handle = Some(handle);
    }

    // --- Update signatures ---

    pub fn start_update(&mut self) {
        self.menu_items.update_sigs.set_enabled(false);

        let url = self.config.update.url.clone();
        let db_path = self.config.database.signature_path.clone();
        let public_key = self.config.update.public_key.clone();
        let signature_url = self.config.update.signature_url.clone();
        let cmd_tx = self.cmd_tx.clone();

        thread::spawn(move || {
            let opts = rustguard_core::UpdateOptions {
                url: &url,
                db_path: &db_path,
                merge: false,
                skip_verify: false,
                force: false,
                public_key_override: public_key.as_deref(),
                signature_url_override: signature_url.as_deref(),
            };

            match rustguard_core::update_from_remote_verified(&opts) {
                Ok(result) => {
                    let _ = cmd_tx.send(TrayCommand::UpdateComplete {
                        count: result.new_count as usize,
                    });
                }
                Err(e) => {
                    let _ = cmd_tx.send(TrayCommand::UpdateError(e.to_string()));
                }
            }
        });
    }

    // --- Auto-start ---

    pub fn toggle_autostart(&mut self) {
        if crate::autostart::is_enabled() {
            match crate::autostart::disable() {
                Ok(()) => {
                    self.menu_items.autostart.set_text("Start with Windows");
                    self.log_event("AUTOSTART disabled");
                    info!("Auto-start disabled");
                }
                Err(e) => {
                    notify::notify_error("Auto-start", &e);
                }
            }
        } else {
            match crate::autostart::enable() {
                Ok(()) => {
                    self.menu_items
                        .autostart
                        .set_text("Start with Windows  \u{2713}");
                    self.log_event("AUTOSTART enabled");
                    info!("Auto-start enabled");
                }
                Err(e) => {
                    notify::notify_error("Auto-start", &e);
                }
            }
        }
    }

    // --- Settings ---

    pub fn open_settings(&self) {
        let _ = std::process::Command::new("notepad.exe")
            .arg(&self.config_path)
            .spawn();
    }

    // --- Exit ---

    pub fn request_exit(&mut self) {
        self.log_event("RustGuard Tray stopped");
        self.shutdown();
        unsafe {
            windows_sys::Win32::UI::WindowsAndMessaging::PostQuitMessage(0);
        }
    }

    pub fn shutdown(&mut self) {
        info!("Shutting down...");
        self.watcher_shutdown.store(true, Ordering::Relaxed);

        if let Some(h) = self.watcher_handle.take() {
            let _ = h.join();
        }
    }

    // --- Helpers ---

    fn build_orchestrator(config: &Config) -> ScanOrchestrator {
        let mut orchestrator = ScanOrchestrator::new(config.clone());

        // Hash detector — graceful if sig DB missing
        let sig_path = &config.database.signature_path;
        if sig_path.exists() {
            match SignatureDb::open(sig_path) {
                Ok(db) => {
                    let db = Arc::new(db);
                    orchestrator.add_detector(Box::new(HashDetector::new(db)));
                }
                Err(e) => warn!("Failed to open signature DB: {e}"),
            }
        } else {
            warn!(?sig_path, "Signature DB not found — hash detection disabled");
        }

        if config.yara.enabled {
            if let Some(yd) = YaraDetector::new(&config.yara.rules_dir) {
                orchestrator.add_detector(Box::new(yd));
            }
        }

        if config.heuristics.enabled {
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
                orchestrator.add_detector(Box::new(d));
            }
        }

        orchestrator
    }

    fn resolve_watch_path(&self) -> PathBuf {
        if let Some(ref wp) = self.config.tray.watch_path {
            return wp.clone();
        }

        // Auto-detect: user's Downloads folder
        if let Ok(profile) = std::env::var("USERPROFILE") {
            let downloads = PathBuf::from(profile).join("Downloads");
            if downloads.exists() {
                return downloads;
            }
        }

        // Fallback to current dir
        std::env::current_dir().unwrap_or_else(|_| PathBuf::from("."))
    }
}
