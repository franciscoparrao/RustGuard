use crate::error::{Result, RustGuardError};
use serde::{Deserialize, Serialize};
use std::path::{Path, PathBuf};

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Config {
    pub scan: ScanConfig,
    pub database: DatabaseConfig,
    pub quarantine: QuarantineConfig,
    pub logging: LoggingConfig,
    #[serde(default)]
    pub yara: YaraConfig,
    #[serde(default)]
    pub heuristics: HeuristicsConfig,
    #[serde(default)]
    pub watch: WatchConfig,
    #[serde(default)]
    pub update: UpdateConfig,
    #[serde(default)]
    pub ml: MlConfig,
    #[serde(default)]
    pub tray: TrayConfig,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanConfig {
    pub max_threads: usize,
    pub max_file_size: u64,
    #[serde(default)]
    pub extensions: Vec<String>,
    #[serde(default)]
    pub exclusions: Vec<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DatabaseConfig {
    pub signature_path: PathBuf,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineConfig {
    pub vault_path: PathBuf,
    pub auto_quarantine: bool,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct LoggingConfig {
    pub level: String,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct YaraConfig {
    pub enabled: bool,
    pub rules_dir: PathBuf,
}

impl Default for YaraConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            rules_dir: PathBuf::from("data/yara-rules"),
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct HeuristicsConfig {
    pub enabled: bool,
    pub threshold: u32,
}

impl Default for HeuristicsConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            threshold: 50,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct WatchConfig {
    pub debounce_ms: u64,
    pub recursive: bool,
    pub ignore_hidden: bool,
}

impl Default for WatchConfig {
    fn default() -> Self {
        Self {
            debounce_ms: 500,
            recursive: true,
            ignore_hidden: true,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct UpdateConfig {
    pub url: String,
    #[serde(default)]
    pub public_key: Option<String>,
    #[serde(default)]
    pub signature_url: Option<String>,
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct MlConfig {
    pub enabled: bool,
    #[serde(default)]
    pub model_path: Option<PathBuf>,
    /// Override the model's built-in threshold (0.0–1.0). If set, this value
    /// is used instead of the threshold stored in the model file.
    #[serde(default)]
    pub threshold: Option<f64>,
}

impl Default for MlConfig {
    fn default() -> Self {
        Self {
            enabled: true,
            model_path: None,
            threshold: None,
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct TrayConfig {
    pub watch_path: Option<PathBuf>,
    pub auto_quarantine: bool,
}

impl Default for TrayConfig {
    fn default() -> Self {
        Self {
            watch_path: None,
            auto_quarantine: false,
        }
    }
}

impl Default for UpdateConfig {
    fn default() -> Self {
        Self {
            url: "https://signatures.rustguard.dev/hashes.txt".to_string(),
            public_key: None,
            signature_url: None,
        }
    }
}

impl Config {
    /// Load configuration from a TOML file.
    pub fn load(path: &Path) -> Result<Self> {
        let content = std::fs::read_to_string(path)
            .map_err(|e| RustGuardError::io(path, e))?;
        toml::from_str(&content)
            .map_err(|e| RustGuardError::Config(e.to_string()))
    }

    /// Resolve relative paths in config against a base directory.
    pub fn resolve_paths(&mut self, base: &Path) {
        if self.database.signature_path.is_relative() {
            self.database.signature_path = base.join(&self.database.signature_path);
        }
        if self.quarantine.vault_path.is_relative() {
            self.quarantine.vault_path = base.join(&self.quarantine.vault_path);
        }
        if self.yara.rules_dir.is_relative() {
            self.yara.rules_dir = base.join(&self.yara.rules_dir);
        }
        if let Some(ref mp) = self.ml.model_path {
            if mp.is_relative() {
                self.ml.model_path = Some(base.join(mp));
            }
        }
        if let Some(ref wp) = self.tray.watch_path {
            if wp.is_relative() {
                self.tray.watch_path = Some(base.join(wp));
            }
        }
    }
}

impl Default for Config {
    fn default() -> Self {
        Self {
            scan: ScanConfig {
                max_threads: 2,
                max_file_size: 100 * 1024 * 1024,
                extensions: Vec::new(),
                exclusions: Vec::new(),
            },
            database: DatabaseConfig {
                signature_path: PathBuf::from("data/signatures/hashes.sig"),
            },
            quarantine: QuarantineConfig {
                vault_path: PathBuf::from("data/quarantine"),
                auto_quarantine: false,
            },
            logging: LoggingConfig {
                level: "info".to_string(),
            },
            yara: YaraConfig::default(),
            heuristics: HeuristicsConfig::default(),
            watch: WatchConfig::default(),
            update: UpdateConfig::default(),
            ml: MlConfig::default(),
            tray: TrayConfig::default(),
        }
    }
}
