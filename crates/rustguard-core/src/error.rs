use std::path::PathBuf;

#[derive(Debug, thiserror::Error)]
pub enum RustGuardError {
    #[error("I/O error on {path}: {source}")]
    Io {
        path: PathBuf,
        source: std::io::Error,
    },

    #[error("Invalid signature database: {0}")]
    InvalidSignatureDb(String),

    #[error("Quarantine error: {0}")]
    Quarantine(String),

    #[error("Encryption error: {0}")]
    Encryption(String),

    #[error("Config error: {0}")]
    Config(String),

    #[error("Scan error: {0}")]
    Scan(String),

    #[error("Watch error: {0}")]
    Watch(String),

    #[error("Update error: {0}")]
    Update(String),

    #[error("Signature verification failed: {0}")]
    SignatureVerification(String),
}

impl RustGuardError {
    pub fn io(path: impl Into<PathBuf>, source: std::io::Error) -> Self {
        Self::Io {
            path: path.into(),
            source,
        }
    }
}

pub type Result<T> = std::result::Result<T, RustGuardError>;
