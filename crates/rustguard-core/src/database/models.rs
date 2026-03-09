use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use std::path::PathBuf;

/// Severity level for a detected threat.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum ThreatSeverity {
    Low,
    Medium,
    High,
    Critical,
}

/// Information about a detected threat.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatInfo {
    pub name: String,
    pub severity: ThreatSeverity,
    pub description: String,
}

/// The result of scanning a single file.
#[derive(Debug, Clone)]
pub struct ScanResult {
    pub path: PathBuf,
    pub file_size: u64,
    pub sha256: String,
    pub detections: Vec<Detection>,
}

/// A single detection from a detector.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct Detection {
    pub detector_name: String,
    pub threat: ThreatInfo,
}

impl ScanResult {
    pub fn is_threat(&self) -> bool {
        !self.detections.is_empty()
    }
}

/// Record of a completed scan session.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ScanRecord {
    pub started_at: DateTime<Utc>,
    pub finished_at: DateTime<Utc>,
    pub files_scanned: u64,
    pub threats_found: u64,
    pub files_quarantined: u64,
}
