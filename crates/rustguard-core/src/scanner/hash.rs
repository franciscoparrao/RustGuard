use crate::database::{Detection, SignatureDb, ThreatInfo, ThreatSeverity};
use crate::scanner::{Detector, ScanContext};
use std::sync::Arc;

/// Detector that checks file SHA-256 hashes against the signature database.
pub struct HashDetector {
    db: Arc<SignatureDb>,
}

impl HashDetector {
    pub fn new(db: Arc<SignatureDb>) -> Self {
        Self { db }
    }
}

impl Detector for HashDetector {
    fn name(&self) -> &str {
        "hash"
    }

    fn scan(&self, ctx: &ScanContext) -> Option<Detection> {
        if self.db.contains(&ctx.sha256) {
            Some(Detection {
                detector_name: self.name().to_string(),
                threat: ThreatInfo {
                    name: format!("Malware.Sig.{}", &hex::encode(ctx.sha256)[..8]),
                    severity: ThreatSeverity::High,
                    description: "File hash matches known malware signature".to_string(),
                },
            })
        } else {
            None
        }
    }
}
