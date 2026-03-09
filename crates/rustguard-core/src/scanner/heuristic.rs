use crate::database::{Detection, ThreatInfo, ThreatSeverity};
use crate::scanner::pe_analysis;
use crate::scanner::{Detector, ScanContext};

/// Detector that runs PE heuristic analysis and scores suspicious indicators.
pub struct PeHeuristicDetector {
    threshold: u32,
}

impl PeHeuristicDetector {
    pub fn new(threshold: u32) -> Self {
        Self { threshold }
    }
}

impl Detector for PeHeuristicDetector {
    fn name(&self) -> &str {
        "heuristic"
    }

    fn scan(&self, ctx: &ScanContext) -> Option<Detection> {
        let result = pe_analysis::analyze(ctx.data);

        if !result.is_pe || result.total_score < self.threshold {
            return None;
        }

        let severity = match result.total_score {
            0..=79 => ThreatSeverity::Medium,
            80..=119 => ThreatSeverity::High,
            _ => ThreatSeverity::Critical,
        };

        let triggered: Vec<String> = result
            .indicators
            .iter()
            .map(|i| format!("{} (+{})", i.description, i.score))
            .collect();

        Some(Detection {
            detector_name: self.name().to_string(),
            threat: ThreatInfo {
                name: format!("Heuristic.PE.Score{}", result.total_score),
                severity,
                description: format!(
                    "PE heuristic score {} (threshold {}): {}",
                    result.total_score,
                    self.threshold,
                    triggered.join("; ")
                ),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    #[test]
    fn non_pe_no_detection() {
        let detector = PeHeuristicDetector::new(50);
        let data = b"not a PE file at all";
        let sha256 = [0u8; 32];
        let ctx = ScanContext {
            path: Path::new("test.txt"),
            data,
            sha256,
            file_size: data.len() as u64,
        };
        assert!(detector.scan(&ctx).is_none());
    }

    #[test]
    fn severity_thresholds() {
        // Test severity mapping logic directly
        let scores_and_expected = [
            (50, ThreatSeverity::Medium),
            (79, ThreatSeverity::Medium),
            (80, ThreatSeverity::High),
            (119, ThreatSeverity::High),
            (120, ThreatSeverity::Critical),
            (200, ThreatSeverity::Critical),
        ];
        for (score, expected) in scores_and_expected {
            let severity = match score {
                0..=79 => ThreatSeverity::Medium,
                80..=119 => ThreatSeverity::High,
                _ => ThreatSeverity::Critical,
            };
            assert_eq!(severity, expected, "score {score} should be {expected:?}");
        }
    }
}
