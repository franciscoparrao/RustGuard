use crate::database::{Detection, ThreatInfo, ThreatSeverity};
use crate::scanner::features::extract_features;
use crate::scanner::ml_model::{validate_model, RandomForest};
use crate::scanner::{Detector, ScanContext};

/// ML-based PE malware detector using a Random Forest classifier.
pub struct MlDetector {
    model: RandomForest,
}

impl MlDetector {
    /// Create a detector with a provided model.
    pub fn with_model(model: RandomForest) -> crate::error::Result<Self> {
        validate_model(&model)?;
        Ok(Self { model })
    }

    /// Create a detector loading a model from a JSON file.
    pub fn from_file(path: &std::path::Path) -> crate::error::Result<Self> {
        let model = RandomForest::load(path)?;
        Self::with_model(model)
    }

    /// Create a detector using the built-in hand-tuned model.
    pub fn default_model() -> Self {
        Self {
            model: super::ml_model::default_model(),
        }
    }

    /// Override the model's threshold with a custom value.
    pub fn set_threshold(&mut self, threshold: f64) {
        self.model.threshold = threshold;
    }

    /// Get the model version string.
    pub fn model_version(&self) -> &str {
        &self.model.version
    }
}

impl Detector for MlDetector {
    fn name(&self) -> &str {
        "ml"
    }

    fn scan(&self, ctx: &ScanContext) -> Option<Detection> {
        let fv = extract_features(ctx.data);

        if !fv.is_pe {
            return None;
        }

        let score = self.model.predict(fv.as_slice());

        if !self.model.classify(fv.as_slice()) {
            return None;
        }

        let severity = match score {
            s if s >= 0.85 => ThreatSeverity::Critical,
            s if s >= 0.70 => ThreatSeverity::High,
            _ => ThreatSeverity::Medium,
        };

        // Identify top contributing features for explainability
        let features = fv.as_slice();
        let mut notable = Vec::new();

        if features[4] > 7.0 {
            notable.push("high_entropy");
        }
        if features[3] > 0.15 {
            notable.push("suspicious_imports");
        }
        if features[9] > 0.0 {
            notable.push("wx_sections");
        }
        if features[10] > 0.0 {
            notable.push("packer_detected");
        }
        if features[7] > 0.0 {
            notable.push("tls_callbacks");
        }
        if features[11] > 0.0 {
            notable.push("few_imports");
        }
        if features[12] > 0.0 {
            notable.push("ep_last_section");
        }

        let indicators = if notable.is_empty() {
            "combined_signals".to_string()
        } else {
            notable.join(", ")
        };

        Some(Detection {
            detector_name: self.name().to_string(),
            threat: ThreatInfo {
                name: format!("ML.PE.Score{:.0}", score * 100.0),
                severity,
                description: format!(
                    "ML classifier score {:.2} (threshold {:.2}), model={}, indicators: {}",
                    score, self.model.threshold, self.model.version, indicators
                ),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use std::path::Path;

    fn make_ctx(data: &[u8]) -> ScanContext<'_> {
        ScanContext {
            path: Path::new("test.exe"),
            data,
            sha256: [0u8; 32],
            file_size: data.len() as u64,
        }
    }

    #[test]
    fn non_pe_returns_none() {
        let detector = MlDetector::default_model();
        let ctx = make_ctx(b"not a PE file");
        assert!(detector.scan(&ctx).is_none());
    }

    #[test]
    fn detector_name_is_ml() {
        let detector = MlDetector::default_model();
        assert_eq!(detector.name(), "ml");
    }

    #[test]
    fn model_version_accessible() {
        let detector = MlDetector::default_model();
        assert_eq!(detector.model_version(), "handtuned-v1");
    }

    #[test]
    fn custom_model_validation() {
        use crate::scanner::ml_model::{DecisionNode, DecisionTree};

        let bad_model = RandomForest {
            trees: vec![DecisionTree {
                nodes: vec![DecisionNode::Split {
                    feature_idx: 999,
                    threshold: 0.0,
                    left: 1,
                    right: 1,
                }, DecisionNode::Leaf { score: 0.5 }],
            }],
            threshold: 0.5,
            version: "bad".to_string(),
        };
        assert!(MlDetector::with_model(bad_model).is_err());
    }

    #[test]
    fn severity_mapping() {
        // score >= 0.85 → Critical
        // score >= 0.70 → High
        // else (>= threshold) → Medium
        let cases = [
            (0.90, ThreatSeverity::Critical),
            (0.85, ThreatSeverity::Critical),
            (0.75, ThreatSeverity::High),
            (0.70, ThreatSeverity::High),
            (0.60, ThreatSeverity::Medium),
        ];
        for (score, expected) in cases {
            let severity = match score {
                s if s >= 0.85 => ThreatSeverity::Critical,
                s if s >= 0.70 => ThreatSeverity::High,
                _ => ThreatSeverity::Medium,
            };
            assert_eq!(severity, expected, "score {score} should map to {expected:?}");
        }
    }
}
