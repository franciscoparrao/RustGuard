use crate::error::{Result, RustGuardError};
use serde::{Deserialize, Serialize};
use std::path::Path;

use super::features::FEATURE_COUNT;

/// A single node in a decision tree: either a split or a leaf.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(tag = "type")]
pub enum DecisionNode {
    /// Internal split node.
    Split {
        feature_idx: usize,
        threshold: f64,
        left: usize,  // index of left child (feature <= threshold)
        right: usize, // index of right child (feature > threshold)
    },
    /// Leaf node with a malware probability score [0.0, 1.0].
    Leaf { score: f64 },
}

/// A single decision tree: array of nodes, root at index 0.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct DecisionTree {
    pub nodes: Vec<DecisionNode>,
}

impl DecisionTree {
    /// Predict malware probability for a feature vector.
    pub fn predict(&self, features: &[f64]) -> f64 {
        let mut idx = 0;
        loop {
            match &self.nodes[idx] {
                DecisionNode::Split {
                    feature_idx,
                    threshold,
                    left,
                    right,
                } => {
                    let val = features.get(*feature_idx).copied().unwrap_or(0.0);
                    idx = if val <= *threshold { *left } else { *right };
                }
                DecisionNode::Leaf { score } => return *score,
            }
        }
    }
}

/// A random forest: ensemble of decision trees.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct RandomForest {
    pub trees: Vec<DecisionTree>,
    pub threshold: f64,
    pub version: String,
}

impl RandomForest {
    /// Average prediction across all trees.
    pub fn predict(&self, features: &[f64]) -> f64 {
        if self.trees.is_empty() {
            return 0.0;
        }
        let sum: f64 = self.trees.iter().map(|t| t.predict(features)).sum();
        sum / self.trees.len() as f64
    }

    /// Classify: returns true if predicted malware probability >= threshold.
    pub fn classify(&self, features: &[f64]) -> bool {
        self.predict(features) >= self.threshold
    }

    /// Load a model from a JSON file.
    pub fn load(path: &Path) -> Result<Self> {
        let content =
            std::fs::read_to_string(path).map_err(|e| RustGuardError::io(path, e))?;
        serde_json::from_str(&content)
            .map_err(|e| RustGuardError::Config(format!("invalid ML model JSON: {e}")))
    }

    /// Save model to a JSON file.
    pub fn save(&self, path: &Path) -> Result<()> {
        let json = serde_json::to_string_pretty(self)
            .map_err(|e| RustGuardError::Config(format!("failed to serialize model: {e}")))?;
        std::fs::write(path, json).map_err(|e| RustGuardError::io(path, e))
    }
}

/// Build the hand-tuned default model based on malware domain knowledge.
///
/// Feature indices (from features.rs):
///  0: file_size_log          7: has_tls_callbacks
///  1: num_sections           8: tls_callback_count
///  2: num_imports_total      9: num_wx_sections
///  3: suspicious_import_ratio 10: has_packer_section
///  4: max_section_entropy    11: few_imports
///  5: mean_section_entropy   12: entry_point_in_last_section
///  6: min_section_entropy
pub fn default_model() -> RandomForest {
    // Tree 1: High entropy + packer detection
    // If max_entropy > 7.0 AND has_packer_section => high suspicion
    let tree1 = DecisionTree {
        nodes: vec![
            // [0] max_section_entropy > 7.0?
            DecisionNode::Split {
                feature_idx: 4,
                threshold: 7.0,
                left: 1,
                right: 2,
            },
            // [1] low entropy → likely clean
            DecisionNode::Leaf { score: 0.1 },
            // [2] high entropy → check packer
            DecisionNode::Split {
                feature_idx: 10,
                threshold: 0.5,
                left: 3,
                right: 4,
            },
            // [3] high entropy but no packer section → moderate
            DecisionNode::Leaf { score: 0.4 },
            // [4] high entropy + packer → suspicious
            DecisionNode::Split {
                feature_idx: 11,
                threshold: 0.5,
                left: 5,
                right: 6,
            },
            // [5] packer but normal import count
            DecisionNode::Leaf { score: 0.7 },
            // [6] packer + few imports → highly suspicious
            DecisionNode::Leaf { score: 0.9 },
        ],
    };

    // Tree 2: Suspicious imports + W+X sections
    // High suspicious_import_ratio AND W+X sections => injection
    let tree2 = DecisionTree {
        nodes: vec![
            // [0] suspicious_import_ratio > 0.15?
            DecisionNode::Split {
                feature_idx: 3,
                threshold: 0.15,
                left: 1,
                right: 2,
            },
            // [1] low suspicious ratio → check WX alone
            DecisionNode::Split {
                feature_idx: 9,
                threshold: 0.5,
                left: 3,
                right: 4,
            },
            // [2] high suspicious ratio → check WX
            DecisionNode::Split {
                feature_idx: 9,
                threshold: 0.5,
                left: 5,
                right: 6,
            },
            // [3] no suspicious imports, no WX → clean
            DecisionNode::Leaf { score: 0.05 },
            // [4] no suspicious imports but WX → slight risk
            DecisionNode::Leaf { score: 0.3 },
            // [5] suspicious imports, no WX → moderate
            DecisionNode::Leaf { score: 0.5 },
            // [6] suspicious imports + WX → high risk
            DecisionNode::Leaf { score: 0.85 },
        ],
    };

    // Tree 3: TLS callbacks + entry point in last section
    // Anti-debug via TLS + unusual EP placement
    let tree3 = DecisionTree {
        nodes: vec![
            // [0] has_tls_callbacks?
            DecisionNode::Split {
                feature_idx: 7,
                threshold: 0.5,
                left: 1,
                right: 2,
            },
            // [1] no TLS → check EP in last section
            DecisionNode::Split {
                feature_idx: 12,
                threshold: 0.5,
                left: 3,
                right: 4,
            },
            // [2] has TLS → check EP
            DecisionNode::Split {
                feature_idx: 12,
                threshold: 0.5,
                left: 5,
                right: 6,
            },
            // [3] no TLS, normal EP → clean
            DecisionNode::Leaf { score: 0.05 },
            // [4] no TLS, EP in last section → slight (common in Delphi/packed)
            DecisionNode::Leaf { score: 0.3 },
            // [5] TLS, normal EP → moderate (some legitimate uses)
            DecisionNode::Leaf { score: 0.45 },
            // [6] TLS + EP in last section → suspicious
            DecisionNode::Leaf { score: 0.8 },
        ],
    };

    // Tree 4: Import count anomaly + mean entropy
    // Very few imports with high mean entropy = packed malware
    let tree4 = DecisionTree {
        nodes: vec![
            // [0] few_imports?
            DecisionNode::Split {
                feature_idx: 11,
                threshold: 0.5,
                left: 1,
                right: 2,
            },
            // [1] normal import count → check mean entropy
            DecisionNode::Split {
                feature_idx: 5,
                threshold: 6.5,
                left: 3,
                right: 4,
            },
            // [2] few imports → check mean entropy
            DecisionNode::Split {
                feature_idx: 5,
                threshold: 6.0,
                left: 5,
                right: 6,
            },
            // [3] normal imports, low entropy → clean
            DecisionNode::Leaf { score: 0.05 },
            // [4] normal imports, high entropy → slight
            DecisionNode::Leaf { score: 0.25 },
            // [5] few imports, moderate entropy → moderate
            DecisionNode::Leaf { score: 0.45 },
            // [6] few imports, high entropy → packed malware
            DecisionNode::Leaf { score: 0.85 },
        ],
    };

    // Tree 5: File size anomaly + section count
    // Very small files (<10KB) or unusual section counts
    let tree5 = DecisionTree {
        nodes: vec![
            // [0] file_size_log <= 13.3 (~10KB)?
            DecisionNode::Split {
                feature_idx: 0,
                threshold: 13.3,
                left: 1,
                right: 2,
            },
            // [1] small file → check suspicious imports
            DecisionNode::Split {
                feature_idx: 3,
                threshold: 0.1,
                left: 3,
                right: 4,
            },
            // [2] normal/large file → check section count
            DecisionNode::Split {
                feature_idx: 1,
                threshold: 1.5,
                left: 5,
                right: 6,
            },
            // [3] small, few suspicious imports → likely dropper but check
            DecisionNode::Leaf { score: 0.2 },
            // [4] small + suspicious imports → shellcode/dropper
            DecisionNode::Leaf { score: 0.7 },
            // [5] only 1 section → suspicious (common in shellcode)
            DecisionNode::Leaf { score: 0.5 },
            // [6] normal file, normal sections → clean
            DecisionNode::Leaf { score: 0.1 },
        ],
    };

    RandomForest {
        trees: vec![tree1, tree2, tree3, tree4, tree5],
        threshold: 0.55,
        version: "handtuned-v1".to_string(),
    }
}

/// Validate that a model's feature indices don't exceed FEATURE_COUNT.
pub fn validate_model(model: &RandomForest) -> Result<()> {
    for (ti, tree) in model.trees.iter().enumerate() {
        for (ni, node) in tree.nodes.iter().enumerate() {
            if let DecisionNode::Split { feature_idx, .. } = node {
                if *feature_idx >= FEATURE_COUNT {
                    return Err(RustGuardError::Config(format!(
                        "ML model tree[{ti}] node[{ni}] references feature index {feature_idx}, \
                         but only {FEATURE_COUNT} features exist"
                    )));
                }
            }
        }
    }
    Ok(())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn default_model_is_valid() {
        let model = default_model();
        validate_model(&model).unwrap();
        assert_eq!(model.trees.len(), 5);
        assert!(!model.version.is_empty());
    }

    #[test]
    fn leaf_only_tree_returns_score() {
        let tree = DecisionTree {
            nodes: vec![DecisionNode::Leaf { score: 0.42 }],
        };
        assert!((tree.predict(&[0.0; FEATURE_COUNT]) - 0.42).abs() < f64::EPSILON);
    }

    #[test]
    fn split_goes_left_when_leq_threshold() {
        let tree = DecisionTree {
            nodes: vec![
                DecisionNode::Split {
                    feature_idx: 0,
                    threshold: 5.0,
                    left: 1,
                    right: 2,
                },
                DecisionNode::Leaf { score: 0.1 },
                DecisionNode::Leaf { score: 0.9 },
            ],
        };
        // feature[0] = 3.0 <= 5.0 → left → 0.1
        let mut features = [0.0; FEATURE_COUNT];
        features[0] = 3.0;
        assert!((tree.predict(&features) - 0.1).abs() < f64::EPSILON);

        // feature[0] = 5.0 <= 5.0 → left → 0.1
        features[0] = 5.0;
        assert!((tree.predict(&features) - 0.1).abs() < f64::EPSILON);

        // feature[0] = 6.0 > 5.0 → right → 0.9
        features[0] = 6.0;
        assert!((tree.predict(&features) - 0.9).abs() < f64::EPSILON);
    }

    #[test]
    fn forest_averages_predictions() {
        let forest = RandomForest {
            trees: vec![
                DecisionTree {
                    nodes: vec![DecisionNode::Leaf { score: 0.2 }],
                },
                DecisionTree {
                    nodes: vec![DecisionNode::Leaf { score: 0.8 }],
                },
            ],
            threshold: 0.5,
            version: "test".to_string(),
        };
        let score = forest.predict(&[0.0; FEATURE_COUNT]);
        assert!((score - 0.5).abs() < f64::EPSILON);
    }

    #[test]
    fn classify_uses_threshold() {
        let forest = RandomForest {
            trees: vec![DecisionTree {
                nodes: vec![DecisionNode::Leaf { score: 0.6 }],
            }],
            threshold: 0.55,
            version: "test".to_string(),
        };
        assert!(forest.classify(&[0.0; FEATURE_COUNT]));

        let forest2 = RandomForest {
            threshold: 0.65,
            ..forest
        };
        assert!(!forest2.classify(&[0.0; FEATURE_COUNT]));
    }

    #[test]
    fn empty_forest_returns_zero() {
        let forest = RandomForest {
            trees: vec![],
            threshold: 0.5,
            version: "empty".to_string(),
        };
        assert_eq!(forest.predict(&[0.0; FEATURE_COUNT]), 0.0);
    }

    #[test]
    fn model_serialization_roundtrip() {
        let model = default_model();
        let json = serde_json::to_string(&model).unwrap();
        let loaded: RandomForest = serde_json::from_str(&json).unwrap();
        assert_eq!(loaded.trees.len(), model.trees.len());
        assert_eq!(loaded.threshold, model.threshold);
        assert_eq!(loaded.version, model.version);

        // Predictions should match
        let features = [10.0, 4.0, 20.0, 0.05, 6.5, 5.0, 3.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        assert_eq!(model.predict(&features), loaded.predict(&features));
    }

    #[test]
    fn default_model_clean_file_scores_low() {
        // Simulate a clean PE: normal size, normal sections, no suspicious features
        let features = [
            17.0, // file_size_log (~128KB)
            5.0,  // num_sections
            50.0, // num_imports_total
            0.02, // suspicious_import_ratio (1/50)
            5.5,  // max_section_entropy
            4.0,  // mean_section_entropy
            2.0,  // min_section_entropy
            0.0,  // has_tls_callbacks
            0.0,  // tls_callback_count
            0.0,  // num_wx_sections
            0.0,  // has_packer_section
            0.0,  // few_imports
            0.0,  // entry_point_in_last_section
        ];
        let model = default_model();
        let score = model.predict(&features);
        assert!(score < 0.3, "Clean file should score low, got {score}");
        assert!(!model.classify(&features));
    }

    #[test]
    fn default_model_packed_malware_scores_high() {
        // Simulate packed malware: high entropy, packer sections, few imports, WX
        let features = [
            15.0, // file_size_log (~32KB)
            3.0,  // num_sections
            3.0,  // num_imports_total
            0.33, // suspicious_import_ratio (1/3)
            7.8,  // max_section_entropy
            7.2,  // mean_section_entropy
            6.5,  // min_section_entropy
            1.0,  // has_tls_callbacks
            2.0,  // tls_callback_count
            1.0,  // num_wx_sections
            1.0,  // has_packer_section
            1.0,  // few_imports
            1.0,  // entry_point_in_last_section
        ];
        let model = default_model();
        let score = model.predict(&features);
        assert!(score > 0.6, "Packed malware should score high, got {score}");
        assert!(model.classify(&features));
    }

    #[test]
    fn invalid_feature_index_caught() {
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
        assert!(validate_model(&bad_model).is_err());
    }
}
