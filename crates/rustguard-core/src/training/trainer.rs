use crate::error::{Result, RustGuardError};
use crate::scanner::features::FEATURE_COUNT;
use crate::scanner::ml_model::{DecisionNode, DecisionTree, RandomForest};
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::{Rng, SeedableRng};
use rayon::prelude::*;

/// A single labelled training sample.
#[derive(Debug, Clone)]
pub struct TrainingSample {
    pub features: [f64; FEATURE_COUNT],
    pub label: u8, // 0 = benign, 1 = malware
}

/// Hyperparameters for Random Forest training.
#[derive(Debug, Clone)]
pub struct ForestParams {
    /// Number of trees in the forest.
    pub n_estimators: usize,
    /// Maximum tree depth (0 = unlimited).
    pub max_depth: usize,
    /// Minimum samples in a leaf node.
    pub min_samples_leaf: usize,
    /// Number of features to consider at each split (sqrt(13) ≈ 4).
    pub max_features: usize,
    /// Random seed for reproducibility.
    pub seed: u64,
    /// Classification threshold for the forest.
    pub threshold: f64,
}

impl Default for ForestParams {
    fn default() -> Self {
        Self {
            n_estimators: 100,
            max_depth: 10,
            min_samples_leaf: 5,
            max_features: 4,
            seed: 42,
            threshold: 0.5,
        }
    }
}

/// Train a Random Forest from labelled samples.
///
/// Uses CART with Gini impurity, bootstrap sampling, and feature bagging.
/// Trees are built in parallel using rayon.
pub fn train_forest(samples: &[TrainingSample], params: &ForestParams) -> Result<RandomForest> {
    if samples.is_empty() {
        return Err(RustGuardError::Config("no training samples".into()));
    }
    if params.n_estimators == 0 {
        return Err(RustGuardError::Config(
            "n_estimators must be > 0".into(),
        ));
    }

    let n = samples.len();

    // Pre-sort indices by each feature for efficient split finding.
    let sorted_indices = presort(samples);

    let trees: Vec<DecisionTree> = (0..params.n_estimators)
        .into_par_iter()
        .map(|tree_idx| {
            let mut rng = StdRng::seed_from_u64(params.seed.wrapping_add(tree_idx as u64));

            // Bootstrap sample (sampling with replacement).
            let bag: Vec<usize> = (0..n).map(|_| rng.gen_range(0..n)).collect();

            // Build tree on this bootstrap sample.
            let mut nodes = Vec::new();
            build_node(
                samples,
                &bag,
                &sorted_indices,
                params,
                0,
                &mut nodes,
                &mut rng,
            );
            DecisionTree { nodes }
        })
        .collect();

    Ok(RandomForest {
        trees,
        threshold: params.threshold,
        version: format!("trained-rf-{}", params.n_estimators),
    })
}

/// Pre-sort sample indices by each feature value.
fn presort(samples: &[TrainingSample]) -> Vec<Vec<usize>> {
    (0..FEATURE_COUNT)
        .map(|f| {
            let mut indices: Vec<usize> = (0..samples.len()).collect();
            indices.sort_by(|&a, &b| {
                samples[a].features[f]
                    .partial_cmp(&samples[b].features[f])
                    .unwrap_or(std::cmp::Ordering::Equal)
            });
            indices
        })
        .collect()
}

/// Recursively build a decision tree node.
///
/// `indices` are the sample indices in this node's partition.
/// Returns the index of the created node in `nodes`.
fn build_node(
    samples: &[TrainingSample],
    indices: &[usize],
    sorted_indices: &[Vec<usize>],
    params: &ForestParams,
    depth: usize,
    nodes: &mut Vec<DecisionNode>,
    rng: &mut StdRng,
) -> usize {
    let n = indices.len();

    // Count positives.
    let pos = indices.iter().filter(|&&i| samples[i].label == 1).count();
    let neg = n - pos;
    let score = if n > 0 { pos as f64 / n as f64 } else { 0.0 };

    // Stopping conditions: pure node, too few samples, max depth reached.
    if pos == 0 || neg == 0 || n < 2 * params.min_samples_leaf || (params.max_depth > 0 && depth >= params.max_depth) {
        let idx = nodes.len();
        nodes.push(DecisionNode::Leaf { score });
        return idx;
    }

    // Select random subset of features.
    let feature_subset = sample_features(params.max_features, rng);

    // Find best split across selected features.
    let best = find_best_split(samples, indices, sorted_indices, &feature_subset, params);

    match best {
        None => {
            // No valid split found.
            let idx = nodes.len();
            nodes.push(DecisionNode::Leaf { score });
            idx
        }
        Some((feat, threshold, left_indices, right_indices)) => {
            // Reserve a slot for this split node.
            let node_idx = nodes.len();
            nodes.push(DecisionNode::Leaf { score: 0.0 }); // placeholder

            let left_child = build_node(
                samples,
                &left_indices,
                sorted_indices,
                params,
                depth + 1,
                nodes,
                rng,
            );
            let right_child = build_node(
                samples,
                &right_indices,
                sorted_indices,
                params,
                depth + 1,
                nodes,
                rng,
            );

            nodes[node_idx] = DecisionNode::Split {
                feature_idx: feat,
                threshold,
                left: left_child,
                right: right_child,
            };
            node_idx
        }
    }
}

/// Find the best split across a set of features.
/// Returns `(feature_idx, threshold, left_indices, right_indices)`.
fn find_best_split(
    samples: &[TrainingSample],
    indices: &[usize],
    sorted_indices: &[Vec<usize>],
    feature_subset: &[usize],
    params: &ForestParams,
) -> Option<(usize, f64, Vec<usize>, Vec<usize>)> {
    let n = indices.len();
    let min_leaf = params.min_samples_leaf;

    // Build a membership set for fast lookup.
    let mut in_node = vec![false; samples.len()];
    for &i in indices {
        in_node[i] = true;
    }

    let total_pos = indices.iter().filter(|&&i| samples[i].label == 1).count();
    let total_neg = n - total_pos;
    let parent_gini = gini(total_pos, total_neg);

    let mut best_gain = 0.0;
    let mut best: Option<(usize, f64, Vec<usize>, Vec<usize>)> = None;

    for &feat in feature_subset {
        // Walk through pre-sorted indices for this feature, keeping only those in our node.
        let node_sorted: Vec<usize> = sorted_indices[feat]
            .iter()
            .copied()
            .filter(|&i| in_node[i])
            .collect();

        let mut left_pos = 0usize;
        let mut left_neg = 0usize;

        for i in 0..node_sorted.len() - 1 {
            let idx = node_sorted[i];
            if samples[idx].label == 1 {
                left_pos += 1;
            } else {
                left_neg += 1;
            }

            let left_n = i + 1;
            let right_n = n - left_n;

            // Skip if either side would be too small.
            if left_n < min_leaf || right_n < min_leaf {
                continue;
            }

            let val = samples[idx].features[feat];
            let next_val = samples[node_sorted[i + 1]].features[feat];

            // Only consider split if values differ.
            if (next_val - val).abs() < f64::EPSILON {
                continue;
            }

            let right_pos = total_pos - left_pos;
            let right_neg = total_neg - left_neg;

            let left_gini = gini(left_pos, left_neg);
            let right_gini = gini(right_pos, right_neg);

            let weighted = (left_n as f64 * left_gini + right_n as f64 * right_gini) / n as f64;
            let gain = parent_gini - weighted;

            if gain > best_gain {
                best_gain = gain;
                let threshold = (val + next_val) / 2.0;
                let (left_idx, right_idx): (Vec<usize>, Vec<usize>) = indices
                    .iter()
                    .copied()
                    .partition(|&si| samples[si].features[feat] <= threshold);
                best = Some((feat, threshold, left_idx, right_idx));
            }
        }
    }

    best
}

/// Gini impurity for a binary split.
fn gini(pos: usize, neg: usize) -> f64 {
    let total = (pos + neg) as f64;
    if total == 0.0 {
        return 0.0;
    }
    let p = pos as f64 / total;
    let q = neg as f64 / total;
    1.0 - p * p - q * q
}

/// Randomly select `k` distinct feature indices from [0, FEATURE_COUNT).
fn sample_features(k: usize, rng: &mut StdRng) -> Vec<usize> {
    let mut all: Vec<usize> = (0..FEATURE_COUNT).collect();
    all.shuffle(rng);
    all.truncate(k.min(FEATURE_COUNT));
    all
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_sample(features: [f64; FEATURE_COUNT], label: u8) -> TrainingSample {
        TrainingSample { features, label }
    }

    fn simple_dataset() -> Vec<TrainingSample> {
        // Linearly separable on feature[0]: < 5 → benign, >= 5 → malware
        let mut samples = Vec::new();
        for i in 0..50 {
            let mut f = [0.0; FEATURE_COUNT];
            f[0] = i as f64 * 0.1; // 0..5
            f[1] = 3.0;
            samples.push(make_sample(f, 0));
        }
        for i in 0..50 {
            let mut f = [0.0; FEATURE_COUNT];
            f[0] = 5.0 + i as f64 * 0.1; // 5..10
            f[1] = 7.0;
            samples.push(make_sample(f, 1));
        }
        samples
    }

    #[test]
    fn gini_pure_node() {
        assert_eq!(gini(10, 0), 0.0);
        assert_eq!(gini(0, 10), 0.0);
    }

    #[test]
    fn gini_balanced() {
        let g = gini(50, 50);
        assert!((g - 0.5).abs() < 1e-10);
    }

    #[test]
    fn train_empty_fails() {
        let result = train_forest(&[], &ForestParams::default());
        assert!(result.is_err());
    }

    #[test]
    fn train_zero_estimators_fails() {
        let samples = simple_dataset();
        let params = ForestParams {
            n_estimators: 0,
            ..Default::default()
        };
        assert!(train_forest(&samples, &params).is_err());
    }

    #[test]
    fn train_simple_separable() {
        let samples = simple_dataset();
        let params = ForestParams {
            n_estimators: 30,
            max_depth: 5,
            min_samples_leaf: 2,
            max_features: FEATURE_COUNT, // use all features so feature[0] is always considered
            seed: 42,
            threshold: 0.5,
        };
        let forest = train_forest(&samples, &params).unwrap();
        assert_eq!(forest.trees.len(), 30);

        // Should correctly classify extremes
        let mut benign = [0.0; FEATURE_COUNT];
        benign[0] = 1.0;
        assert!(forest.predict(&benign) < 0.5, "benign should score < 0.5, got {}", forest.predict(&benign));

        let mut malware = [0.0; FEATURE_COUNT];
        malware[0] = 9.0;
        assert!(forest.predict(&malware) > 0.5, "malware should score > 0.5, got {}", forest.predict(&malware));
    }

    #[test]
    fn train_single_tree() {
        let samples = simple_dataset();
        let params = ForestParams {
            n_estimators: 1,
            max_depth: 3,
            min_samples_leaf: 1,
            max_features: 13,
            seed: 0,
            threshold: 0.5,
        };
        let forest = train_forest(&samples, &params).unwrap();
        assert_eq!(forest.trees.len(), 1);
        assert!(!forest.trees[0].nodes.is_empty());
    }

    #[test]
    fn train_pure_dataset() {
        // All same label → single leaf
        let samples: Vec<_> = (0..20)
            .map(|i| {
                let mut f = [0.0; FEATURE_COUNT];
                f[0] = i as f64;
                make_sample(f, 1)
            })
            .collect();
        let params = ForestParams {
            n_estimators: 3,
            max_depth: 5,
            ..Default::default()
        };
        let forest = train_forest(&samples, &params).unwrap();
        // All trees should be single leaves
        for tree in &forest.trees {
            assert_eq!(tree.nodes.len(), 1);
            if let DecisionNode::Leaf { score } = &tree.nodes[0] {
                assert!((*score - 1.0).abs() < f64::EPSILON);
            } else {
                panic!("expected leaf for pure dataset");
            }
        }
    }

    #[test]
    fn model_output_is_valid() {
        let samples = simple_dataset();
        let params = ForestParams {
            n_estimators: 5,
            max_depth: 4,
            ..Default::default()
        };
        let forest = train_forest(&samples, &params).unwrap();
        crate::scanner::ml_model::validate_model(&forest).unwrap();
    }

    #[test]
    fn presort_produces_sorted_indices() {
        let samples = simple_dataset();
        let sorted = presort(&samples);
        assert_eq!(sorted.len(), FEATURE_COUNT);
        for f in 0..FEATURE_COUNT {
            for w in sorted[f].windows(2) {
                assert!(samples[w[0]].features[f] <= samples[w[1]].features[f]);
            }
        }
    }

    #[test]
    fn sample_features_has_correct_count() {
        let mut rng = StdRng::seed_from_u64(0);
        let feats = sample_features(4, &mut rng);
        assert_eq!(feats.len(), 4);
        // All unique
        let mut sorted = feats.clone();
        sorted.sort();
        sorted.dedup();
        assert_eq!(sorted.len(), 4);
    }

    #[test]
    fn deterministic_with_same_seed() {
        let samples = simple_dataset();
        let params = ForestParams {
            n_estimators: 5,
            max_depth: 4,
            seed: 123,
            ..Default::default()
        };
        let f1 = train_forest(&samples, &params).unwrap();
        let f2 = train_forest(&samples, &params).unwrap();

        let test = [3.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0, 0.0];
        assert_eq!(f1.predict(&test), f2.predict(&test));
    }
}
