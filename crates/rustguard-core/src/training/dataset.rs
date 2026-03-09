use crate::error::{Result, RustGuardError};
use crate::scanner::features::FEATURE_COUNT;
use crate::scanner::ml_model::RandomForest;
use rand::rngs::StdRng;
use rand::seq::SliceRandom;
use rand::SeedableRng;
use std::io::{BufRead, Write};
use std::path::Path;

use super::trainer::TrainingSample;

/// Evaluation metrics for a binary classifier.
#[derive(Debug, Clone)]
pub struct Metrics {
    pub accuracy: f64,
    pub precision: f64,
    pub recall: f64,
    pub f1: f64,
    pub total: usize,
}

/// Load training samples from a CSV file.
///
/// Expected format: 13 numeric columns + label (0/1), one sample per line.
/// Lines starting with `#` or empty lines are skipped.
/// An optional header line starting with a letter is also skipped.
pub fn load_csv(path: &Path) -> Result<Vec<TrainingSample>> {
    let file = std::fs::File::open(path).map_err(|e| RustGuardError::io(path, e))?;
    let reader = std::io::BufReader::new(file);
    let mut samples = Vec::new();

    for (line_num, line) in reader.lines().enumerate() {
        let line = line.map_err(|e| RustGuardError::io(path, e))?;
        let trimmed = line.trim();

        // Skip empty lines and comments.
        if trimmed.is_empty() || trimmed.starts_with('#') {
            continue;
        }

        // Skip header line (starts with a letter).
        if line_num == 0 && trimmed.bytes().next().map_or(false, |b| b.is_ascii_alphabetic()) {
            continue;
        }

        let parts: Vec<&str> = trimmed.split(',').collect();
        if parts.len() < FEATURE_COUNT + 1 {
            tracing::warn!(line = line_num + 1, "skipping short CSV line");
            continue;
        }

        let mut features = [0.0; FEATURE_COUNT];
        let mut ok = true;
        for (i, part) in parts[..FEATURE_COUNT].iter().enumerate() {
            match part.trim().parse::<f64>() {
                Ok(v) => features[i] = v,
                Err(_) => {
                    tracing::warn!(line = line_num + 1, col = i, "skipping line: bad float");
                    ok = false;
                    break;
                }
            }
        }
        if !ok {
            continue;
        }

        let label = match parts[FEATURE_COUNT].trim().parse::<u8>() {
            Ok(v) if v <= 1 => v,
            _ => {
                tracing::warn!(line = line_num + 1, "skipping line: bad label");
                continue;
            }
        };

        samples.push(TrainingSample { features, label });
    }

    Ok(samples)
}

/// Save training samples to a CSV file.
///
/// Writes a header line followed by one line per sample.
pub fn save_csv(samples: &[TrainingSample], path: &Path) -> Result<()> {
    use crate::scanner::features::FEATURE_NAMES;

    let mut file = std::fs::File::create(path).map_err(|e| RustGuardError::io(path, e))?;

    // Header.
    let header = FEATURE_NAMES.join(",") + ",label\n";
    file.write_all(header.as_bytes())
        .map_err(|e| RustGuardError::io(path, e))?;

    for sample in samples {
        let line: String = sample
            .features
            .iter()
            .map(|f| format!("{:.6}", f))
            .collect::<Vec<_>>()
            .join(",")
            + &format!(",{}\n", sample.label);
        file.write_all(line.as_bytes())
            .map_err(|e| RustGuardError::io(path, e))?;
    }

    Ok(())
}

/// Split samples into train and test sets.
pub fn train_test_split(
    samples: &[TrainingSample],
    test_ratio: f64,
    seed: u64,
) -> (Vec<TrainingSample>, Vec<TrainingSample>) {
    let mut indices: Vec<usize> = (0..samples.len()).collect();
    let mut rng = StdRng::seed_from_u64(seed);
    indices.shuffle(&mut rng);

    let test_n = (samples.len() as f64 * test_ratio).round() as usize;
    let test_n = test_n.min(samples.len());

    let test: Vec<TrainingSample> = indices[..test_n]
        .iter()
        .map(|&i| samples[i].clone())
        .collect();
    let train: Vec<TrainingSample> = indices[test_n..]
        .iter()
        .map(|&i| samples[i].clone())
        .collect();

    (train, test)
}

/// Evaluate a trained model on test samples.
pub fn evaluate(model: &RandomForest, test_data: &[TrainingSample]) -> Metrics {
    if test_data.is_empty() {
        return Metrics {
            accuracy: 0.0,
            precision: 0.0,
            recall: 0.0,
            f1: 0.0,
            total: 0,
        };
    }

    let mut tp = 0usize;
    let mut fp = 0usize;
    let mut tn = 0usize;
    let mut r#fn = 0usize;

    for sample in test_data {
        let predicted = model.classify(&sample.features);
        let actual = sample.label == 1;

        match (predicted, actual) {
            (true, true) => tp += 1,
            (true, false) => fp += 1,
            (false, true) => r#fn += 1,
            (false, false) => tn += 1,
        }
    }

    let total = test_data.len();
    let accuracy = (tp + tn) as f64 / total as f64;
    let precision = if tp + fp > 0 {
        tp as f64 / (tp + fp) as f64
    } else {
        0.0
    };
    let recall = if tp + r#fn > 0 {
        tp as f64 / (tp + r#fn) as f64
    } else {
        0.0
    };
    let f1 = if precision + recall > 0.0 {
        2.0 * precision * recall / (precision + recall)
    } else {
        0.0
    };

    Metrics {
        accuracy,
        precision,
        recall,
        f1,
        total,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::NamedTempFile;

    fn make_samples() -> Vec<TrainingSample> {
        let mut samples = Vec::new();
        for i in 0..20 {
            let mut f = [0.0; FEATURE_COUNT];
            f[0] = i as f64;
            samples.push(TrainingSample {
                features: f,
                label: if i < 10 { 0 } else { 1 },
            });
        }
        samples
    }

    #[test]
    fn csv_roundtrip() {
        let samples = make_samples();
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path();

        save_csv(&samples, path).unwrap();
        let loaded = load_csv(path).unwrap();

        assert_eq!(loaded.len(), samples.len());
        for (a, b) in samples.iter().zip(loaded.iter()) {
            assert_eq!(a.label, b.label);
            for i in 0..FEATURE_COUNT {
                assert!((a.features[i] - b.features[i]).abs() < 1e-4);
            }
        }
    }

    #[test]
    fn csv_skips_comments_and_empty() {
        let tmp = NamedTempFile::new().unwrap();
        let path = tmp.path();
        let content = format!(
            "# comment\n\n{},1\n",
            vec!["1.0"; FEATURE_COUNT].join(",")
        );
        std::fs::write(path, content).unwrap();

        let loaded = load_csv(path).unwrap();
        assert_eq!(loaded.len(), 1);
        assert_eq!(loaded[0].label, 1);
    }

    #[test]
    fn train_test_split_preserves_count() {
        let samples = make_samples();
        let (train, test) = train_test_split(&samples, 0.3, 42);
        assert_eq!(train.len() + test.len(), samples.len());
        assert!(test.len() >= 5 && test.len() <= 7); // ~30% of 20
    }

    #[test]
    fn evaluate_perfect_model() {
        // Create a trivial forest that always says score=1.0
        use crate::scanner::ml_model::{DecisionNode, DecisionTree};
        let model = RandomForest {
            trees: vec![DecisionTree {
                nodes: vec![DecisionNode::Leaf { score: 1.0 }],
            }],
            threshold: 0.5,
            version: "test".into(),
        };

        // All malware samples
        let test_data: Vec<TrainingSample> = (0..10)
            .map(|_| TrainingSample {
                features: [0.0; FEATURE_COUNT],
                label: 1,
            })
            .collect();

        let metrics = evaluate(&model, &test_data);
        assert_eq!(metrics.accuracy, 1.0);
        assert_eq!(metrics.precision, 1.0);
        assert_eq!(metrics.recall, 1.0);
    }

    #[test]
    fn evaluate_empty_returns_zeros() {
        use crate::scanner::ml_model::{DecisionNode, DecisionTree};
        let model = RandomForest {
            trees: vec![DecisionTree {
                nodes: vec![DecisionNode::Leaf { score: 0.0 }],
            }],
            threshold: 0.5,
            version: "test".into(),
        };
        let metrics = evaluate(&model, &[]);
        assert_eq!(metrics.total, 0);
    }
}
