use crate::database::{Detection, ThreatInfo, ThreatSeverity};
use crate::scanner::{Detector, ScanContext};
use std::path::Path;
use tracing::{debug, info, warn};

/// Detector that matches files against compiled YARA rules.
pub struct YaraDetector {
    rules: yara_x::Rules,
    rule_count: usize,
}

impl YaraDetector {
    /// Load and compile all `.yar`/`.yara` files from the given directory.
    /// Returns `None` if the directory doesn't exist or contains no rules.
    pub fn new(rules_dir: &Path) -> Option<Self> {
        if !rules_dir.is_dir() {
            info!(?rules_dir, "YARA rules directory not found, skipping");
            return None;
        }

        let mut compiler = yara_x::Compiler::new();
        let mut rule_count = 0;

        let entries = match std::fs::read_dir(rules_dir) {
            Ok(e) => e,
            Err(e) => {
                warn!(?rules_dir, "Failed to read YARA rules directory: {e}");
                return None;
            }
        };

        for entry in entries.flatten() {
            let path = entry.path();
            let ext = path
                .extension()
                .and_then(|e| e.to_str())
                .unwrap_or("");

            if !matches!(ext, "yar" | "yara") {
                continue;
            }

            let source = match std::fs::read_to_string(&path) {
                Ok(s) => s,
                Err(e) => {
                    warn!(?path, "Failed to read YARA rule file: {e}");
                    continue;
                }
            };

            match compiler.add_source(source.as_str()) {
                Ok(_) => {
                    debug!(?path, "Compiled YARA rule file");
                    rule_count += 1;
                }
                Err(e) => {
                    warn!(?path, "Failed to compile YARA rule: {e}");
                }
            }
        }

        if rule_count == 0 {
            info!("No YARA rules loaded");
            return None;
        }

        let rules = compiler.build();
        info!(rule_count, "YARA rules compiled successfully");
        Some(Self { rules, rule_count })
    }

    pub fn rule_count(&self) -> usize {
        self.rule_count
    }
}

impl Detector for YaraDetector {
    fn name(&self) -> &str {
        "yara"
    }

    fn scan(&self, ctx: &ScanContext) -> Option<Detection> {
        let mut scanner = yara_x::Scanner::new(&self.rules);
        let scan_results: yara_x::ScanResults = match scanner.scan(ctx.data) {
            Ok(r) => r,
            Err(e) => {
                debug!(path = ?ctx.path, "YARA scan error: {e}");
                return None;
            }
        };

        let matching: Vec<String> = scan_results
            .matching_rules()
            .map(|rule: yara_x::Rule| rule.identifier().to_string())
            .collect();

        if matching.is_empty() {
            return None;
        }

        let primary = &matching[0];
        Some(Detection {
            detector_name: self.name().to_string(),
            threat: ThreatInfo {
                name: format!("YARA.{primary}"),
                severity: ThreatSeverity::High,
                description: format!(
                    "Matched YARA rule(s): {}",
                    matching.join(", ")
                ),
            },
        })
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn missing_directory_returns_none() {
        let result = YaraDetector::new(Path::new("/nonexistent/yara/rules"));
        assert!(result.is_none());
    }

    #[test]
    fn empty_directory_returns_none() {
        let dir = tempfile::tempdir().unwrap();
        let result = YaraDetector::new(dir.path());
        assert!(result.is_none());
    }

    #[test]
    fn loads_and_matches_rule() {
        let dir = tempfile::tempdir().unwrap();
        let rule_path = dir.path().join("test.yar");
        std::fs::write(
            &rule_path,
            r#"
rule TestRule {
    strings:
        $a = "RUSTGUARD-TEST-MARKER"
    condition:
        $a
}
"#,
        )
        .unwrap();

        let detector = YaraDetector::new(dir.path()).expect("should load rules");
        assert_eq!(detector.rule_count(), 1);

        // Should match
        let data = b"some content with RUSTGUARD-TEST-MARKER inside";
        let sha256 = [0u8; 32];
        let ctx = ScanContext {
            path: Path::new("test.bin"),
            data,
            sha256,
            file_size: data.len() as u64,
        };
        let det = detector.scan(&ctx);
        assert!(det.is_some());
        let det = det.unwrap();
        assert!(det.threat.name.contains("TestRule"));

        // Should not match
        let clean = b"this is clean content";
        let ctx2 = ScanContext {
            path: Path::new("clean.bin"),
            data: clean,
            sha256,
            file_size: clean.len() as u64,
        };
        assert!(detector.scan(&ctx2).is_none());
    }
}
