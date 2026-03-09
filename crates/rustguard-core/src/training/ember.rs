use crate::error::{Result, RustGuardError};
use crate::scanner::features::FEATURE_COUNT;
use std::io::{BufRead, BufReader, Read};
use std::path::Path;

use super::trainer::TrainingSample;

/// Known suspicious Win32 API imports (must match features.rs).
const SUSPICIOUS_IMPORTS: &[&str] = &[
    "VirtualAlloc",
    "VirtualAllocEx",
    "VirtualProtect",
    "VirtualProtectEx",
    "WriteProcessMemory",
    "CreateRemoteThread",
    "NtUnmapViewOfSection",
    "QueueUserAPC",
    "SetThreadContext",
    "ResumeThread",
    "IsDebuggerPresent",
    "CheckRemoteDebuggerPresent",
    "NtQueryInformationProcess",
];

/// Known packer section names (must match features.rs).
const PACKER_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".themida", ".aspack", ".adata", ".nsp0", ".nsp1",
];

/// Load EMBER samples from a plain .jsonl file (one JSON object per line).
///
/// Each line is a JSON object with EMBER feature format.
/// `label`: 0 = benign, 1 = malware (lines with label=-1 are skipped).
/// `max_samples`: limit number of samples loaded (None = load all).
pub fn load_ember_jsonl(path: &Path, max_samples: Option<usize>) -> Result<Vec<TrainingSample>> {
    let file = std::fs::File::open(path).map_err(|e| RustGuardError::io(path, e))?;
    let reader = BufReader::new(file);
    load_from_reader(reader, max_samples, path)
}

/// Load EMBER samples from a gzip-compressed .jsonl.gz file.
pub fn load_ember_gz(path: &Path, max_samples: Option<usize>) -> Result<Vec<TrainingSample>> {
    let file = std::fs::File::open(path).map_err(|e| RustGuardError::io(path, e))?;
    let decoder = flate2::read::GzDecoder::new(file);
    let reader = BufReader::new(decoder);
    load_from_reader(reader, max_samples, path)
}

fn load_from_reader<R: Read>(
    reader: BufReader<R>,
    max_samples: Option<usize>,
    source_path: &Path,
) -> Result<Vec<TrainingSample>> {
    let mut samples = Vec::new();
    let mut skipped = 0u64;

    for (line_num, line) in reader.lines().enumerate() {
        if let Some(max) = max_samples {
            if samples.len() >= max {
                break;
            }
        }

        let line = line.map_err(|e| {
            RustGuardError::Config(format!(
                "error reading {}: line {}: {}",
                source_path.display(),
                line_num + 1,
                e
            ))
        })?;

        let trimmed = line.trim();
        if trimmed.is_empty() {
            continue;
        }

        match parse_ember_line(trimmed) {
            Ok(Some(sample)) => samples.push(sample),
            Ok(None) => {} // label=-1 or unlabelled, skip silently
            Err(_) => {
                skipped += 1;
                if skipped <= 5 {
                    tracing::warn!(
                        line = line_num + 1,
                        "skipping malformed EMBER line in {}",
                        source_path.display()
                    );
                }
            }
        }
    }

    if skipped > 5 {
        tracing::warn!(
            "skipped {} total malformed lines in {}",
            skipped,
            source_path.display()
        );
    }

    tracing::info!(
        "loaded {} EMBER samples from {} (skipped {})",
        samples.len(),
        source_path.display(),
        skipped
    );

    Ok(samples)
}

/// Parse a single EMBER JSON line into a TrainingSample.
/// Returns `Ok(None)` for unlabelled samples (label=-1).
fn parse_ember_line(line: &str) -> std::result::Result<Option<TrainingSample>, String> {
    let json: serde_json::Value =
        serde_json::from_str(line).map_err(|e| format!("bad JSON: {e}"))?;

    // Label: 0=benign, 1=malware, -1=unlabelled (skip)
    let label = json
        .get("label")
        .and_then(|v| v.as_i64())
        .ok_or("missing label")?;

    if label < 0 {
        return Ok(None);
    }
    let label = label as u8;

    let mut features = [0.0; FEATURE_COUNT];

    // [0] file_size_log: log2(general.size + 1)
    let size = json
        .pointer("/general/size")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0);
    features[0] = (size + 1.0).log2();

    // [1] num_sections: len(section.sections)
    let sections = json
        .pointer("/section/sections")
        .and_then(|v| v.as_array())
        .map(|a| a.len())
        .unwrap_or(0);
    features[1] = sections as f64;

    // Gather section entropies and properties
    let mut entropies = Vec::new();
    let mut num_wx = 0u32;
    let mut has_packer = false;

    if let Some(sec_arr) = json.pointer("/section/sections").and_then(|v| v.as_array()) {
        for sec in sec_arr {
            if let Some(ent) = sec.get("entropy").and_then(|v| v.as_f64()) {
                entropies.push(ent);
            }

            // Check W+X via section props string
            if let Some(props) = sec.get("props").and_then(|v| v.as_str()) {
                let has_write = props.contains("MEM_WRITE");
                let has_exec = props.contains("MEM_EXECUTE");
                if has_write && has_exec {
                    num_wx += 1;
                }
            } else if let Some(props_arr) = sec.get("props").and_then(|v| v.as_array()) {
                let has_write = props_arr.iter().any(|p| p.as_str() == Some("MEM_WRITE"));
                let has_exec = props_arr.iter().any(|p| p.as_str() == Some("MEM_EXECUTE"));
                if has_write && has_exec {
                    num_wx += 1;
                }
            }

            // Check packer section names
            if let Some(name) = sec.get("name").and_then(|v| v.as_str()) {
                if PACKER_SECTIONS
                    .iter()
                    .any(|&p| p.eq_ignore_ascii_case(name))
                {
                    has_packer = true;
                }
            }
        }
    }

    // [2] num_imports_total: sum of all import functions
    let mut total_imports = 0usize;
    let mut suspicious_count = 0usize;
    if let Some(imports) = json.get("imports").and_then(|v| v.as_object()) {
        for (_dll, funcs) in imports {
            if let Some(arr) = funcs.as_array() {
                total_imports += arr.len();
                for func in arr {
                    if let Some(name) = func.as_str() {
                        if SUSPICIOUS_IMPORTS.iter().any(|&s| s == name) {
                            suspicious_count += 1;
                        }
                    }
                }
            }
        }
    }
    features[2] = total_imports as f64;

    // [3] suspicious_import_ratio
    features[3] = if total_imports > 0 {
        suspicious_count as f64 / total_imports as f64
    } else {
        0.0
    };

    // [4] max_section_entropy
    features[4] = entropies.iter().cloned().fold(0.0f64, f64::max);

    // [5] mean_section_entropy
    features[5] = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().sum::<f64>() / entropies.len() as f64
    };

    // [6] min_section_entropy
    features[6] = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().cloned().fold(f64::MAX, f64::min)
    };

    // [7] has_tls_callbacks
    let has_tls = json
        .pointer("/general/has_tls")
        .and_then(|v| v.as_bool())
        .or_else(|| {
            json.pointer("/general/has_tls")
                .and_then(|v| v.as_i64())
                .map(|v| v != 0)
        })
        .unwrap_or(false);
    features[7] = if has_tls { 1.0 } else { 0.0 };

    // [8] tls_callback_count (use has_tls as proxy: 0 or 1)
    features[8] = features[7];

    // [9] num_wx_sections
    features[9] = num_wx as f64;

    // [10] has_packer_section
    features[10] = if has_packer { 1.0 } else { 0.0 };

    // [11] few_imports: 1 if 0 < total_imports < 5
    features[11] = if total_imports > 0 && total_imports < 5 {
        1.0
    } else {
        0.0
    };

    // [12] entry_point_in_last_section
    // Compare entry point against last section's VA range
    features[12] = compute_ep_in_last_section(&json, sections);

    Ok(Some(TrainingSample { features, label }))
}

/// Compute whether entry point falls in the last section.
fn compute_ep_in_last_section(json: &serde_json::Value, num_sections: usize) -> f64 {
    if num_sections == 0 {
        return 0.0;
    }

    let entry = json
        .pointer("/general/entry")
        .and_then(|v| v.as_f64())
        .unwrap_or(0.0) as u64;

    let sections = match json.pointer("/section/sections").and_then(|v| v.as_array()) {
        Some(arr) => arr,
        None => return 0.0,
    };

    if let Some(last) = sections.last() {
        let va_start = last
            .get("vaddr")
            .or_else(|| last.get("virtual_address"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as u64;
        let va_size = last
            .get("vsize")
            .or_else(|| last.get("virtual_size"))
            .and_then(|v| v.as_f64())
            .unwrap_or(0.0) as u64;

        if entry >= va_start && entry < va_start + va_size {
            return 1.0;
        }
    }

    0.0
}

#[cfg(test)]
mod tests {
    use super::*;

    fn ember_json_line(label: i64, size: u64, has_tls: bool) -> String {
        format!(
            r#"{{"label":{label},"general":{{"size":{size},"has_tls":{has_tls},"entry":4096}},"section":{{"sections":[{{"name":".text","entropy":6.5,"props":["MEM_EXECUTE","MEM_READ"],"vaddr":4096,"vsize":8192}},{{"name":".data","entropy":3.2,"props":["MEM_WRITE","MEM_READ"],"vaddr":12288,"vsize":4096}}]}},"imports":{{"kernel32.dll":["VirtualAlloc","LoadLibrary","GetProcAddress"]}}}}"#
        )
    }

    #[test]
    fn parse_valid_ember_line() {
        let line = ember_json_line(1, 50000, false);
        let sample = parse_ember_line(&line).unwrap().unwrap();
        assert_eq!(sample.label, 1);
        // file_size_log = log2(50001)
        assert!((sample.features[0] - (50001.0f64).log2()).abs() < 0.01);
        // 2 sections
        assert_eq!(sample.features[1], 2.0);
        // 3 imports total
        assert_eq!(sample.features[2], 3.0);
        // 1/3 suspicious (VirtualAlloc)
        assert!((sample.features[3] - 1.0 / 3.0).abs() < 0.01);
    }

    #[test]
    fn skip_unlabelled_samples() {
        let line = ember_json_line(-1, 1000, false);
        let result = parse_ember_line(&line).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn parse_benign_sample() {
        let line = ember_json_line(0, 100000, false);
        let sample = parse_ember_line(&line).unwrap().unwrap();
        assert_eq!(sample.label, 0);
    }
}
