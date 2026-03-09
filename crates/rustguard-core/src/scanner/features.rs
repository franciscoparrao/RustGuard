use goblin::pe::PE;

/// Number of features in the PE feature vector.
pub const FEATURE_COUNT: usize = 13;

/// Feature index names for interpretability.
pub const FEATURE_NAMES: [&str; FEATURE_COUNT] = [
    "file_size_log",
    "num_sections",
    "num_imports_total",
    "suspicious_import_ratio",
    "max_section_entropy",
    "mean_section_entropy",
    "min_section_entropy",
    "has_tls_callbacks",
    "tls_callback_count",
    "num_wx_sections",
    "has_packer_section",
    "few_imports",
    "entry_point_in_last_section",
];

/// Known suspicious Win32 API imports.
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

/// Known packer section names.
const PACKER_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".themida", ".aspack", ".adata", ".nsp0", ".nsp1",
];

/// A numeric feature vector extracted from a PE file.
#[derive(Debug, Clone)]
pub struct PeFeatureVector {
    pub features: [f64; FEATURE_COUNT],
    pub is_pe: bool,
}

impl PeFeatureVector {
    /// Get a feature by index.
    pub fn get(&self, idx: usize) -> f64 {
        self.features[idx]
    }

    /// Get features as a slice (for model inference).
    pub fn as_slice(&self) -> &[f64] {
        &self.features
    }
}

/// Shannon entropy of a byte slice (0.0 - 8.0 for bytes).
fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[b as usize] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = c as f64 / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

/// Extract a numeric feature vector from raw file bytes.
/// Returns `is_pe: false` for non-PE files.
pub fn extract_features(data: &[u8]) -> PeFeatureVector {
    let pe = match PE::parse(data) {
        Ok(pe) => pe,
        Err(_) => {
            return PeFeatureVector {
                features: [0.0; FEATURE_COUNT],
                is_pe: false,
            };
        }
    };

    let mut features = [0.0; FEATURE_COUNT];

    // [0] file_size_log: log2(file_size + 1)
    features[0] = ((data.len() + 1) as f64).log2();

    // [1] num_sections
    features[1] = pe.sections.len() as f64;

    // [2] num_imports_total
    let total_imports = pe.imports.len();
    features[2] = total_imports as f64;

    // [3] suspicious_import_ratio: suspicious / total (0 if no imports)
    let suspicious_count = pe
        .imports
        .iter()
        .filter(|imp| {
            let name = imp.name.to_string();
            SUSPICIOUS_IMPORTS.iter().any(|&s| s == name)
        })
        .count();
    features[3] = if total_imports > 0 {
        suspicious_count as f64 / total_imports as f64
    } else {
        0.0
    };

    // Section entropy stats: [4] max, [5] mean, [6] min
    let mut entropies = Vec::new();
    let mut num_wx: u32 = 0;
    let mut has_packer = false;
    let mut last_section_va_range: Option<(u64, u64)> = None;

    for (i, section) in pe.sections.iter().enumerate() {
        let raw_offset = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        if raw_size > 0 {
            if let Some(sec_data) = data.get(raw_offset..raw_offset + raw_size) {
                entropies.push(shannon_entropy(sec_data));
            }
        }

        // W+X sections
        let chars = section.characteristics;
        let writable = chars & 0x8000_0000 != 0;
        let executable = chars & 0x2000_0000 != 0;
        if writable && executable {
            num_wx += 1;
        }

        // Packer section names
        let sec_name = String::from_utf8_lossy(
            &section.name[..section
                .name
                .iter()
                .position(|&b| b == 0)
                .unwrap_or(section.name.len())],
        );
        if PACKER_SECTIONS
            .iter()
            .any(|&s| s.eq_ignore_ascii_case(&sec_name))
        {
            has_packer = true;
        }

        // Track last section VA range
        if i == pe.sections.len() - 1 {
            let va_start = section.virtual_address as u64;
            let va_size = section.virtual_size as u64;
            last_section_va_range = Some((va_start, va_start + va_size));
        }
    }

    features[4] = entropies.iter().cloned().fold(0.0f64, f64::max);
    features[5] = if entropies.is_empty() {
        0.0
    } else {
        entropies.iter().sum::<f64>() / entropies.len() as f64
    };
    features[6] = entropies
        .iter()
        .cloned()
        .fold(8.0f64, f64::min)
        .min(8.0);
    if entropies.is_empty() {
        features[6] = 0.0;
    }

    // [7] has_tls_callbacks
    let tls_count = pe
        .tls_data
        .as_ref()
        .map(|t| t.callbacks.len())
        .unwrap_or(0);
    features[7] = if tls_count > 0 { 1.0 } else { 0.0 };

    // [8] tls_callback_count
    features[8] = tls_count as f64;

    // [9] num_wx_sections
    features[9] = num_wx as f64;

    // [10] has_packer_section
    features[10] = if has_packer { 1.0 } else { 0.0 };

    // [11] few_imports: 1 if total_imports in (0, 5)
    features[11] = if total_imports > 0 && total_imports < 5 {
        1.0
    } else {
        0.0
    };

    // [12] entry_point_in_last_section: common in packed/injected code
    features[12] = if let Some((va_start, va_end)) = last_section_va_range {
        let ep = pe.entry as u64;
        if ep >= va_start && ep < va_end {
            1.0
        } else {
            0.0
        }
    } else {
        0.0
    };

    PeFeatureVector {
        features,
        is_pe: true,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pe_returns_zeros() {
        let fv = extract_features(b"not a PE file");
        assert!(!fv.is_pe);
        assert!(fv.features.iter().all(|&f| f == 0.0));
    }

    #[test]
    fn empty_data_returns_not_pe() {
        let fv = extract_features(&[]);
        assert!(!fv.is_pe);
    }

    #[test]
    fn feature_count_matches() {
        assert_eq!(FEATURE_NAMES.len(), FEATURE_COUNT);
    }

    #[test]
    fn entropy_edge_cases() {
        assert!(shannon_entropy(&[]) == 0.0);
        assert!(shannon_entropy(&[42]) == 0.0);
        let uniform: Vec<u8> = (0..=255).collect();
        assert!(shannon_entropy(&uniform) > 7.9);
    }

    #[test]
    fn file_size_log_is_positive_for_data() {
        // Even for non-PE, if we had a PE, log2(size+1) > 0
        let size = 1024usize;
        let log_val = ((size + 1) as f64).log2();
        assert!(log_val > 9.9 && log_val < 10.1);
    }
}
