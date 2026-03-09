use goblin::pe::PE;

/// Result of analyzing a PE file for suspicious indicators.
#[derive(Debug, Clone)]
pub struct PeAnalysisResult {
    pub is_pe: bool,
    pub total_score: u32,
    pub indicators: Vec<PeIndicator>,
}

#[derive(Debug, Clone)]
pub struct PeIndicator {
    pub name: String,
    pub score: u32,
    pub description: String,
}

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

const SUSPICIOUS_SECTIONS: &[&str] = &[
    "UPX0", "UPX1", "UPX2", ".themida", ".aspack", ".adata", ".nsp0", ".nsp1",
];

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

/// Analyze a byte buffer for PE-specific suspicious indicators.
/// Returns `is_pe: false` silently for non-PE files.
pub fn analyze(data: &[u8]) -> PeAnalysisResult {
    let pe = match PE::parse(data) {
        Ok(pe) => pe,
        Err(_) => {
            return PeAnalysisResult {
                is_pe: false,
                total_score: 0,
                indicators: Vec::new(),
            };
        }
    };

    let mut indicators = Vec::new();

    // --- Suspicious imports ---
    for import in &pe.imports {
        let name = import.name.to_string();
        if SUSPICIOUS_IMPORTS.iter().any(|&s| s == name) {
            indicators.push(PeIndicator {
                name: format!("suspicious_import:{name}"),
                score: 15,
                description: format!("Suspicious API import: {name}"),
            });
        }
    }

    // --- Section analysis ---
    for section in &pe.sections {
        let sec_name = String::from_utf8_lossy(
            &section.name[..section.name.iter().position(|&b| b == 0).unwrap_or(section.name.len())],
        )
        .to_string();

        // High entropy sections (packed/encrypted code)
        let raw_offset = section.pointer_to_raw_data as usize;
        let raw_size = section.size_of_raw_data as usize;
        if raw_size > 0 {
            if let Some(sec_data) = data.get(raw_offset..raw_offset + raw_size) {
                let entropy = shannon_entropy(sec_data);
                if entropy > 7.0 {
                    indicators.push(PeIndicator {
                        name: format!("high_entropy:{sec_name}"),
                        score: 25,
                        description: format!(
                            "Section '{sec_name}' has high entropy ({entropy:.2}) — possibly packed/encrypted"
                        ),
                    });
                }
            }
        }

        // Suspicious section names
        if SUSPICIOUS_SECTIONS
            .iter()
            .any(|&s| s.eq_ignore_ascii_case(&sec_name))
        {
            indicators.push(PeIndicator {
                name: format!("suspicious_section:{sec_name}"),
                score: 10,
                description: format!("Suspicious section name: '{sec_name}' (packer signature)"),
            });
        }

        // W+X sections (writable + executable)
        let characteristics = section.characteristics;
        let writable = characteristics & 0x8000_0000 != 0; // IMAGE_SCN_MEM_WRITE
        let executable = characteristics & 0x2000_0000 != 0; // IMAGE_SCN_MEM_EXECUTE
        if writable && executable {
            indicators.push(PeIndicator {
                name: format!("wx_section:{sec_name}"),
                score: 30,
                description: format!(
                    "Section '{sec_name}' is both writable and executable (self-modifying code)"
                ),
            });
        }
    }

    // --- TLS callbacks ---
    if let Some(ref tls) = pe.tls_data {
        if !tls.callbacks.is_empty() {
            indicators.push(PeIndicator {
                name: "tls_callbacks".to_string(),
                score: 20,
                description: "PE has TLS callbacks (anti-debug technique)".to_string(),
            });
        }
    }

    // --- Very few imports (packed executables) ---
    let total_imports = pe.imports.len();
    if total_imports > 0 && total_imports < 5 {
        indicators.push(PeIndicator {
            name: "few_imports".to_string(),
            score: 20,
            description: format!(
                "Very few imports ({total_imports}) — possibly packed executable"
            ),
        });
    }

    let total_score = indicators.iter().map(|i| i.score).sum();

    PeAnalysisResult {
        is_pe: true,
        total_score,
        indicators,
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn non_pe_returns_false() {
        let data = b"This is not a PE file";
        let result = analyze(data);
        assert!(!result.is_pe);
        assert_eq!(result.total_score, 0);
        assert!(result.indicators.is_empty());
    }

    #[test]
    fn entropy_calculation() {
        // All zeros → entropy 0
        let zeros = vec![0u8; 1024];
        assert!(shannon_entropy(&zeros) < 0.001);

        // Random-ish data → high entropy
        let varied: Vec<u8> = (0..=255).cycle().take(1024).collect();
        let e = shannon_entropy(&varied);
        assert!(e > 7.9, "Expected high entropy, got {e}");
    }

    #[test]
    fn empty_data_returns_not_pe() {
        let result = analyze(&[]);
        assert!(!result.is_pe);
    }
}
