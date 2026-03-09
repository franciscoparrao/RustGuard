use rustguard_core::config::Config;
use rustguard_core::database::SignatureDb;
use rustguard_core::scanner::hash::HashDetector;
use rustguard_core::scanner::ScanOrchestrator;
use sha2::{Digest, Sha256};
use std::sync::Arc;
use tempfile::TempDir;

/// Safe test content that simulates a "malicious" file without triggering
/// the host system's antivirus (which would block the real EICAR string).
const TEST_MALWARE: &[u8] = b"RUSTGUARD-TEST-MALWARE-SAMPLE-DO-NOT-DELETE";

#[test]
fn test_detection_end_to_end() {
    let tmp = TempDir::new().unwrap();

    // 1. Create test "malware" file
    let malware_path = tmp.path().join("malware.bin");
    std::fs::write(&malware_path, TEST_MALWARE).unwrap();

    // 2. Build signature database with its hash
    let hash = hex::encode(Sha256::digest(TEST_MALWARE));
    let hash_source = tmp.path().join("hashes.txt");
    std::fs::write(&hash_source, format!("{hash}\n")).unwrap();

    let sig_path = tmp.path().join("hashes.sig");
    let count = SignatureDb::build(&hash_source, &sig_path).unwrap();
    assert_eq!(count, 1);

    // 3. Set up orchestrator with hash detector
    let db = Arc::new(SignatureDb::open(&sig_path).unwrap());
    let config = Config::default();
    let mut orchestrator = ScanOrchestrator::new(config);
    orchestrator.add_detector(Box::new(HashDetector::new(db)));

    // 4. Scan the file
    let results = orchestrator.scan(&malware_path, None).unwrap();
    assert_eq!(results.len(), 1, "Test malware should be detected as a threat");

    let result = &results[0];
    assert!(result.is_threat());
    assert_eq!(result.detections.len(), 1);
    assert_eq!(result.detections[0].detector_name, "hash");
    assert_eq!(result.sha256, hash);
}

#[test]
fn test_clean_file_not_detected() {
    let tmp = TempDir::new().unwrap();

    // 1. Create clean file
    let clean_path = tmp.path().join("clean.txt");
    std::fs::write(&clean_path, b"This is a perfectly safe file.").unwrap();

    // 2. Build signature database with test malware hash only
    let malware_hash = hex::encode(Sha256::digest(TEST_MALWARE));
    let hash_source = tmp.path().join("hashes.txt");
    std::fs::write(&hash_source, format!("{malware_hash}\n")).unwrap();

    let sig_path = tmp.path().join("hashes.sig");
    SignatureDb::build(&hash_source, &sig_path).unwrap();

    // 3. Set up orchestrator
    let db = Arc::new(SignatureDb::open(&sig_path).unwrap());
    let config = Config::default();
    let mut orchestrator = ScanOrchestrator::new(config);
    orchestrator.add_detector(Box::new(HashDetector::new(db)));

    // 4. Scan the clean file — should find no threats
    let results = orchestrator.scan(&clean_path, None).unwrap();
    assert!(results.is_empty(), "Clean file should not be detected");
}

#[test]
fn test_quarantine_and_restore() {
    let tmp = TempDir::new().unwrap();

    // Create test file
    let file_path = tmp.path().join("malware.bin");
    std::fs::write(&file_path, TEST_MALWARE).unwrap();
    let hash = hex::encode(Sha256::digest(TEST_MALWARE));

    // Quarantine
    let vault_dir = tmp.path().join("quarantine");
    let vault = rustguard_core::QuarantineVault::open(&vault_dir).unwrap();
    let id = vault.quarantine(&file_path, &hash, "Test-Threat").unwrap();

    assert!(!file_path.exists(), "file should be removed after quarantine");

    // Verify manifest
    let manifest = vault.load_manifest().unwrap();
    assert_eq!(manifest.entries.len(), 1);
    assert_eq!(manifest.entries[0].threat_name, "Test-Threat");

    // Restore
    let restored = vault.restore(&id).unwrap();
    assert_eq!(restored, file_path);
    assert_eq!(std::fs::read(&file_path).unwrap(), TEST_MALWARE);
}

#[test]
fn test_directory_scan() {
    let tmp = TempDir::new().unwrap();

    // Create multiple files, only one is "malicious"
    std::fs::write(tmp.path().join("safe1.txt"), b"safe content 1").unwrap();
    std::fs::write(tmp.path().join("safe2.txt"), b"safe content 2").unwrap();
    std::fs::write(tmp.path().join("malware.bin"), TEST_MALWARE).unwrap();

    // Build sig DB
    let hash = hex::encode(Sha256::digest(TEST_MALWARE));
    let hash_source = tmp.path().join("hashes.txt");
    std::fs::write(&hash_source, format!("{hash}\n")).unwrap();
    let sig_path = tmp.path().join("hashes.sig");
    SignatureDb::build(&hash_source, &sig_path).unwrap();

    // Scan entire directory
    let db = Arc::new(SignatureDb::open(&sig_path).unwrap());
    let config = Config::default();
    let mut orchestrator = ScanOrchestrator::new(config);
    orchestrator.add_detector(Box::new(HashDetector::new(db)));

    let results = orchestrator.scan(tmp.path(), None).unwrap();

    // Should detect only the malware file (hashes.txt and sig file won't match)
    assert_eq!(results.len(), 1);
    assert!(results[0].path.ends_with("malware.bin"));
}
