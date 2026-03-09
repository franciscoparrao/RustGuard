use crate::error::{Result, RustGuardError};
use aes_gcm::aead::{Aead, KeyInit, OsRng};
use aes_gcm::{Aes256Gcm, Key, Nonce};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs;
use std::path::{Path, PathBuf};
use uuid::Uuid;

const KEY_FILE: &str = ".vault.key";
const MANIFEST_FILE: &str = "manifest.json";
const NONCE_SIZE: usize = 12;

/// Entry in the quarantine manifest.
#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineEntry {
    pub id: String,
    pub original_path: PathBuf,
    pub file_name: String,
    pub sha256: String,
    pub file_size: u64,
    pub threat_name: String,
    pub quarantined_at: DateTime<Utc>,
}

/// Manifest containing all quarantine entries.
#[derive(Debug, Clone, Serialize, Deserialize, Default)]
pub struct Manifest {
    pub entries: Vec<QuarantineEntry>,
}

/// Encrypted quarantine vault.
pub struct QuarantineVault {
    vault_dir: PathBuf,
    key: Key<Aes256Gcm>,
}

impl QuarantineVault {
    /// Open or create a quarantine vault at the given directory.
    pub fn open(vault_dir: &Path) -> Result<Self> {
        fs::create_dir_all(vault_dir)
            .map_err(|e| RustGuardError::io(vault_dir, e))?;

        let key_path = vault_dir.join(KEY_FILE);
        let key = if key_path.exists() {
            let key_bytes = fs::read(&key_path)
                .map_err(|e| RustGuardError::io(&key_path, e))?;
            if key_bytes.len() != 32 {
                return Err(RustGuardError::Encryption(
                    "invalid key file size".into(),
                ));
            }
            *Key::<Aes256Gcm>::from_slice(&key_bytes)
        } else {
            let mut key_bytes = [0u8; 32];
            OsRng.fill_bytes(&mut key_bytes);
            fs::write(&key_path, &key_bytes)
                .map_err(|e| RustGuardError::io(&key_path, e))?;
            *Key::<Aes256Gcm>::from_slice(&key_bytes)
        };

        Ok(Self {
            vault_dir: vault_dir.to_path_buf(),
            key,
        })
    }

    /// Read the manifest file.
    pub fn load_manifest(&self) -> Result<Manifest> {
        let path = self.vault_dir.join(MANIFEST_FILE);
        if !path.exists() {
            return Ok(Manifest::default());
        }
        let content = fs::read_to_string(&path)
            .map_err(|e| RustGuardError::io(&path, e))?;
        serde_json::from_str(&content)
            .map_err(|e| RustGuardError::Quarantine(e.to_string()))
    }

    /// Write the manifest file.
    fn save_manifest(&self, manifest: &Manifest) -> Result<()> {
        let path = self.vault_dir.join(MANIFEST_FILE);
        let json = serde_json::to_string_pretty(manifest)
            .map_err(|e| RustGuardError::Quarantine(e.to_string()))?;
        fs::write(&path, json).map_err(|e| RustGuardError::io(&path, e))
    }

    /// Quarantine a file: encrypt it and move it to the vault.
    pub fn quarantine(
        &self,
        file_path: &Path,
        sha256: &str,
        threat_name: &str,
    ) -> Result<String> {
        let data = fs::read(file_path).map_err(|e| RustGuardError::io(file_path, e))?;
        let file_size = data.len() as u64;
        let file_name = file_path
            .file_name()
            .and_then(|n| n.to_str())
            .unwrap_or("unknown")
            .to_string();

        let id = Uuid::new_v4().to_string();

        // Encrypt with AES-256-GCM
        let cipher = Aes256Gcm::new(&self.key);
        let mut nonce_bytes = [0u8; NONCE_SIZE];
        OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, data.as_ref())
            .map_err(|e| RustGuardError::Encryption(e.to_string()))?;

        // Write encrypted file: nonce (12 bytes) || ciphertext
        let vault_file = self.vault_dir.join(&id);
        let mut encrypted = Vec::with_capacity(NONCE_SIZE + ciphertext.len());
        encrypted.extend_from_slice(&nonce_bytes);
        encrypted.extend_from_slice(&ciphertext);
        fs::write(&vault_file, &encrypted)
            .map_err(|e| RustGuardError::io(&vault_file, e))?;

        // Remove original file
        fs::remove_file(file_path).map_err(|e| RustGuardError::io(file_path, e))?;

        // Update manifest
        let mut manifest = self.load_manifest()?;
        manifest.entries.push(QuarantineEntry {
            id: id.clone(),
            original_path: file_path.to_path_buf(),
            file_name,
            sha256: sha256.to_string(),
            file_size,
            threat_name: threat_name.to_string(),
            quarantined_at: Utc::now(),
        });
        self.save_manifest(&manifest)?;

        Ok(id)
    }

    /// Restore a quarantined file to its original location.
    pub fn restore(&self, id: &str) -> Result<PathBuf> {
        let manifest = self.load_manifest()?;
        let entry = manifest
            .entries
            .iter()
            .find(|e| e.id == id)
            .ok_or_else(|| {
                RustGuardError::Quarantine(format!("entry not found: {id}"))
            })?
            .clone();

        // Validate restore path to prevent path traversal attacks
        Self::validate_restore_path(&entry.original_path)?;

        let vault_file = self.vault_dir.join(id);
        let encrypted = fs::read(&vault_file)
            .map_err(|e| RustGuardError::io(&vault_file, e))?;

        if encrypted.len() < NONCE_SIZE {
            return Err(RustGuardError::Encryption(
                "encrypted file too small".into(),
            ));
        }

        let nonce = Nonce::from_slice(&encrypted[..NONCE_SIZE]);
        let ciphertext = &encrypted[NONCE_SIZE..];

        let cipher = Aes256Gcm::new(&self.key);
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|e| RustGuardError::Encryption(e.to_string()))?;

        // Restore to original path
        if let Some(parent) = entry.original_path.parent() {
            fs::create_dir_all(parent)
                .map_err(|e| RustGuardError::io(parent, e))?;
        }
        fs::write(&entry.original_path, &plaintext)
            .map_err(|e| RustGuardError::io(&entry.original_path, e))?;

        // Remove vault file and update manifest
        fs::remove_file(&vault_file)
            .map_err(|e| RustGuardError::io(&vault_file, e))?;

        let mut manifest = self.load_manifest()?;
        manifest.entries.retain(|e| e.id != id);
        self.save_manifest(&manifest)?;

        Ok(entry.original_path)
    }

    /// Permanently delete a quarantined file.
    pub fn delete(&self, id: &str) -> Result<()> {
        let manifest = self.load_manifest()?;
        if !manifest.entries.iter().any(|e| e.id == id) {
            return Err(RustGuardError::Quarantine(format!(
                "entry not found: {id}"
            )));
        }

        let vault_file = self.vault_dir.join(id);
        if vault_file.exists() {
            fs::remove_file(&vault_file)
                .map_err(|e| RustGuardError::io(&vault_file, e))?;
        }

        let mut manifest = self.load_manifest()?;
        manifest.entries.retain(|e| e.id != id);
        self.save_manifest(&manifest)?;

        Ok(())
    }

    /// Validate that a restore path is safe (no path traversal components).
    fn validate_restore_path(path: &Path) -> Result<()> {
        for component in path.components() {
            if matches!(component, std::path::Component::ParentDir) {
                return Err(RustGuardError::Quarantine(format!(
                    "restore path contains '..' component, refusing to restore to: {}",
                    path.display()
                )));
            }
        }
        Ok(())
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use tempfile::TempDir;

    #[test]
    fn test_quarantine_and_restore() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let test_file = tmp.path().join("malware.txt");

        let original_content = b"this is test malware content";
        fs::write(&test_file, original_content).unwrap();

        let vault = QuarantineVault::open(&vault_dir).unwrap();

        // Quarantine the file
        let id = vault
            .quarantine(&test_file, "abc123", "TestMalware")
            .unwrap();
        assert!(!test_file.exists(), "original should be deleted");

        // Check manifest
        let manifest = vault.load_manifest().unwrap();
        assert_eq!(manifest.entries.len(), 1);
        assert_eq!(manifest.entries[0].threat_name, "TestMalware");

        // Restore
        let restored = vault.restore(&id).unwrap();
        assert_eq!(restored, test_file);
        assert_eq!(fs::read(&test_file).unwrap(), original_content);

        // Manifest should be empty
        let manifest = vault.load_manifest().unwrap();
        assert!(manifest.entries.is_empty());
    }

    #[test]
    fn test_restore_rejects_path_traversal() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let test_file = tmp.path().join("malware.txt");

        fs::write(&test_file, b"malware content").unwrap();

        let vault = QuarantineVault::open(&vault_dir).unwrap();
        let id = vault
            .quarantine(&test_file, "abc123", "TestMalware")
            .unwrap();

        // Tamper with manifest: inject path traversal
        let mut manifest = vault.load_manifest().unwrap();
        manifest.entries[0].original_path = PathBuf::from("/tmp/../../../etc/passwd");
        let manifest_path = vault_dir.join("manifest.json");
        let json = serde_json::to_string_pretty(&manifest).unwrap();
        fs::write(&manifest_path, json).unwrap();

        let result = vault.restore(&id);
        assert!(result.is_err());
        let err = result.unwrap_err().to_string();
        assert!(err.contains(".."), "expected path traversal error, got: {err}");
    }

    #[test]
    fn test_validate_restore_path_allows_absolute() {
        // Absolute paths without .. are fine
        let result = QuarantineVault::validate_restore_path(Path::new("/home/user/file.txt"));
        assert!(result.is_ok());
    }

    #[test]
    fn test_validate_restore_path_rejects_dotdot() {
        let result = QuarantineVault::validate_restore_path(Path::new("/tmp/../../etc/shadow"));
        assert!(result.is_err());
    }

    #[test]
    fn test_restore_nonexistent_id() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let vault = QuarantineVault::open(&vault_dir).unwrap();

        let result = vault.restore("nonexistent-id");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }

    #[test]
    fn test_delete_nonexistent_id() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let vault = QuarantineVault::open(&vault_dir).unwrap();

        let result = vault.delete("nonexistent-id");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("not found"));
    }

    #[test]
    fn test_quarantine_and_delete() {
        let tmp = TempDir::new().unwrap();
        let vault_dir = tmp.path().join("vault");
        let test_file = tmp.path().join("malware.txt");

        fs::write(&test_file, b"malware").unwrap();

        let vault = QuarantineVault::open(&vault_dir).unwrap();
        let id = vault
            .quarantine(&test_file, "abc123", "TestMalware")
            .unwrap();

        vault.delete(&id).unwrap();

        let manifest = vault.load_manifest().unwrap();
        assert!(manifest.entries.is_empty());
        assert!(!vault_dir.join(&id).exists());
    }
}
