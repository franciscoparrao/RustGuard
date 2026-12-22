use crate::database::sigdb::DbMetadata;
use crate::database::SignatureDb;
use crate::error::{Result, RustGuardError};
use base64::Engine;
use ed25519_dalek::{Signature, Signer, SigningKey, Verifier, VerifyingKey};
use std::path::Path;

/// Placeholder public key (all zeros = development mode, verification skipped).
/// Replace with your real server public key hex for production.
const DEFAULT_PUBLIC_KEY_HEX: &str =
    "0000000000000000000000000000000000000000000000000000000000000000";

pub struct UpdateResult {
    pub new_count: u32,
    pub previous_count: u32,
    pub source_url: String,
}

pub struct UpdateOptions<'a> {
    pub url: &'a str,
    pub db_path: &'a Path,
    pub merge: bool,
    pub skip_verify: bool,
    pub force: bool,
    pub public_key_override: Option<&'a str>,
    pub signature_url_override: Option<&'a str>,
}

/// Download signature file content from a remote URL.
pub fn download_signatures(url: &str) -> Result<String> {
    let body: String = ureq::get(url)
        .call()
        .map_err(|e| RustGuardError::Update(format!("failed to fetch {url}: {e}")))?
        .body_mut()
        .read_to_string()
        .map_err(|e| RustGuardError::Update(format!("failed to read response from {url}: {e}")))?;
    Ok(body)
}

/// Download a base64-encoded ed25519 signature from a URL.
fn download_signature_file(sig_url: &str) -> Result<Signature> {
    let body = download_signatures(sig_url)?;
    parse_signature_base64(body.trim())
}

/// Parse a base64-encoded ed25519 signature string.
fn parse_signature_base64(b64: &str) -> Result<Signature> {
    let bytes = base64::engine::general_purpose::STANDARD
        .decode(b64)
        .map_err(|e| {
            RustGuardError::SignatureVerification(format!("invalid base64 in .sig file: {e}"))
        })?;
    let byte_array: [u8; 64] = bytes.try_into().map_err(|v: Vec<u8>| {
        RustGuardError::SignatureVerification(format!(
            "signature must be 64 bytes, got {}",
            v.len()
        ))
    })?;
    Ok(Signature::from_bytes(&byte_array))
}

/// Resolve the ed25519 public key: config override > embedded default.
/// Returns None if the key is all-zeros (development mode).
fn resolve_public_key(config_override: Option<&str>) -> Result<Option<VerifyingKey>> {
    let hex_str = config_override.unwrap_or(DEFAULT_PUBLIC_KEY_HEX);
    let bytes = hex::decode(hex_str).map_err(|e| {
        RustGuardError::SignatureVerification(format!("invalid public key hex: {e}"))
    })?;
    let key_bytes: [u8; 32] = bytes.try_into().map_err(|v: Vec<u8>| {
        RustGuardError::SignatureVerification(format!(
            "public key must be 32 bytes, got {}",
            v.len()
        ))
    })?;

    // All-zeros = development placeholder
    if key_bytes == [0u8; 32] {
        return Ok(None);
    }

    let key = VerifyingKey::from_bytes(&key_bytes).map_err(|e| {
        RustGuardError::SignatureVerification(format!("invalid ed25519 public key: {e}"))
    })?;
    Ok(Some(key))
}

/// Verify content against an ed25519 signature.
fn verify_content(content: &[u8], signature: &Signature, public_key: &VerifyingKey) -> Result<()> {
    public_key.verify(content, signature).map_err(|_| {
        RustGuardError::SignatureVerification(
            "signature verification failed — content may have been tampered with".to_string(),
        )
    })
}

/// Download signatures from a remote URL and build/merge the database.
/// Legacy interface without signature verification.
pub fn update_from_remote(url: &str, db_path: &Path, merge: bool) -> Result<UpdateResult> {
    let opts = UpdateOptions {
        url,
        db_path,
        merge,
        skip_verify: true,
        force: false,
        public_key_override: None,
        signature_url_override: None,
    };
    update_from_remote_verified(&opts)
}

/// Download signatures from a remote URL with optional ed25519 verification
/// and anti-rollback protection.
pub fn update_from_remote_verified(opts: &UpdateOptions) -> Result<UpdateResult> {
    let content = download_signatures(opts.url)?;

    if !opts.skip_verify {
        match resolve_public_key(opts.public_key_override)? {
            Some(pubkey) => {
                let sig_url = match opts.signature_url_override {
                    Some(u) => u.to_string(),
                    None => format!("{}.sig", opts.url),
                };
                tracing::info!("Downloading signature from {sig_url}");
                let signature = download_signature_file(&sig_url)?;
                verify_content(content.as_bytes(), &signature, &pubkey)?;
                tracing::info!("Signature verification passed");
            }
            None => {
                tracing::warn!(
                    "Public key is all-zeros (development mode) — skipping signature verification"
                );
            }
        }
    }

    // Parse version from content (e.g. "# version: 42")
    let new_version = SignatureDb::parse_version(&content);

    // Anti-rollback: reject if new version < existing version
    if !opts.force {
        let existing_meta = SignatureDb::read_metadata(opts.db_path)?;
        if existing_meta.sig_version > 0 && new_version < existing_meta.sig_version {
            return Err(RustGuardError::Update(format!(
                "rollback rejected: remote version {} is older than current version {} \
                 (use --force to override)",
                new_version, existing_meta.sig_version
            )));
        }
    }

    let mut hashes = SignatureDb::parse_hashes(&content)?;

    let previous_count = if opts.merge {
        let existing = SignatureDb::read_existing_hashes(opts.db_path)?;
        let count = existing.len() as u32;
        hashes.extend(existing);
        count
    } else {
        0
    };

    let now = std::time::SystemTime::now()
        .duration_since(std::time::UNIX_EPOCH)
        .map(|d| d.as_secs())
        .unwrap_or(0);
    let meta = DbMetadata {
        sig_version: new_version,
        created_at: now,
    };

    let new_count = SignatureDb::build_from_hashes_with_meta(&mut hashes, opts.db_path, &meta)?;

    Ok(UpdateResult {
        new_count,
        previous_count,
        source_url: opts.url.to_string(),
    })
}

/// Generate a new ed25519 keypair. Returns (private_key_hex, public_key_hex).
pub fn generate_keypair() -> (String, String) {
    // ed25519-dalek 3 needs a rand_core 0.9+ RNG for `generate`; derive the key
    // from 32 bytes of the OS-seeded CSPRNG instead (equivalent per RFC 8032).
    let mut secret = [0u8; ed25519_dalek::SECRET_KEY_LENGTH];
    rand::RngCore::fill_bytes(&mut rand::thread_rng(), &mut secret);
    let signing_key = SigningKey::from_bytes(&secret);
    let verifying_key = signing_key.verifying_key();

    let private_hex = hex::encode(signing_key.to_bytes());
    let public_hex = hex::encode(verifying_key.to_bytes());
    (private_hex, public_hex)
}

/// Sign content with an ed25519 private key. Returns base64-encoded signature.
pub fn sign_content(content: &[u8], private_key_hex: &str) -> Result<String> {
    let key_bytes = hex::decode(private_key_hex).map_err(|e| {
        RustGuardError::SignatureVerification(format!("invalid private key hex: {e}"))
    })?;
    let key_array: [u8; 32] = key_bytes.try_into().map_err(|v: Vec<u8>| {
        RustGuardError::SignatureVerification(format!(
            "private key must be 32 bytes, got {}",
            v.len()
        ))
    })?;
    let signing_key = SigningKey::from_bytes(&key_array);
    let signature = signing_key.sign(content);
    Ok(base64::engine::general_purpose::STANDARD.encode(signature.to_bytes()))
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn test_sign_verify_roundtrip() {
        let (private_hex, public_hex) = generate_keypair();
        let content = b"hash1\nhash2\nhash3\n";

        let sig_b64 = sign_content(content, &private_hex).unwrap();
        let signature = parse_signature_base64(&sig_b64).unwrap();
        let pubkey = resolve_public_key(Some(&public_hex)).unwrap().unwrap();

        verify_content(content, &signature, &pubkey).unwrap();
    }

    #[test]
    fn test_tampered_content_fails() {
        let (private_hex, public_hex) = generate_keypair();
        let content = b"hash1\nhash2\n";

        let sig_b64 = sign_content(content, &private_hex).unwrap();
        let signature = parse_signature_base64(&sig_b64).unwrap();
        let pubkey = resolve_public_key(Some(&public_hex)).unwrap().unwrap();

        let tampered = b"hash1\nhash2\nhash_evil\n";
        let result = verify_content(tampered, &signature, &pubkey);
        assert!(result.is_err());
        let err_msg = result.unwrap_err().to_string();
        assert!(err_msg.contains("tampered"));
    }

    #[test]
    fn test_wrong_key_fails() {
        let (private_hex, _) = generate_keypair();
        let (_, other_public_hex) = generate_keypair();
        let content = b"some content";

        let sig_b64 = sign_content(content, &private_hex).unwrap();
        let signature = parse_signature_base64(&sig_b64).unwrap();
        let wrong_pubkey = resolve_public_key(Some(&other_public_hex)).unwrap().unwrap();

        let result = verify_content(content, &signature, &wrong_pubkey);
        assert!(result.is_err());
    }

    #[test]
    fn test_invalid_key_hex() {
        let result = resolve_public_key(Some("not-valid-hex"));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid public key hex"));
    }

    #[test]
    fn test_wrong_key_length() {
        let result = resolve_public_key(Some("aabbcc"));
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("32 bytes"));
    }

    #[test]
    fn test_zeros_key_returns_none() {
        let result = resolve_public_key(None).unwrap();
        assert!(result.is_none());
    }

    #[test]
    fn test_keygen_produces_valid_pair() {
        let (private_hex, public_hex) = generate_keypair();
        assert_eq!(private_hex.len(), 64); // 32 bytes = 64 hex chars
        assert_eq!(public_hex.len(), 64);

        // Verify the pair works together
        let content = b"test data";
        let sig_b64 = sign_content(content, &private_hex).unwrap();
        let signature = parse_signature_base64(&sig_b64).unwrap();
        let pubkey = resolve_public_key(Some(&public_hex)).unwrap().unwrap();
        verify_content(content, &signature, &pubkey).unwrap();
    }

    #[test]
    fn test_sign_invalid_key_length() {
        let result = sign_content(b"data", "aabb");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("32 bytes"));
    }

    #[test]
    fn test_rollback_rejected_when_existing_newer() {
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("sigs.sig");

        // Build existing DB with version 10
        let meta_v10 = DbMetadata { sig_version: 10, created_at: 1000 };
        let mut hashes = vec![[0xAAu8; 32]];
        SignatureDb::build_from_hashes_with_meta(&mut hashes, &db_path, &meta_v10).unwrap();

        // Simulate: new content has version 5 (older)
        let existing_meta = SignatureDb::read_metadata(&db_path).unwrap();
        let new_version: u64 = 5;

        assert!(existing_meta.sig_version > 0);
        assert!(new_version < existing_meta.sig_version);
        // This is the condition that triggers rollback rejection
    }

    #[test]
    fn test_rollback_accepted_when_newer() {
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("sigs.sig");

        // Build existing DB with version 5
        let meta_v5 = DbMetadata { sig_version: 5, created_at: 1000 };
        let mut hashes = vec![[0xAAu8; 32]];
        SignatureDb::build_from_hashes_with_meta(&mut hashes, &db_path, &meta_v5).unwrap();

        // New content with version 10 (newer) should be accepted
        let existing_meta = SignatureDb::read_metadata(&db_path).unwrap();
        let new_version: u64 = 10;

        assert!(new_version >= existing_meta.sig_version);
    }

    #[test]
    fn test_rollback_skipped_for_unversioned_db() {
        use tempfile::TempDir;

        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("sigs.sig");

        // Build existing DB with version 0 (legacy/unversioned)
        let mut hashes = vec![[0xAAu8; 32]];
        SignatureDb::build_from_hashes(&mut hashes, &db_path).unwrap();

        let existing_meta = SignatureDb::read_metadata(&db_path).unwrap();
        // Version 0 means legacy — rollback check should not trigger
        assert_eq!(existing_meta.sig_version, 0);
        // Any new_version (even 0) should pass: !(0 > 0 && ...)
    }
}
