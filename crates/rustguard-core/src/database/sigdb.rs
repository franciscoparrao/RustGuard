use crate::error::{Result, RustGuardError};
use memmap2::Mmap;
use std::cmp::Ordering;
use std::fs::{self, File};
use std::io::Write;
use std::path::Path;

/// Magic bytes identifying a RustGuard signature database.
const MAGIC: &[u8; 8] = b"RGSIGDB\0";
/// Current database format version.
const VERSION: u32 = 1;
/// Size of the file header in bytes.
const HEADER_SIZE: usize = 32;
/// Size of a single SHA-256 hash entry in bytes.
const HASH_SIZE: usize = 32;

/// Metadata embedded in the signature database header.
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct DbMetadata {
    /// Monotonic signature version (from `# version: N` in source).
    /// Higher version = newer. 0 = legacy/unversioned.
    pub sig_version: u64,
    /// Unix timestamp (seconds) when the database was built.
    /// 0 = legacy/unknown.
    pub created_at: u64,
}

/// Memory-mapped signature database with O(log n) lookup.
///
/// File format:
/// - Bytes  0..8:   Magic "RGSIGDB\0"
/// - Bytes  8..12:  Format version (u32 LE)
/// - Bytes 12..16:  Entry count (u32 LE)
/// - Bytes 16..24:  Signature version (u64 LE, monotonic)
/// - Bytes 24..32:  Created-at timestamp (u64 LE, unix epoch)
/// - Bytes 32..:    Sorted SHA-256 hashes (32 bytes each)
pub struct SignatureDb {
    _mmap: Mmap,
    count: u32,
    hashes_ptr: *const u8,
    meta: DbMetadata,
}

// SAFETY: The mmap is immutable and the pointer derived from it is only used
// for reads within bounds validated at construction time.
unsafe impl Send for SignatureDb {}
unsafe impl Sync for SignatureDb {}

impl std::fmt::Debug for SignatureDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("SignatureDb")
            .field("count", &self.count)
            .field("meta", &self.meta)
            .finish()
    }
}

impl SignatureDb {
    /// Open an existing signature database file.
    pub fn open(path: &Path) -> Result<Self> {
        let file = File::open(path).map_err(|e| RustGuardError::io(path, e))?;
        let mmap = unsafe {
            Mmap::map(&file).map_err(|e| RustGuardError::io(path, e))?
        };

        if mmap.len() < HEADER_SIZE {
            return Err(RustGuardError::InvalidSignatureDb(
                "file too small for header".into(),
            ));
        }

        if &mmap[..8] != MAGIC {
            return Err(RustGuardError::InvalidSignatureDb(
                "invalid magic bytes".into(),
            ));
        }

        let version_bytes: [u8; 4] = mmap[8..12].try_into().map_err(|_| {
            RustGuardError::InvalidSignatureDb("corrupted version field".into())
        })?;
        let version = u32::from_le_bytes(version_bytes);
        if version != VERSION {
            return Err(RustGuardError::InvalidSignatureDb(format!(
                "unsupported version {version}"
            )));
        }

        let count_bytes: [u8; 4] = mmap[12..16].try_into().map_err(|_| {
            RustGuardError::InvalidSignatureDb("corrupted count field".into())
        })?;
        let count = u32::from_le_bytes(count_bytes);
        let expected_len = HEADER_SIZE + (count as usize) * HASH_SIZE;
        if mmap.len() < expected_len {
            return Err(RustGuardError::InvalidSignatureDb(format!(
                "file truncated: expected {expected_len} bytes, got {}",
                mmap.len()
            )));
        }

        // Parse metadata from formerly-reserved bytes (backward compatible: zeros = default)
        let sig_version = u64::from_le_bytes(
            mmap[16..24].try_into().map_err(|_| {
                RustGuardError::InvalidSignatureDb("corrupted sig_version field".into())
            })?
        );
        let created_at = u64::from_le_bytes(
            mmap[24..32].try_into().map_err(|_| {
                RustGuardError::InvalidSignatureDb("corrupted created_at field".into())
            })?
        );

        let hashes_ptr = mmap[HEADER_SIZE..].as_ptr();

        Ok(Self {
            _mmap: mmap,
            count,
            hashes_ptr,
            meta: DbMetadata { sig_version, created_at },
        })
    }

    /// Return the number of signatures in the database.
    pub fn len(&self) -> u32 {
        self.count
    }

    pub fn is_empty(&self) -> bool {
        self.count == 0
    }

    /// Return the database metadata (version and creation timestamp).
    pub fn metadata(&self) -> DbMetadata {
        self.meta
    }

    /// Check if a SHA-256 hash (as raw 32 bytes) exists in the database.
    /// Uses binary search over the sorted entries — zero allocations.
    pub fn contains(&self, hash: &[u8; 32]) -> bool {
        if self.count == 0 {
            return false;
        }

        let mut lo: u32 = 0;
        let mut hi: u32 = self.count;

        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let entry = self.get_entry(mid);
            match entry.cmp(hash.as_slice()) {
                Ordering::Equal => return true,
                Ordering::Less => lo = mid + 1,
                Ordering::Greater => hi = mid,
            }
        }
        false
    }

    /// Get the raw hash bytes at position `index`.
    ///
    /// # Safety
    /// The caller must ensure `index < self.count`. Bounds are validated at
    /// construction time (the mmap is checked to contain `count * HASH_SIZE`
    /// bytes after the header).
    fn get_entry(&self, index: u32) -> &[u8] {
        let offset = (index as usize)
            .checked_mul(HASH_SIZE)
            .expect("hash offset overflow");
        unsafe { std::slice::from_raw_parts(self.hashes_ptr.add(offset), HASH_SIZE) }
    }

    /// Build a new signature database from a list of hex-encoded SHA-256 hashes.
    ///
    /// Reads one hash per line from `source` (lines starting with '#' are comments).
    /// Sorts them and writes the binary database to `output`.
    pub fn build(source: &Path, output: &Path) -> Result<u32> {
        let content =
            fs::read_to_string(source).map_err(|e| RustGuardError::io(source, e))?;

        let mut hashes = Self::parse_hashes(&content)?;
        Self::build_from_hashes(&mut hashes, output)
    }

    /// Parse hex-encoded SHA-256 hashes from text content.
    ///
    /// One hash per line; lines starting with '#' are comments, blank lines are skipped.
    pub fn parse_hashes(content: &str) -> Result<Vec<[u8; 32]>> {
        let mut hashes: Vec<[u8; 32]> = Vec::new();
        for (line_no, line) in content.lines().enumerate() {
            let line = line.trim();
            if line.is_empty() || line.starts_with('#') {
                continue;
            }
            let bytes = hex::decode(line).map_err(|e| {
                RustGuardError::InvalidSignatureDb(format!(
                    "line {}: invalid hex: {e}",
                    line_no + 1
                ))
            })?;
            if bytes.len() != 32 {
                return Err(RustGuardError::InvalidSignatureDb(format!(
                    "line {}: expected 32 bytes, got {}",
                    line_no + 1,
                    bytes.len()
                )));
            }
            let mut arr = [0u8; 32];
            arr.copy_from_slice(&bytes);
            hashes.push(arr);
        }
        Ok(hashes)
    }

    /// Read existing hashes from a binary signature database file.
    ///
    /// Returns an empty Vec if the file does not exist.
    pub fn read_existing_hashes(path: &Path) -> Result<Vec<[u8; 32]>> {
        if !path.exists() {
            return Ok(Vec::new());
        }
        let db = Self::open(path)?;
        let mut hashes = Vec::with_capacity(db.count as usize);
        for i in 0..db.count {
            let entry = db.get_entry(i);
            let mut arr = [0u8; 32];
            arr.copy_from_slice(entry);
            hashes.push(arr);
        }
        Ok(hashes)
    }

    /// Sort, deduplicate, and write hashes to a binary signature database.
    /// Uses default metadata (version=0, created_at=now).
    pub fn build_from_hashes(hashes: &mut Vec<[u8; 32]>, output: &Path) -> Result<u32> {
        let now = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_secs())
            .unwrap_or(0);
        let meta = DbMetadata {
            sig_version: 0,
            created_at: now,
        };
        Self::build_from_hashes_with_meta(hashes, output, &meta)
    }

    /// Sort, deduplicate, and write hashes with explicit metadata.
    pub fn build_from_hashes_with_meta(
        hashes: &mut Vec<[u8; 32]>,
        output: &Path,
        meta: &DbMetadata,
    ) -> Result<u32> {
        hashes.sort();
        hashes.dedup();

        if let Some(parent) = output.parent() {
            fs::create_dir_all(parent).map_err(|e| RustGuardError::io(parent, e))?;
        }

        let mut file =
            File::create(output).map_err(|e| RustGuardError::io(output, e))?;

        // Write header
        file.write_all(MAGIC)
            .map_err(|e| RustGuardError::io(output, e))?;
        file.write_all(&VERSION.to_le_bytes())
            .map_err(|e| RustGuardError::io(output, e))?;
        file.write_all(&(hashes.len() as u32).to_le_bytes())
            .map_err(|e| RustGuardError::io(output, e))?;
        // Metadata: sig_version (u64 LE) + created_at (u64 LE)
        file.write_all(&meta.sig_version.to_le_bytes())
            .map_err(|e| RustGuardError::io(output, e))?;
        file.write_all(&meta.created_at.to_le_bytes())
            .map_err(|e| RustGuardError::io(output, e))?;

        // Write sorted hashes
        for hash in hashes.iter() {
            file.write_all(hash)
                .map_err(|e| RustGuardError::io(output, e))?;
        }

        file.flush().map_err(|e| RustGuardError::io(output, e))?;

        Ok(hashes.len() as u32)
    }

    /// Parse `# version: N` from hash file content. Returns 0 if not found.
    pub fn parse_version(content: &str) -> u64 {
        for line in content.lines() {
            let line = line.trim();
            if let Some(rest) = line.strip_prefix("# version:") {
                if let Ok(v) = rest.trim().parse::<u64>() {
                    return v;
                }
            }
        }
        0
    }

    /// Read metadata from an existing database file.
    /// Returns default metadata if the file does not exist.
    pub fn read_metadata(path: &Path) -> Result<DbMetadata> {
        if !path.exists() {
            return Ok(DbMetadata::default());
        }
        let db = Self::open(path)?;
        Ok(db.meta)
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tempfile::TempDir;

    fn eicar_hash() -> String {
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let digest = Sha256::digest(eicar);
        hex::encode(digest)
    }

    #[test]
    fn test_build_and_lookup() {
        let tmp = TempDir::new().unwrap();
        let source = tmp.path().join("hashes.txt");
        let db_path = tmp.path().join("test.sig");

        let hash = eicar_hash();
        fs::write(&source, format!("# EICAR test\n{hash}\n")).unwrap();

        let count = SignatureDb::build(&source, &db_path).unwrap();
        assert_eq!(count, 1);

        let db = SignatureDb::open(&db_path).unwrap();
        assert_eq!(db.len(), 1);

        let hash_bytes: [u8; 32] = hex::decode(&hash).unwrap().try_into().unwrap();
        assert!(db.contains(&hash_bytes));

        let fake = [0xFFu8; 32];
        assert!(!db.contains(&fake));
    }

    #[test]
    fn test_invalid_magic_rejected() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("bad.sig");

        // Write a file with wrong magic bytes
        let mut data = vec![0u8; HEADER_SIZE + HASH_SIZE];
        data[..8].copy_from_slice(b"BADMAGIC");
        fs::write(&db_path, &data).unwrap();

        let result = SignatureDb::open(&db_path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid magic"));
    }

    #[test]
    fn test_truncated_file_rejected() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("tiny.sig");

        // Write file too small for header
        fs::write(&db_path, b"tiny").unwrap();

        let result = SignatureDb::open(&db_path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("too small"));
    }

    #[test]
    fn test_corrupted_count_rejected() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("corrupt.sig");

        // Valid header but count says 1000 entries with no data
        let mut data = vec![0u8; HEADER_SIZE];
        data[..8].copy_from_slice(MAGIC);
        data[8..12].copy_from_slice(&VERSION.to_le_bytes());
        data[12..16].copy_from_slice(&1000u32.to_le_bytes()); // claims 1000 entries
        fs::write(&db_path, &data).unwrap();

        let result = SignatureDb::open(&db_path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("truncated"));
    }

    #[test]
    fn test_wrong_version_rejected() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("v99.sig");

        let mut data = vec![0u8; HEADER_SIZE];
        data[..8].copy_from_slice(MAGIC);
        data[8..12].copy_from_slice(&99u32.to_le_bytes()); // future version
        data[12..16].copy_from_slice(&0u32.to_le_bytes());
        fs::write(&db_path, &data).unwrap();

        let result = SignatureDb::open(&db_path);
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("unsupported version"));
    }

    #[test]
    fn test_large_db_lookup() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("large.sig");

        // Build DB with 1000 entries
        let mut hashes: Vec<[u8; 32]> = (0..1000u32)
            .map(|i| {
                let mut h = [0u8; 32];
                h[..4].copy_from_slice(&i.to_le_bytes());
                h
            })
            .collect();

        SignatureDb::build_from_hashes(&mut hashes, &db_path).unwrap();

        let db = SignatureDb::open(&db_path).unwrap();
        assert_eq!(db.len(), 1000);

        // Verify lookup works for first, middle, and last entries
        let mut target = [0u8; 32];
        target[..4].copy_from_slice(&0u32.to_le_bytes());
        assert!(db.contains(&target));

        target[..4].copy_from_slice(&500u32.to_le_bytes());
        assert!(db.contains(&target));

        target[..4].copy_from_slice(&999u32.to_le_bytes());
        assert!(db.contains(&target));

        // Non-existent entry
        let missing = [0xFFu8; 32];
        assert!(!db.contains(&missing));
    }

    #[test]
    fn test_parse_hashes_rejects_bad_hex() {
        let result = SignatureDb::parse_hashes("not-hex-at-all\n");
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("invalid hex"));
    }

    #[test]
    fn test_parse_hashes_rejects_wrong_length() {
        let result = SignatureDb::parse_hashes("aabbccdd\n"); // only 4 bytes
        assert!(result.is_err());
        assert!(result.unwrap_err().to_string().contains("expected 32 bytes"));
    }

    #[test]
    fn test_dedup_on_build() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("dedup.sig");

        let hash = [0xAAu8; 32];
        let mut hashes = vec![hash, hash, hash]; // 3 identical

        let count = SignatureDb::build_from_hashes(&mut hashes, &db_path).unwrap();
        assert_eq!(count, 1); // should dedup to 1

        let db = SignatureDb::open(&db_path).unwrap();
        assert_eq!(db.len(), 1);
        assert!(db.contains(&hash));
    }

    #[test]
    fn test_empty_db() {
        let tmp = TempDir::new().unwrap();
        let source = tmp.path().join("empty.txt");
        let db_path = tmp.path().join("empty.sig");

        fs::write(&source, "# no hashes\n").unwrap();

        let count = SignatureDb::build(&source, &db_path).unwrap();
        assert_eq!(count, 0);

        let db = SignatureDb::open(&db_path).unwrap();
        assert!(db.is_empty());
        assert!(!db.contains(&[0u8; 32]));
    }

    #[test]
    fn test_metadata_roundtrip() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("meta.sig");

        let meta = DbMetadata {
            sig_version: 42,
            created_at: 1700000000,
        };
        let mut hashes = vec![[0xBBu8; 32]];
        SignatureDb::build_from_hashes_with_meta(&mut hashes, &db_path, &meta).unwrap();

        let db = SignatureDb::open(&db_path).unwrap();
        assert_eq!(db.metadata().sig_version, 42);
        assert_eq!(db.metadata().created_at, 1700000000);
        assert_eq!(db.len(), 1);
    }

    #[test]
    fn test_legacy_db_has_zero_metadata() {
        // Existing DBs built with build_from_hashes (no explicit meta)
        // should have sig_version=0 and created_at>0 (set to now)
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("legacy.sig");

        let mut hashes = vec![[0xCCu8; 32]];
        SignatureDb::build_from_hashes(&mut hashes, &db_path).unwrap();

        let db = SignatureDb::open(&db_path).unwrap();
        assert_eq!(db.metadata().sig_version, 0);
        assert!(db.metadata().created_at > 0); // set to current time
    }

    #[test]
    fn test_parse_version_from_content() {
        assert_eq!(SignatureDb::parse_version("# version: 42\naabbcc\n"), 42);
        assert_eq!(SignatureDb::parse_version("# version:  100  \n"), 100);
        assert_eq!(SignatureDb::parse_version("# no version here\n"), 0);
        assert_eq!(SignatureDb::parse_version(""), 0);
        assert_eq!(SignatureDb::parse_version("# version: notanumber\n"), 0);
    }

    #[test]
    fn test_read_metadata_nonexistent_returns_default() {
        let tmp = TempDir::new().unwrap();
        let db_path = tmp.path().join("nope.sig");

        let meta = SignatureDb::read_metadata(&db_path).unwrap();
        assert_eq!(meta, DbMetadata::default());
    }
}
