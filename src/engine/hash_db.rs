//! Sorted SHA-256 malware hash database (100% safe owned memory, zero `unsafe`).
//!
//! Stores sorted 32-byte SHA-256 digests in a compact binary file with a 32-byte header.
//! 68,500+ hashes take only ~2.1 MB in memory with O(log N) microsecond binary search
//! and zero `SIGBUS` / `mmap` aliasing hazards if an external process mutates disk files.

use crate::config::{atomic_write_private, ensure_private_dir};
use crate::platform;
use std::io;
use std::path::Path;

const MAGIC: &[u8; 8] = b"AINTIHDB";
const FORMAT_VERSION: u32 = 1;
const HEADER_LEN: usize = 32;
const DIGEST_LEN: usize = 32;
const MAX_HDB_BYTES: u64 = 64 * 1024 * 1024; // 64 MB ceiling (~2M SHA-256 digests)

/// Standard EICAR test file SHA-256 (always recognized even offline before first update).
const BUILTIN_EICAR_SHA256: [u8; 32] = [
    0x27, 0x5a, 0x02, 0x1b, 0xbf, 0xb6, 0x48, 0x9e, 0x54, 0xd4, 0x71, 0x89, 0x9f, 0x7d, 0xb9, 0xd1,
    0x66, 0x3f, 0xc6, 0x95, 0xec, 0x2f, 0xe2, 0xa2, 0xc4, 0x53, 0x8a, 0xab, 0xf6, 0x51, 0xfd, 0x0f,
];

pub struct HashDb {
    digests: Vec<u8>,
    count: usize,
    updated_at: i64,
    fingerprint: [u8; 8],
}

impl std::fmt::Debug for HashDb {
    fn fmt(&self, f: &mut std::fmt::Formatter<'_>) -> std::fmt::Result {
        f.debug_struct("HashDb")
            .field("count", &self.count)
            .field("updated_at", &self.updated_at)
            .finish_non_exhaustive()
    }
}

impl HashDb {
    /// Empty in-memory DB with built-in EICAR test digest only.
    pub fn empty() -> Self {
        Self {
            digests: Vec::new(),
            count: 0,
            updated_at: 0,
            fingerprint: [0u8; 8],
        }
    }

    /// Open an existing binary hash index defensively (`O_NOFOLLOW | O_NONBLOCK`, bounded read).
    pub fn open(path: &Path) -> io::Result<Self> {
        let Some(snap) = platform::read_regular_file_bounded(path, MAX_HDB_BYTES)? else {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database is not a regular file or exceeds size cap",
            ));
        };
        let raw = snap.bytes;
        if raw.len() < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database header truncated",
            ));
        }

        if &raw[0..8] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid hash database magic",
            ));
        }

        let version = u32::from_le_bytes([raw[8], raw[9], raw[10], raw[11]]);
        if version != FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported hash database version",
            ));
        }

        let count_u64 = u64::from_le_bytes([
            raw[16], raw[17], raw[18], raw[19], raw[20], raw[21], raw[22], raw[23],
        ]);
        let count = usize::try_from(count_u64).map_err(|_| {
            io::Error::new(io::ErrorKind::InvalidData, "hash database count overflow")
        })?;

        let expected_len = HEADER_LEN
            .checked_add(count.checked_mul(DIGEST_LEN).ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "hash database size overflow")
            })?)
            .ok_or_else(|| {
                io::Error::new(io::ErrorKind::InvalidData, "hash database length overflow")
            })?;

        if raw.len() != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database size mismatch",
            ));
        }

        let updated_at = i64::from_le_bytes([
            raw[24], raw[25], raw[26], raw[27], raw[28], raw[29], raw[30], raw[31],
        ]);

        let mut fingerprint = [0u8; 8];
        fingerprint[0..4].copy_from_slice(&count_u64.to_le_bytes()[0..4]);
        fingerprint[4..8].copy_from_slice(&updated_at.to_le_bytes()[0..4]);

        let digests = raw[HEADER_LEN..].to_vec();

        Ok(Self {
            digests,
            count,
            updated_at,
            fingerprint,
        })
    }

    /// Load from path if present and valid, otherwise fall back cleanly to built-in DB.
    pub fn load_or_empty(path: &Path) -> Self {
        Self::open(path).unwrap_or_else(|_| Self::empty())
    }

    /// Check whether a 32-byte SHA-256 digest exists in the malware database.
    pub fn contains(&self, sha256: &[u8; 32]) -> Option<&'static str> {
        if *sha256 == BUILTIN_EICAR_SHA256 {
            return Some("EICAR.Standard.Test.Hash");
        }
        if self.count == 0 {
            return None;
        }
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let offset = mid * DIGEST_LEN;
            let entry = &self.digests[offset..offset + DIGEST_LEN];
            match entry.cmp(sha256.as_slice()) {
                std::cmp::Ordering::Equal => return Some("MalwareBazaar.SHA256.Match"),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    pub fn count(&self) -> usize {
        self.count + 1
    }

    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }

    pub fn fingerprint(&self) -> [u8; 8] {
        self.fingerprint
    }

    /// Parse newline-delimited hex SHA-256 feeds, sort, deduplicate, reject empty feeds
    /// (prevents feed-zeroing downgrade attacks), and atomically write the binary index.
    pub fn build_from_hex_text(raw_text: &str, dest_path: &Path) -> io::Result<usize> {
        let mut digests: Vec<[u8; 32]> = Vec::new();
        for line in raw_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            let token = trimmed
                .split([',', ' ', '\t'])
                .next()
                .unwrap_or("")
                .trim_matches('"');
            if token.len() == 64 {
                let mut buf = [0u8; 32];
                if hex::decode_to_slice(token, &mut buf).is_ok() {
                    digests.push(buf);
                }
            }
        }

        digests.sort_unstable();
        digests.dedup();

        if digests.is_empty() {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "feed contained zero valid SHA-256 hashes (refusing to overwrite DB)",
            ));
        }

        let count = digests.len();
        let updated_at = chrono::Utc::now().timestamp();
        let mut out = Vec::with_capacity(HEADER_LEN + count * DIGEST_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&FORMAT_VERSION.to_le_bytes());
        out.extend_from_slice(&0u32.to_le_bytes());
        out.extend_from_slice(&(count as u64).to_le_bytes());
        out.extend_from_slice(&updated_at.to_le_bytes());
        for d in &digests {
            out.extend_from_slice(d);
        }

        if let Some(parent) = dest_path.parent() {
            ensure_private_dir(parent)?;
        }
        atomic_write_private(dest_path, &out)?;
        Ok(count)
    }
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use sha2::{Digest, Sha256};
    use tempfile::tempdir;

    #[test]
    fn detects_builtin_eicar_hash() {
        let db = HashDb::empty();
        let eicar = b"X5O!P%@AP[4\\PZX54(P^)7CC)7}$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!$H+H*";
        let digest: [u8; 32] = Sha256::digest(eicar).into();
        assert!(db.contains(&digest).is_some());
    }

    #[test]
    fn builds_and_queries_owned_index_and_rejects_empty() {
        let dir = tempdir().expect("dir");
        let db_path = dir.path().join("hashes.hdb");

        assert!(HashDb::build_from_hex_text("# empty\n", &db_path).is_err());

        let h1 = "aaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaaa";
        let h2 = "0123456789abcdef0123456789abcdef0123456789abcdef0123456789abcdef";
        let feed = format!("# comment\n{h1}\n{h2}\n{h1}\ninvalid_line\n");

        let count = HashDb::build_from_hex_text(&feed, &db_path).expect("build");
        assert_eq!(count, 2);

        let db = HashDb::open(&db_path).expect("open");
        let mut target = [0u8; 32];
        hex::decode_to_slice(h2, &mut target).expect("hex");
        assert!(db.contains(&target).is_some());

        let clean = [0x11u8; 32];
        assert!(db.contains(&clean).is_none());
    }
}
