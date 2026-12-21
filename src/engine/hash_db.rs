//! Memory-mapped sorted SHA-256 hash database.
//!
//! Stores sorted 32-byte SHA-256 digests in a compact binary file with a 32-byte header.
//! Lookup is O(log N) binary search over a read-only `mmap`, consuming near-zero heap RAM.

use crate::config::{atomic_write_private, ensure_private_dir};
use memmap2::Mmap;
use std::fs::File;
use std::io;
use std::path::Path;

const MAGIC: &[u8; 8] = b"AINTIHDB";
const FORMAT_VERSION: u32 = 1;
const HEADER_LEN: usize = 32;
const DIGEST_LEN: usize = 32;

/// Standard EICAR test file SHA-256 (always recognized even offline before first update).
const BUILTIN_EICAR_SHA256: [u8; 32] = [
    0x27, 0x5a, 0x02, 0x1b, 0xbf, 0xb6, 0x48, 0x9e, 0x54, 0xd4, 0x71, 0x89, 0x9f, 0x7d, 0xb9, 0xd1,
    0x66, 0x3f, 0xc6, 0x95, 0xec, 0x2f, 0xe2, 0xa2, 0xc4, 0x53, 0x8a, 0xab, 0xf6, 0x51, 0xfd, 0x0f,
];

pub struct HashDb {
    mmap: Option<Mmap>,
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
            mmap: None,
            count: 0,
            updated_at: 0,
            fingerprint: [0u8; 8],
        }
    }

    /// Open an existing binary hash index via read-only `mmap`.
    #[allow(unsafe_code)]
    pub fn open(path: &Path) -> io::Result<Self> {
        let file = File::open(path)?;
        let meta = file.metadata()?;
        let len = usize::try_from(meta.len()).unwrap_or(0);
        if len < HEADER_LEN {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database header truncated",
            ));
        }

        // SAFETY: We open a local database file owned by the user in our private `0700` data dir.
        // Updates replace the file atomically via `rename()`, never mutating an existing inode in place.
        let mmap = unsafe { Mmap::map(&file)? };

        if &mmap[0..8] != MAGIC {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "invalid hash database magic",
            ));
        }

        let version = u32::from_le_bytes([mmap[8], mmap[9], mmap[10], mmap[11]]);
        if version != FORMAT_VERSION {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "unsupported hash database version",
            ));
        }

        let count_u64 = u64::from_le_bytes([
            mmap[16], mmap[17], mmap[18], mmap[19], mmap[20], mmap[21], mmap[22], mmap[23],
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

        if mmap.len() != expected_len {
            return Err(io::Error::new(
                io::ErrorKind::InvalidData,
                "hash database size mismatch",
            ));
        }

        let updated_at = i64::from_le_bytes([
            mmap[24], mmap[25], mmap[26], mmap[27], mmap[28], mmap[29], mmap[30], mmap[31],
        ]);

        let mut fingerprint = [0u8; 8];
        fingerprint[0..4].copy_from_slice(&count_u64.to_le_bytes()[0..4]);
        fingerprint[4..8].copy_from_slice(&updated_at.to_le_bytes()[0..4]);

        Ok(Self {
            mmap: Some(mmap),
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
        let mmap = self.mmap.as_ref()?;
        let body = &mmap[HEADER_LEN..];
        let mut lo = 0usize;
        let mut hi = self.count;
        while lo < hi {
            let mid = lo + (hi - lo) / 2;
            let offset = mid * DIGEST_LEN;
            let entry = &body[offset..offset + DIGEST_LEN];
            match entry.cmp(sha256.as_slice()) {
                std::cmp::Ordering::Equal => return Some("MalwareBazaar.SHA256.Match"),
                std::cmp::Ordering::Less => lo = mid + 1,
                std::cmp::Ordering::Greater => hi = mid,
            }
        }
        None
    }

    pub fn count(&self) -> usize {
        self.count + 1 // +1 for built-in EICAR signature
    }

    pub fn updated_at(&self) -> i64 {
        self.updated_at
    }

    pub fn fingerprint(&self) -> [u8; 8] {
        self.fingerprint
    }

    /// Parse newline-delimited hex SHA-256 feeds (ignoring `#` comments), sort, deduplicate,
    /// and atomically write a binary `mmap`-ready index.
    pub fn build_from_hex_text(raw_text: &str, dest_path: &Path) -> io::Result<usize> {
        let mut digests: Vec<[u8; 32]> = Vec::new();
        for line in raw_text.lines() {
            let trimmed = line.trim();
            if trimmed.is_empty() || trimmed.starts_with('#') {
                continue;
            }
            // Take first whitespace/comma token if line contains CSV metadata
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
        let tmp = dest_path.with_extension("hdb.tmp");
        atomic_write_private(&tmp, dest_path, &out)?;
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
    fn builds_and_queries_mmap_index() {
        let dir = tempdir().expect("dir");
        let db_path = dir.path().join("hashes.hdb");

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
