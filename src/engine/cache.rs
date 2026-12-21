//! Compact incremental scan cache.
//!
//! Remembers clean files by `(dev, ino) -> (mtime_secs, size, rules_fingerprint)` so repeat
//! scans skip unchanged files in O(1) without touching disk contents.

use crate::config::{atomic_write_private, ensure_private_dir};
use std::collections::HashMap;
use std::fs;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"AINTICCH";
const RECORD_LEN: usize = 32; // dev(8) + ino(8) + mtime(8) + size(8)
const MAX_ENTRIES: usize = 150_000;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct CacheEntry {
    mtime_secs: i64,
    size: u64,
}

#[derive(Debug)]
pub struct ScanCache {
    path: PathBuf,
    fingerprint: [u8; 8],
    entries: HashMap<(u64, u64), CacheEntry>,
    dirty: bool,
}

impl ScanCache {
    pub fn load(cache_dir: &Path, fingerprint: [u8; 8]) -> Self {
        let path = cache_dir.join("clean_cache.bin");
        let mut entries = HashMap::new();

        if let Ok(raw) = fs::read(&path)
            && raw.len() >= 16
            && &raw[0..8] == MAGIC
            && raw[8..16] == fingerprint
        {
            let body = &raw[16..];
            for chunk in body.chunks_exact(RECORD_LEN).take(MAX_ENTRIES) {
                let dev = u64::from_le_bytes([
                    chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6], chunk[7],
                ]);
                let ino = u64::from_le_bytes([
                    chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
                    chunk[15],
                ]);
                let mtime_secs = i64::from_le_bytes([
                    chunk[16], chunk[17], chunk[18], chunk[19], chunk[20], chunk[21], chunk[22],
                    chunk[23],
                ]);
                let size = u64::from_le_bytes([
                    chunk[24], chunk[25], chunk[26], chunk[27], chunk[28], chunk[29], chunk[30],
                    chunk[31],
                ]);
                entries.insert((dev, ino), CacheEntry { mtime_secs, size });
            }
        }

        Self {
            path,
            fingerprint,
            entries,
            dirty: false,
        }
    }

    pub fn is_clean(&self, dev: u64, ino: u64, mtime_secs: i64, size: u64) -> bool {
        self.entries
            .get(&(dev, ino))
            .is_some_and(|e| e.mtime_secs == mtime_secs && e.size == size)
    }

    pub fn mark_clean(&mut self, dev: u64, ino: u64, mtime_secs: i64, size: u64) {
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&(dev, ino)) {
            return;
        }
        self.entries
            .insert((dev, ino), CacheEntry { mtime_secs, size });
        self.dirty = true;
    }

    pub fn save(&mut self) {
        if !self.dirty {
            return;
        }
        let Some(parent) = self.path.parent() else {
            return;
        };
        if ensure_private_dir(parent).is_err() {
            return;
        }
        let mut out = Vec::with_capacity(16 + self.entries.len() * RECORD_LEN);
        out.extend_from_slice(MAGIC);
        out.extend_from_slice(&self.fingerprint);
        for (&(dev, ino), entry) in &self.entries {
            out.extend_from_slice(&dev.to_le_bytes());
            out.extend_from_slice(&ino.to_le_bytes());
            out.extend_from_slice(&entry.mtime_secs.to_le_bytes());
            out.extend_from_slice(&entry.size.to_le_bytes());
        }
        let tmp = self.path.with_extension("bin.tmp");
        if atomic_write_private(&tmp, &self.path, &out).is_ok() {
            self.dirty = false;
        }
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }
}
