//! Hardened incremental scan cache.
//!
//! Remembers clean files by `(dev, ino) -> (mtime_secs, mtime_nsec, ctime_secs, ctime_nsec, size)`.
//! Including `ctime` (which unprivileged malware cannot forge via `utimensat`) and sub-second
//! `mtime_nsec` closes same-second and backdated-mtime cache evasion attacks.

use crate::config::{atomic_write_private, ensure_private_dir};
use crate::platform;
use std::collections::HashMap;
use std::path::{Path, PathBuf};

const MAGIC: &[u8; 8] = b"AINTICC2";
const RECORD_LEN: usize = 56; // dev(8)+ino(8)+mtime_s(8)+mtime_ns(8)+ctime_s(8)+ctime_ns(8)+size(8)
const MAX_ENTRIES: usize = 150_000;
const MAX_CACHE_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct FileStamp {
    pub mtime_secs: i64,
    pub mtime_nsec: i64,
    pub ctime_secs: i64,
    pub ctime_nsec: i64,
    pub size: u64,
}

#[derive(Debug)]
pub struct ScanCache {
    path: PathBuf,
    fingerprint: [u8; 8],
    entries: HashMap<(u64, u64), FileStamp>,
    dirty: bool,
}

impl ScanCache {
    pub fn load(cache_dir: &Path, fingerprint: [u8; 8]) -> Self {
        let path = cache_dir.join("clean_cache.bin");
        let mut entries = HashMap::new();

        if let Ok(Some(snap)) = platform::read_regular_file_bounded(&path, MAX_CACHE_BYTES) {
            let raw = snap.bytes;
            if raw.len() >= 16 && &raw[0..8] == MAGIC && raw[8..16] == fingerprint {
                let body = &raw[16..];
                for chunk in body.as_chunks::<RECORD_LEN>().0.iter().take(MAX_ENTRIES) {
                    let dev = u64::from_le_bytes([
                        chunk[0], chunk[1], chunk[2], chunk[3], chunk[4], chunk[5], chunk[6],
                        chunk[7],
                    ]);
                    let ino = u64::from_le_bytes([
                        chunk[8], chunk[9], chunk[10], chunk[11], chunk[12], chunk[13], chunk[14],
                        chunk[15],
                    ]);
                    let mtime_secs = i64::from_le_bytes([
                        chunk[16], chunk[17], chunk[18], chunk[19], chunk[20], chunk[21],
                        chunk[22], chunk[23],
                    ]);
                    let mtime_nsec = i64::from_le_bytes([
                        chunk[24], chunk[25], chunk[26], chunk[27], chunk[28], chunk[29],
                        chunk[30], chunk[31],
                    ]);
                    let ctime_secs = i64::from_le_bytes([
                        chunk[32], chunk[33], chunk[34], chunk[35], chunk[36], chunk[37],
                        chunk[38], chunk[39],
                    ]);
                    let ctime_nsec = i64::from_le_bytes([
                        chunk[40], chunk[41], chunk[42], chunk[43], chunk[44], chunk[45],
                        chunk[46], chunk[47],
                    ]);
                    let size = u64::from_le_bytes([
                        chunk[48], chunk[49], chunk[50], chunk[51], chunk[52], chunk[53],
                        chunk[54], chunk[55],
                    ]);
                    entries.insert(
                        (dev, ino),
                        FileStamp {
                            mtime_secs,
                            mtime_nsec,
                            ctime_secs,
                            ctime_nsec,
                            size,
                        },
                    );
                }
            }
        }

        Self {
            path,
            fingerprint,
            entries,
            dirty: false,
        }
    }

    pub fn is_clean(&self, dev: u64, ino: u64, stamp: FileStamp) -> bool {
        self.entries.get(&(dev, ino)).is_some_and(|e| *e == stamp)
    }

    pub fn mark_clean(&mut self, dev: u64, ino: u64, stamp: FileStamp) {
        if self.entries.len() >= MAX_ENTRIES && !self.entries.contains_key(&(dev, ino)) {
            return;
        }
        self.entries.insert((dev, ino), stamp);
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
            out.extend_from_slice(&entry.mtime_nsec.to_le_bytes());
            out.extend_from_slice(&entry.ctime_secs.to_le_bytes());
            out.extend_from_slice(&entry.ctime_nsec.to_le_bytes());
            out.extend_from_slice(&entry.size.to_le_bytes());
        }
        if atomic_write_private(&self.path, &out).is_ok() {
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
