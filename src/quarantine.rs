//! Hardened, encrypted Quarantine Vault.
//!
//! Security properties:
//! - Vault directory uses `0700`, vault files & key use `0600` (created atomically with `0600`).
//! - Exclusive `flock` serializes key initialization and index updates across processes.
//! - Every quarantined payload is encrypted with `ChaCha20-Poly1305` (AEAD) + fresh 96-bit nonce
//!   and wrapped with magic header `AINTIQV1` so it cannot be executed or re-triggered on disk.
//! - Vault key is created with `create_new(true)` (never clobbered by races) and wrapped in
//!   `Zeroizing<[u8; 32]>`.
//! - Quarantine verifies SHA-256 + bounded read + `unlinkat` `(dev, ino)` match (no TOCTOU unlink).
//! - Restore verifies SHA-256, rejects `..`, rejects symlinked parent directories, creates with
//!   `0600` (`create_new | O_NOFOLLOW`), and strips SUID/SGID bits.

use crate::config::{Config, atomic_write_private, ensure_private_dir};
use crate::engine::ThreatFinding;
use crate::platform;
use chacha20poly1305::aead::{Aead, KeyInit};
use chacha20poly1305::{ChaCha20Poly1305, Nonce};
use chrono::{DateTime, Utc};
use rand::RngCore;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::fs::{self, OpenOptions};
use std::io::{Read, Write};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt, PermissionsExt};
use std::path::{Component, Path, PathBuf};
use thiserror::Error;
use zeroize::Zeroizing;

const VAULT_MAGIC: &[u8; 8] = b"AINTIQV1";
const NONCE_LEN: usize = 12;
const MAX_INDEX_BYTES: u64 = 16 * 1024 * 1024;

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("encryption/decryption failed (vault blob may be corrupted or tampered)")]
    Crypto,
    #[error("integrity mismatch: file changed or restored SHA-256 does not match original")]
    IntegrityMismatch,
    #[error("unsafe path rejected: {0}")]
    UnsafePath(String),
    #[error("quarantine entry not found: {0}")]
    NotFound(String),
    #[error("serialization error: {0}")]
    Serde(#[from] serde_json::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct QuarantineRecord {
    pub id: String,
    pub original_path: PathBuf,
    pub sha256: String,
    pub rule_name: String,
    pub description: String,
    pub size_bytes: u64,
    pub original_mode: u32,
    pub quarantined_at: DateTime<Utc>,
}

pub struct QuarantineVault {
    dir: PathBuf,
}

impl QuarantineVault {
    pub fn open_default() -> Result<Self, QuarantineError> {
        Self::open_at(Config::quarantine_dir())
    }

    pub fn open_at(dir: PathBuf) -> Result<Self, QuarantineError> {
        ensure_private_dir(&dir)?;
        Ok(Self { dir })
    }

    fn key_path(&self) -> PathBuf {
        self.dir.join(".vault.key")
    }

    fn lock_path(&self) -> PathBuf {
        self.dir.join(".vault.lock")
    }

    fn index_path(&self) -> PathBuf {
        self.dir.join("index.json")
    }

    fn blob_path(&self, id: &str) -> Result<PathBuf, QuarantineError> {
        if id.is_empty() || id.len() > 64 || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(QuarantineError::UnsafePath(id.to_string()));
        }
        Ok(self.dir.join(format!("{id}.qblob")))
    }

    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; 32]>, QuarantineError> {
        let kp = self.key_path();
        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *key);

        match OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&kp)
        {
            Ok(mut f) => {
                f.write_all(&*key)?;
                f.sync_all()?;
                Ok(key)
            }
            Err(e) if e.kind() == std::io::ErrorKind::AlreadyExists => {
                let mut file = platform::open_regular_nofollow(&kp)?;
                let mut buf = Zeroizing::new([0u8; 32]);
                file.read_exact(&mut *buf)?;
                Ok(buf)
            }
            Err(e) => Err(QuarantineError::Io(e)),
        }
    }

    pub fn list(&self) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        let idx = self.index_path();
        if !idx.exists() {
            return Ok(Vec::new());
        }
        let Some(snap) = platform::read_regular_file_bounded(&idx, MAX_INDEX_BYTES)? else {
            return Ok(Vec::new());
        };
        let mut records: Vec<QuarantineRecord> = serde_json::from_slice(&snap.bytes)?;
        // Drop any malformed/non-hex IDs defensively
        records.retain(|r| !r.id.is_empty() && r.id.chars().all(|c| c.is_ascii_hexdigit()));
        Ok(records)
    }

    fn save_index(&self, records: &[QuarantineRecord]) -> Result<(), QuarantineError> {
        let json = serde_json::to_vec_pretty(records)?;
        atomic_write_private(&self.index_path(), &json)?;
        Ok(())
    }

    /// Encrypt and isolate a detected threat file, verify integrity & `(dev, ino)`, then unlink.
    pub fn quarantine_threat(
        &self,
        finding: &ThreatFinding,
        max_bytes: u64,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let _lock = platform::acquire_exclusive_lock(&self.lock_path())?;

        let file = platform::open_regular_nofollow(&finding.path)?;
        let meta = file.metadata()?;
        let original_mode = meta.mode() & 0o777;
        let size_bytes = meta.len();
        let dev = meta.dev();
        let ino = meta.ino();

        if size_bytes > max_bytes {
            return Err(QuarantineError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file exceeds maximum quarantine size limit",
            )));
        }

        let mut plaintext = Vec::with_capacity(usize::try_from(size_bytes).unwrap_or(0));
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut plaintext)?;
        if (plaintext.len() as u64) > max_bytes {
            return Err(QuarantineError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file grew past quarantine size cap during read",
            )));
        }

        let actual_sha = hex::encode(Sha256::digest(&plaintext));
        if !finding.sha256.is_empty() && !actual_sha.eq_ignore_ascii_case(&finding.sha256) {
            return Err(QuarantineError::IntegrityMismatch);
        }

        let key = self.load_or_create_key()?;
        let cipher = ChaCha20Poly1305::new((&*key).into());

        let mut nonce_bytes = [0u8; NONCE_LEN];
        rand::rngs::OsRng.fill_bytes(&mut nonce_bytes);
        let nonce = Nonce::from_slice(&nonce_bytes);

        let ciphertext = cipher
            .encrypt(nonce, plaintext.as_slice())
            .map_err(|_| QuarantineError::Crypto)?;

        let mut id_bytes = [0u8; 8];
        rand::rngs::OsRng.fill_bytes(&mut id_bytes);
        let id = hex::encode(id_bytes);

        let mut blob = Vec::with_capacity(VAULT_MAGIC.len() + NONCE_LEN + ciphertext.len());
        blob.extend_from_slice(VAULT_MAGIC);
        blob.extend_from_slice(&nonce_bytes);
        blob.extend_from_slice(&ciphertext);

        let dest = self.blob_path(&id)?;
        atomic_write_private(&dest, &blob)?;

        // Verified `unlinkat` checking `(dev, ino)` in `O_DIRECTORY | O_NOFOLLOW` parent
        if let Err(e) = platform::verified_unlink_nofollow(&finding.path, dev, ino) {
            let _ = fs::remove_file(&dest);
            return Err(QuarantineError::Io(e));
        }

        let record = QuarantineRecord {
            id,
            original_path: finding.path.clone(),
            sha256: actual_sha,
            rule_name: finding.rule_name.clone(),
            description: finding.description.clone(),
            size_bytes: plaintext.len() as u64,
            original_mode,
            quarantined_at: Utc::now(),
        };

        let mut records = self.list()?;
        records.push(record.clone());
        self.save_index(&records)?;
        Ok(record)
    }

    /// Decrypt, verify SHA-256 integrity, reject symlinked parents, and safely restore.
    pub fn restore(&self, id: &str) -> Result<PathBuf, QuarantineError> {
        let _lock = platform::acquire_exclusive_lock(&self.lock_path())?;

        let mut records = self.list()?;
        let pos = records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| QuarantineError::NotFound(id.to_string()))?;
        let record = records[pos].clone();

        validate_restore_path(&record.original_path)?;

        let blob_path = self.blob_path(id)?;
        let Some(snap) = platform::read_regular_file_bounded(&blob_path, 256 * 1024 * 1024 + 1024)?
        else {
            return Err(QuarantineError::Crypto);
        };
        let blob = snap.bytes;
        if blob.len() < VAULT_MAGIC.len() + NONCE_LEN || &blob[0..8] != VAULT_MAGIC {
            return Err(QuarantineError::Crypto);
        }

        let nonce = Nonce::from_slice(&blob[8..8 + NONCE_LEN]);
        let ciphertext = &blob[8 + NONCE_LEN..];

        let key = self.load_or_create_key()?;
        let cipher = ChaCha20Poly1305::new((&*key).into());
        let plaintext = cipher
            .decrypt(nonce, ciphertext)
            .map_err(|_| QuarantineError::Crypto)?;

        let actual_sha = hex::encode(Sha256::digest(&plaintext));
        if actual_sha != record.sha256 {
            return Err(QuarantineError::IntegrityMismatch);
        }

        if let Some(parent) = record.original_path.parent() {
            verify_no_symlink_ancestors(parent)?;
            fs::create_dir_all(parent)?;
            verify_no_symlink_ancestors(parent)?;
        }

        // Create strictly with `0600` (no world-readable window), `create_new`, and `O_NOFOLLOW`
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&record.original_path)?;
        dst.write_all(&plaintext)?;
        dst.sync_all()?;
        // Restore safe non-SUID/SGID mode
        let safe_mode = record.original_mode & 0o777;
        dst.set_permissions(fs::Permissions::from_mode(safe_mode))?;
        drop(dst);

        let _ = fs::remove_file(&blob_path);
        records.remove(pos);
        self.save_index(&records)?;
        Ok(record.original_path)
    }

    /// Permanently delete a quarantined item from the vault.
    pub fn delete(&self, id: &str) -> Result<(), QuarantineError> {
        let _lock = platform::acquire_exclusive_lock(&self.lock_path())?;

        let mut records = self.list()?;
        let pos = records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| QuarantineError::NotFound(id.to_string()))?;
        let blob_path = self.blob_path(id)?;
        if blob_path.exists() {
            fs::remove_file(&blob_path)?;
        }
        records.remove(pos);
        self.save_index(&records)?;
        Ok(())
    }
}

fn validate_restore_path(path: &Path) -> Result<(), QuarantineError> {
    if !path.is_absolute() {
        return Err(QuarantineError::UnsafePath(
            "restore path must be absolute".into(),
        ));
    }
    for comp in path.components() {
        if matches!(comp, Component::ParentDir) {
            return Err(QuarantineError::UnsafePath(
                "restore path must not contain '..'".into(),
            ));
        }
    }
    Ok(())
}

/// Ensure no existing ancestor directory (outside macOS standard `/tmp` -> `/private/tmp`
/// and `/var` -> `/private/var`) has been replaced with a symlink.
fn verify_no_symlink_ancestors(dir: &Path) -> Result<(), QuarantineError> {
    let mut cur = PathBuf::new();
    for comp in dir.components() {
        cur.push(comp);
        if cur == Path::new("/") {
            continue;
        }
        // macOS standard system symlinks: /tmp -> private/tmp, /var -> private/var, /etc -> private/etc
        if cur == Path::new("/tmp") || cur == Path::new("/var") || cur == Path::new("/etc") {
            continue;
        }
        if let Ok(meta) = fs::symlink_metadata(&cur)
            && meta.file_type().is_symlink()
        {
            return Err(QuarantineError::UnsafePath(format!(
                "ancestor directory is a symlink: {}",
                cur.display()
            )));
        }
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::engine::{DetectionLayer, Severity};
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn quarantine_encrypts_and_restores_with_verified_sha256() {
        let tmp = tempdir().expect("tmp");
        let vault_dir = tmp.path().join("vault");
        let target = tmp.path().join("suspicious.sh");
        let payload = b"#!/bin/sh\necho test payload\n";
        fs::write(&target, payload).expect("write");

        let vault = QuarantineVault::open_at(vault_dir.clone()).expect("vault");
        let finding = ThreatFinding {
            path: target.clone(),
            sha256: hex::encode(Sha256::digest(payload)),
            severity: Severity::High,
            layer: DetectionLayer::Yara,
            rule_name: "TestRule".into(),
            description: "Test".into(),
            description_ru: None,
            score: 85,
            detected_at: Utc::now(),
        };

        let rec = vault
            .quarantine_threat(&finding, 1024 * 1024)
            .expect("quarantine");
        assert!(
            !target.exists(),
            "original must be removed after quarantine"
        );

        let blob_bytes = fs::read(vault_dir.join(format!("{}.qblob", rec.id))).expect("blob");
        assert!(blob_bytes.starts_with(VAULT_MAGIC));
        assert!(
            !blob_bytes.windows(payload.len()).any(|w| w == payload),
            "quarantined blob must be encrypted"
        );

        let restored = vault.restore(&rec.id).expect("restore");
        assert_eq!(restored, target);
        assert_eq!(fs::read(&target).expect("read restored"), payload);
        assert_eq!(vault.list().expect("list").len(), 0);
    }

    #[test]
    fn restore_rejects_symlinked_parent_directory() {
        let tmp = tempdir().expect("tmp");
        let vault_dir = tmp.path().join("vault");
        let real_dir = tmp.path().join("real");
        let decoy_dir = tmp.path().join("decoy");
        fs::create_dir_all(&real_dir).expect("mkdir");
        fs::create_dir_all(&decoy_dir).expect("mkdir");

        let target = real_dir.join("bad.sh");
        let payload = b"bad payload";
        fs::write(&target, payload).expect("write");

        let vault = QuarantineVault::open_at(vault_dir).expect("vault");
        let finding = ThreatFinding {
            path: target.clone(),
            sha256: hex::encode(Sha256::digest(payload)),
            severity: Severity::High,
            layer: DetectionLayer::Yara,
            rule_name: "Test".into(),
            description: "Test".into(),
            description_ru: None,
            score: 85,
            detected_at: Utc::now(),
        };
        let rec = vault
            .quarantine_threat(&finding, 1024 * 1024)
            .expect("quarantine");

        // Swap parent directory with a symlink pointing to `decoy_dir`
        fs::remove_dir(&real_dir).expect("rmdir");
        symlink(&decoy_dir, &real_dir).expect("symlink");

        let res = vault.restore(&rec.id);
        assert!(matches!(res, Err(QuarantineError::UnsafePath(_))));
        assert!(!decoy_dir.join("bad.sh").exists());
    }
}
