//! Hardened, encrypted Quarantine Vault.
//!
//! Security properties:
//! - Vault directory uses `0700`, vault files & key use `0600`.
//! - Every quarantined payload is encrypted with `ChaCha20-Poly1305` (AEAD) + fresh 96-bit nonce
//!   and wrapped with magic header `AINTIQV1` so it cannot be executed or re-triggered on disk.
//! - Vault encryption key is wrapped in `Zeroizing<[u8; 32]>` and wiped from RAM on drop.
//! - Restore validates SHA-256 integrity, rejects `..` traversal, and uses `create_new(true)`
//!   so a symlink race cannot overwrite an unrelated system file.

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

#[derive(Debug, Error)]
pub enum QuarantineError {
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("encryption/decryption failed (vault blob may be corrupted or tampered)")]
    Crypto,
    #[error("integrity mismatch: restored SHA-256 does not match original")]
    IntegrityMismatch,
    #[error("unsafe restore path rejected: {0}")]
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

    fn index_path(&self) -> PathBuf {
        self.dir.join("index.json")
    }

    fn blob_path(&self, id: &str) -> Result<PathBuf, QuarantineError> {
        // Strictly validate ID contains only hex chars to prevent path traversal
        if id.is_empty() || !id.chars().all(|c| c.is_ascii_hexdigit()) {
            return Err(QuarantineError::UnsafePath(id.to_string()));
        }
        Ok(self.dir.join(format!("{id}.qblob")))
    }

    fn load_or_create_key(&self) -> Result<Zeroizing<[u8; 32]>, QuarantineError> {
        let kp = self.key_path();
        if kp.exists() {
            let mut file = platform::open_regular_nofollow(&kp)?;
            let mut buf = Zeroizing::new([0u8; 32]);
            file.read_exact(&mut *buf)?;
            return Ok(buf);
        }

        let mut key = Zeroizing::new([0u8; 32]);
        rand::rngs::OsRng.fill_bytes(&mut *key);
        let tmp = self.dir.join(".vault.key.tmp");
        atomic_write_private(&tmp, &kp, &*key)?;
        Ok(key)
    }

    pub fn list(&self) -> Result<Vec<QuarantineRecord>, QuarantineError> {
        let idx = self.index_path();
        if !idx.exists() {
            return Ok(Vec::new());
        }
        let raw = fs::read_to_string(&idx)?;
        let records: Vec<QuarantineRecord> = serde_json::from_str(&raw)?;
        Ok(records)
    }

    fn save_index(&self, records: &[QuarantineRecord]) -> Result<(), QuarantineError> {
        let json = serde_json::to_vec_pretty(records)?;
        let tmp = self.dir.join(".index.json.tmp");
        atomic_write_private(&tmp, &self.index_path(), &json)?;
        Ok(())
    }

    /// Encrypt and isolate a detected threat file, then remove the original.
    pub fn quarantine_threat(
        &self,
        finding: &ThreatFinding,
        max_bytes: u64,
    ) -> Result<QuarantineRecord, QuarantineError> {
        let file = platform::open_regular_nofollow(&finding.path)?;
        let meta = file.metadata()?;
        let original_mode = meta.mode() & 0o777;
        let size_bytes = meta.len();

        if size_bytes > max_bytes {
            return Err(QuarantineError::Io(std::io::Error::new(
                std::io::ErrorKind::InvalidData,
                "file exceeds maximum quarantine size limit",
            )));
        }

        let mut plaintext = Vec::with_capacity(usize::try_from(size_bytes).unwrap_or(0));
        file.take(max_bytes.saturating_add(1))
            .read_to_end(&mut plaintext)?;

        let actual_sha = hex::encode(Sha256::digest(&plaintext));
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
        let tmp = self.dir.join(format!(".{id}.tmp"));
        atomic_write_private(&tmp, &dest, &blob)?;

        // Remove original file only AFTER encrypted blob is safely fsynced on disk
        fs::remove_file(&finding.path)?;

        let record = QuarantineRecord {
            id,
            original_path: finding.path.clone(),
            sha256: actual_sha,
            rule_name: finding.rule_name.clone(),
            description: finding.description.clone(),
            size_bytes,
            original_mode,
            quarantined_at: Utc::now(),
        };

        let mut records = self.list()?;
        records.push(record.clone());
        self.save_index(&records)?;
        Ok(record)
    }

    /// Decrypt, verify SHA-256 integrity, and safely restore a quarantined file.
    pub fn restore(&self, id: &str) -> Result<PathBuf, QuarantineError> {
        let mut records = self.list()?;
        let pos = records
            .iter()
            .position(|r| r.id == id)
            .ok_or_else(|| QuarantineError::NotFound(id.to_string()))?;
        let record = records[pos].clone();

        validate_restore_path(&record.original_path)?;

        let blob_path = self.blob_path(id)?;
        let blob = fs::read(&blob_path)?;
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

        // Verify SHA-256 matches before touching filesystem
        let actual_sha = hex::encode(Sha256::digest(&plaintext));
        if actual_sha != record.sha256 {
            return Err(QuarantineError::IntegrityMismatch);
        }

        if let Some(parent) = record.original_path.parent() {
            fs::create_dir_all(parent)?;
        }

        // Refuse to overwrite existing files or follow symlinks on restore
        let mut dst = OpenOptions::new()
            .write(true)
            .create_new(true)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&record.original_path)?;
        dst.write_all(&plaintext)?;
        dst.sync_all()?;
        // Restore non-SUID/SGID mode safely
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

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use crate::engine::{DetectionLayer, Severity};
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

        // Ensure raw payload bytes do NOT appear in encrypted vault blob
        let blob_bytes = fs::read(vault_dir.join(format!("{}.qblob", rec.id))).expect("blob");
        assert!(blob_bytes.starts_with(VAULT_MAGIC));
        assert!(
            !blob_bytes.windows(payload.len()).any(|w| w == payload),
            "quarantined blob must be encrypted"
        );

        let restored = vault.restore(&rec.id).expect("restore");
        assert_eq!(restored, target);
        assert_eq!(fs::read(&target).expect("read restored"), payload);
        assert!(vault.list().expect("list").is_empty());
    }
}
