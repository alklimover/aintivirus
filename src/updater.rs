//! Hardened open-source signature updater with YARA Forge Core support and Ed25519 verification.
//!
//! Security guarantees:
//! - HTTPS-only (`rustls`, zero OpenSSL).
//! - Strict timeouts and hard response byte ceilings (no OOM from hostile mirrors).
//! - Optional cryptographic Ed25519 signature verification (`verify_strict`, rejects malleable sigs).
//! - Supports YARA Forge Core `.zip` packages extracted strictly in-memory with anti-zip-bomb checks.
//! - Candidate YARA rules are compiled & validated in memory before atomic swap.

use crate::config::{Config, atomic_write_private, ensure_private_dir};
use crate::engine::archive;
use crate::engine::hash_db::HashDb;
use crate::engine::yara::YaraEngine;
use ed25519_dalek::{PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::io::Read;
use std::time::Duration;
use thiserror::Error;

const MAX_HASH_FEED_BYTES: u64 = 20 * 1024 * 1024; // 20 MB cap
const MAX_YARA_FEED_BYTES: u64 = 16 * 1024 * 1024; // 16 MB cap (YARA Forge Core zip is ~1.7 MB)

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("insecure URL rejected (only https:// is permitted): {0}")]
    InsecureUrl(String),
    #[error("network request failed: {0}")]
    Http(String),
    #[error("downloaded feed exceeded safety size limit")]
    TooLarge,
    #[error("downloaded archive rejected: {0}")]
    UnsafeArchive(String),
    #[error("downloaded YARA rules failed validation: {0}")]
    InvalidYara(String),
    #[error("Ed25519 signature verification failed: {0}")]
    InvalidSignature(String),
    #[error("SHA-256 checksum mismatch for downloaded feed")]
    ChecksumMismatch,
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct SignedFeedManifest {
    pub version: String,
    pub generated_at: String,
    pub hashes_url: String,
    pub hashes_sha256: String,
    pub yara_url: Option<String>,
    pub yara_sha256: Option<String>,
}

#[derive(Debug, Clone)]
pub struct UpdateReport {
    pub hashes_loaded: usize,
    pub yara_rules_updated: Option<usize>,
    pub yara_warning: Option<String>,
}

/// Strictly verify an Ed25519 signature over `payload` using a hex-encoded 32-byte public key.
/// Uses `verify_strict` to reject malleable signatures and small-order points.
pub fn verify_ed25519_signature(
    public_key_hex: &str,
    payload: &[u8],
    signature_hex: &str,
) -> Result<(), UpdateError> {
    let mut pk_bytes = [0u8; PUBLIC_KEY_LENGTH];
    hex::decode_to_slice(public_key_hex.trim(), &mut pk_bytes)
        .map_err(|_| UpdateError::InvalidSignature("malformed hex public key".into()))?;

    let mut sig_bytes = [0u8; SIGNATURE_LENGTH];
    hex::decode_to_slice(signature_hex.trim(), &mut sig_bytes)
        .map_err(|_| UpdateError::InvalidSignature("malformed hex signature".into()))?;

    let verifying_key = VerifyingKey::from_bytes(&pk_bytes)
        .map_err(|e| UpdateError::InvalidSignature(e.to_string()))?;
    let signature = Signature::from_bytes(&sig_bytes);

    verifying_key
        .verify_strict(payload, &signature)
        .map_err(|e| UpdateError::InvalidSignature(e.to_string()))
}

/// Verify downloaded bytes match an expected lowercase hex SHA-256 digest.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), UpdateError> {
    let actual = hex::encode(Sha256::digest(bytes));
    if actual.eq_ignore_ascii_case(expected_hex.trim()) {
        Ok(())
    } else {
        Err(UpdateError::ChecksumMismatch)
    }
}

/// Download and atomically install open-source threat feeds configured in `Config`.
pub fn update_databases(config: &Config) -> Result<UpdateReport, UpdateError> {
    let raw_hash_bytes = fetch_https_bytes(&config.hash_feed_url, MAX_HASH_FEED_BYTES)?;
    let raw_hashes = String::from_utf8_lossy(&raw_hash_bytes);
    let db_path = Config::db_dir().join("malware_sha256.hdb");
    let hashes_loaded = HashDb::build_from_hex_text(&raw_hashes, &db_path)?;

    let mut yara_rules_updated = None;
    let mut yara_warning = None;

    if let Some(ref yara_url) = config.yara_feed_url {
        match fetch_and_install_yara_feed(yara_url) {
            Ok(count) => yara_rules_updated = Some(count),
            Err(e) => {
                // Keep hash update successful even if optional community YARA feed fails
                yara_warning = Some(e.to_string());
            }
        }
    }

    Ok(UpdateReport {
        hashes_loaded,
        yara_rules_updated,
        yara_warning,
    })
}

fn fetch_and_install_yara_feed(yara_url: &str) -> Result<usize, UpdateError> {
    let raw_bytes = fetch_https_bytes(yara_url, MAX_YARA_FEED_BYTES)?;

    // Support both raw `.yar` text files AND YARA Forge `.zip` bundles
    let yara_source = if archive::is_zip_magic(&raw_bytes) {
        extract_yara_from_zip(&raw_bytes)?
    } else {
        String::from_utf8_lossy(&raw_bytes).into_owned()
    };

    // Compile & validate in memory BEFORE touching disk
    let count = YaraEngine::validate_source(&yara_source)
        .map_err(|e| UpdateError::InvalidYara(e.to_string()))?;

    let rules_dir = Config::rules_dir();
    ensure_private_dir(&rules_dir)?;
    let dest = rules_dir.join("community.yar");
    let tmp = rules_dir.join(".community.yar.tmp");
    atomic_write_private(&tmp, &dest, yara_source.as_bytes())?;
    Ok(count)
}

const MAX_YARA_UNCOMPRESSED_BYTES: u64 = 24 * 1024 * 1024; // 24 MB cap for YARA Forge Core

fn extract_yara_from_zip(zip_bytes: &[u8]) -> Result<String, UpdateError> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|_| UpdateError::UnsafeArchive("invalid zip archive".into()))?;

    if let Ok(true) = z.has_overlapping_files() {
        return Err(UpdateError::UnsafeArchive(
            "overlapping compressed streams detected".into(),
        ));
    }

    let mut combined = String::new();
    let mut total_read: u64 = 0;

    for i in 0..z.len().min(64) {
        let Ok(file) = z.by_index(i) else {
            continue;
        };
        if file.is_dir() {
            continue;
        }
        let is_yara = std::path::Path::new(file.name())
            .extension()
            .is_some_and(|e| e.eq_ignore_ascii_case("yar") || e.eq_ignore_ascii_case("yara"));
        if !is_yara {
            continue;
        }

        let remaining = MAX_YARA_UNCOMPRESSED_BYTES.saturating_sub(total_read);
        if remaining == 0 {
            return Err(UpdateError::TooLarge);
        }

        let mut buf = Vec::new();
        file.take(remaining.saturating_add(1))
            .read_to_end(&mut buf)?;
        if (buf.len() as u64) > remaining {
            return Err(UpdateError::TooLarge);
        }
        total_read = total_read.saturating_add(buf.len() as u64);
        combined.push_str(&String::from_utf8_lossy(&buf));
        combined.push('\n');
    }

    if combined.is_empty() {
        return Err(UpdateError::InvalidYara(
            "archive contained no .yar/.yara rule files".into(),
        ));
    }
    Ok(combined)
}

fn fetch_https_bytes(url: &str, max_bytes: u64) -> Result<Vec<u8>, UpdateError> {
    if !url.starts_with("https://") {
        return Err(UpdateError::InsecureUrl(url.to_string()));
    }

    let agent_config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(45)))
        .timeout_connect(Some(Duration::from_secs(10)))
        .user_agent(concat!("aintivirus/", env!("CARGO_PKG_VERSION")))
        .build();
    let agent: ureq::Agent = agent_config.into();

    let mut response = agent
        .get(url)
        .call()
        .map_err(|e| UpdateError::Http(e.to_string()))?;

    let mut body = Vec::new();
    let mut reader = response
        .body_mut()
        .as_reader()
        .take(max_bytes.saturating_add(1));
    reader.read_to_end(&mut body)?;

    if (body.len() as u64) > max_bytes {
        return Err(UpdateError::TooLarge);
    }

    Ok(body)
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use ed25519_dalek::{Signer, SigningKey};
    use rand::rngs::OsRng;

    #[test]
    fn rejects_plaintext_http_urls() {
        let res = fetch_https_bytes("http://example.com/hashes.txt", 1024);
        assert!(matches!(res, Err(UpdateError::InsecureUrl(_))));
    }

    #[test]
    fn verifies_valid_and_rejects_tampered_ed25519_signatures() {
        let mut csprng = OsRng;
        let signing_key = SigningKey::generate(&mut csprng);
        let pub_hex = hex::encode(signing_key.verifying_key().to_bytes());

        let manifest = br#"{"version":"2026.12.21","hashes_sha256":"abc"}"#;
        let sig = signing_key.sign(manifest);
        let sig_hex = hex::encode(sig.to_bytes());

        assert!(verify_ed25519_signature(&pub_hex, manifest, &sig_hex).is_ok());

        let tampered = br#"{"version":"2026.12.21","hashes_sha256":"xyz"}"#;
        assert!(verify_ed25519_signature(&pub_hex, tampered, &sig_hex).is_err());
    }

    #[test]
    fn verifies_sha256_integrity() {
        let data = b"hello signed feed";
        let digest = hex::encode(Sha256::digest(data));
        assert!(verify_sha256(data, &digest).is_ok());
        assert!(verify_sha256(b"tampered", &digest).is_err());
    }
}
