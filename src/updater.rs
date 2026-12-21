//! Hardened open-source signature updater.
//!
//! Security guarantees:
//! - HTTPS-only (`rustls`, zero OpenSSL).
//! - Strict timeouts and hard response byte ceilings (no OOM from hostile mirrors).
//! - Candidate YARA rules are compiled & validated in memory before atomic swap.
//! - Data-only updates: never downloads or executes binaries/scripts.

use crate::config::{Config, atomic_write_private, ensure_private_dir};
use crate::engine::hash_db::HashDb;
use crate::engine::yara::YaraEngine;
use std::io::Read;
use std::time::Duration;
use thiserror::Error;

const MAX_HASH_FEED_BYTES: u64 = 20 * 1024 * 1024; // 20 MB cap
const MAX_YARA_FEED_BYTES: u64 = 4 * 1024 * 1024; // 4 MB cap

#[derive(Debug, Error)]
pub enum UpdateError {
    #[error("insecure URL rejected (only https:// is permitted): {0}")]
    InsecureUrl(String),
    #[error("network request failed: {0}")]
    Http(String),
    #[error("downloaded feed exceeded safety size limit")]
    TooLarge,
    #[error("downloaded YARA rules failed validation: {0}")]
    InvalidYara(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
}

#[derive(Debug, Clone)]
pub struct UpdateReport {
    pub hashes_loaded: usize,
    pub yara_rules_updated: Option<usize>,
}

/// Download and atomically install open-source threat feeds configured in `Config`.
pub fn update_databases(config: &Config) -> Result<UpdateReport, UpdateError> {
    let raw_hashes = fetch_https_text(&config.hash_feed_url, MAX_HASH_FEED_BYTES)?;
    let db_path = Config::db_dir().join("malware_sha256.hdb");
    let hashes_loaded = HashDb::build_from_hex_text(&raw_hashes, &db_path)?;

    let mut yara_rules_updated = None;
    if let Some(ref yara_url) = config.yara_feed_url {
        let raw_yara = fetch_https_text(yara_url, MAX_YARA_FEED_BYTES)?;
        // Compile & validate in memory BEFORE touching disk
        let count = YaraEngine::validate_source(&raw_yara)
            .map_err(|e| UpdateError::InvalidYara(e.to_string()))?;

        let rules_dir = Config::rules_dir();
        ensure_private_dir(&rules_dir)?;
        let dest = rules_dir.join("community.yar");
        let tmp = rules_dir.join(".community.yar.tmp");
        atomic_write_private(&tmp, &dest, raw_yara.as_bytes())?;
        yara_rules_updated = Some(count);
    }

    Ok(UpdateReport {
        hashes_loaded,
        yara_rules_updated,
    })
}

fn fetch_https_text(url: &str, max_bytes: u64) -> Result<String, UpdateError> {
    if !url.starts_with("https://") {
        return Err(UpdateError::InsecureUrl(url.to_string()));
    }

    let agent_config = ureq::Agent::config_builder()
        .timeout_global(Some(Duration::from_secs(30)))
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

    Ok(String::from_utf8_lossy(&body).into_owned())
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_plaintext_http_urls() {
        let res = fetch_https_text("http://example.com/hashes.txt", 1024);
        assert!(matches!(res, Err(UpdateError::InsecureUrl(_))));
    }
}
