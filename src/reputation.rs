//! On-demand zero-upload SHA-256 hash reputation lookup (`v` key / `aintivirus lookup`).
//!
//! Privacy & security guarantees:
//! - Transmits ONLY the 64-character hex SHA-256 digest — files are NEVER uploaded.
//! - HTTPS-only (`ureq` + `rustls` with `.https_only(true)`), strict 10s timeout & 256 KB cap.
//! - Step 1: CIRCL HashLookup (free, open, zero API key — verifies known-good NSRL/Apple/Homebrew files).
//! - Step 2: Optional VirusTotal v3 lookup if `config.virustotal_api_key` or `VT_API_KEY` env var is set.

use crate::config::Config;
use serde::Serialize;
use std::io::Read;
use std::time::Duration;

const MAX_RESP_BYTES: u64 = 256 * 1024;

#[derive(Debug, Clone, Serialize)]
pub enum CirclStatus {
    KnownGood {
        file_name: Option<String>,
        product: Option<String>,
        trust: Option<u64>,
    },
    Unknown,
    Error(String),
}

#[derive(Debug, Clone, Serialize)]
pub enum VtStatus {
    NotConfigured,
    NotFound,
    Found {
        malicious: u64,
        suspicious: u64,
        harmless: u64,
        undetected: u64,
        label: Option<String>,
    },
    Error(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct ReputationReport {
    pub sha256: String,
    pub circl: CirclStatus,
    pub virustotal: VtStatus,
}

/// Query open-source CIRCL HashLookup and optional VirusTotal v3 using SHA-256 only.
pub fn lookup_sha256(sha256: &str, config: &Config) -> Result<ReputationReport, String> {
    let clean = sha256.trim().to_ascii_lowercase();
    if clean.len() != 64 || !clean.chars().all(|c| c.is_ascii_hexdigit()) {
        return Err("invalid SHA-256 hex digest".into());
    }

    let agent_cfg = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(3)
        .timeout_global(Some(Duration::from_secs(10)))
        .timeout_connect(Some(Duration::from_secs(5)))
        .user_agent(concat!("aintivirus/", env!("CARGO_PKG_VERSION")))
        .build();
    let agent: ureq::Agent = agent_cfg.into();

    let circl = query_circl(&agent, &clean);

    let vt_key = config
        .virustotal_api_key
        .as_deref()
        .filter(|k| !k.trim().is_empty())
        .map(ToString::to_string)
        .or_else(|| {
            std::env::var("VT_API_KEY")
                .ok()
                .filter(|k| !k.trim().is_empty())
        });

    let virustotal = match vt_key {
        Some(key) => query_virustotal(&agent, &clean, &key),
        None => VtStatus::NotConfigured,
    };

    Ok(ReputationReport {
        sha256: clean,
        circl,
        virustotal,
    })
}

fn query_circl(agent: &ureq::Agent, sha256: &str) -> CirclStatus {
    let url = format!("https://hashlookup.circl.lu/lookup/sha256/{sha256}");
    match agent.get(&url).header("Accept", "application/json").call() {
        Ok(mut resp) => {
            let Some(val) = read_json_bounded(resp.body_mut().as_reader()) else {
                return CirclStatus::Error("malformed JSON".into());
            };
            let file_name = val
                .get("FileName")
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            let product = val
                .get("ProductCode")
                .and_then(|p| p.get("ProductName"))
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            let trust = val
                .get("hashlookup:trust")
                .and_then(serde_json::Value::as_u64);
            CirclStatus::KnownGood {
                file_name,
                product,
                trust,
            }
        }
        Err(ureq::Error::StatusCode(404)) => CirclStatus::Unknown,
        Err(e) => CirclStatus::Error(e.to_string()),
    }
}

fn query_virustotal(agent: &ureq::Agent, sha256: &str, api_key: &str) -> VtStatus {
    let url = format!("https://www.virustotal.com/api/v3/files/{sha256}");
    match agent
        .get(&url)
        .header("x-apikey", api_key)
        .header("Accept", "application/json")
        .call()
    {
        Ok(mut resp) => {
            let Some(val) = read_json_bounded(resp.body_mut().as_reader()) else {
                return VtStatus::Error("malformed JSON".into());
            };
            let attrs = val.get("data").and_then(|d| d.get("attributes"));
            let stats = attrs.and_then(|a| a.get("last_analysis_stats"));
            let malicious = stats
                .and_then(|s| s.get("malicious"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let suspicious = stats
                .and_then(|s| s.get("suspicious"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let harmless = stats
                .and_then(|s| s.get("harmless"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let undetected = stats
                .and_then(|s| s.get("undetected"))
                .and_then(serde_json::Value::as_u64)
                .unwrap_or(0);
            let label = attrs
                .and_then(|a| a.get("popular_threat_classification"))
                .and_then(|c| c.get("suggested_threat_label"))
                .and_then(serde_json::Value::as_str)
                .map(ToString::to_string);
            VtStatus::Found {
                malicious,
                suspicious,
                harmless,
                undetected,
                label,
            }
        }
        Err(ureq::Error::StatusCode(404)) => VtStatus::NotFound,
        Err(ureq::Error::StatusCode(401 | 403)) => VtStatus::Error("invalid VT API key".into()),
        Err(ureq::Error::StatusCode(429)) => VtStatus::Error("VT rate limit exceeded".into()),
        Err(e) => VtStatus::Error(e.to_string()),
    }
}

fn read_json_bounded(reader: impl Read) -> Option<serde_json::Value> {
    let mut buf = Vec::new();
    reader.take(MAX_RESP_BYTES + 1).read_to_end(&mut buf).ok()?;
    if (buf.len() as u64) > MAX_RESP_BYTES {
        return None;
    }
    serde_json::from_slice(&buf).ok()
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn rejects_invalid_sha256_before_network() {
        let cfg = Config::default();
        assert!(lookup_sha256("not-a-hash", &cfg).is_err());
    }
}
