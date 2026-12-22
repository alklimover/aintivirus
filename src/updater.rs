//! Hardened open-source signature updater with YARA Forge Core support,
//! fail-closed Ed25519 manifest verification, and a stateful YARA rule lexer.
//!
//! Security guarantees:
//! - Strict HTTPS-only (`ureq` `.https_only(true)` + `.max_redirects(5)`, zero OpenSSL).
//! - Hard timeouts and response byte ceilings (no OOM from hostile mirrors).
//! - When `config.feed_public_key_hex` is configured, enforces fail-closed Ed25519 (`verify_strict`)
//!   signature check over the manifest AND SHA-256 verification over every payload.
//! - Rejects 0-hash or 0-rule updates (prevents feed-zeroing downgrade attacks).
//! - Safe O(N log N) checked ZIP overlap check (immune to `zip-6.0.0` ZIP64 overflow aborts).
//! - Stateful YARA lexer handles comments, strings, regexes, hex blocks, `global`/`private` rules,
//!   transitive `private rule` dependencies, and exact identifier-boundary `pe.`/`dotnet.` checks.

use crate::config::{Config, atomic_write_private, ensure_private_dir};
use crate::engine::archive;
use crate::engine::hash_db::HashDb;
use crate::engine::yara::YaraEngine;
use ed25519_dalek::{PUBLIC_KEY_LENGTH, SIGNATURE_LENGTH, Signature, VerifyingKey};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::collections::{BTreeSet, HashMap, HashSet};
use std::io::Read;
use std::time::Duration;
use thiserror::Error;

const MAX_HASH_FEED_BYTES: u64 = 20 * 1024 * 1024;
const MAX_YARA_FEED_BYTES: u64 = 16 * 1024 * 1024;
const MAX_MANIFEST_BYTES: u64 = 256 * 1024;
const MAX_YARA_UNCOMPRESSED_BYTES: u64 = 24 * 1024 * 1024;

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
    #[error("malformed signed feed manifest: {0}")]
    InvalidManifest(String),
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
    pub signature_verified: bool,
}

/// Strictly verify an Ed25519 signature over `payload` using a hex-encoded 32-byte public key.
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

/// Verify downloaded bytes match an expected hex SHA-256 digest.
pub fn verify_sha256(bytes: &[u8], expected_hex: &str) -> Result<(), UpdateError> {
    let actual = hex::encode(Sha256::digest(bytes));
    if actual.eq_ignore_ascii_case(expected_hex.trim()) {
        Ok(())
    } else {
        Err(UpdateError::ChecksumMismatch)
    }
}

/// Download and atomically install open-source threat feeds configured in `Config`.
/// When `config.feed_public_key_hex` is `Some(...)`, enforces fail-closed Ed25519 manifest
/// verification (`<hash_feed_url>` as JSON manifest + `<hash_feed_url>.sig` hex signature).
pub fn update_databases(config: &Config) -> Result<UpdateReport, UpdateError> {
    if let Some(ref pub_key_hex) = config.feed_public_key_hex {
        return update_from_signed_manifest(config, pub_key_hex);
    }

    let raw_hash_bytes = fetch_https_bytes(&config.hash_feed_url, MAX_HASH_FEED_BYTES)?;
    let raw_hashes = String::from_utf8_lossy(&raw_hash_bytes);
    let db_path = Config::db_dir().join("malware_sha256.hdb");
    let hashes_loaded = HashDb::build_from_hex_text(&raw_hashes, &db_path)?;

    let mut yara_rules_updated = None;
    let mut yara_warning = None;

    if let Some(ref yara_url) = config.yara_feed_url {
        match fetch_and_install_yara_feed(yara_url, None, config.yara_macos_only) {
            Ok(count) => yara_rules_updated = Some(count),
            Err(e) => yara_warning = Some(e.to_string()),
        }
    }

    Ok(UpdateReport {
        hashes_loaded,
        yara_rules_updated,
        yara_warning,
        signature_verified: false,
    })
}

fn update_from_signed_manifest(
    config: &Config,
    pub_key_hex: &str,
) -> Result<UpdateReport, UpdateError> {
    let manifest_bytes = fetch_https_bytes(&config.hash_feed_url, MAX_MANIFEST_BYTES)?;
    let sig_url = format!("{}.sig", config.hash_feed_url);
    let sig_bytes = fetch_https_bytes(&sig_url, 1024)?;
    let sig_hex = String::from_utf8_lossy(&sig_bytes);

    verify_ed25519_signature(pub_key_hex, &manifest_bytes, &sig_hex)?;

    let manifest: SignedFeedManifest = serde_json::from_slice(&manifest_bytes)
        .map_err(|e| UpdateError::InvalidManifest(e.to_string()))?;

    let raw_hash_bytes = fetch_https_bytes(&manifest.hashes_url, MAX_HASH_FEED_BYTES)?;
    verify_sha256(&raw_hash_bytes, &manifest.hashes_sha256)?;
    let raw_hashes = String::from_utf8_lossy(&raw_hash_bytes);
    let db_path = Config::db_dir().join("malware_sha256.hdb");
    let hashes_loaded = HashDb::build_from_hex_text(&raw_hashes, &db_path)?;

    let mut yara_rules_updated = None;
    if let Some(ref yara_url) = manifest.yara_url {
        let expected_sha = manifest.yara_sha256.as_deref().ok_or_else(|| {
            UpdateError::InvalidManifest("signed manifest missing yara_sha256".into())
        })?;
        let count =
            fetch_and_install_yara_feed(yara_url, Some(expected_sha), config.yara_macos_only)?;
        yara_rules_updated = Some(count);
    }

    Ok(UpdateReport {
        hashes_loaded,
        yara_rules_updated,
        yara_warning: None,
        signature_verified: true,
    })
}

fn fetch_and_install_yara_feed(
    yara_url: &str,
    expected_sha256: Option<&str>,
    macos_only: bool,
) -> Result<usize, UpdateError> {
    let raw_bytes = fetch_https_bytes(yara_url, MAX_YARA_FEED_BYTES)?;
    if let Some(sha) = expected_sha256 {
        verify_sha256(&raw_bytes, sha)?;
    }

    let raw_source = if archive::is_zip_magic(&raw_bytes) {
        extract_yara_from_zip(&raw_bytes)?
    } else {
        String::from_utf8_lossy(&raw_bytes).into_owned()
    };

    let yara_source = if macos_only {
        filter_macos_relevant_rules(&raw_source)
    } else {
        raw_source
    };

    let count = YaraEngine::validate_source(&yara_source)
        .map_err(|e| UpdateError::InvalidYara(e.to_string()))?;
    if count == 0 {
        return Err(UpdateError::InvalidYara(
            "feed produced 0 valid YARA rules (refusing empty overwrite)".into(),
        ));
    }

    let rules_dir = Config::rules_dir();
    ensure_private_dir(&rules_dir)?;
    let dest = rules_dir.join("community.yar");
    atomic_write_private(&dest, yara_source.as_bytes())?;
    Ok(count)
}

#[derive(Debug, Clone)]
struct ParsedYaraRule {
    name: String,
    is_private: bool,
    header_lower: String,
    body: String,
    code_only: String,
}

/// Filter huge cross-platform YARA packs down to macOS/Unix/Script/Generic rules using a
/// proper comment/string/regex/hex-aware lexer (never breaks on `{`/`}` inside strings/regexes,
/// preserves transitive `private rule` helpers, deduplicates & hoists `import`s).
pub fn filter_macos_relevant_rules(source: &str) -> String {
    let (imports, rules) = split_yara_source(source);
    if rules.is_empty() {
        return String::new();
    }

    let mut kept_indices: HashSet<usize> = HashSet::new();
    let mut private_by_name: HashMap<&str, usize> = HashMap::new();

    for (idx, r) in rules.iter().enumerate() {
        if r.is_private {
            private_by_name.insert(r.name.as_str(), idx);
        } else if is_macos_relevant_rule(r) {
            kept_indices.insert(idx);
        }
    }

    // Transitive closure: keep any `private rule` referenced in the condition of a kept rule
    let mut frontier: Vec<usize> = kept_indices.iter().copied().collect();
    while let Some(idx) = frontier.pop() {
        let code = &rules[idx].code_only;
        for ident in iter_identifiers(code) {
            if let Some(&priv_idx) = private_by_name.get(ident)
                && kept_indices.insert(priv_idx)
            {
                frontier.push(priv_idx);
            }
        }
    }

    if kept_indices.is_empty() {
        return String::new();
    }

    let mut out = String::with_capacity(source.len() / 4);
    for imp in imports {
        if !imp.contains("\"pe\"") && !imp.contains("\"dotnet\"") {
            out.push_str(&imp);
            out.push('\n');
        }
    }
    out.push('\n');

    for (idx, r) in rules.iter().enumerate() {
        if kept_indices.contains(&idx) {
            out.push_str(&r.body);
            out.push('\n');
        }
    }
    out
}

#[derive(Clone, Copy, PartialEq, Eq)]
enum LexState {
    Normal,
    LineComment,
    BlockComment,
    DoubleQuote,
    Regex,
}

fn split_yara_source(source: &str) -> (BTreeSet<String>, Vec<ParsedYaraRule>) {
    let mut imports = BTreeSet::new();
    let mut rules = Vec::new();
    let bytes = source.as_bytes();
    let n = bytes.len();

    let mut i = 0usize;
    let mut state = LexState::Normal;
    let mut in_rule = false;
    let mut rule_start = 0usize;
    let mut rule_name = String::new();
    let mut rule_is_private = false;
    let mut rule_header = String::new();
    let mut brace_depth: i32 = 0;
    let mut saw_open_brace = false;
    let mut in_strings_section = false;
    let mut code_only = String::new();

    while i < n {
        let b = bytes[i];
        match state {
            LexState::LineComment => {
                if b == b'\n' {
                    state = LexState::Normal;
                    if in_rule {
                        code_only.push('\n');
                    }
                }
                i += 1;
            }
            LexState::BlockComment => {
                if b == b'*' && i + 1 < n && bytes[i + 1] == b'/' {
                    state = LexState::Normal;
                    i += 2;
                } else {
                    i += 1;
                }
            }
            LexState::DoubleQuote => {
                if b == b'\\' && i + 1 < n {
                    i += 2;
                } else if b == b'"' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::Regex => {
                if b == b'\\' && i + 1 < n {
                    i += 2;
                } else if b == b'/' || b == b'\n' {
                    state = LexState::Normal;
                    i += 1;
                } else {
                    i += 1;
                }
            }
            LexState::Normal => {
                if b == b'/' && i + 1 < n && bytes[i + 1] == b'/' {
                    state = LexState::LineComment;
                    i += 2;
                    continue;
                }
                if b == b'/' && i + 1 < n && bytes[i + 1] == b'*' {
                    state = LexState::BlockComment;
                    i += 2;
                    continue;
                }
                if b == b'"' {
                    state = LexState::DoubleQuote;
                    if in_rule {
                        code_only.push(' ');
                    }
                    i += 1;
                    continue;
                }
                // Regex literal in YARA appears after `=` or `matches` in strings/condition
                if b == b'/' && in_rule && is_regex_start(bytes, i) {
                    state = LexState::Regex;
                    code_only.push(' ');
                    i += 1;
                    continue;
                }

                if !in_rule {
                    let line_start = i == 0 || bytes[i - 1] == b'\n';
                    if line_start {
                        let rest = &source[i..];
                        let trimmed = rest.trim_start_matches([' ', '\t']);
                        let ws = rest.len() - trimmed.len();
                        if trimmed.starts_with("import ") {
                            let end_rel = trimmed.find('\n').unwrap_or(trimmed.len());
                            let imp_line = trimmed[..end_rel].trim();
                            if !imp_line.is_empty() {
                                imports.insert(imp_line.to_string());
                            }
                            i += ws + end_rel;
                            continue;
                        }
                        if let Some((name, is_priv, hdr)) = parse_rule_header(trimmed) {
                            in_rule = true;
                            rule_start = i + ws;
                            rule_name = name;
                            rule_is_private = is_priv;
                            rule_header = hdr;
                            brace_depth = 0;
                            saw_open_brace = false;
                            in_strings_section = false;
                            code_only.clear();
                            i += ws;
                            continue;
                        }
                    }
                    i += 1;
                    continue;
                }

                // Inside a rule in Normal state
                if b == b'{' {
                    // Hex strings `{ 4D 5A ... }` inside `strings:` section sit at depth 1 -> 2
                    brace_depth += 1;
                    saw_open_brace = true;
                } else if b == b'}' {
                    brace_depth -= 1;
                    if saw_open_brace && brace_depth <= 0 {
                        let body = source[rule_start..=i].to_string();
                        rules.push(ParsedYaraRule {
                            name: std::mem::take(&mut rule_name),
                            is_private: rule_is_private,
                            header_lower: std::mem::take(&mut rule_header),
                            body,
                            code_only: std::mem::take(&mut code_only),
                        });
                        in_rule = false;
                        i += 1;
                        continue;
                    }
                } else if in_rule {
                    if !in_strings_section || brace_depth == 1 {
                        code_only.push(b as char);
                    }
                    if b == b':' && code_only.ends_with("strings:") {
                        in_strings_section = true;
                    } else if b == b':' && code_only.ends_with("condition:") {
                        in_strings_section = false;
                    }
                }
                i += 1;
            }
        }
    }

    (imports, rules)
}

fn is_regex_start(bytes: &[u8], slash_idx: usize) -> bool {
    let mut k = slash_idx;
    while k > 0 {
        k -= 1;
        let ch = bytes[k];
        if ch.is_ascii_whitespace() {
            continue;
        }
        return matches!(ch, b'=' | b'(' | b'~' | b',' | b':')
            || (k >= 6 && &bytes[k - 6..=k] == b"matches");
    }
    false
}

fn parse_rule_header(trimmed: &str) -> Option<(String, bool, String)> {
    let first_line = trimmed.lines().next()?;
    let mut tokens = first_line.split_whitespace();
    let mut is_priv = false;
    let mut seen_rule = false;

    for tok in tokens.by_ref() {
        match tok {
            "private" => is_priv = true,
            "global" => {}
            "rule" => {
                seen_rule = true;
                break;
            }
            _ => return None,
        }
    }
    if !seen_rule {
        return None;
    }
    let raw_name = tokens.next()?;
    let name: String = raw_name
        .chars()
        .take_while(|c| c.is_ascii_alphanumeric() || *c == '_')
        .collect();
    if name.is_empty() {
        return None;
    }
    Some((name, is_priv, first_line.to_ascii_lowercase()))
}

fn has_module_access(code: &str, module: &str) -> bool {
    let needle = format!("{module}.");
    let bytes = code.as_bytes();
    let mut start = 0;
    while let Some(pos) = code[start..].find(&needle) {
        let abs = start + pos;
        let preceded_by_ident = abs > 0
            && (bytes[abs - 1].is_ascii_alphanumeric()
                || bytes[abs - 1] == b'_'
                || bytes[abs - 1] == b'.');
        if !preceded_by_ident {
            return true;
        }
        start = abs + needle.len();
    }
    false
}

fn iter_identifiers(code: &str) -> impl Iterator<Item = &str> {
    code.split(|c: char| !(c.is_ascii_alphanumeric() || c == '_'))
        .filter(|s| !s.is_empty())
}

fn is_macos_relevant_rule(rule: &ParsedYaraRule) -> bool {
    let hdr = &rule.header_lower;
    let code_lower = rule.code_only.to_ascii_lowercase();

    let win_markers = [
        "_win_",
        "win32",
        "win64",
        "_pe_",
        "powershell",
        "_vbs_",
        "_hta_",
        "_lnk_",
        "_msil_",
        "dotnet",
        "_bat_",
        "_msi_",
        "office_macro",
    ];
    if win_markers.iter().any(|m| hdr.contains(m)) {
        return false;
    }
    if has_module_access(&rule.code_only, "pe")
        || has_module_access(&rule.code_only, "dotnet")
        || code_lower.contains("0x5a4d")
    {
        return false;
    }

    let keep_markers = [
        "macos", "osx", "darwin", "macho", "apple", "_lnx_", "linux", "unix", "_sh_", "bash",
        "_py_", "script", "webshell", "_gen_", "_multi_", "pua_", "susp_", "eicar",
    ];
    keep_markers.iter().any(|m| hdr.contains(m))
        || code_lower.contains("0xfeedfacf")
        || code_lower.contains("0xcffaedfe")
        || code_lower.contains("0xfeedface")
        || code_lower.contains("0xcafebabe")
        || has_module_access(&rule.code_only, "macho")
}

fn extract_yara_from_zip(zip_bytes: &[u8]) -> Result<String, UpdateError> {
    let mut z = zip::ZipArchive::new(std::io::Cursor::new(zip_bytes))
        .map_err(|_| UpdateError::UnsafeArchive("invalid zip archive".into()))?;

    archive::check_zip_overlaps_safe(&mut z, zip_bytes.len() as u64, 128)
        .map_err(UpdateError::UnsafeArchive)?;

    let mut combined = String::new();
    let mut total_read: u64 = 0;

    for i in 0..z.len().min(128) {
        let Ok(file) = z.by_index(i) else {
            continue;
        };
        if file.is_dir() {
            continue;
        }
        let Ok(entry_name) = file.name() else {
            continue;
        };
        let is_yara = std::path::Path::new(entry_name.as_ref())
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

    // Strict HTTPS-only across ALL redirects + capped redirect depth
    let agent_config = ureq::Agent::config_builder()
        .https_only(true)
        .max_redirects(5)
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

    #[test]
    fn yara_filter_handles_braces_in_strings_private_deps_and_pe_boundaries() {
        let src = r#"
import "pe"
import "math"
import "math"

private rule helper_magic {
    strings:
        $a = "unbalanced { brace in string"
    condition:
        $a
}

rule SUSP_MacOS_Type_Check {
    meta:
        description = "checks type.name and scope.id without using pe module"
    strings:
        $s = "function() { return 1;"
        $r = /foo\{1,3\}/
    condition:
        helper_magic and ($s or $r)
}

rule MAL_WIN_BadExe {
    condition:
        pe.is_pe and uint16(0) == 0x5A4D
}
"#;
        let filtered = filter_macos_relevant_rules(src);
        assert!(filtered.contains("SUSP_MacOS_Type_Check"));
        assert!(
            filtered.contains("helper_magic"),
            "private helper must be preserved"
        );
        assert!(!filtered.contains("MAL_WIN_BadExe"));
        assert!(!filtered.contains("import \"pe\""));
        assert!(YaraEngine::validate_source(&filtered).is_ok());
    }
}
