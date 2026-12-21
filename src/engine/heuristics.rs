//! Pure-Rust macOS heuristic analyzer.
//!
//! Zero panics on untrusted bytes. Inspects:
//! - Masquerading double extensions (e.g., `invoice.pdf.command`, `photo.jpg.app`)
//! - Mach-O structure via `goblin` (code signature, suspicious spyware/keychain/injection APIs,
//!   Shannon entropy, and Apple `codesign` tampering verification for staging binaries)
//! - High-signal malicious shell/AppleScript/plist behaviors

use crate::platform::{self, CodeSignStatus};
use goblin::mach::{Mach, MachO, load_command::CommandVariant};
use std::path::Path;

#[derive(Debug, Clone)]
pub struct HeuristicReport {
    pub score: u8,
    pub reasons: Vec<String>,
}

const DECOY_FIRST_EXTS: &[&str] = &[
    "pdf", "doc", "docx", "xls", "xlsx", "jpg", "jpeg", "png", "gif", "txt", "mp3", "mp4", "zip",
];

const EXEC_FINAL_EXTS: &[&str] = &[
    "command",
    "sh",
    "zsh",
    "bash",
    "scpt",
    "applescript",
    "app",
    "pkg",
    "dmg",
    "tool",
    "out",
    "bin",
];

const SCRIPT_EXTS: &[&str] = &[
    "sh",
    "zsh",
    "bash",
    "command",
    "scpt",
    "applescript",
    "py",
    "rb",
    "pl",
    "js",
];

/// High-risk macOS APIs commonly abused by zero-day infostealers, keyloggers, and injectors.
const SENSITIVE_MACOS_APIS: &[(&str, &str)] = &[
    ("SecItemCopyMatching", "Keychain secret read"),
    ("SecKeychainFindGenericPassword", "Keychain password dump"),
    (
        "SecKeychainFindInternetPassword",
        "Keychain internet password dump",
    ),
    (
        "CGEventTapCreate",
        "Global keyboard/input hook (keylogger API)",
    ),
    ("CGWindowListCreateImage", "Screen capture API"),
    ("mach_vm_write", "Cross-process memory injection"),
    ("task_for_pid", "Process handle hijacking"),
    (
        "AuthorizationExecuteWithPrivileges",
        "Deprecated privilege escalation API",
    ),
];

/// Evaluate a file heuristically and return a 0..=100 risk score with human-readable reasons.
pub fn analyze(path: &Path, bytes: &[u8], mode: u32) -> HeuristicReport {
    analyze_with_options(path, bytes, mode, true)
}

/// Evaluate an in-memory buffer (e.g., extracted from a ZIP archive) without disk `codesign`/`xattr`.
pub fn analyze_virtual(virtual_path: &Path, bytes: &[u8]) -> HeuristicReport {
    analyze_with_options(virtual_path, bytes, 0o644, false)
}

fn analyze_with_options(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    allow_fs_probes: bool,
) -> HeuristicReport {
    let mut score: u16 = 0;
    let mut reasons = Vec::new();

    let file_name = path
        .file_name()
        .and_then(|n| n.to_str())
        .unwrap_or("")
        .to_ascii_lowercase();
    let path_str = path.to_string_lossy();
    let in_staging_dir = path_str.contains("/Downloads/")
        || path_str.contains("/Desktop/")
        || path_str.starts_with("/tmp/")
        || path_str.starts_with("/private/tmp/")
        || path_str.starts_with("/var/tmp/");

    // 1. Masquerading double extension check (e.g., "salary.pdf.command")
    let parts: Vec<&str> = file_name.split('.').collect();
    if parts.len() >= 3 {
        let last = parts[parts.len() - 1];
        let prev = parts[parts.len() - 2];
        if DECOY_FIRST_EXTS.contains(&prev) && EXEC_FINAL_EXTS.contains(&last) {
            score += 55;
            reasons.push(format!("Masquerading double extension (.{prev}.{last})"));
        }
    }

    // 2. Hidden executable inside staging directory (e.g. ~/Downloads/.updater)
    let is_executable_bit = (mode & 0o111) != 0;
    if file_name.starts_with('.') && file_name.len() > 2 && in_staging_dir && is_executable_bit {
        score += 30;
        reasons.push("Hidden executable file inside Downloads/Desktop/tmp".into());
    }

    // 3. Mach-O binary inspection (safe parser via goblin + optional Apple codesign check)
    if is_macho_magic(bytes) {
        let entropy = shannon_entropy(&bytes[..bytes.len().min(512 * 1024)]);
        let (has_lc_sig, risky_apis) = inspect_macho(bytes);

        let cs_status = if allow_fs_probes && (in_staging_dir || !has_lc_sig) {
            platform::inspect_apple_codesign(path)
        } else if has_lc_sig {
            CodeSignStatus::Unknown
        } else {
            CodeSignStatus::Unsigned
        };

        let untrusted_sig = matches!(
            cs_status,
            CodeSignStatus::Unsigned | CodeSignStatus::AdHoc | CodeSignStatus::InvalidTampered
        );

        if cs_status == CodeSignStatus::InvalidTampered {
            score += 65;
            reasons.push("Apple code signature INVALID (binary tampered or corrupted)".into());
        } else if (!has_lc_sig || untrusted_sig) && in_staging_dir {
            score += 30;
            reasons.push("Unsigned or ad-hoc signed Mach-O binary in Downloads/Desktop/tmp".into());
        }

        if entropy > 7.45 && (!has_lc_sig || in_staging_dir) {
            score += 25;
            reasons.push(format!(
                "Very high Mach-O entropy ({entropy:.2} — possible packer/obfuscation)"
            ));
        }

        if !risky_apis.is_empty()
            && ((!has_lc_sig || untrusted_sig) && (in_staging_dir || risky_apis.len() >= 2))
        {
            let api_pts = (risky_apis.len() as u16 * 20).min(45);
            score += api_pts;
            reasons.push(format!(
                "Unsigned/ad-hoc Mach-O imports sensitive macOS APIs: {}",
                risky_apis.join(", ")
            ));
        }

        if allow_fs_probes
            && (!has_lc_sig || untrusted_sig)
            && in_staging_dir
            && platform::has_quarantine_xattr(path)
        {
            score += 15;
            reasons
                .push("Downloaded from internet (com.apple.quarantine) & not Apple-signed".into());
        }
    }

    // 4. Script & shebang behavioral heuristics (only for text-like / script files <= 1 MB)
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let has_shebang = bytes.starts_with(b"#!");
    let is_script = has_shebang || ext.as_deref().is_some_and(|e| SCRIPT_EXTS.contains(&e));

    if is_script && bytes.len() <= 1024 * 1024 {
        let text = String::from_utf8_lossy(bytes);
        let lower = text.to_ascii_lowercase();

        let has_curl_pipe = (lower.contains("curl ") || lower.contains("wget "))
            && (lower.contains("| sh") || lower.contains("| bash") || lower.contains("| zsh"));
        if has_curl_pipe {
            score += 35;
            reasons.push("Downloads and pipes remote script directly into shell".into());
        }

        if lower.contains("xattr") && lower.contains("com.apple.quarantine") {
            score += 35;
            reasons.push("Attempts to strip macOS Gatekeeper quarantine attribute".into());
        }

        if lower.contains("osascript") && lower.contains("hidden answer") {
            score += 45;
            reasons.push("Uses osascript hidden password dialog (credential phishing)".into());
        }

        if (lower.contains("base64 -d") || lower.contains("base64 --decode"))
            && (lower.contains("| sh")
                || lower.contains("| bash")
                || lower.contains("eval ")
                || lower.contains("python"))
        {
            score += 35;
            reasons.push("Decodes and executes obfuscated base64 payload".into());
        }

        if lower.contains("launchagents")
            && (lower.contains("launchctl") || lower.contains("plist"))
        {
            score += 25;
            reasons.push("Installs or loads macOS LaunchAgent persistence".into());
        }

        if lower.contains("security find-generic-password")
            || lower.contains("security dump-keychain")
        {
            score += 40;
            reasons.push("Reads macOS Keychain passwords programmatically".into());
        }
    }

    HeuristicReport {
        score: score.min(100) as u8,
        reasons,
    }
}

fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(
        magic,
        0xFEED_FACE | 0xCEFA_EDFE | 0xFEED_FACF | 0xCFFA_EDFE | 0xCAFE_BABE | 0xBEBA_FECA
    )
}

fn inspect_macho(bytes: &[u8]) -> (bool, Vec<&'static str>) {
    let mut has_sig = false;
    let mut found_apis: Vec<&'static str> = Vec::new();

    match Mach::parse(bytes) {
        Ok(Mach::Binary(macho)) => {
            collect_macho_features(&macho, &mut has_sig, &mut found_apis);
        }
        Ok(Mach::Fat(fat)) => {
            for arch in fat.iter_arches().flatten() {
                let start = arch.offset as usize;
                let end = start.saturating_add(arch.size as usize);
                if end <= bytes.len()
                    && let Ok(Mach::Binary(macho)) = Mach::parse(&bytes[start..end])
                {
                    collect_macho_features(&macho, &mut has_sig, &mut found_apis);
                }
            }
        }
        Err(_) => {}
    }

    (has_sig, found_apis)
}

fn collect_macho_features(
    macho: &MachO<'_>,
    has_sig: &mut bool,
    found_apis: &mut Vec<&'static str>,
) {
    if macho
        .load_commands
        .iter()
        .any(|lc| matches!(lc.command, CommandVariant::CodeSignature(_)))
    {
        *has_sig = true;
    }

    let mut check_symbol = |sym: &str| {
        let trimmed = sym.trim_start_matches('_');
        for &(api, desc) in SENSITIVE_MACOS_APIS {
            if trimmed == api && !found_apis.contains(&desc) {
                found_apis.push(desc);
            }
        }
    };

    if let Ok(imports) = macho.imports() {
        for imp in imports {
            check_symbol(imp.name);
        }
    }

    for (name, _) in macho.symbols().flatten() {
        check_symbol(name);
    }
}

/// Compute Shannon entropy in bits per byte (`0.0..=8.0`).
pub fn shannon_entropy(data: &[u8]) -> f64 {
    if data.is_empty() {
        return 0.0;
    }
    let mut counts = [0u64; 256];
    for &b in data {
        counts[usize::from(b)] += 1;
    }
    let len = data.len() as f64;
    let mut entropy = 0.0;
    for &c in &counts {
        if c > 0 {
            let p = (c as f64) / len;
            entropy -= p * p.log2();
        }
    }
    entropy
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn flags_double_extension_and_phishing_script() {
        let path = Path::new("/Users/test/Downloads/invoice.pdf.command");
        let content =
            b"#!/bin/zsh\nosascript -e 'display dialog \"Enter password\" with hidden answer'\n";
        let report = analyze(path, content, 0o755);
        assert!(report.score >= 80, "score was {}", report.score);
        assert!(report.reasons.len() >= 2);
    }

    #[test]
    fn normal_text_file_scores_zero() {
        let path = Path::new("/Users/test/Documents/notes.txt");
        let report = analyze(path, b"hello world, meeting at 3pm", 0o644);
        assert_eq!(report.score, 0);
        assert!(report.reasons.is_empty());
    }

    #[test]
    fn entropy_bounds_are_sane() {
        assert!(shannon_entropy(&[0u8; 1024]).abs() < f64::EPSILON);
        let uniform: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 0.001);
    }
}
