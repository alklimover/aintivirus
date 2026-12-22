//! Pure-Rust macOS heuristic analyzer.
//!
//! Zero panics on untrusted bytes. Inspects:
//! - Masquerading double extensions (`.pdf.command`, `.jpg.app`) & Unicode BiDi RLO spoofing
//! - Mach-O structure via `goblin` (pure-Rust `LC_CODE_SIGNATURE` `CS_ADHOC` check, Apple
//!   `codesign` trust verification, spyware/keychain/injection APIs, Fat-64 capped to 8 slices,
//!   per-section Shannon entropy)
//! - `.app` bundle `Info.plist` (`LSEnvironment` `DYLD_INSERT_LIBRARIES`, script `CFBundleExecutable`)
//! - High-signal malicious shell/AppleScript/ClickFix behaviors (including extensionless staging files)

use crate::platform::{self, CodeSignStatus};
use goblin::mach::{Mach, MachO, load_command::CommandVariant};
use std::collections::HashSet;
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
    (
        "IOHIDManagerRegisterInputValueCallback",
        "HID keyboard input monitor",
    ),
    ("CGWindowListCreateImage", "Screen capture API"),
    ("mach_vm_write", "Cross-process memory injection"),
    ("task_for_pid", "Process handle hijacking"),
    (
        "NSCreateObjectFileImageFromMemory",
        "In-memory Mach-O execution",
    ),
    ("NSLinkModule", "In-memory dynamic module linking"),
    (
        "AuthorizationExecuteWithPrivileges",
        "Deprecated privilege escalation API",
    ),
    (
        "removexattr",
        "Programmatic extended-attribute (quarantine) removal",
    ),
];

const MAX_FAT_ARCHES: usize = 8;
const MAX_SYMBOLS_INSPECTED: usize = 100_000;

/// Evaluate a file heuristically and return a 0..=100 risk score with human-readable reasons.
pub fn analyze(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    has_quarantine_xattr: bool,
) -> HeuristicReport {
    analyze_with_options(path, bytes, mode, has_quarantine_xattr, true)
}

/// Evaluate an in-memory buffer (e.g., extracted from a ZIP archive) without disk probes.
pub fn analyze_virtual(virtual_path: &Path, bytes: &[u8]) -> HeuristicReport {
    analyze_with_options(virtual_path, bytes, 0o644, false, false)
}

fn analyze_with_options(
    path: &Path,
    bytes: &[u8],
    mode: u32,
    has_quarantine_xattr: bool,
    allow_fs_probes: bool,
) -> HeuristicReport {
    let mut score: u16 = 0;
    let mut reasons = Vec::new();

    let raw_name = path.file_name().and_then(|n| n.to_str()).unwrap_or("");
    let file_name = raw_name.to_ascii_lowercase();
    let path_str = path.to_string_lossy();
    let in_staging_dir = is_staging_path(&path_str);

    // 0. Unicode BiDi right-to-left override spoofing (e.g. "report\u{202E}fdp.sh")
    if platform::has_bidi_override(raw_name) {
        score += 70;
        reasons
            .push("Filename contains Unicode BiDi override character (extension spoofing)".into());
    }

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

    // 2b. .app bundle Info.plist & CFBundleExecutable inspection
    if path_str.ends_with(".app/Contents/Info.plist") {
        inspect_app_bundle_plist(
            path,
            bytes,
            in_staging_dir,
            allow_fs_probes,
            &mut score,
            &mut reasons,
        );
    } else if !allow_fs_probes
        && path_str.contains(".app/Contents/MacOS/")
        && bytes.starts_with(b"#!")
    {
        score += 50;
        reasons.push("Script executable inside zipped .app/Contents/MacOS/ bundle".into());
    }

    // 3. Mach-O binary inspection (pure-Rust LC_CODE_SIGNATURE CS_ADHOC + goblin + codesign)
    if is_macho_magic(bytes) {
        let macho_info = inspect_macho(bytes);

        let cs_status = if allow_fs_probes && (in_staging_dir || !macho_info.has_lc_sig) {
            platform::inspect_apple_codesign(path)
        } else if macho_info.is_adhoc_blob {
            CodeSignStatus::AdHoc
        } else if macho_info.has_lc_sig {
            CodeSignStatus::Unknown
        } else {
            CodeSignStatus::Unsigned
        };

        let untrusted_sig = macho_info.is_adhoc_blob
            || !macho_info.has_lc_sig
            || matches!(
                cs_status,
                CodeSignStatus::Unsigned
                    | CodeSignStatus::AdHoc
                    | CodeSignStatus::SelfSignedUntrusted
                    | CodeSignStatus::InvalidTampered
            );

        if cs_status == CodeSignStatus::InvalidTampered {
            score += 65;
            reasons.push("Apple code signature INVALID (binary tampered or corrupted)".into());
        } else if cs_status == CodeSignStatus::SelfSignedUntrusted && in_staging_dir {
            score += 35;
            reasons.push("Self-signed (untrusted) Mach-O binary in Downloads/Desktop/tmp".into());
        } else if untrusted_sig && in_staging_dir {
            score += 30;
            reasons.push("Unsigned or ad-hoc signed Mach-O binary in Downloads/Desktop/tmp".into());
        }

        let peak_entropy = macho_info
            .max_section_entropy
            .max(shannon_entropy(&bytes[..bytes.len().min(512 * 1024)]));
        if peak_entropy > 7.45 && untrusted_sig && in_staging_dir {
            score += 25;
            reasons.push(format!(
                "Very high Mach-O entropy ({peak_entropy:.2} — possible packer/obfuscation)"
            ));
        }

        if !macho_info.risky_apis.is_empty()
            && untrusted_sig
            && (in_staging_dir || macho_info.risky_apis.len() >= 2)
        {
            let api_pts = (macho_info.risky_apis.len() as u16 * 20).min(45);
            score += api_pts;
            reasons.push(format!(
                "Unsigned/ad-hoc Mach-O imports sensitive macOS APIs: {}",
                macho_info.risky_apis.join(", ")
            ));
        }

        if untrusted_sig && in_staging_dir && has_quarantine_xattr {
            score += 15;
            reasons
                .push("Downloaded from internet (com.apple.quarantine) & not Apple-signed".into());
        }
    }

    // 4. Script, ClickFix & shebang behavioral heuristics
    let ext = path
        .extension()
        .and_then(|e| e.to_str())
        .map(str::to_ascii_lowercase);
    let has_shebang = bytes.starts_with(b"#!");
    let is_script_ext = ext.as_deref().is_some_and(|e| SCRIPT_EXTS.contains(&e));
    let is_staging_text =
        in_staging_dir && bytes.len() <= 256 * 1024 && !bytes.is_empty() && !bytes.contains(&0);

    if (has_shebang || is_script_ext || is_staging_text) && bytes.len() <= 1024 * 1024 {
        let text = String::from_utf8_lossy(bytes);
        let lower = text.to_ascii_lowercase();

        let has_curl_pipe = (lower.contains("curl ") || lower.contains("wget "))
            && (lower.contains("| sh")
                || lower.contains("| bash")
                || lower.contains("| zsh")
                || lower.contains("| osascript"));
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
                || lower.contains("| zsh")
                || lower.contains("eval ")
                || lower.contains("python"))
        {
            score += 35;
            reasons.push("Decodes and executes obfuscated base64 payload".into());
        }

        if lower.contains("dyld_insert_libraries") {
            score += 40;
            reasons.push("Uses DYLD_INSERT_LIBRARIES dylib injection".into());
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

pub fn is_staging_path(path_str: &str) -> bool {
    path_str.contains("/Downloads/")
        || path_str.contains("/Desktop/")
        || path_str.starts_with("/tmp/")
        || path_str.starts_with("/private/tmp/")
        || path_str.starts_with("/var/tmp/")
        || path_str.starts_with("/Users/Shared/")
}

fn inspect_app_bundle_plist(
    info_plist_path: &Path,
    bytes: &[u8],
    in_staging_dir: bool,
    allow_fs_probes: bool,
    score: &mut u16,
    reasons: &mut Vec<String>,
) {
    if bytes.len() > 512 * 1024 {
        return;
    }
    let Ok(val) = plist::Value::from_reader(std::io::Cursor::new(bytes)) else {
        return;
    };
    let Some(dict) = val.as_dictionary() else {
        return;
    };

    if let Some(env_dict) = dict
        .get("LSEnvironment")
        .and_then(plist::Value::as_dictionary)
    {
        for key in [
            "DYLD_INSERT_LIBRARIES",
            "DYLD_LIBRARY_PATH",
            "ELECTRON_RUN_AS_NODE",
        ] {
            if env_dict.contains_key(key) {
                *score += 75;
                reasons.push(format!("App bundle LSEnvironment sets {key}"));
            }
        }
    }

    let is_hidden_agent_app = dict
        .get("LSUIElement")
        .and_then(plist::Value::as_boolean)
        .unwrap_or(false)
        || dict
            .get("LSBackgroundOnly")
            .and_then(plist::Value::as_boolean)
            .unwrap_or(false);

    if let Some(exec_name) = dict
        .get("CFBundleExecutable")
        .and_then(plist::Value::as_string)
    {
        if exec_name.contains("..") || exec_name.contains('/') {
            *score += 75;
            reasons.push(format!(
                "App CFBundleExecutable contains path traversal ({exec_name})"
            ));
            return;
        }
        if exec_name.starts_with('.') {
            *score += 45;
            reasons.push(format!(
                "App CFBundleExecutable is a hidden file ({exec_name})"
            ));
        }

        if allow_fs_probes && let Some(contents_dir) = info_plist_path.parent() {
            let exec_path = contents_dir.join("MacOS").join(exec_name);
            if let Ok(Some(snap)) = platform::read_regular_file_bounded(&exec_path, 64 * 1024)
                && snap.bytes.starts_with(b"#!")
            {
                let text = String::from_utf8_lossy(&snap.bytes).to_ascii_lowercase();
                let has_dropper = text.contains("curl ")
                    || text.contains("osascript")
                    || text.contains("base64")
                    || text.contains("xattr")
                    || text.contains("/tmp/");
                if has_dropper {
                    *score += 75;
                    reasons.push(format!(
                        "App CFBundleExecutable '{exec_name}' is a dropper script"
                    ));
                } else if in_staging_dir || is_hidden_agent_app || snap.has_quarantine_xattr {
                    *score += 65;
                    reasons.push(format!(
                        "App CFBundleExecutable '{exec_name}' is an interpreted shell script in staging/background app"
                    ));
                }
            }
        }
    }
}

pub fn is_macho_magic(bytes: &[u8]) -> bool {
    if bytes.len() < 4 {
        return false;
    }
    let magic = u32::from_be_bytes([bytes[0], bytes[1], bytes[2], bytes[3]]);
    matches!(
        magic,
        0xFEED_FACE
            | 0xCEFA_EDFE
            | 0xFEED_FACF
            | 0xCFFA_EDFE
            | 0xCAFE_BABE
            | 0xBEBA_FECA
            | 0xCAFE_BABF
            | 0xBFBA_FECA
    )
}

struct MachoInspection {
    has_lc_sig: bool,
    is_adhoc_blob: bool,
    risky_apis: Vec<&'static str>,
    max_section_entropy: f64,
}

fn inspect_macho(bytes: &[u8]) -> MachoInspection {
    let mut info = MachoInspection {
        has_lc_sig: false,
        is_adhoc_blob: false,
        risky_apis: Vec::new(),
        max_section_entropy: 0.0,
    };

    match Mach::parse(bytes) {
        Ok(Mach::Binary(macho)) => {
            collect_macho_features(&macho, bytes, &mut info);
        }
        Ok(Mach::Fat(fat)) => {
            let mut seen_slices: HashSet<(u64, u64)> = HashSet::new();
            for arch in fat.iter_arches().flatten().take(MAX_FAT_ARCHES * 2) {
                if seen_slices.len() >= MAX_FAT_ARCHES {
                    break;
                }
                if !seen_slices.insert((u64::from(arch.offset), u64::from(arch.size))) {
                    continue;
                }
                let start = arch.offset as usize;
                let end = start.saturating_add(arch.size as usize);
                if end <= bytes.len()
                    && let Ok(Mach::Binary(macho)) = Mach::parse(&bytes[start..end])
                {
                    collect_macho_features(&macho, &bytes[start..end], &mut info);
                }
            }
        }
        Err(_) => {}
    }

    info
}

fn collect_macho_features(macho: &MachO<'_>, slice_bytes: &[u8], info: &mut MachoInspection) {
    for lc in &macho.load_commands {
        if let CommandVariant::CodeSignature(cs) = lc.command {
            info.has_lc_sig = true;
            if check_cs_superblob_adhoc(slice_bytes, cs.dataoff as usize, cs.datasize as usize) {
                info.is_adhoc_blob = true;
            }
        }
    }

    // Per-section peak entropy (samples up to 256 KB per __TEXT/__DATA section)
    for seg in &macho.segments {
        if let Ok(sections) = seg.sections() {
            for (sec, data) in sections {
                if data.len() >= 4096
                    && (sec.segname().unwrap_or("") == "__TEXT"
                        || sec.segname().unwrap_or("") == "__DATA")
                {
                    let e = shannon_entropy(&data[..data.len().min(256 * 1024)]);
                    if e > info.max_section_entropy {
                        info.max_section_entropy = e;
                    }
                }
            }
        }
    }

    let mut check_symbol = |sym: &str| {
        let trimmed = sym.trim_start_matches('_');
        for &(api, desc) in SENSITIVE_MACOS_APIS {
            if trimmed == api && !info.risky_apis.contains(&desc) {
                info.risky_apis.push(desc);
            }
        }
    };

    if let Ok(imports) = macho.imports() {
        for imp in imports.into_iter().take(MAX_SYMBOLS_INSPECTED) {
            check_symbol(imp.name);
        }
    }

    for (name, _) in macho.symbols().take(MAX_SYMBOLS_INSPECTED).flatten() {
        check_symbol(name);
    }
}

/// Pure-Rust Apple `CS_SuperBlob` (`0xfade0cc0`) parser checking `CSSLOT_CODEDIRECTORY`
/// (`0xfade0c02`) for the `CS_ADHOC` (`0x0002`) flag — zero subprocesses, works inside ZIPs.
fn check_cs_superblob_adhoc(macho_bytes: &[u8], dataoff: usize, datasize: usize) -> bool {
    const CSMAGIC_EMBEDDED_SIGNATURE: u32 = 0xFADE_0CC0;
    const CSMAGIC_CODEDIRECTORY: u32 = 0xFADE_0C02;
    const CSSLOT_CODEDIRECTORY: u32 = 0;
    const CS_ADHOC: u32 = 0x0002;

    let Some(end) = dataoff.checked_add(datasize) else {
        return false;
    };
    if end > macho_bytes.len() || datasize < 12 {
        return false;
    }
    let blob = &macho_bytes[dataoff..end];
    let magic = u32::from_be_bytes([blob[0], blob[1], blob[2], blob[3]]);
    if magic != CSMAGIC_EMBEDDED_SIGNATURE {
        return false;
    }
    let count = u32::from_be_bytes([blob[8], blob[9], blob[10], blob[11]]) as usize;
    for i in 0..count.min(32) {
        let idx_off = 12 + i * 8;
        if idx_off + 8 > blob.len() {
            break;
        }
        let slot_type = u32::from_be_bytes([
            blob[idx_off],
            blob[idx_off + 1],
            blob[idx_off + 2],
            blob[idx_off + 3],
        ]);
        let slot_off = u32::from_be_bytes([
            blob[idx_off + 4],
            blob[idx_off + 5],
            blob[idx_off + 6],
            blob[idx_off + 7],
        ]) as usize;
        if slot_type == CSSLOT_CODEDIRECTORY && slot_off.saturating_add(16) <= blob.len() {
            let cd_magic = u32::from_be_bytes([
                blob[slot_off],
                blob[slot_off + 1],
                blob[slot_off + 2],
                blob[slot_off + 3],
            ]);
            if cd_magic == CSMAGIC_CODEDIRECTORY {
                let flags = u32::from_be_bytes([
                    blob[slot_off + 12],
                    blob[slot_off + 13],
                    blob[slot_off + 14],
                    blob[slot_off + 15],
                ]);
                return (flags & CS_ADHOC) != 0;
            }
        }
    }
    false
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
        let report = analyze(path, content, 0o755, false);
        assert!(report.score >= 80, "score was {}", report.score);
        assert!(report.reasons.len() >= 2);
    }

    #[test]
    fn flags_bidi_rlo_spoofed_filename() {
        let path = Path::new("/Users/test/Downloads/report\u{202e}fdp.sh");
        let report = analyze(path, b"echo hi", 0o644, false);
        assert!(report.score >= 70);
    }

    #[test]
    fn normal_text_file_scores_zero() {
        let path = Path::new("/Users/test/Documents/notes.txt");
        let report = analyze(path, b"hello world, meeting at 3pm", 0o644, false);
        assert_eq!(report.score, 0);
        assert_eq!(report.reasons, Vec::<String>::new());
    }

    #[test]
    fn entropy_bounds_are_sane() {
        assert!(shannon_entropy(&[0u8; 1024]).abs() < f64::EPSILON);
        let uniform: Vec<u8> = (0..=255).collect();
        assert!((shannon_entropy(&uniform) - 8.0).abs() < 0.001);
    }
}
