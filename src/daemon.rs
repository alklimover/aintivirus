//! Native 24/7 macOS `launchd` Background Guard daemon (`dev.aintivirus.guard`)
//! and injection-proof macOS Notification Center alerts.
//!
//! Runs `aintivirus watch --threats-only --notify` on Apple Silicon Efficiency cores
//! (`ProcessType = Background`, `LowPriorityIO = true`, `Nice = 10`) so real-time
//! protection stays active even after closing the terminal or rebooting macOS.

use crate::config::{Config, atomic_write_private, ensure_private_dir};
use crate::platform::{self, sanitize_display};
use serde::Serialize;
use std::fs;
use std::path::{Path, PathBuf};
use std::time::Duration;
use thiserror::Error;

pub const DAEMON_LABEL: &str = "dev.aintivirus.guard";

const NOTIFICATION_SCRIPT: &str = "on run argv\ndisplay notification (item 2 of argv) with title (item 1 of argv) sound name \"Glass\"\nend run";

#[derive(Debug, Error)]
pub enum DaemonError {
    #[error("Background launchd Guard is only supported on macOS")]
    UnsupportedOs,
    #[error("Cannot resolve user home directory")]
    NoHomeDir,
    #[error("Cannot resolve installed aintivirus binary path: {0}")]
    BinaryPath(String),
    #[error("I/O error: {0}")]
    Io(#[from] std::io::Error),
    #[error("launchctl failed: {0}")]
    Launchctl(String),
}

#[derive(Debug, Clone, Serialize)]
pub struct DaemonStatus {
    pub label: String,
    pub installed: bool,
    pub running: bool,
    pub pid: Option<u32>,
    pub plist_path: PathBuf,
    pub log_path: PathBuf,
    pub binary_path: Option<PathBuf>,
}

/// Path to the user LaunchAgent plist (`~/Library/LaunchAgents/dev.aintivirus.guard.plist`).
pub fn plist_path() -> Result<PathBuf, DaemonError> {
    let home = dirs::home_dir().ok_or(DaemonError::NoHomeDir)?;
    Ok(home
        .join("Library")
        .join("LaunchAgents")
        .join(format!("{DAEMON_LABEL}.plist")))
}

/// Path to the private background guard log file (`~/.local/share/aintivirus/logs/guard.log`).
pub fn log_path() -> PathBuf {
    Config::data_dir().join("logs").join("guard.log")
}

/// Resolve the preferred installed executable path for `launchd`.
/// Prefers `/opt/homebrew/bin/aintivirus` or `/usr/local/bin/aintivirus` when running from
/// an ephemeral build path, otherwise uses the canonical current executable.
pub fn resolve_daemon_binary() -> Result<PathBuf, DaemonError> {
    if let Ok(exe) = std::env::current_exe()
        && let Ok(canon) = fs::canonicalize(&exe)
    {
        let s = canon.to_string_lossy();
        if !s.contains("/target/debug/") && !s.contains("/target/release/deps/") {
            return Ok(canon);
        }
    }
    for candidate in ["/opt/homebrew/bin/aintivirus", "/usr/local/bin/aintivirus"] {
        let p = PathBuf::from(candidate);
        if p.is_file() {
            return Ok(p);
        }
    }
    std::env::current_exe().map_err(|e| DaemonError::BinaryPath(e.to_string()))
}

/// Escape XML special characters so arbitrary binary/log paths can never corrupt the plist.
fn escape_xml(s: &str) -> String {
    let mut out = String::with_capacity(s.len());
    for ch in s.chars() {
        match ch {
            '&' => out.push_str("&amp;"),
            '<' => out.push_str("&lt;"),
            '>' => out.push_str("&gt;"),
            '"' => out.push_str("&quot;"),
            '\'' => out.push_str("&apos;"),
            c => out.push(c),
        }
    }
    out
}

/// Build the hardened macOS LaunchAgent XML plist for `dev.aintivirus.guard`.
pub fn build_launch_agent_plist(binary_path: &Path, guard_log: &Path) -> String {
    let bin = escape_xml(&binary_path.display().to_string());
    let log = escape_xml(&guard_log.display().to_string());
    format!(
        r#"<?xml version="1.0" encoding="UTF-8"?>
<!DOCTYPE plist PUBLIC "-//Apple//DTD PLIST 1.0//EN" "http://www.apple.com/DTDs/PropertyList-1.0.dtd">
<plist version="1.0">
<dict>
    <key>Label</key>
    <string>{DAEMON_LABEL}</string>
    <key>ProgramArguments</key>
    <array>
        <string>{bin}</string>
        <string>watch</string>
        <string>--threats-only</string>
        <string>--notify</string>
    </array>
    <key>RunAtLoad</key>
    <true/>
    <key>KeepAlive</key>
    <true/>
    <key>ProcessType</key>
    <string>Background</string>
    <key>LowPriorityIO</key>
    <true/>
    <key>Nice</key>
    <integer>10</integer>
    <key>StandardOutPath</key>
    <string>{log}</string>
    <key>StandardErrorPath</key>
    <string>{log}</string>
</dict>
</plist>
"#
    )
}

/// Install and immediately start the 24/7 macOS `launchd` User LaunchAgent.
pub fn install() -> Result<DaemonStatus, DaemonError> {
    if !cfg!(target_os = "macos") {
        return Err(DaemonError::UnsupportedOs);
    }

    let plist = plist_path()?;
    if let Some(parent) = plist.parent() {
        fs::create_dir_all(parent)?;
    }

    let log = log_path();
    if let Some(log_dir) = log.parent() {
        ensure_private_dir(log_dir)?;
    }

    let bin = resolve_daemon_binary()?;
    let xml = build_launch_agent_plist(&bin, &log);
    atomic_write_private(&plist, xml.as_bytes())?;

    let uid = platform::current_uid();
    let domain = format!("gui/{uid}");
    let target = format!("{domain}/{DAEMON_LABEL}");
    let timeout = Duration::from_secs(6);

    // Unload any stale instance cleanly (ignore failure if not loaded yet)
    let _ = platform::run_fixed_cmd_bounded("/bin/launchctl", &["bootout", &target], None, timeout);

    // Bootstrap fresh agent into the user's GUI launchd domain
    let plist_str = plist.to_string_lossy().into_owned();
    let boot = platform::run_fixed_cmd_bounded(
        "/bin/launchctl",
        &["bootstrap", &domain, &plist_str],
        None,
        timeout,
    );
    match boot {
        Some((true, _, _)) => {}
        Some((false, stdout, stderr)) => {
            let msg = format!("{} {}", stdout.trim(), stderr.trim());
            // Fallback for older launchctl state where service is already bootstrapped
            let kick = platform::run_fixed_cmd_bounded(
                "/bin/launchctl",
                &["kickstart", "-k", &target],
                None,
                timeout,
            );
            if !kick.is_some_and(|(ok, _, _)| ok) {
                return Err(DaemonError::Launchctl(sanitize_display(msg.trim())));
            }
        }
        None => {
            return Err(DaemonError::Launchctl(
                "Could not execute /bin/launchctl".into(),
            ));
        }
    }

    let _ = platform::run_fixed_cmd_bounded(
        "/bin/launchctl",
        &["kickstart", "-k", &target],
        None,
        timeout,
    );

    Ok(status())
}

/// Stop and remove the 24/7 macOS `launchd` User LaunchAgent.
pub fn uninstall() -> Result<DaemonStatus, DaemonError> {
    if !cfg!(target_os = "macos") {
        return Err(DaemonError::UnsupportedOs);
    }

    let plist = plist_path()?;
    let uid = platform::current_uid();
    let target = format!("gui/{uid}/{DAEMON_LABEL}");
    let timeout = Duration::from_secs(6);

    let _ = platform::run_fixed_cmd_bounded("/bin/launchctl", &["bootout", &target], None, timeout);

    if plist.exists() {
        fs::remove_file(&plist)?;
    }

    Ok(status())
}

/// Inspect whether the 24/7 macOS `launchd` Guard agent is installed and currently running.
pub fn status() -> DaemonStatus {
    let plist = plist_path()
        .unwrap_or_else(|_| PathBuf::from(format!("~/Library/LaunchAgents/{DAEMON_LABEL}.plist")));
    let log = log_path();
    let installed = plist.is_file();

    let mut running = false;
    let mut pid = None;
    let mut binary_path = None;

    if installed
        && let Ok(Some(snap)) = platform::read_regular_file_bounded(&plist, 64 * 1024)
        && let Ok(text) = String::from_utf8(snap.bytes)
    {
        binary_path = extract_program_binary(&text);
    }

    #[cfg(target_os = "macos")]
    {
        let uid = platform::current_uid();
        let target = format!("gui/{uid}/{DAEMON_LABEL}");
        if let Some((ok, stdout, _)) = platform::run_fixed_cmd_bounded(
            "/bin/launchctl",
            &["print", &target],
            None,
            Duration::from_secs(3),
        ) && ok
        {
            let parsed = parse_launchctl_print(&stdout);
            running = parsed.0;
            pid = parsed.1;
        }
    }

    DaemonStatus {
        label: DAEMON_LABEL.to_string(),
        installed,
        running,
        pid,
        plist_path: plist,
        log_path: log,
        binary_path,
    }
}

/// Send an injection-proof macOS Notification Center alert using static AppleScript + `argv`.
/// Untrusted strings are sanitized and passed strictly as separate OS arguments (never interpolated).
pub fn notify_macos_threat(title: &str, body: &str) {
    #[cfg(target_os = "macos")]
    {
        let clean_title: String = sanitize_display(title).chars().take(90).collect();
        let clean_body: String = sanitize_display(body).chars().take(200).collect();
        let _ = platform::run_fixed_cmd_bounded(
            "/usr/bin/osascript",
            &["-e", NOTIFICATION_SCRIPT, "--", &clean_title, &clean_body],
            None,
            Duration::from_secs(3),
        );
    }
    #[cfg(not(target_os = "macos"))]
    {
        let _ = (title, body);
    }
}

fn parse_launchctl_print(output: &str) -> (bool, Option<u32>) {
    let mut running = false;
    let mut pid = None;
    for line in output.lines() {
        let trimmed = line.trim();
        if trimmed == "state = running" {
            running = true;
        }
        if let Some(rest) = trimmed.strip_prefix("pid = ")
            && let Ok(parsed) = rest.trim().parse::<u32>()
        {
            pid = Some(parsed);
            running = true;
        }
    }
    (running, pid)
}

fn extract_program_binary(xml: &str) -> Option<PathBuf> {
    let idx = xml.find("<key>ProgramArguments</key>")?;
    let after = &xml[idx..];
    let s_start = after.find("<string>")? + "<string>".len();
    let s_end = after[s_start..].find("</string>")?;
    let raw = &after[s_start..s_start + s_end];
    if raw.is_empty() {
        None
    } else {
        Some(PathBuf::from(raw))
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn plist_escapes_xml_special_chars_safely() {
        let xml = build_launch_agent_plist(
            Path::new("/opt/homebrew/bin/aintivirus"),
            Path::new("/Users/a&b/<logs>/guard.log"),
        );
        assert!(xml.contains("<string>dev.aintivirus.guard</string>"));
        assert!(xml.contains("<string>Background</string>"));
        assert!(xml.contains("<string>--notify</string>"));
        assert!(xml.contains("/Users/a&amp;b/&lt;logs&gt;/guard.log"));
        assert_eq!(
            extract_program_binary(&xml),
            Some(PathBuf::from("/opt/homebrew/bin/aintivirus"))
        );
    }

    #[test]
    fn parses_launchctl_print_running_state_and_pid() {
        let sample = "\
gui/501/dev.aintivirus.guard = {
    active count = 1
    state = running
    pid = 42198
}
";
        assert_eq!(parse_launchctl_print(sample), (true, Some(42198)));
        assert_eq!(
            parse_launchctl_print("state = not running\n"),
            (false, None)
        );
    }
}
