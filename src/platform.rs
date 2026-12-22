//! Platform-specific hardening and macOS low-impact resource controls.
//!
//! Audited FFI calls are strictly isolated here (`pthread_set_qos_class_self_np`,
//! `setiopolicy_np`, `task_info`, `fgetxattr`, `flock`, `unlinkat`).

use crate::config::PowerProfile;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::os::unix::io::AsRawFd;
use std::path::Path;
use std::process::{Command, Stdio};
use std::time::{Duration, Instant};

/// Metadata captured from an opened `O_NOFOLLOW | O_NONBLOCK` regular file fd.
#[derive(Debug, Clone, Copy)]
pub struct SafeFileMeta {
    pub total_size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nsec: i64,
    pub ctime_secs: i64,
    pub ctime_nsec: i64,
    pub mode: u32,
    pub truncated: bool,
    pub has_quarantine_xattr: bool,
}

/// Safe file metadata & bounded contents opened without following symlinks or blocking on FIFOs.
#[derive(Debug)]
pub struct SafeFileSnapshot {
    pub bytes: Vec<u8>,
    pub total_size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mtime_nsec: i64,
    pub ctime_secs: i64,
    pub ctime_nsec: i64,
    pub mode: u32,
    pub truncated: bool,
    pub has_quarantine_xattr: bool,
}

/// Strip ANSI CSI/OSC escape sequences and neutralize bare control / Unicode BiDi override
/// characters before displaying untrusted file paths, plist fields, or YARA metadata.
pub fn sanitize_display(input: &str) -> String {
    let mut out = String::with_capacity(input.len());
    let mut chars = input.chars().peekable();
    while let Some(ch) = chars.next() {
        if ch == '\x1b' {
            match chars.peek().copied() {
                // CSI sequence: ESC [ <params> <final byte 0x40..=0x7E>
                Some('[') => {
                    chars.next();
                    for c in chars.by_ref() {
                        if ('@'..='~').contains(&c) {
                            break;
                        }
                    }
                }
                // OSC sequence: ESC ] ... (BEL or ST = ESC \)
                Some(']') => {
                    chars.next();
                    while let Some(c) = chars.next() {
                        if c == '\x07' {
                            break;
                        }
                        if c == '\x1b' && chars.peek() == Some(&'\\') {
                            chars.next();
                            break;
                        }
                    }
                }
                _ => out.push('?'),
            }
            continue;
        }

        let cp = ch as u32;
        let is_ctrl = cp <= 0x1F || (0x7F..=0x9F).contains(&cp);
        let is_bidi = matches!(
            cp,
            0x202A..=0x202E | 0x2066..=0x2069 | 0x200E | 0x200F | 0x061C
        );
        if is_ctrl || is_bidi {
            out.push('?');
        } else {
            out.push(ch);
        }
    }
    out
}

/// Detect whether a filename contains Unicode BiDi right-to-left override spoofing chars.
pub fn has_bidi_override(input: &str) -> bool {
    input.chars().any(|ch| {
        matches!(
            ch as u32,
            0x202A..=0x202E | 0x2066..=0x2069
        )
    })
}

/// Detect invisible Unicode Tag block characters (`U+E0000..=U+E007F`), used in ASCII-smuggling
/// LLM prompt-injection attacks inside Markdown/agent rules files.
pub fn count_unicode_tag_chars(input: &str) -> usize {
    input
        .chars()
        .filter(|&ch| (0xE0000..=0xE007F).contains(&(ch as u32)))
        .count()
}

/// Return the current effective UNIX user ID (`geteuid`).
#[allow(unsafe_code)]
pub fn current_uid() -> u32 {
    // SAFETY: `libc::geteuid` is always safe and cannot fail.
    unsafe { libc::geteuid() }
}

/// Peek up to 8 leading magic bytes from a regular file safely without following symlinks.
pub fn peek_file_magic(path: &Path) -> Option<[u8; 8]> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)
        .ok()?;
    let meta = file.metadata().ok()?;
    if !meta.file_type().is_file() {
        return None;
    }
    let mut buf = [0u8; 8];
    let n = file.read(&mut buf).ok()?;
    if n == 0 {
        return None;
    }
    Some(buf)
}

/// Open a file defensively and read into a caller-owned reusable buffer (eliminates
/// per-file heap churn and macOS `libmalloc` large-allocation retention during big scans).
pub fn read_regular_file_into(
    path: &Path,
    max_bytes: u64,
    buf: &mut Vec<u8>,
) -> io::Result<Option<SafeFileMeta>> {
    let mut file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;

    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Ok(None);
    }

    let total_size = meta.len();
    if total_size > max_bytes {
        return Ok(None);
    }

    let has_quarantine_xattr = fd_has_quarantine_xattr(&file);

    buf.clear();
    let mut limited = (&mut file).take(max_bytes.saturating_add(1));
    limited.read_to_end(buf)?;

    let truncated = (buf.len() as u64) > max_bytes;
    if truncated {
        buf.truncate(usize::try_from(max_bytes).unwrap_or(0));
    }

    Ok(Some(SafeFileMeta {
        total_size,
        dev: meta.dev(),
        ino: meta.ino(),
        mtime_secs: meta.mtime(),
        mtime_nsec: meta.mtime_nsec(),
        ctime_secs: meta.ctime(),
        ctime_nsec: meta.ctime_nsec(),
        mode: meta.mode(),
        truncated,
        has_quarantine_xattr,
    }))
}

/// Open a file defensively:
/// - `O_NOFOLLOW`: refuses symlinks (eliminates symlink-race / TOCTOU traps).
/// - `O_NONBLOCK`: never hangs on named pipes (FIFOs) or special devices.
/// - Verifies `fstat` is a regular file (`S_ISREG`) AFTER opening the fd.
/// - Reads at most `max_bytes` to prevent OOM from giant or sparse files.
pub fn read_regular_file_bounded(
    path: &Path,
    max_bytes: u64,
) -> io::Result<Option<SafeFileSnapshot>> {
    let mut bytes = Vec::new();
    let Some(m) = read_regular_file_into(path, max_bytes, &mut bytes)? else {
        return Ok(None);
    };

    Ok(Some(SafeFileSnapshot {
        bytes,
        total_size: m.total_size,
        dev: m.dev,
        ino: m.ino,
        mtime_secs: m.mtime_secs,
        mtime_nsec: m.mtime_nsec,
        ctime_secs: m.ctime_secs,
        ctime_nsec: m.ctime_nsec,
        mode: m.mode,
        truncated: m.truncated,
        has_quarantine_xattr: m.has_quarantine_xattr,
    }))
}

/// Open a file read-only without following symlinks (for verified hashing/quarantine).
pub fn open_regular_nofollow(path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_NOFOLLOW | libc::O_NONBLOCK)
        .open(path)?;
    let meta = file.metadata()?;
    if !meta.file_type().is_file() {
        return Err(io::Error::new(
            io::ErrorKind::InvalidInput,
            "target is not a regular file",
        ));
    }
    Ok(file)
}

/// Acquire an exclusive advisory `flock` on an opened lock file (released on drop).
#[allow(unsafe_code)]
pub fn acquire_exclusive_lock(lock_path: &Path) -> io::Result<File> {
    let file = OpenOptions::new()
        .read(true)
        .write(true)
        .create(true)
        .truncate(false)
        .mode(0o600)
        .custom_flags(libc::O_NOFOLLOW)
        .open(lock_path)?;
    // SAFETY: `file.as_raw_fd()` is a valid open descriptor owned by `file`.
    let rc = unsafe { libc::flock(file.as_raw_fd(), libc::LOCK_EX) };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(file)
}

/// Safely unlink `path` only if its `(dev, ino)` still matches the expected file opened earlier
/// (prevents parent-directory symlink swap TOCTOU attacks during quarantine).
#[allow(unsafe_code)]
pub fn verified_unlink_nofollow(
    path: &Path,
    expected_dev: u64,
    expected_ino: u64,
) -> io::Result<()> {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let parent = path
        .parent()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing parent directory"))?;
    let file_name = path
        .file_name()
        .ok_or_else(|| io::Error::new(io::ErrorKind::InvalidInput, "missing filename"))?;
    let c_name = CString::new(file_name.as_bytes())
        .map_err(|_| io::Error::new(io::ErrorKind::InvalidInput, "invalid NUL in filename"))?;

    let dir_file = OpenOptions::new()
        .read(true)
        .custom_flags(libc::O_DIRECTORY | libc::O_NOFOLLOW)
        .open(parent)?;
    let dir_fd = dir_file.as_raw_fd();

    let mut st = std::mem::MaybeUninit::<libc::stat>::zeroed();
    // SAFETY: `dir_fd` is a valid directory fd, `c_name` is NUL-terminated, `st` is valid.
    let rc = unsafe {
        libc::fstatat(
            dir_fd,
            c_name.as_ptr(),
            st.as_mut_ptr(),
            libc::AT_SYMLINK_NOFOLLOW,
        )
    };
    if rc != 0 {
        return Err(io::Error::last_os_error());
    }
    // SAFETY: `fstatat` succeeded and initialized `st`.
    let st = unsafe { st.assume_init() };
    let actual_dev = u64::try_from(st.st_dev).unwrap_or(0);
    let actual_ino = st.st_ino;
    if actual_dev != expected_dev || actual_ino != expected_ino {
        return Err(io::Error::new(
            io::ErrorKind::PermissionDenied,
            "target file changed on disk before unlink (TOCTOU prevented)",
        ));
    }

    // SAFETY: `dir_fd` is valid and `c_name` is a verified entry inside it.
    let urc = unsafe { libc::unlinkat(dir_fd, c_name.as_ptr(), 0) };
    if urc != 0 {
        return Err(io::Error::last_os_error());
    }
    Ok(())
}

/// Apply macOS native QoS class and disk I/O throttling to the current worker thread.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn apply_worker_thread_profile(profile: PowerProfile) {
    const QOS_CLASS_UTILITY: u32 = 0x11;
    const QOS_CLASS_BACKGROUND: u32 = 0x09;
    const QOS_CLASS_DEFAULT: u32 = 0x15;

    const IOPOL_TYPE_DISK: libc::c_int = 0;
    const IOPOL_SCOPE_THREAD: libc::c_int = 1;
    const IOPOL_DEFAULT: libc::c_int = 0;
    const IOPOL_THROTTLE: libc::c_int = 3;
    const IOPOL_UTILITY: libc::c_int = 4;

    unsafe extern "C" {
        fn pthread_set_qos_class_self_np(
            qos_class: u32,
            relative_priority: libc::c_int,
        ) -> libc::c_int;
        fn setiopolicy_np(
            iopol_type: libc::c_int,
            scope: libc::c_int,
            policy: libc::c_int,
        ) -> libc::c_int;
    }

    let (qos, iopol) = match profile {
        PowerProfile::Eco => (QOS_CLASS_BACKGROUND, IOPOL_THROTTLE),
        PowerProfile::Balanced => (QOS_CLASS_UTILITY, IOPOL_UTILITY),
        PowerProfile::Turbo => (QOS_CLASS_DEFAULT, IOPOL_DEFAULT),
    };

    // SAFETY: Operates strictly on calling thread scheduling attributes with valid enum constants.
    unsafe {
        let _ = pthread_set_qos_class_self_np(qos, 0);
        let _ = setiopolicy_np(IOPOL_TYPE_DISK, IOPOL_SCOPE_THREAD, iopol);
    }
}

#[cfg(not(target_os = "macos"))]
pub fn apply_worker_thread_profile(_profile: PowerProfile) {}

/// Read the current process's Resident Set Size (RSS) in megabytes for live TUI telemetry.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn current_rss_mb() -> f64 {
    #[repr(C)]
    struct MachTaskBasicInfo {
        virtual_size: u64,
        resident_size: u64,
        resident_size_max: u64,
        user_time: [u32; 2],
        system_time: [u32; 2],
        policy: i32,
        suspend_count: i32,
    }

    const MACH_TASK_BASIC_INFO: u32 = 20;
    const EXPECTED_WORDS: u32 =
        (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;

    unsafe extern "C" {
        static mach_task_self_: u32;
        fn task_info(
            target_task: u32,
            flavor: u32,
            task_info_out: *mut MachTaskBasicInfo,
            task_info_out_cnt: *mut u32,
        ) -> libc::c_int;
    }

    let mut info = std::mem::MaybeUninit::<MachTaskBasicInfo>::zeroed();
    let mut count = EXPECTED_WORDS;

    // SAFETY: Properly aligned buffer matching `MACH_TASK_BASIC_INFO`; read only when
    // `KERN_SUCCESS (0)` and returned word count covers the struct.
    let kr = unsafe {
        task_info(
            mach_task_self_,
            MACH_TASK_BASIC_INFO,
            info.as_mut_ptr(),
            std::ptr::from_mut(&mut count),
        )
    };
    if kr == 0 && count >= EXPECTED_WORDS {
        let info = unsafe { info.assume_init() };
        (info.resident_size as f64) / (1024.0 * 1024.0)
    } else {
        0.0
    }
}

#[cfg(not(target_os = "macos"))]
pub fn current_rss_mb() -> f64 {
    0.0
}

/// Check `com.apple.quarantine` directly on an already-opened fd (`fgetxattr` — zero TOCTOU).
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
fn fd_has_quarantine_xattr(file: &File) -> bool {
    let attr = c"com.apple.quarantine";
    // SAFETY: `file.as_raw_fd()` is an open fd and `attr` is NUL-terminated; NULL buf queries length only.
    let len = unsafe {
        libc::fgetxattr(
            file.as_raw_fd(),
            attr.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            0,
        )
    };
    len > 0
}

#[cfg(not(target_os = "macos"))]
fn fd_has_quarantine_xattr(_file: &File) -> bool {
    false
}

/// Run a fixed system binary cleanly with null stdin, cleared env (`LC_ALL=C`), and a hard timeout.
pub fn run_fixed_cmd_bounded(
    bin: &str,
    args: &[&str],
    extra_arg: Option<&Path>,
    timeout: Duration,
) -> Option<(bool, String, String)> {
    let mut cmd = Command::new(bin);
    cmd.args(args)
        .stdin(Stdio::null())
        .stdout(Stdio::piped())
        .stderr(Stdio::piped())
        .env_clear()
        .env("LC_ALL", "C")
        .env("PATH", "/usr/bin:/usr/sbin:/bin:/sbin");
    if let Some(p) = extra_arg {
        cmd.arg(p);
    }

    let mut child = cmd.spawn().ok()?;
    let start = Instant::now();
    loop {
        match child.try_wait() {
            Ok(Some(_)) => {
                let out = child.wait_with_output().ok()?;
                return Some((
                    out.status.success(),
                    String::from_utf8_lossy(&out.stdout).into_owned(),
                    String::from_utf8_lossy(&out.stderr).into_owned(),
                ));
            }
            Ok(None) => {
                if start.elapsed() >= timeout {
                    let _ = child.kill();
                    let _ = child.wait();
                    return None;
                }
                std::thread::sleep(Duration::from_millis(15));
            }
            Err(_) => {
                let _ = child.kill();
                return None;
            }
        }
    }
}

/// Read-only macOS security posture snapshot (SIP, Gatekeeper, FileVault).
#[derive(Debug, Clone)]
pub struct MacOsPosture {
    pub sip_enabled: Option<bool>,
    pub gatekeeper_enabled: Option<bool>,
    pub filevault_enabled: Option<bool>,
}

impl MacOsPosture {
    pub fn probe() -> Self {
        #[cfg(target_os = "macos")]
        {
            let timeout = Duration::from_secs(3);
            let sip_enabled = run_fixed_cmd_bounded("/usr/bin/csrutil", &["status"], None, timeout)
                .map(|(_, stdout, stderr)| {
                    let text = format!("{stdout}\n{stderr}").to_ascii_lowercase();
                    // Exact full-enabled check (rejects partial/custom disabled configs)
                    text.contains("system integrity protection status: enabled.")
                });
            let gatekeeper_enabled =
                run_fixed_cmd_bounded("/usr/sbin/spctl", &["--status"], None, timeout).map(
                    |(ok, stdout, stderr)| {
                        let text = format!("{stdout}\n{stderr}").to_ascii_lowercase();
                        ok && text.contains("assessments enabled")
                    },
                );
            let filevault_enabled =
                run_fixed_cmd_bounded("/usr/bin/fdesetup", &["status"], None, timeout).map(
                    |(ok, stdout, stderr)| {
                        let text = format!("{stdout}\n{stderr}").to_ascii_lowercase();
                        ok && text.contains("filevault is on")
                    },
                );
            Self {
                sip_enabled,
                gatekeeper_enabled,
                filevault_enabled,
            }
        }
        #[cfg(not(target_os = "macos"))]
        {
            Self {
                sip_enabled: None,
                gatekeeper_enabled: None,
                filevault_enabled: None,
            }
        }
    }

    /// Compute a 0..=100 Mac security posture score (inspired by Mole's health score).
    pub fn health_score(&self, flagged_persistence: usize, hash_count: usize) -> u8 {
        let mut score: u16 = 40;
        if self.sip_enabled == Some(true) {
            score += 20;
        }
        if self.gatekeeper_enabled == Some(true) {
            score += 15;
        }
        if self.filevault_enabled == Some(true) {
            score += 15;
        }
        if hash_count > 1 {
            score += 10;
        }
        let penalty = (flagged_persistence as u16).saturating_mul(15);
        score.saturating_sub(penalty).min(100) as u8
    }
}

/// Apple code-signature verification state for a Mach-O binary on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeSignStatus {
    /// Valid Apple or Developer ID trusted signature (`anchor apple generic`).
    ValidAppleOrDeveloperId,
    /// Valid seal integrity, but self-signed / untrusted certificate authority.
    SelfSignedUntrusted,
    /// Signed only ad-hoc (`Signature=adhoc`), no certificate authority.
    AdHoc,
    /// No code signature present.
    Unsigned,
    /// Signature exists but verification FAILED (tampered or corrupted binary).
    InvalidTampered,
    /// Could not determine (non-macOS, vanished, or timed out).
    Unknown,
}

/// Inspect Apple code signature status using fixed `/usr/bin/codesign` with `--` guard,
/// cleared env, `LC_ALL=C`, 2s timeout, and trust verification (`anchor apple generic`).
#[cfg(target_os = "macos")]
pub fn inspect_apple_codesign(path: &Path) -> CodeSignStatus {
    // Refuse symlinks before invoking codesign
    let Ok(meta) = std::fs::symlink_metadata(path) else {
        return CodeSignStatus::Unknown;
    };
    if !meta.file_type().is_file() {
        return CodeSignStatus::Unknown;
    }

    let timeout = Duration::from_secs(2);
    let Some((disp_ok, disp_out, disp_err)) = run_fixed_cmd_bounded(
        "/usr/bin/codesign",
        &["--display", "--verbose=2", "--"],
        Some(path),
        timeout,
    ) else {
        return CodeSignStatus::Unknown;
    };

    // Strip leading "<path>: " prefix from error lines to prevent filename spoofing
    let path_prefix = format!("{}: ", path.display());
    let cleaned_err: String = disp_err
        .lines()
        .map(|l| l.strip_prefix(&path_prefix).unwrap_or(l))
        .collect::<Vec<_>>()
        .join("\n");
    let combined_lower = format!("{disp_out}\n{cleaned_err}").to_ascii_lowercase();

    if !disp_ok
        && cleaned_err
            .to_ascii_lowercase()
            .contains("code object is not signed at all")
    {
        return CodeSignStatus::Unsigned;
    }
    if !disp_ok {
        return CodeSignStatus::Unknown;
    }

    let is_adhoc = combined_lower.contains("signature=adhoc");

    // 1. Verify seal integrity
    let Some((verify_ok, _, verify_err)) = run_fixed_cmd_bounded(
        "/usr/bin/codesign",
        &["--verify", "--strict", "--"],
        Some(path),
        timeout,
    ) else {
        return if is_adhoc {
            CodeSignStatus::AdHoc
        } else {
            CodeSignStatus::Unknown
        };
    };

    if !verify_ok {
        let ve = verify_err.to_ascii_lowercase();
        if ve.contains("no such file") || ve.contains("operation not permitted") {
            return CodeSignStatus::Unknown;
        }
        return CodeSignStatus::InvalidTampered;
    }

    if is_adhoc {
        return CodeSignStatus::AdHoc;
    }

    // 2. Verify Apple / Developer ID trust anchor (rejects attacker self-signed certs!)
    let has_apple_trust = run_fixed_cmd_bounded(
        "/usr/bin/codesign",
        &["--verify", "--strict", "-R=anchor apple generic", "--"],
        Some(path),
        timeout,
    )
    .is_some_and(|(ok, _, _)| ok);

    if has_apple_trust {
        CodeSignStatus::ValidAppleOrDeveloperId
    } else {
        CodeSignStatus::SelfSignedUntrusted
    }
}

#[cfg(not(target_os = "macos"))]
pub fn inspect_apple_codesign(_path: &Path) -> CodeSignStatus {
    CodeSignStatus::Unknown
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;
    use std::os::unix::fs::symlink;
    use tempfile::tempdir;

    #[test]
    fn refuses_symlinks_to_prevent_toctou() {
        let dir = tempdir().expect("tempdir");
        let real = dir.path().join("real.txt");
        let link = dir.path().join("link.txt");
        std::fs::write(&real, b"secret").expect("write");
        symlink(&real, &link).expect("symlink");

        let res = read_regular_file_bounded(&link, 1024);
        assert!(res.is_err(), "O_NOFOLLOW must reject symlinks");
    }

    #[test]
    fn skips_files_exceeding_size_limit() {
        let dir = tempdir().expect("tempdir");
        let file = dir.path().join("big.bin");
        std::fs::write(&file, vec![0u8; 2048]).expect("write");

        let res = read_regular_file_bounded(&file, 1024).expect("read");
        assert!(res.is_none());
    }

    #[test]
    fn sanitizes_ansi_and_bidi_escape_sequences() {
        let evil = "invoice\x1b[2K\r\u{202e}fdp.sh";
        let clean = sanitize_display(evil);
        assert!(!clean.contains('\x1b'));
        assert!(!clean.contains('\u{202e}'));
        assert!(has_bidi_override(evil));
    }

    #[test]
    fn reads_current_rss_cleanly() {
        let rss = current_rss_mb();
        assert!(rss > 0.0 && rss < 10_000.0);
    }
}
