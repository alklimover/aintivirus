//! Platform-specific hardening and macOS low-impact resource controls.
//!
//! This is one of the very few modules permitted to invoke audited FFI calls
//! (`pthread_set_qos_class_self_np`, `setiopolicy_np`, `proc_pid_rusage`) so
//! scanning stays silent on Apple Silicon Efficiency cores and never freezes
//! the system.

use crate::config::PowerProfile;
use std::fs::{File, OpenOptions};
use std::io::{self, Read};
use std::os::unix::fs::{MetadataExt, OpenOptionsExt};
use std::path::Path;

/// Safe file metadata & bounded contents opened without following symlinks or blocking on FIFOs.
#[derive(Debug)]
pub struct SafeFileSnapshot {
    pub bytes: Vec<u8>,
    pub total_size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mode: u32,
    pub truncated: bool,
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
        mode: meta.mode(),
        truncated,
    }))
}

#[derive(Debug, Clone, Copy)]
pub struct SafeFileMeta {
    pub total_size: u64,
    pub dev: u64,
    pub ino: u64,
    pub mtime_secs: i64,
    pub mode: u32,
    pub truncated: bool,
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
        mode: m.mode,
        truncated: m.truncated,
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

/// Apply macOS native QoS class and disk I/O throttling to the current worker thread.
///
/// On Apple Silicon, `QOS_CLASS_BACKGROUND` and `QOS_CLASS_UTILITY` keep scanner threads
/// on Efficiency cores (E-cores), while `IOPOL_THROTTLE` yields disk bandwidth to foreground apps.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn apply_worker_thread_profile(profile: PowerProfile) {
    // macOS qos_class_t constants from <sys/qos.h>
    const QOS_CLASS_UTILITY: u32 = 0x11;
    const QOS_CLASS_BACKGROUND: u32 = 0x09;
    const QOS_CLASS_DEFAULT: u32 = 0x15;

    // macOS iopolicy constants from <sys/resource.h>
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

    // SAFETY: Both calls operate only on the calling thread's scheduling attributes and
    // accept plain integer enum constants; errors are benign and safely ignored.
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
    let mut count = (std::mem::size_of::<MachTaskBasicInfo>() / std::mem::size_of::<u32>()) as u32;

    // SAFETY: `info` is properly aligned and sized for `MACH_TASK_BASIC_INFO`,
    // `count` matches its exact 32-bit word count, and we only read on `KERN_SUCCESS (0)`.
    let kr = unsafe {
        task_info(
            mach_task_self_,
            MACH_TASK_BASIC_INFO,
            info.as_mut_ptr(),
            std::ptr::from_mut(&mut count),
        )
    };
    if kr == 0 {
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

/// Check if a macOS file carries the `com.apple.quarantine` extended attribute.
#[cfg(target_os = "macos")]
#[allow(unsafe_code)]
pub fn has_quarantine_xattr(path: &Path) -> bool {
    use std::ffi::CString;
    use std::os::unix::ffi::OsStrExt;

    let Ok(c_path) = CString::new(path.as_os_str().as_bytes()) else {
        return false;
    };
    let attr = c"com.apple.quarantine";
    // SAFETY: Valid NUL-terminated paths passed to `getxattr` with `XATTR_NOFOLLOW`
    // and NULL buffer to query attribute existence/length only.
    let len = unsafe {
        libc::getxattr(
            c_path.as_ptr(),
            attr.as_ptr(),
            std::ptr::null_mut(),
            0,
            0,
            libc::XATTR_NOFOLLOW,
        )
    };
    len > 0
}

#[cfg(not(target_os = "macos"))]
pub fn has_quarantine_xattr(_path: &Path) -> bool {
    false
}

/// Read-only macOS security posture snapshot (SIP, Gatekeeper, FileVault).
/// Uses fixed, hardcoded system utility paths with zero user input.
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
            Self {
                sip_enabled: probe_cmd("/usr/bin/csrutil", &["status"], "enabled"),
                gatekeeper_enabled: probe_cmd(
                    "/usr/sbin/spctl",
                    &["--status"],
                    "assessments enabled",
                ),
                filevault_enabled: probe_cmd("/usr/bin/fdesetup", &["status"], "FileVault is On"),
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

#[cfg(target_os = "macos")]
fn probe_cmd(bin: &str, args: &[&str], expected_substr: &str) -> Option<bool> {
    let output = std::process::Command::new(bin).args(args).output().ok()?;
    let combined = format!(
        "{}\n{}",
        String::from_utf8_lossy(&output.stdout),
        String::from_utf8_lossy(&output.stderr)
    );
    let lower = combined.to_ascii_lowercase();
    Some(lower.contains(&expected_substr.to_ascii_lowercase()))
}

/// Apple code-signature verification state for a Mach-O binary on macOS.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum CodeSignStatus {
    /// Valid Apple or Developer ID signature.
    ValidSigned,
    /// Signed only ad-hoc (`Signature=adhoc`), no trusted Apple/Developer ID authority.
    AdHoc,
    /// No code signature present.
    Unsigned,
    /// Signature exists but verification FAILED (tampered or corrupted binary).
    InvalidTampered,
    /// Could not determine (non-macOS or unreadable).
    Unknown,
}

/// Inspect Apple code signature status using fixed `/usr/bin/codesign` with `--` argument guard.
/// Never invokes a shell and never interpolates untrusted paths.
#[cfg(target_os = "macos")]
pub fn inspect_apple_codesign(path: &Path) -> CodeSignStatus {
    let Ok(display) = std::process::Command::new("/usr/bin/codesign")
        .args(["--display", "--verbose=2", "--"])
        .arg(path)
        .output()
    else {
        return CodeSignStatus::Unknown;
    };

    let info = format!(
        "{}\n{}",
        String::from_utf8_lossy(&display.stdout),
        String::from_utf8_lossy(&display.stderr)
    );
    let lower = info.to_ascii_lowercase();

    if lower.contains("code object is not signed at all") {
        return CodeSignStatus::Unsigned;
    }

    let is_adhoc = lower.contains("signature=adhoc");

    // Verify cryptographic signature integrity
    let Ok(verify) = std::process::Command::new("/usr/bin/codesign")
        .args(["--verify", "--strict", "--"])
        .arg(path)
        .output()
    else {
        return if is_adhoc {
            CodeSignStatus::AdHoc
        } else {
            CodeSignStatus::Unknown
        };
    };

    if !verify.status.success() {
        return CodeSignStatus::InvalidTampered;
    }

    if is_adhoc {
        CodeSignStatus::AdHoc
    } else {
        CodeSignStatus::ValidSigned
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
    fn reads_current_rss_cleanly() {
        let rss = current_rss_mb();
        assert!(rss > 0.0 && rss < 10_000.0);
    }
}
