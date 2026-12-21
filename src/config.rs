use crate::i18n::Language;
use crate::platform;
use rand::RngCore;
use serde::{Deserialize, Serialize};
use std::fs::{self, OpenOptions};
use std::io::Write;
use std::os::unix::fs::{OpenOptionsExt, PermissionsExt};
use std::path::{Path, PathBuf};

/// Resource & power profile controlling CPU cores, QoS, and disk I/O throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PowerProfile {
    /// Default: runs on macOS Efficiency cores (`QOS_CLASS_BACKGROUND`), disk I/O throttled, 1 worker.
    #[default]
    Eco,
    /// 2–4 cores, `QOS_CLASS_UTILITY`, gentle I/O throttle.
    Balanced,
    /// Up to 8 cores for fast deep scans.
    Turbo,
}

impl PowerProfile {
    pub fn next(self) -> Self {
        match self {
            Self::Eco => Self::Balanced,
            Self::Balanced => Self::Turbo,
            Self::Turbo => Self::Eco,
        }
    }

    pub fn label(self) -> &'static str {
        match self {
            Self::Eco => "Eco (E-cores, quiet)",
            Self::Balanced => "Balanced",
            Self::Turbo => "Turbo (fast)",
        }
    }

    pub fn short_label(self) -> &'static str {
        match self {
            Self::Eco => "ECO",
            Self::Balanced => "BAL",
            Self::Turbo => "TURBO",
        }
    }

    /// Number of worker threads for this power profile, clamped cleanly for weak MacBooks
    /// and minimal Wasmtime scanner RAM footprint.
    pub fn worker_threads(self) -> usize {
        let cpus = std::thread::available_parallelism().map_or(2, std::num::NonZeroUsize::get);
        match self {
            Self::Eco => 1,
            Self::Balanced => (cpus / 4).clamp(2, 4),
            Self::Turbo => (cpus / 2).clamp(2, 8),
        }
    }
}

/// Content-pinned SHA-256 allowlist entry (tampering immediately re-triggers detection).
#[derive(Debug, Clone, Serialize, Deserialize, PartialEq, Eq)]
pub struct TrustedHash {
    pub sha256: String,
    pub label: String,
    pub added_at: String,
}

/// User configuration stored at `~/.config/aintivirus/config.toml`.
/// Works out of the box with zero configuration required.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    /// Interface language (`ru` or `en`).
    pub language: Language,
    /// Whether the interactive first-run setup wizard has been completed.
    pub onboarding_done: bool,
    pub power_profile: PowerProfile,
    /// TUI color theme (`tokyo-night`, `catppuccin`, `nord`, `rose-pine`).
    pub theme: String,
    /// Automatically enable real-time FSEvents Guard on TUI launch.
    pub auto_start_guard: bool,
    /// Filter YARA Forge downloads to macOS/Unix/Script/Generic rules to keep RAM ultra-low.
    pub yara_macos_only: bool,
    /// Maximum file size scanned in megabytes (prevents OOM & disk thrashing on huge media/VMs).
    pub max_file_size_mb: u64,
    /// Skip files already verified clean if `(dev, ino, mtime, ctime, size)` has not changed.
    pub use_scan_cache: bool,
    /// Directories excluded from recursive scans.
    pub exclude_dirs: Vec<String>,
    /// File extensions skipped for speed (peeked for Mach-O/ZIP/`#!` magic before skipping).
    pub skip_extensions: Vec<String>,
    /// Directories monitored when Watch Mode (Guard) is enabled.
    pub watch_paths: Vec<PathBuf>,
    /// Open-source SHA-256 hash feed URL (or signed manifest URL when `feed_public_key_hex` is set).
    pub hash_feed_url: String,
    /// Optional open-source YARA rules feed URL (supports raw `.yar` or YARA Forge `.zip`).
    pub yara_feed_url: Option<String>,
    /// Optional hex-encoded Ed25519 public key — when set, `update` enforces fail-closed
    /// signed manifest + SHA-256 verification.
    pub feed_public_key_hex: Option<String>,
    /// Optional VirusTotal API key for on-demand zero-upload SHA-256 lookup (`v` key).
    /// Also reads `VT_API_KEY` environment variable if unset here.
    pub virustotal_api_key: Option<String>,
    /// Watch macOS LaunchAgents/Daemons and shell profiles in Guard mode (BlockBlock-style).
    pub watch_persistence: bool,
    /// Inspect contents of `.zip` archives in memory (bounded anti-zip-bomb).
    pub scan_archives: bool,
    /// Minimum heuristic score (0..=100) required to raise a heuristic finding.
    pub heuristic_threshold: u8,
    /// Content-pinned SHA-256 allowlist (safest way to silence verified false positives).
    pub trusted_hashes: Vec<TrustedHash>,
    /// Exact-path exclusions (optional).
    pub trusted_paths: Vec<PathBuf>,
}

impl Default for Config {
    fn default() -> Self {
        let mut watch_paths = Vec::new();
        if let Some(home) = dirs::home_dir() {
            watch_paths.push(home.join("Downloads"));
            watch_paths.push(home.join("Desktop"));
        }

        Self {
            language: Language::Ru,
            onboarding_done: false,
            power_profile: PowerProfile::Eco,
            theme: "tokyo-night".into(),
            auto_start_guard: false,
            yara_macos_only: true,
            max_file_size_mb: 50,
            use_scan_cache: true,
            exclude_dirs: vec![
                "/System".into(),
                "/Volumes".into(),
                "/dev".into(),
                "/private/var/vm".into(),
                ".git/objects".into(),
                "target/debug".into(),
                "target/release".into(),
                "Library/Caches".into(),
                "Library/Developer/CoreSimulator".into(),
                "Library/CloudStorage".into(),
            ],
            skip_extensions: vec![
                "mp4".into(),
                "mov".into(),
                "mkv".into(),
                "avi".into(),
                "wav".into(),
                "flac".into(),
                "mp3".into(),
                "iso".into(),
                "vmdk".into(),
                "qcow2".into(),
                "raw".into(),
                "heic".into(),
                "cr2".into(),
                "nef".into(),
            ],
            watch_paths,
            // Open-source daily MalwareBazaar + URLhaus SHA-256 feed (zero API key required)
            hash_feed_url: "https://raw.githubusercontent.com/romainmarcoux/malicious-hash/main/full-hash-sha256-aa.txt".into(),
            yara_feed_url: Some(
                "https://github.com/YARAHQ/yara-forge/releases/latest/download/yara-forge-rules-core.zip"
                    .into(),
            ),
            feed_public_key_hex: None,
            virustotal_api_key: None,
            watch_persistence: true,
            scan_archives: true,
            heuristic_threshold: 65,
            trusted_hashes: Vec::new(),
            trusted_paths: Vec::new(),
        }
    }
}

impl Config {
    pub fn max_file_size_bytes(&self) -> u64 {
        self.max_file_size_mb
            .clamp(1, 256)
            .saturating_mul(1024 * 1024)
    }

    pub fn is_hash_trusted(&self, sha256_hex: &str) -> bool {
        self.trusted_hashes
            .iter()
            .any(|t| t.sha256.eq_ignore_ascii_case(sha256_hex))
    }

    pub fn is_path_trusted(&self, path: &Path) -> bool {
        self.trusted_paths.iter().any(|p| p == path)
    }

    pub fn trust_hash(&mut self, sha256: &str, label: String) -> bool {
        if self.is_hash_trusted(sha256) {
            return false;
        }
        self.trusted_hashes.push(TrustedHash {
            sha256: sha256.to_ascii_lowercase(),
            label,
            added_at: chrono::Utc::now().to_rfc3339(),
        });
        true
    }

    /// Resolve the user's real home directory without ever falling back to untrusted CWD `.`.
    fn safe_home_dir() -> PathBuf {
        dirs::home_dir().unwrap_or_else(|| PathBuf::from("/var/empty"))
    }

    pub fn config_dir() -> PathBuf {
        Self::safe_home_dir().join(".config").join("aintivirus")
    }

    pub fn config_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    pub fn data_dir() -> PathBuf {
        Self::safe_home_dir()
            .join(".local")
            .join("share")
            .join("aintivirus")
    }

    pub fn cache_dir() -> PathBuf {
        Self::safe_home_dir().join(".cache").join("aintivirus")
    }

    pub fn quarantine_dir() -> PathBuf {
        Self::data_dir().join("quarantine")
    }

    pub fn db_dir() -> PathBuf {
        Self::data_dir().join("db")
    }

    pub fn rules_dir() -> PathBuf {
        Self::data_dir().join("rules")
    }

    /// Load config defensively via `O_NOFOLLOW` + 1 MB cap, falling back cleanly to defaults.
    pub fn load() -> Self {
        let path = Self::config_path();
        let Ok(Some(snap)) = platform::read_regular_file_bounded(&path, 1024 * 1024) else {
            return Self::default();
        };
        let Ok(content) = String::from_utf8(snap.bytes) else {
            return Self::default();
        };
        toml::from_str(&content).unwrap_or_default()
    }

    /// Atomically persist config with restricted `0600` permissions (zero `0644` window).
    pub fn save(&self) -> std::io::Result<()> {
        let dir = Self::config_dir();
        ensure_private_dir(&dir)?;
        let path = Self::config_path();
        let serialized = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        atomic_write_private(&path, serialized.as_bytes())
    }

    /// Recommended quick-scan targets on macOS.
    pub fn quick_scan_paths() -> Vec<PathBuf> {
        let mut paths = Vec::new();
        if let Some(home) = dirs::home_dir() {
            for rel in [
                "Downloads",
                "Desktop",
                "Library/LaunchAgents",
                "Library/Application Support/Google/Chrome/External Extensions",
            ] {
                let p = home.join(rel);
                if p.exists() {
                    paths.push(p);
                }
            }
        }
        for sys in ["/tmp", "/Library/LaunchAgents", "/Library/LaunchDaemons"] {
            let p = PathBuf::from(sys);
            if p.exists() {
                paths.push(p);
            }
        }
        paths
    }
}

/// Create a directory, refuse symlinks, and enforce `0700` owner-only permissions.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    if let Ok(meta) = fs::symlink_metadata(dir) {
        if meta.file_type().is_symlink() || !meta.file_type().is_dir() {
            return Err(std::io::Error::new(
                std::io::ErrorKind::PermissionDenied,
                "private directory path is a symlink or non-directory",
            ));
        }
    } else {
        fs::create_dir_all(dir)?;
    }
    let meta = fs::symlink_metadata(dir)?;
    if meta.file_type().is_symlink() {
        return Err(std::io::Error::new(
            std::io::ErrorKind::PermissionDenied,
            "refusing to chmod symlinked private directory",
        ));
    }
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Atomically write bytes to `dst` using a randomized `OsRng` temp file created with
/// `create_new(true) | O_NOFOLLOW | mode(0o600)` (zero `0644` window, no static temp races).
pub fn atomic_write_private(dst: &Path, data: &[u8]) -> std::io::Result<()> {
    let parent = dst.parent().ok_or_else(|| {
        std::io::Error::new(
            std::io::ErrorKind::InvalidInput,
            "destination has no parent",
        )
    })?;
    ensure_private_dir(parent)?;

    let mut rand_suffix = [0u8; 8];
    rand::rngs::OsRng.fill_bytes(&mut rand_suffix);
    let tmp_name = format!(".aintivirus.{}.tmp", hex::encode(rand_suffix));
    let tmp = parent.join(tmp_name);

    let write_res = (|| -> std::io::Result<()> {
        let mut file = OpenOptions::new()
            .write(true)
            .create_new(true)
            .mode(0o600)
            .custom_flags(libc::O_NOFOLLOW)
            .open(&tmp)?;
        file.write_all(data)?;
        file.sync_all()?;
        Ok(())
    })();

    if let Err(e) = write_res {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }

    if let Err(e) = fs::rename(&tmp, dst) {
        let _ = fs::remove_file(&tmp);
        return Err(e);
    }
    Ok(())
}

#[cfg(test)]
#[allow(clippy::expect_used)]
mod tests {
    use super::*;

    #[test]
    fn default_config_roundtrips_toml() {
        let cfg = Config::default();
        let raw = toml::to_string_pretty(&cfg).expect("serialize");
        let parsed: Config = toml::from_str(&raw).expect("deserialize");
        assert_eq!(parsed.power_profile, PowerProfile::Eco);
        assert_eq!(parsed.max_file_size_mb, 50);
        assert!(parsed.yara_macos_only);
    }

    #[test]
    fn power_profile_cycles_and_clamps_threads() {
        assert_eq!(PowerProfile::Eco.next(), PowerProfile::Balanced);
        assert_eq!(PowerProfile::Balanced.next(), PowerProfile::Turbo);
        assert_eq!(PowerProfile::Turbo.next(), PowerProfile::Eco);
        assert_eq!(PowerProfile::Eco.worker_threads(), 1);
    }
}
