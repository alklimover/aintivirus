use serde::{Deserialize, Serialize};
use std::fs;
use std::io::Write;
use std::os::unix::fs::PermissionsExt;
use std::path::{Path, PathBuf};

/// Resource & power profile controlling CPU cores, QoS, and disk I/O throttling.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum PowerProfile {
    /// Default: runs on macOS Efficiency cores (`QOS_CLASS_BACKGROUND`), disk I/O throttled, 1–2 threads.
    #[default]
    Eco,
    /// Half of available logical cores, `QOS_CLASS_UTILITY`, gentle I/O throttle.
    Balanced,
    /// Maximum speed when you want an urgent deep scan.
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

/// User configuration stored at `~/.config/aintivirus/config.toml`.
/// Works out of the box with zero configuration required.
#[derive(Debug, Clone, Serialize, Deserialize)]
#[serde(default, deny_unknown_fields)]
pub struct Config {
    pub power_profile: PowerProfile,
    /// TUI color theme (`tokyo-night`, `catppuccin`, `nord`, `rose-pine`).
    pub theme: String,
    /// Maximum file size scanned in megabytes (prevents OOM & disk thrashing on huge media/VMs).
    pub max_file_size_mb: u64,
    /// Skip files already verified clean if `(dev, ino, mtime, size)` has not changed.
    pub use_scan_cache: bool,
    /// Directories excluded from recursive scans.
    pub exclude_dirs: Vec<String>,
    /// File extensions skipped for speed (large media / immutable archives).
    pub skip_extensions: Vec<String>,
    /// Directories monitored when Watch Mode (Guard) is enabled.
    pub watch_paths: Vec<PathBuf>,
    /// Optional open-source MalwareBazaar SHA-256 feed URL.
    pub hash_feed_url: String,
    /// Optional open-source YARA rules feed URL (supports raw `.yar` or YARA Forge `.zip`).
    pub yara_feed_url: Option<String>,
    /// Optional hex-encoded Ed25519 public key for verifying signed feed manifests.
    pub feed_public_key_hex: Option<String>,
    /// Watch macOS LaunchAgents/Daemons and shell profiles in Guard mode (BlockBlock-style).
    pub watch_persistence: bool,
    /// Inspect contents of `.zip` archives in memory (bounded anti-zip-bomb).
    pub scan_archives: bool,
    /// Minimum heuristic score (0..=100) required to raise a heuristic finding.
    pub heuristic_threshold: u8,
}

impl Default for Config {
    fn default() -> Self {
        let mut watch_paths = Vec::new();
        if let Some(home) = dirs::home_dir() {
            watch_paths.push(home.join("Downloads"));
            watch_paths.push(home.join("Desktop"));
        }

        Self {
            power_profile: PowerProfile::Eco,
            theme: "tokyo-night".into(),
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
            watch_persistence: true,
            scan_archives: true,
            heuristic_threshold: 65,
        }
    }
}

impl Config {
    pub fn max_file_size_bytes(&self) -> u64 {
        // Hard safety ceiling at 256 MB even if user misconfigures
        self.max_file_size_mb
            .clamp(1, 256)
            .saturating_mul(1024 * 1024)
    }

    pub fn config_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".config")
            .join("aintivirus")
    }

    pub fn config_path() -> PathBuf {
        Self::config_dir().join("config.toml")
    }

    pub fn data_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".local")
            .join("share")
            .join("aintivirus")
    }

    pub fn cache_dir() -> PathBuf {
        dirs::home_dir()
            .unwrap_or_else(|| PathBuf::from("."))
            .join(".cache")
            .join("aintivirus")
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

    /// Load config from `~/.config/aintivirus/config.toml`, falling back cleanly to defaults.
    pub fn load() -> Self {
        let path = Self::config_path();
        let Ok(content) = fs::read_to_string(&path) else {
            return Self::default();
        };
        toml::from_str(&content).unwrap_or_default()
    }

    /// Atomically persist config with restricted `0600` permissions.
    pub fn save(&self) -> std::io::Result<()> {
        let dir = Self::config_dir();
        ensure_private_dir(&dir)?;
        let path = Self::config_path();
        let tmp_path = dir.join(".config.toml.tmp");
        let serialized = toml::to_string_pretty(self).map_err(std::io::Error::other)?;
        atomic_write_private(&tmp_path, &path, serialized.as_bytes())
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

/// Create a directory and enforce `0700` owner-only permissions.
pub fn ensure_private_dir(dir: &Path) -> std::io::Result<()> {
    fs::create_dir_all(dir)?;
    fs::set_permissions(dir, fs::Permissions::from_mode(0o700))?;
    Ok(())
}

/// Write bytes atomically via temp file + fsync + rename, with `0600` permissions.
pub fn atomic_write_private(tmp: &Path, dst: &Path, data: &[u8]) -> std::io::Result<()> {
    let mut file = fs::OpenOptions::new()
        .write(true)
        .create(true)
        .truncate(true)
        .open(tmp)?;
    file.set_permissions(fs::Permissions::from_mode(0o600))?;
    file.write_all(data)?;
    file.sync_all()?;
    drop(file);
    fs::rename(tmp, dst)?;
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
    }

    #[test]
    fn power_profile_cycles_and_clamps_threads() {
        assert_eq!(PowerProfile::Eco.next(), PowerProfile::Balanced);
        assert_eq!(PowerProfile::Balanced.next(), PowerProfile::Turbo);
        assert_eq!(PowerProfile::Turbo.next(), PowerProfile::Eco);
        assert!(PowerProfile::Eco.worker_threads() >= 1);
        assert!(PowerProfile::Eco.worker_threads() <= 2);
    }
}
