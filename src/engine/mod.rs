//! Core multi-layered detection engine with macOS Eco/Balanced/Turbo scheduling,
//! chunked bounded walking, SHA-256 allowlist, and flat RAM reusable buffers.

pub mod archive;
pub mod cache;
pub mod hash_db;
pub mod heuristics;
pub mod yara;

use crate::config::{Config, PowerProfile};
use crate::engine::cache::{FileStamp, ScanCache};
use crate::engine::hash_db::HashDb;
use crate::engine::yara::YaraEngine;
use crate::platform;
use chrono::{DateTime, Utc};
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;
use walkdir::WalkDir;

const STREAM_CHUNK_SIZE: usize = 64;
const MAX_WALK_DEPTH: usize = 64;

#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Serialize, Deserialize)]
pub enum Severity {
    Low,
    Medium,
    High,
    Critical,
}

impl Severity {
    pub fn label(self) -> &'static str {
        match self {
            Self::Low => "LOW",
            Self::Medium => "MED",
            Self::High => "HIGH",
            Self::Critical => "CRIT",
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize)]
pub enum DetectionLayer {
    HashDb,
    Yara,
    Heuristic,
    Persistence,
}

impl DetectionLayer {
    pub fn label(self) -> &'static str {
        match self {
            Self::HashDb => "SHA-256",
            Self::Yara => "YARA-X",
            Self::Heuristic => "HEURISTIC",
            Self::Persistence => "PERSIST",
        }
    }
}

#[derive(Debug, Clone, Serialize, Deserialize)]
pub struct ThreatFinding {
    pub path: PathBuf,
    pub sha256: String,
    pub severity: Severity,
    pub layer: DetectionLayer,
    pub rule_name: String,
    pub description: String,
    #[serde(default)]
    pub description_ru: Option<String>,
    pub score: u8,
    pub detected_at: DateTime<Utc>,
}

#[derive(Debug, Clone, Default)]
pub struct ScanStats {
    pub files_seen: u64,
    pub files_scanned: u64,
    pub files_cached: u64,
    pub files_skipped: u64,
    pub bytes_scanned: u64,
    pub threats_found: u64,
    pub elapsed_ms: u64,
    pub current_file: String,
    pub discovering: bool,
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
    Discovering {
        files_seen: u64,
        current_dir: String,
    },
    Progress(ScanStats),
    Threat(ThreatFinding),
    Finished(ScanStats),
}

pub struct ScanEngine {
    hash_db: Arc<HashDb>,
    yara: Arc<YaraEngine>,
    combined_fingerprint: [u8; 8],
}

impl ScanEngine {
    pub fn load() -> Result<Self, yara::YaraError> {
        let db_path = Config::db_dir().join("malware_sha256.hdb");
        let hash_db = Arc::new(HashDb::load_or_empty(&db_path));
        let yara = Arc::new(YaraEngine::load(
            &Config::rules_dir(),
            &Config::cache_dir(),
        )?);

        let mut fp = [0u8; 8];
        let yf = yara.fingerprint();
        let hf = hash_db.fingerprint();
        for i in 0..8 {
            fp[i] = yf[i] ^ hf[i];
        }

        Ok(Self {
            hash_db,
            yara,
            combined_fingerprint: fp,
        })
    }

    pub fn hash_count(&self) -> usize {
        self.hash_db.count()
    }

    pub fn hash_updated_at(&self) -> i64 {
        self.hash_db.updated_at()
    }

    pub fn yara_rule_count(&self) -> usize {
        self.yara.rule_count()
    }

    /// Scan a single file synchronously (used by Watch Mode, single-file CLI, and tests).
    pub fn scan_single_file(&self, path: &Path, config: &Config) -> Option<ThreatFinding> {
        if config.is_path_trusted(path) {
            return None;
        }
        let mut buf = Vec::new();
        let meta = platform::read_regular_file_into(path, config.max_file_size_bytes(), &mut buf)
            .ok()
            .flatten()?;
        let mut scanner = self.yara.new_scanner();
        let (hit, _allowlisted) = self.evaluate_buffer(&mut scanner, path, &buf, meta, config);
        hit
    }

    /// Returns `(Option<ThreatFinding>, was_allowlisted)`.
    fn evaluate_buffer(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        path: &Path,
        bytes: &[u8],
        meta: platform::SafeFileMeta,
        config: &Config,
    ) -> (Option<ThreatFinding>, bool) {
        let (hit, allowlisted) = self.evaluate_bytes(
            scanner,
            path,
            bytes,
            meta.mode,
            meta.has_quarantine_xattr,
            config,
            false,
        );
        if allowlisted || hit.is_some() {
            return (hit, allowlisted);
        }

        // Layer 4: Safe bounded in-memory ZIP archive inspection (streams 1 entry at a time)
        if config.scan_archives && archive::is_zip_magic(bytes) {
            match archive::scan_zip_streaming(bytes, |inner_name, entry_bytes| {
                let virtual_path = PathBuf::from(format!("{}!{inner_name}", path.display()));
                let (mut inner_hit, inner_allow) = self.evaluate_bytes(
                    scanner,
                    &virtual_path,
                    entry_bytes,
                    0o644,
                    false,
                    config,
                    true,
                );
                if inner_allow {
                    return None;
                }
                if let Some(ref mut h) = inner_hit {
                    h.description =
                        format!("Inside archive entry '{inner_name}': {}", h.description);
                    if let Some(ref ru) = h.description_ru {
                        h.description_ru = Some(format!("Внутри архива '{inner_name}': {ru}"));
                    }
                    h.path = path.to_path_buf();
                }
                inner_hit
            }) {
                Err(reason) => {
                    let sha_hex = hex::encode(Sha256::digest(bytes));
                    return (
                        Some(ThreatFinding {
                            path: path.to_path_buf(),
                            sha256: sha_hex,
                            severity: Severity::High,
                            layer: DetectionLayer::Heuristic,
                            rule_name: "Archive.ZipBomb.Suspected".into(),
                            description: reason.clone(),
                            description_ru: Some(format!(
                                "Подозрение на zip-бомбу / поврежденный архив: {reason}"
                            )),
                            score: 90,
                            detected_at: Utc::now(),
                        }),
                        false,
                    );
                }
                Ok(Some(hit)) => return (Some(hit), false),
                Ok(None) => {}
            }
        }

        (None, false)
    }

    #[allow(clippy::too_many_arguments)]
    fn evaluate_bytes(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        path: &Path,
        bytes: &[u8],
        mode: u32,
        has_quarantine_xattr: bool,
        config: &Config,
        virtual_entry: bool,
    ) -> (Option<ThreatFinding>, bool) {
        // Layer 1: SHA-256 hash & allowlist check
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let sha_hex = hex::encode(digest);

        if config.is_hash_trusted(&sha_hex) {
            return (None, true);
        }

        if let Some(sig_name) = self.hash_db.contains(&digest) {
            return (
                Some(ThreatFinding {
                    path: path.to_path_buf(),
                    sha256: sha_hex,
                    severity: Severity::Critical,
                    layer: DetectionLayer::HashDb,
                    rule_name: sig_name.to_string(),
                    description: "Exact SHA-256 match against known malware signature database"
                        .into(),
                    description_ru: Some(
                        "Точное совпадение SHA-256 с базой известных вредоносных файлов".into(),
                    ),
                    score: 100,
                    detected_at: Utc::now(),
                }),
                false,
            );
        }

        // Layer 2: YARA-X rules — pick highest-severity match instead of arbitrary first
        let mut yara_hits = YaraEngine::scan_bytes_with(scanner, bytes);
        if !yara_hits.is_empty() {
            yara_hits.sort_by_key(|h| std::cmp::Reverse(parse_yara_severity(&h.severity)));
            let best = &yara_hits[0];
            let severity = parse_yara_severity(&best.severity);
            return (
                Some(ThreatFinding {
                    path: path.to_path_buf(),
                    sha256: sha_hex,
                    severity,
                    layer: DetectionLayer::Yara,
                    rule_name: best.rule_name.clone(),
                    description: best.description.clone(),
                    description_ru: best.description_ru.clone(),
                    score: match severity {
                        Severity::Critical => 95,
                        Severity::High => 85,
                        Severity::Medium => 70,
                        Severity::Low => 55,
                    },
                    detected_at: Utc::now(),
                }),
                false,
            );
        }

        // Layer 3: Pure-Rust macOS heuristics
        let heur = if virtual_entry {
            heuristics::analyze_virtual(path, bytes)
        } else {
            heuristics::analyze(path, bytes, mode, has_quarantine_xattr)
        };
        if heur.score >= config.heuristic_threshold {
            let severity = if heur.score >= 85 {
                Severity::High
            } else {
                Severity::Medium
            };
            return (
                Some(ThreatFinding {
                    path: path.to_path_buf(),
                    sha256: sha_hex,
                    severity,
                    layer: DetectionLayer::Heuristic,
                    rule_name: format!("MacOS.Heuristic.Score{}", heur.score),
                    description: heur.reasons.join("; "),
                    description_ru: None,
                    score: heur.score,
                    detected_at: Utc::now(),
                }),
                false,
            );
        }

        (None, false)
    }

    /// Recursively scan paths in bounded batches using a macOS QoS-throttled thread pool.
    pub fn scan_paths(
        &self,
        roots: &[PathBuf],
        config: &Config,
        cancel: &Arc<AtomicBool>,
        tx: &mpsc::Sender<ScanEvent>,
    ) -> ScanStats {
        let start = Instant::now();
        let profile = config.power_profile;
        let max_bytes = config.max_file_size_bytes();

        let cache = if config.use_scan_cache {
            Some(Mutex::new(ScanCache::load(
                &Config::cache_dir(),
                self.combined_fingerprint,
            )))
        } else {
            None
        };

        let files_seen = AtomicU64::new(0);
        let files_scanned = AtomicU64::new(0);
        let files_cached = AtomicU64::new(0);
        let files_skipped = AtomicU64::new(0);
        let bytes_scanned = AtomicU64::new(0);
        let threats_found = AtomicU64::new(0);
        let last_emit = Mutex::new(Instant::now());

        let threads = profile.worker_threads().max(1);
        let (work_tx, work_rx) = mpsc::sync_channel::<Vec<PathBuf>>(threads * 4);
        let shared_rx = Mutex::new(work_rx);

        // Fixed persistent worker pool:
        // - Exactly `threads` workers total (never recreated per batch or Rayon split)
        // - Lazy `yara_x::Scanner`: zero allocation on warm-cache scans!
        // - Reusable `read_buf` per worker: eliminates macOS libmalloc grow/shrink churn
        std::thread::scope(|scope| {
            for _ in 0..threads {
                let shared_rx = &shared_rx;
                let cache_ref = cache.as_ref();
                let files_seen = &files_seen;
                let files_scanned = &files_scanned;
                let files_cached = &files_cached;
                let files_skipped = &files_skipped;
                let bytes_scanned = &bytes_scanned;
                let threats_found = &threats_found;
                let last_emit = &last_emit;

                scope.spawn(move || {
                    platform::apply_worker_thread_profile(profile);
                    let mut scanner: Option<yara_x::Scanner<'_>> = None;
                    let mut read_buf = Vec::<u8>::with_capacity(256 * 1024);

                    loop {
                        let next_chunk = {
                            let Ok(guard) = shared_rx.lock() else {
                                break;
                            };
                            guard.recv().ok()
                        };
                        let Some(chunk) = next_chunk else {
                            break;
                        };

                        for path in chunk {
                            if cancel.load(Ordering::Relaxed) {
                                return;
                            }

                            if config.is_path_trusted(&path) {
                                files_skipped.fetch_add(1, Ordering::Relaxed);
                                continue;
                            }

                            if let Some(cache_mtx) = cache_ref
                                && let Ok(meta) = std::fs::symlink_metadata(&path)
                            {
                                if !meta.file_type().is_file() || meta.len() > max_bytes {
                                    files_skipped.fetch_add(1, Ordering::Relaxed);
                                    continue;
                                }
                                let stamp = FileStamp {
                                    mtime_secs: meta.mtime(),
                                    mtime_nsec: meta.mtime_nsec(),
                                    ctime_secs: meta.ctime(),
                                    ctime_nsec: meta.ctime_nsec(),
                                    size: meta.len(),
                                };
                                if let Ok(guard) = cache_mtx.lock()
                                    && guard.is_clean(meta.dev(), meta.ino(), stamp)
                                {
                                    files_cached.fetch_add(1, Ordering::Relaxed);
                                    maybe_emit_progress(
                                        last_emit,
                                        tx,
                                        &path,
                                        files_seen,
                                        files_scanned,
                                        files_cached,
                                        files_skipped,
                                        bytes_scanned,
                                        threats_found,
                                        start,
                                    );
                                    continue;
                                }
                            }

                            match platform::read_regular_file_into(&path, max_bytes, &mut read_buf)
                            {
                                Ok(Some(meta)) => {
                                    bytes_scanned
                                        .fetch_add(read_buf.len() as u64, Ordering::Relaxed);
                                    files_scanned.fetch_add(1, Ordering::Relaxed);

                                    let active_scanner =
                                        scanner.get_or_insert_with(|| self.yara.new_scanner());
                                    let (finding, allowlisted) = self.evaluate_buffer(
                                        active_scanner,
                                        &path,
                                        &read_buf,
                                        meta,
                                        config,
                                    );
                                    if let Some(f) = finding {
                                        threats_found.fetch_add(1, Ordering::Relaxed);
                                        let _ = tx.send(ScanEvent::Threat(f));
                                    } else if !allowlisted
                                        && !meta.truncated
                                        && let Some(cache_mtx) = cache_ref
                                        && let Ok(mut guard) = cache_mtx.lock()
                                    {
                                        guard.mark_clean(
                                            meta.dev,
                                            meta.ino,
                                            FileStamp {
                                                mtime_secs: meta.mtime_secs,
                                                mtime_nsec: meta.mtime_nsec,
                                                ctime_secs: meta.ctime_secs,
                                                ctime_nsec: meta.ctime_nsec,
                                                size: meta.total_size,
                                            },
                                        );
                                    }
                                }
                                _ => {
                                    files_skipped.fetch_add(1, Ordering::Relaxed);
                                }
                            }

                            if profile == PowerProfile::Eco {
                                std::thread::yield_now();
                            }

                            maybe_emit_progress(
                                last_emit,
                                tx,
                                &path,
                                files_seen,
                                files_scanned,
                                files_cached,
                                files_skipped,
                                bytes_scanned,
                                threats_found,
                                start,
                            );
                        }
                    }
                });
            }

            // Stream WalkDir in tiny 64-file chunks concurrently with worker scanning
            let mut chunk: Vec<PathBuf> = Vec::with_capacity(STREAM_CHUNK_SIZE);
            let mut last_disc_emit = Instant::now();

            'walk: for root in roots {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                if root.is_file() {
                    files_seen.fetch_add(1, Ordering::Relaxed);
                    chunk.push(root.clone());
                    continue;
                }

                let walker = WalkDir::new(root)
                    .follow_links(false)
                    .max_depth(MAX_WALK_DEPTH)
                    .into_iter()
                    .filter_entry(|e| !is_excluded_dir(e.path(), &config.exclude_dirs));

                for entry in walker.flatten() {
                    if cancel.load(Ordering::Relaxed) {
                        break 'walk;
                    }
                    if !entry.file_type().is_file() {
                        continue;
                    }
                    let p = entry.path();
                    files_seen.fetch_add(1, Ordering::Relaxed);

                    if should_skip_media_ext(p, &config.skip_extensions) {
                        files_skipped.fetch_add(1, Ordering::Relaxed);
                        continue;
                    }

                    chunk.push(p.to_path_buf());
                    if last_disc_emit.elapsed().as_millis() >= 80
                        && files_scanned.load(Ordering::Relaxed) == 0
                    {
                        last_disc_emit = Instant::now();
                        let _ = tx.send(ScanEvent::Discovering {
                            files_seen: files_seen.load(Ordering::Relaxed),
                            current_dir: p.parent().unwrap_or(p).to_string_lossy().into_owned(),
                        });
                    }

                    if chunk.len() >= STREAM_CHUNK_SIZE {
                        let send_chunk =
                            std::mem::replace(&mut chunk, Vec::with_capacity(STREAM_CHUNK_SIZE));
                        if work_tx.send(send_chunk).is_err() {
                            break 'walk;
                        }
                    }
                }
            }

            if !chunk.is_empty() && !cancel.load(Ordering::Relaxed) {
                let _ = work_tx.send(chunk);
            }
            drop(work_tx);
        });

        if let Some(cache_mtx) = cache
            && let Ok(mut guard) = cache_mtx.lock()
        {
            guard.save();
        }

        let final_stats = ScanStats {
            files_seen: files_seen.load(Ordering::Relaxed),
            files_scanned: files_scanned.load(Ordering::Relaxed),
            files_cached: files_cached.load(Ordering::Relaxed),
            files_skipped: files_skipped.load(Ordering::Relaxed),
            bytes_scanned: bytes_scanned.load(Ordering::Relaxed),
            threats_found: threats_found.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
            current_file: String::new(),
            discovering: false,
            cancelled: cancel.load(Ordering::Relaxed),
        };
        let _ = tx.send(ScanEvent::Finished(final_stats.clone()));
        final_stats
    }
}

fn parse_yara_severity(s: &str) -> Severity {
    match s {
        "critical" => Severity::Critical,
        "high" => Severity::High,
        "medium" => Severity::Medium,
        _ => Severity::Low,
    }
}

#[allow(clippy::too_many_arguments)]
fn maybe_emit_progress(
    last_emit: &Mutex<Instant>,
    tx: &mpsc::Sender<ScanEvent>,
    path: &Path,
    files_seen: &AtomicU64,
    files_scanned: &AtomicU64,
    files_cached: &AtomicU64,
    files_skipped: &AtomicU64,
    bytes_scanned: &AtomicU64,
    threats_found: &AtomicU64,
    start: Instant,
) {
    if let Ok(mut last) = last_emit.try_lock()
        && last.elapsed().as_millis() >= 60
    {
        *last = Instant::now();
        let _ = tx.send(ScanEvent::Progress(ScanStats {
            files_seen: files_seen.load(Ordering::Relaxed),
            files_scanned: files_scanned.load(Ordering::Relaxed),
            files_cached: files_cached.load(Ordering::Relaxed),
            files_skipped: files_skipped.load(Ordering::Relaxed),
            bytes_scanned: bytes_scanned.load(Ordering::Relaxed),
            threats_found: threats_found.load(Ordering::Relaxed),
            elapsed_ms: start.elapsed().as_millis() as u64,
            current_file: path.to_string_lossy().into_owned(),
            discovering: false,
            cancelled: false,
        }));
    }
}

fn is_excluded_dir(path: &Path, exclude_dirs: &[String]) -> bool {
    let s = path.to_string_lossy();
    let in_staging = heuristics::is_staging_path(&s);
    exclude_dirs.iter().any(|ex| {
        if ex.starts_with('/') {
            s == *ex || s.starts_with(&format!("{ex}/"))
        } else {
            // Never apply relative dev exclusions inside Downloads/Desktop/tmp staging dirs!
            !in_staging && (s.ends_with(&format!("/{ex}")) || s.contains(&format!("/{ex}/")))
        }
    })
}

/// Skip large media extensions ONLY after peeking magic bytes so a Mach-O, script,
/// or ZIP disguised as `video.mp4` is NEVER bypassed!
fn should_skip_media_ext(path: &Path, skip_exts: &[String]) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    if !skip_exts.iter().any(|s| s == &lower) {
        return false;
    }
    // Peek first 8 bytes: never skip disguised executables, scripts, or ZIP archives
    if let Some(magic) = platform::peek_file_magic(path)
        && (heuristics::is_macho_magic(&magic)
            || archive::is_zip_magic(&magic)
            || magic.starts_with(b"#!"))
    {
        return false;
    }
    true
}
