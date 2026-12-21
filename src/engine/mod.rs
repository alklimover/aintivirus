//! Core multi-layered detection engine with macOS Eco/Balanced/Turbo scheduling.

pub mod archive;
pub mod cache;
pub mod hash_db;
pub mod heuristics;
pub mod yara;

use crate::config::{Config, PowerProfile};
use crate::engine::cache::ScanCache;
use crate::engine::hash_db::HashDb;
use crate::engine::yara::YaraEngine;
use crate::platform;
use chrono::{DateTime, Utc};
use rayon::prelude::*;
use serde::{Deserialize, Serialize};
use sha2::{Digest, Sha256};
use std::os::unix::fs::MetadataExt;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, mpsc};
use std::time::Instant;
use walkdir::WalkDir;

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
    pub cancelled: bool,
}

#[derive(Debug, Clone)]
pub enum ScanEvent {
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
        let mut buf = Vec::new();
        let meta = platform::read_regular_file_into(path, config.max_file_size_bytes(), &mut buf)
            .ok()
            .flatten()?;
        let mut scanner = self.yara.new_scanner();
        self.evaluate_buffer(
            &mut scanner,
            path,
            &buf,
            meta.mode,
            config.heuristic_threshold,
            config.scan_archives,
        )
    }

    fn evaluate_buffer(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        path: &Path,
        bytes: &[u8],
        mode: u32,
        heuristic_threshold: u8,
        scan_archives: bool,
    ) -> Option<ThreatFinding> {
        if let Some(hit) =
            self.evaluate_bytes(scanner, path, bytes, mode, heuristic_threshold, false)
        {
            return Some(hit);
        }

        // Layer 4: Safe bounded in-memory ZIP archive inspection (streams 1 entry at a time)
        if scan_archives && archive::is_zip_magic(bytes) {
            match archive::scan_zip_streaming(bytes, |inner_name, entry_bytes| {
                let virtual_path = PathBuf::from(format!("{}!{inner_name}", path.display()));
                let mut inner_hit = self.evaluate_bytes(
                    scanner,
                    &virtual_path,
                    entry_bytes,
                    0o644,
                    heuristic_threshold,
                    true,
                )?;
                inner_hit.description = format!(
                    "Inside archive entry '{inner_name}': {}",
                    inner_hit.description
                );
                inner_hit.path = path.to_path_buf();
                Some(inner_hit)
            }) {
                Err(reason) => {
                    let sha_hex = hex::encode(Sha256::digest(bytes));
                    return Some(ThreatFinding {
                        path: path.to_path_buf(),
                        sha256: sha_hex,
                        severity: Severity::High,
                        layer: DetectionLayer::Heuristic,
                        rule_name: "Archive.ZipBomb.Suspected".into(),
                        description: reason,
                        score: 90,
                        detected_at: Utc::now(),
                    });
                }
                Ok(Some(hit)) => return Some(hit),
                Ok(None) => {}
            }
        }

        None
    }

    fn evaluate_bytes(
        &self,
        scanner: &mut yara_x::Scanner<'_>,
        path: &Path,
        bytes: &[u8],
        mode: u32,
        heuristic_threshold: u8,
        virtual_entry: bool,
    ) -> Option<ThreatFinding> {
        // Layer 1: SHA-256 O(log N) mmap lookup
        let digest: [u8; 32] = Sha256::digest(bytes).into();
        let sha_hex = hex::encode(digest);

        if let Some(sig_name) = self.hash_db.contains(&digest) {
            return Some(ThreatFinding {
                path: path.to_path_buf(),
                sha256: sha_hex,
                severity: Severity::Critical,
                layer: DetectionLayer::HashDb,
                rule_name: sig_name.to_string(),
                description: "Exact SHA-256 match against known malware signature database".into(),
                score: 100,
                detected_at: Utc::now(),
            });
        }

        // Layer 2: YARA-X rules (reusing per-thread scanner)
        let yara_hits = YaraEngine::scan_bytes_with(scanner, bytes);
        if let Some(first) = yara_hits.first() {
            let severity = match first.severity.as_str() {
                "critical" => Severity::Critical,
                "high" => Severity::High,
                "medium" => Severity::Medium,
                _ => Severity::Low,
            };
            return Some(ThreatFinding {
                path: path.to_path_buf(),
                sha256: sha_hex,
                severity,
                layer: DetectionLayer::Yara,
                rule_name: first.rule_name.clone(),
                description: first.description.clone(),
                score: match severity {
                    Severity::Critical => 95,
                    Severity::High => 85,
                    Severity::Medium => 70,
                    Severity::Low => 55,
                },
                detected_at: Utc::now(),
            });
        }

        // Layer 3: Pure-Rust macOS heuristics
        let heur = if virtual_entry {
            heuristics::analyze_virtual(path, bytes)
        } else {
            heuristics::analyze(path, bytes, mode)
        };
        if heur.score >= heuristic_threshold {
            let severity = if heur.score >= 85 {
                Severity::High
            } else {
                Severity::Medium
            };
            return Some(ThreatFinding {
                path: path.to_path_buf(),
                sha256: sha_hex,
                severity,
                layer: DetectionLayer::Heuristic,
                rule_name: format!("MacOS.Heuristic.Score{}", heur.score),
                description: heur.reasons.join("; "),
                score: heur.score,
                detected_at: Utc::now(),
            });
        }

        None
    }

    /// Recursively scan one or more paths using a macOS QoS-throttled thread pool.
    /// Emits periodic progress and threat events to `tx` and checks `cancel` promptly.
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

        // Collect candidate file paths without ever following symlinks
        let mut candidates: Vec<PathBuf> = Vec::new();
        let mut skipped_walk: u64 = 0;

        for root in roots {
            if cancel.load(Ordering::Relaxed) {
                break;
            }
            if root.is_file() {
                candidates.push(root.clone());
                continue;
            }

            let walker = WalkDir::new(root)
                .follow_links(false)
                .into_iter()
                .filter_entry(|e| !is_excluded_dir(e.path(), &config.exclude_dirs));

            for entry in walker.flatten() {
                if cancel.load(Ordering::Relaxed) {
                    break;
                }
                if !entry.file_type().is_file() {
                    continue;
                }
                let p = entry.path();
                if is_skipped_ext(p, &config.skip_extensions) {
                    skipped_walk += 1;
                    continue;
                }
                candidates.push(p.to_path_buf());
            }
        }

        let files_seen = AtomicU64::new(candidates.len() as u64 + skipped_walk);
        let files_scanned = AtomicU64::new(0);
        let files_cached = AtomicU64::new(0);
        let files_skipped = AtomicU64::new(skipped_walk);
        let bytes_scanned = AtomicU64::new(0);
        let threats_found = AtomicU64::new(0);
        let last_emit = Mutex::new(Instant::now());

        let threads = profile.worker_threads();
        let pool = rayon::ThreadPoolBuilder::new()
            .num_threads(threads)
            .thread_name(|idx| format!("aintivirus-scan-{idx}"))
            .start_handler(move |_| platform::apply_worker_thread_profile(profile))
            .build();

        let run_work = || {
            candidates.par_iter().for_each_init(
                || {
                    (
                        self.yara.new_scanner(),
                        Vec::<u8>::with_capacity(256 * 1024),
                    )
                },
                |(scanner, read_buf), path| {
                    if cancel.load(Ordering::Relaxed) {
                        return;
                    }

                    // Fast metadata check for incremental clean cache before opening file
                    if let Some(ref cache_mtx) = cache
                        && let Ok(meta) = std::fs::symlink_metadata(path)
                    {
                        if !meta.file_type().is_file() || meta.len() > max_bytes {
                            files_skipped.fetch_add(1, Ordering::Relaxed);
                            return;
                        }
                        if let Ok(guard) = cache_mtx.lock()
                            && guard.is_clean(meta.dev(), meta.ino(), meta.mtime(), meta.len())
                        {
                            files_cached.fetch_add(1, Ordering::Relaxed);
                            maybe_emit_progress(
                                &last_emit,
                                tx,
                                path,
                                &files_seen,
                                &files_scanned,
                                &files_cached,
                                &files_skipped,
                                &bytes_scanned,
                                &threats_found,
                                start,
                            );
                            return;
                        }
                    }

                    match platform::read_regular_file_into(path, max_bytes, read_buf) {
                        Ok(Some(meta)) => {
                            let snap_len = read_buf.len();
                            bytes_scanned.fetch_add(snap_len as u64, Ordering::Relaxed);
                            files_scanned.fetch_add(1, Ordering::Relaxed);

                            if let Some(finding) = self.evaluate_buffer(
                                scanner,
                                path,
                                read_buf,
                                meta.mode,
                                config.heuristic_threshold,
                                config.scan_archives,
                            ) {
                                threats_found.fetch_add(1, Ordering::Relaxed);
                                let _ = tx.send(ScanEvent::Threat(finding));
                            } else if let Some(ref cache_mtx) = cache
                                && let Ok(mut guard) = cache_mtx.lock()
                            {
                                guard.mark_clean(
                                    meta.dev,
                                    meta.ino,
                                    meta.mtime_secs,
                                    meta.total_size,
                                );
                            }
                        }
                        _ => {
                            files_skipped.fetch_add(1, Ordering::Relaxed);
                        }
                    }

                    // Gentle yield in Eco mode to keep CPU ultra-cool on fanless MacBooks
                    if profile == PowerProfile::Eco {
                        std::thread::yield_now();
                    }

                    maybe_emit_progress(
                        &last_emit,
                        tx,
                        path,
                        &files_seen,
                        &files_scanned,
                        &files_cached,
                        &files_skipped,
                        &bytes_scanned,
                        &threats_found,
                        start,
                    );
                },
            );
        };

        if let Ok(pool) = pool {
            pool.install(run_work);
        } else {
            run_work();
        }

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
            cancelled: cancel.load(Ordering::Relaxed),
        };
        let _ = tx.send(ScanEvent::Finished(final_stats.clone()));
        final_stats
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
            cancelled: false,
        }));
    }
}

fn is_excluded_dir(path: &Path, exclude_dirs: &[String]) -> bool {
    let s = path.to_string_lossy();
    exclude_dirs.iter().any(|ex| {
        if ex.starts_with('/') {
            s == *ex || s.starts_with(&format!("{ex}/"))
        } else {
            s.ends_with(&format!("/{ex}")) || s.contains(&format!("/{ex}/"))
        }
    })
}

fn is_skipped_ext(path: &Path, skip_exts: &[String]) -> bool {
    let Some(ext) = path.extension().and_then(|e| e.to_str()) else {
        return false;
    };
    let lower = ext.to_ascii_lowercase();
    skip_exts.iter().any(|s| s == &lower)
}
