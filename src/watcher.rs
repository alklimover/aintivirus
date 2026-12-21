//! Ultra-lightweight macOS FSEvents Watch Mode (Guard).
//!
//! Hardening & ergonomics:
//! - Runs on macOS E-cores (`QOS_CLASS_BACKGROUND` + `IOPOL_THROTTLE`).
//! - Monitors user downloads (`~/Downloads`, `~/Desktop`) AND macOS persistence targets
//!   (`LaunchAgents`, `LaunchDaemons`, `.zshrc`/`.zshenv`/`.bashrc`/`.profile`).
//! - Anti-debounce-starvation: tracks `(first_seen, last_seen)` and forces scanning within 3s
//!   even if malware repeatedly touches a file every <450ms.
//! - Bounded `sync_channel` & `pending` map (4,096 max) prevent file-flood RAM exhaustion.
//! - Reads live shared `Arc<RwLock<Config>>` so TUI allowlist/settings apply immediately.

use crate::ai_shield;
use crate::config::{Config, PowerProfile};
use crate::engine::{DetectionLayer, ScanEngine, Severity, ThreatFinding};
use crate::persistence::{self, SHELL_PROFILES};
use crate::platform;
use chrono::{DateTime, Utc};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, RwLock, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

const MAX_PENDING_PATHS: usize = 4096;
const DEBOUNCE_QUIET: Duration = Duration::from_millis(450);
const DEBOUNCE_MAX_WAIT: Duration = Duration::from_secs(3);

#[derive(Debug, Clone)]
pub enum WatchEvent {
    Started(Vec<PathBuf>),
    CleanFile {
        path: PathBuf,
        checked_at: DateTime<Utc>,
    },
    Threat(ThreatFinding),
    Error(String),
    Stopped,
}

pub struct GuardHandle {
    stop: Arc<AtomicBool>,
    join: Option<JoinHandle<()>>,
}

impl GuardHandle {
    pub fn stop(mut self) {
        self.stop.store(true, Ordering::Relaxed);
        if let Some(j) = self.join.take() {
            let _ = j.join();
        }
    }
}

impl Drop for GuardHandle {
    fn drop(&mut self) {
        self.stop.store(true, Ordering::Relaxed);
    }
}

/// Start background FSEvents Guard with live shared `Config`.
pub fn start_guard(
    engine: Arc<ScanEngine>,
    shared_config: Arc<RwLock<Config>>,
    tx: mpsc::Sender<WatchEvent>,
) -> GuardHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let join = thread::Builder::new()
        .name("aintivirus-guard".into())
        .spawn(move || {
            platform::apply_worker_thread_profile(PowerProfile::Eco);

            let initial_cfg = shared_config.read().map(|g| g.clone()).unwrap_or_default();

            let (fs_tx, fs_rx) = mpsc::sync_channel::<notify::Result<Event>>(4096);
            let mut watcher = match RecommendedWatcher::new(
                move |res| {
                    let _ = fs_tx.try_send(res);
                },
                notify::Config::default(),
            ) {
                Ok(w) => w,
                Err(e) => {
                    let _ = tx.send(WatchEvent::Error(format!("Watcher init failed: {e}")));
                    let _ = tx.send(WatchEvent::Stopped);
                    return;
                }
            };

            let mut active_paths = Vec::new();
            for p in &initial_cfg.watch_paths {
                if p.exists() && watcher.watch(p, RecursiveMode::Recursive).is_ok() {
                    active_paths.push(p.clone());
                }
            }

            let mut persistence_dirs = Vec::new();
            if initial_cfg.watch_persistence {
                if let Some(home) = dirs::home_dir() {
                    let user_la = home.join("Library/LaunchAgents");
                    if user_la.exists()
                        && watcher.watch(&user_la, RecursiveMode::NonRecursive).is_ok()
                    {
                        persistence_dirs.push(user_la.clone());
                        active_paths.push(user_la);
                    }
                    let _ = watcher.watch(&home, RecursiveMode::NonRecursive);
                }
                for sys in ["/Library/LaunchAgents", "/Library/LaunchDaemons"] {
                    let p = PathBuf::from(sys);
                    if p.exists() && watcher.watch(&p, RecursiveMode::NonRecursive).is_ok() {
                        persistence_dirs.push(p.clone());
                        active_paths.push(p);
                    }
                }
            }

            // Watch AI coding client MCP configs & global skills in real time
            let mut ai_dirs = Vec::new();
            for ai_dir in ai_shield::ai_watch_dirs() {
                let mode = if ai_dir.ends_with("skills") || ai_dir.ends_with("rules") {
                    RecursiveMode::Recursive
                } else {
                    RecursiveMode::NonRecursive
                };
                if watcher.watch(&ai_dir, mode).is_ok() {
                    ai_dirs.push(ai_dir.clone());
                    active_paths.push(ai_dir);
                }
            }

            let _ = tx.send(WatchEvent::Started(active_paths));

            // Map path -> (first_seen, last_seen) to prevent debounce-starvation evasion
            let mut pending: HashMap<PathBuf, (Instant, Instant)> = HashMap::new();

            while !stop_bg.load(Ordering::Relaxed) {
                match fs_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(Ok(event)) => {
                        if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                            let now = Instant::now();
                            for p in event.paths {
                                if is_relevant_event(
                                    &p,
                                    &initial_cfg.watch_paths,
                                    &persistence_dirs,
                                    &ai_dirs,
                                ) {
                                    if let Some(entry) = pending.get_mut(&p) {
                                        entry.1 = now;
                                    } else if pending.len() < MAX_PENDING_PATHS {
                                        pending.insert(p, (now, now));
                                    }
                                }
                            }
                        }
                    }
                    Ok(Err(e)) => {
                        let _ = tx.send(WatchEvent::Error(e.to_string()));
                    }
                    Err(mpsc::RecvTimeoutError::Timeout) => {}
                    Err(mpsc::RecvTimeoutError::Disconnected) => break,
                }

                let now = Instant::now();
                let ready: Vec<PathBuf> = pending
                    .iter()
                    .filter(|(_, (first, last))| {
                        now.duration_since(*last) >= DEBOUNCE_QUIET
                            || now.duration_since(*first) >= DEBOUNCE_MAX_WAIT
                    })
                    .map(|(p, _)| p.clone())
                    .collect();

                if ready.is_empty() {
                    continue;
                }

                let live_cfg = shared_config
                    .read()
                    .map_or_else(|_| initial_cfg.clone(), |g| g.clone());

                for path in ready {
                    pending.remove(&path);
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }

                    if live_cfg.is_path_trusted(&path) {
                        continue;
                    }

                    if is_persistence_target(&path)
                        && let Some(item) = persistence::inspect_single_persistence_file(&path)
                        && let Some(sev) = item.severity
                    {
                        let sha = platform::read_regular_file_bounded(&path, 1024 * 1024)
                            .ok()
                            .flatten()
                            .map_or_else(String::new, |s| hex::encode(Sha256::digest(&s.bytes)));
                        if !sha.is_empty() && live_cfg.is_hash_trusted(&sha) {
                            continue;
                        }
                        let _ = tx.send(WatchEvent::Threat(ThreatFinding {
                            path: path.clone(),
                            sha256: sha,
                            severity: sev,
                            layer: DetectionLayer::Persistence,
                            rule_name: format!("MacOS.Persistence.{}", item.label),
                            description: item.findings.join("; "),
                            description_ru: None,
                            score: match sev {
                                Severity::Critical => 95,
                                Severity::High => 85,
                                Severity::Medium => 70,
                                Severity::Low => 55,
                            },
                            detected_at: Utc::now(),
                        }));
                        continue;
                    }

                    if ai_shield::is_ai_shield_target(&path) {
                        let flagged_ai: Vec<_> = ai_shield::inspect_single_ai_file(&path)
                            .into_iter()
                            .filter(|item| item.severity.is_some())
                            .collect();
                        if !flagged_ai.is_empty() {
                            let sha = platform::read_regular_file_bounded(&path, 1024 * 1024)
                                .ok()
                                .flatten()
                                .map_or_else(String::new, |s| {
                                    hex::encode(Sha256::digest(&s.bytes))
                                });
                            if !sha.is_empty() && live_cfg.is_hash_trusted(&sha) {
                                continue;
                            }
                            for item in flagged_ai {
                                if let Some(sev) = item.severity {
                                    let _ = tx.send(WatchEvent::Threat(ThreatFinding {
                                        path: path.clone(),
                                        sha256: sha.clone(),
                                        severity: sev,
                                        layer: DetectionLayer::Persistence,
                                        rule_name: format!(
                                            "AIShield.{}.{}",
                                            item.client, item.name
                                        ),
                                        description: item.findings.join("; "),
                                        description_ru: None,
                                        score: match sev {
                                            Severity::Critical => 95,
                                            Severity::High => 85,
                                            Severity::Medium => 70,
                                            Severity::Low => 55,
                                        },
                                        detected_at: Utc::now(),
                                    }));
                                }
                            }
                            continue;
                        }
                    }

                    if let Some(finding) = engine.scan_single_file(&path, &live_cfg) {
                        let _ = tx.send(WatchEvent::Threat(finding));
                    } else if path.is_file() {
                        let _ = tx.send(WatchEvent::CleanFile {
                            path,
                            checked_at: Utc::now(),
                        });
                    }
                }
            }

            let _ = tx.send(WatchEvent::Stopped);
        })
        .ok();

    GuardHandle { stop, join }
}

fn is_persistence_target(path: &Path) -> bool {
    if path.extension().and_then(|e| e.to_str()) == Some("plist") {
        let s = path.to_string_lossy();
        return s.contains("/Library/LaunchAgents/") || s.contains("/Library/LaunchDaemons/");
    }
    is_shell_profile_name(path)
}

fn is_shell_profile_name(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    SHELL_PROFILES.contains(&name)
}

fn is_relevant_event(
    path: &Path,
    watch_paths: &[PathBuf],
    persistence_dirs: &[PathBuf],
    ai_dirs: &[PathBuf],
) -> bool {
    if !is_watch_candidate(path) {
        return false;
    }
    if is_shell_profile_name(path) {
        return true;
    }
    if ai_dirs.iter().any(|d| path.starts_with(d)) {
        return ai_shield::is_ai_shield_target(path);
    }
    if persistence_dirs.iter().any(|d| path.starts_with(d)) {
        return path.extension().and_then(|e| e.to_str()) == Some("plist");
    }
    watch_paths.iter().any(|d| path.starts_with(d))
}

fn is_watch_candidate(path: &Path) -> bool {
    let Some(name) = path.file_name().and_then(|n| n.to_str()) else {
        return false;
    };
    if name == ".DS_Store" {
        return false;
    }
    if let Some(ext) = path.extension().and_then(|e| e.to_str())
        && (ext.eq_ignore_ascii_case("crdownload")
            || ext.eq_ignore_ascii_case("download")
            || ext.eq_ignore_ascii_case("part")
            || ext.eq_ignore_ascii_case("tmp"))
    {
        return false;
    }
    true
}
