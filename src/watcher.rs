//! Ultra-lightweight macOS FSEvents Watch Mode (Guard).
//!
//! Uses `notify` with debouncing and Eco-mode E-core thread QoS.
//! Monitors both user download folders (`~/Downloads`, `~/Desktop`) and macOS persistence
//! targets (`LaunchAgents`, `LaunchDaemons`, shell profiles) in BlockBlock style.

use crate::config::{Config, PowerProfile};
use crate::engine::{DetectionLayer, ScanEngine, Severity, ThreatFinding};
use crate::persistence;
use crate::platform;
use chrono::{DateTime, Utc};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
use sha2::{Digest, Sha256};
use std::collections::HashMap;
use std::path::{Path, PathBuf};
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread::{self, JoinHandle};
use std::time::{Duration, Instant};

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

/// Start background FSEvents Guard on `config.watch_paths` (+ optional persistence dirs).
pub fn start_guard(
    engine: Arc<ScanEngine>,
    config: Config,
    tx: mpsc::Sender<WatchEvent>,
) -> GuardHandle {
    let stop = Arc::new(AtomicBool::new(false));
    let stop_bg = Arc::clone(&stop);

    let join = thread::Builder::new()
        .name("aintivirus-guard".into())
        .spawn(move || {
            platform::apply_worker_thread_profile(PowerProfile::Eco);

            let (fs_tx, fs_rx) = mpsc::channel::<notify::Result<Event>>();
            let mut watcher = match RecommendedWatcher::new(
                move |res| {
                    let _ = fs_tx.send(res);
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
            for p in &config.watch_paths {
                if p.exists() && watcher.watch(p, RecursiveMode::Recursive).is_ok() {
                    active_paths.push(p.clone());
                }
            }

            // BlockBlock-style real-time persistence monitoring
            let mut persistence_dirs = Vec::new();
            if config.watch_persistence {
                if let Some(home) = dirs::home_dir() {
                    let user_la = home.join("Library/LaunchAgents");
                    if user_la.exists()
                        && watcher.watch(&user_la, RecursiveMode::NonRecursive).is_ok()
                    {
                        persistence_dirs.push(user_la.clone());
                        active_paths.push(user_la);
                    }
                    // Watch home non-recursively strictly for shell profile edits (.zshrc, .bashrc, etc.)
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

            let _ = tx.send(WatchEvent::Started(active_paths));

            let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
            let debounce = Duration::from_millis(450);

            while !stop_bg.load(Ordering::Relaxed) {
                match fs_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(Ok(event)) => {
                        if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                            for p in event.paths {
                                if is_relevant_event(&p, &config.watch_paths, &persistence_dirs) {
                                    pending.insert(p, Instant::now());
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
                    .filter(|(_, t)| now.duration_since(**t) >= debounce)
                    .map(|(p, _)| p.clone())
                    .collect();

                for path in ready {
                    pending.remove(&path);
                    if stop_bg.load(Ordering::Relaxed) {
                        break;
                    }

                    // Check persistence rules first for plist / shell profile writes
                    if is_persistence_target(&path)
                        && let Some(item) = persistence::inspect_single_persistence_file(&path)
                        && let Some(sev) = item.severity
                    {
                        let sha = platform::read_regular_file_bounded(&path, 1024 * 1024)
                            .ok()
                            .flatten()
                            .map_or_else(String::new, |s| hex::encode(Sha256::digest(&s.bytes)));
                        let _ = tx.send(WatchEvent::Threat(ThreatFinding {
                            path: path.clone(),
                            sha256: sha,
                            severity: sev,
                            layer: DetectionLayer::Persistence,
                            rule_name: format!("MacOS.Persistence.{}", item.label),
                            description: item.findings.join("; "),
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

                    if let Some(finding) = engine.scan_single_file(&path, &config) {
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
    matches!(name, ".zshrc" | ".zprofile" | ".bashrc" | ".bash_profile")
}

fn is_relevant_event(path: &Path, watch_paths: &[PathBuf], persistence_dirs: &[PathBuf]) -> bool {
    if !is_watch_candidate(path) {
        return false;
    }
    if is_shell_profile_name(path) {
        return true;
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
