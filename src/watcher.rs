//! Ultra-lightweight macOS FSEvents Watch Mode (Guard).
//!
//! Uses `notify` with debouncing and Eco-mode E-core thread QoS.
//! Idle footprint: ~0% CPU. Wakes up only when new or modified files appear in watched folders.

use crate::config::{Config, PowerProfile};
use crate::engine::{ScanEngine, ThreatFinding};
use crate::platform;
use chrono::{DateTime, Utc};
use notify::{Event, EventKind, RecommendedWatcher, RecursiveMode, Watcher};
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

/// Start background FSEvents Guard on `config.watch_paths`.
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
            // Always run background Guard on E-cores with throttled I/O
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
            let _ = tx.send(WatchEvent::Started(active_paths));

            // Debounce map: path -> timestamp of last modification
            let mut pending: HashMap<PathBuf, Instant> = HashMap::new();
            let debounce = Duration::from_millis(450);

            while !stop_bg.load(Ordering::Relaxed) {
                match fs_rx.recv_timeout(Duration::from_millis(200)) {
                    Ok(Ok(event)) => {
                        if matches!(event.kind, EventKind::Create(_) | EventKind::Modify(_)) {
                            for p in event.paths {
                                if is_watch_candidate(&p) {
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

                // Drain settled files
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
