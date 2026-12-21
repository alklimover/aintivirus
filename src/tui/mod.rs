//! Interactive TUI event loop with clean terminal restore, Command Palette, and low-CPU tick rate.

pub mod state;
pub mod theme;
pub mod ui;

use crate::config::Config;
use crate::engine::{ScanEngine, ScanEvent};
use crate::persistence;
use crate::platform;
use crate::tui::state::{App, BgMessage, Modal, PaletteAction, Tab, WatchLogEntry};
use crate::updater;
use crate::watcher::{self, WatchEvent};
use chrono::Utc;
use crossterm::event::{self, Event, KeyCode, KeyEvent, KeyEventKind, KeyModifiers};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

pub fn run(config: Config, engine: Arc<ScanEngine>) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(config, engine);
    spawn_persistence_audit(&mut app);

    let res = run_loop(&mut terminal, &mut app);

    app.scan_cancel.store(true, Ordering::Relaxed);
    if let Some(guard) = app.guard_handle.take() {
        guard.stop();
    }
    disable_raw_mode()?;
    execute!(terminal.backend_mut(), LeaveAlternateScreen)?;
    terminal.show_cursor()?;

    res
}

fn run_loop(
    terminal: &mut Terminal<CrosstermBackend<io::Stdout>>,
    app: &mut App,
) -> io::Result<()> {
    let mut last_rss_poll = Instant::now();

    while !app.should_quit {
        drain_background(app);
        app.tick = app.tick.wrapping_add(1);

        if last_rss_poll.elapsed() >= Duration::from_secs(1) {
            app.rss_mb = platform::current_rss_mb();
            last_rss_poll = Instant::now();
        }

        terminal.draw(|f| ui::render(f, app))?;

        // 85ms poll keeps idle CPU usage near 0% while keeping spinner smooth
        if event::poll(Duration::from_millis(85))?
            && let Event::Key(key) = event::read()?
            && key.kind == KeyEventKind::Press
        {
            handle_key(app, key);
        }
    }

    Ok(())
}

fn drain_background(app: &mut App) {
    while let Ok(msg) = app.bg_rx.try_recv() {
        match msg {
            BgMessage::Scan(ev) => match ev {
                ScanEvent::Progress(stats) => {
                    let processed = stats.files_scanned + stats.files_cached;
                    app.push_throughput(processed);
                    app.scan_stats = stats;
                }
                ScanEvent::Threat(finding) => {
                    app.status_message = format!(
                        "⚠ THREAT: {} in {}",
                        finding.rule_name,
                        finding.path.display()
                    );
                    app.threats.push(finding);
                }
                ScanEvent::Finished(stats) => {
                    app.scanning = false;
                    let processed = stats.files_scanned + stats.files_cached;
                    app.push_throughput(processed);
                    app.status_message = if stats.cancelled {
                        "Scan cancelled".into()
                    } else if stats.threats_found > 0 {
                        format!(
                            "Finished in {:.1}s · {} threat(s) found",
                            stats.elapsed_ms as f64 / 1000.0,
                            stats.threats_found
                        )
                    } else {
                        format!(
                            "✓ Clean · {} scanned ({} cached) in {:.1}s",
                            stats.files_scanned,
                            stats.files_cached,
                            stats.elapsed_ms as f64 / 1000.0
                        )
                    };
                    app.scan_stats = stats;
                }
            },
            BgMessage::Watch(ev) => match ev {
                WatchEvent::Started(paths) => {
                    app.guard_active = true;
                    app.guard_paths = paths;
                    app.status_message = "● Guard active (macOS FSEvents · Eco mode)".into();
                }
                WatchEvent::CleanFile { path, checked_at } => {
                    app.push_guard_log(WatchLogEntry {
                        timestamp: checked_at,
                        is_threat: false,
                        message: path.display().to_string(),
                        finding: None,
                    });
                }
                WatchEvent::Threat(finding) => {
                    app.status_message = format!(
                        "⚠ GUARD ALERT: {} in {}",
                        finding.rule_name,
                        finding.path.display()
                    );
                    app.push_guard_log(WatchLogEntry {
                        timestamp: finding.detected_at,
                        is_threat: true,
                        message: format!("{} — {}", finding.rule_name, finding.path.display()),
                        finding: Some(finding.clone()),
                    });
                    app.threats.push(finding);
                }
                WatchEvent::Error(e) => {
                    app.push_guard_log(WatchLogEntry {
                        timestamp: Utc::now(),
                        is_threat: false,
                        message: format!("Error: {e}"),
                        finding: None,
                    });
                }
                WatchEvent::Stopped => {
                    app.guard_active = false;
                }
            },
            BgMessage::UpdateDone(res) => {
                app.updating_db = false;
                match res {
                    Ok((report, new_engine)) => {
                        app.engine = new_engine;
                        app.status_message = match report.yara_rules_updated {
                            Some(y) => format!(
                                "✓ Synced {} SHA-256 hashes + {y} YARA rules",
                                report.hashes_loaded
                            ),
                            None => format!(
                                "✓ Synced {} SHA-256 malware signatures",
                                report.hashes_loaded
                            ),
                        };
                    }
                    Err(e) => {
                        app.status_message = format!("Update failed: {e}");
                    }
                }
            }
            BgMessage::PersistenceDone(items) => {
                app.persistence_loading = false;
                let flagged = items.iter().filter(|i| i.severity.is_some()).count();
                app.persistence_items = items;
                app.persistence_idx = 0;
                if flagged > 0 {
                    app.status_message =
                        format!("⚠ Persistence audit: {flagged} item(s) need review");
                }
            }
        }
    }
}

fn handle_key(app: &mut App, key: KeyEvent) {
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('c') {
        app.should_quit = true;
        return;
    }

    // Ctrl+K toggles Command Palette from anywhere
    if key.modifiers.contains(KeyModifiers::CONTROL) && key.code == KeyCode::Char('k') {
        app.modal = match app.modal {
            Modal::CommandPalette { .. } => Modal::None,
            _ => Modal::CommandPalette {
                query: String::new(),
                selected: 0,
            },
        };
        return;
    }

    // Handle active modals first
    match &mut app.modal {
        Modal::CommandPalette { query, selected } => {
            match key.code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Down => {
                    let count = App::filtered_palette_items(query).len();
                    if count > 0 {
                        *selected = (*selected + 1) % count;
                    }
                }
                KeyCode::Up => {
                    let count = App::filtered_palette_items(query).len();
                    if count > 0 {
                        *selected = (*selected + count - 1) % count;
                    }
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Enter => {
                    let matches = App::filtered_palette_items(query);
                    let chosen = matches.get(*selected).map(|i| i.action);
                    app.modal = Modal::None;
                    if let Some(action) = chosen {
                        execute_palette_action(app, action);
                    }
                }
                KeyCode::Char(c) if query.len() < 64 => {
                    query.push(c);
                    *selected = 0;
                }
                _ => {}
            }
            return;
        }
        Modal::CustomPathInput(buf) => {
            match key.code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Enter => {
                    let raw = buf.trim().to_string();
                    app.modal = Modal::None;
                    if !raw.is_empty() {
                        let expanded = expand_tilde(&raw);
                        if expanded.exists() {
                            start_scan(app, vec![expanded.clone()], expanded.display().to_string());
                        } else {
                            app.status_message = format!("Path not found: {raw}");
                        }
                    }
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if buf.len() < 512 => {
                    buf.push(c);
                }
                _ => {}
            }
            return;
        }
        Modal::ThreatDetails => {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => app.modal = Modal::None,
                KeyCode::Char('Q') => {
                    app.modal = Modal::None;
                    quarantine_selected_threat(app);
                }
                _ => {}
            }
            return;
        }
        Modal::None => {}
    }

    // Global navigation & shortcuts
    match key.code {
        KeyCode::Char('q') => {
            app.should_quit = true;
            return;
        }
        KeyCode::Char('/') => {
            app.modal = Modal::CommandPalette {
                query: String::new(),
                selected: 0,
            };
            return;
        }
        KeyCode::Char('1') => {
            app.tab = Tab::Scanner;
            return;
        }
        KeyCode::Char('2') => {
            app.tab = Tab::Persistence;
            return;
        }
        KeyCode::Char('3') => {
            app.tab = Tab::Guard;
            return;
        }
        KeyCode::Char('4') => {
            app.tab = Tab::Quarantine;
            app.refresh_quarantine();
            return;
        }
        KeyCode::Char('5') => {
            app.tab = Tab::Settings;
            return;
        }
        KeyCode::Tab => {
            app.tab = app.tab.next();
            if app.tab == Tab::Quarantine {
                app.refresh_quarantine();
            }
            return;
        }
        KeyCode::BackTab => {
            app.tab = app.tab.prev();
            if app.tab == Tab::Quarantine {
                app.refresh_quarantine();
            }
            return;
        }
        KeyCode::Char('p') => {
            cycle_power_profile(app);
            return;
        }
        KeyCode::Char('t') => {
            cycle_theme(app);
            return;
        }
        KeyCode::Char('g') => {
            toggle_guard(app);
            return;
        }
        KeyCode::Char('u') => {
            spawn_db_update(app);
            return;
        }
        _ => {}
    }

    // Tab-specific controls
    match app.tab {
        Tab::Scanner => match key.code {
            KeyCode::Char('s') => trigger_quick_scan(app),
            KeyCode::Char('f') => {
                app.modal = Modal::CustomPathInput(String::from("~/Downloads"));
            }
            KeyCode::Char('x') => cancel_scan(app),
            KeyCode::Down | KeyCode::Char('j') if !app.threats.is_empty() => {
                app.threat_idx = (app.threat_idx + 1) % app.threats.len();
            }
            KeyCode::Up | KeyCode::Char('k') if !app.threats.is_empty() => {
                app.threat_idx = (app.threat_idx + app.threats.len() - 1) % app.threats.len();
            }
            KeyCode::Enter if !app.threats.is_empty() => {
                app.modal = Modal::ThreatDetails;
            }
            KeyCode::Char('Q') => quarantine_selected_threat(app),
            _ => {}
        },
        Tab::Persistence => match key.code {
            KeyCode::Char('r') => spawn_persistence_audit(app),
            KeyCode::Down | KeyCode::Char('j') if !app.persistence_items.is_empty() => {
                app.persistence_idx = (app.persistence_idx + 1) % app.persistence_items.len();
            }
            KeyCode::Up | KeyCode::Char('k') if !app.persistence_items.is_empty() => {
                app.persistence_idx = (app.persistence_idx + app.persistence_items.len() - 1)
                    % app.persistence_items.len();
            }
            _ => {}
        },
        Tab::Guard => match key.code {
            KeyCode::Down | KeyCode::Char('j') if !app.guard_logs.is_empty() => {
                app.guard_idx = (app.guard_idx + 1) % app.guard_logs.len();
            }
            KeyCode::Up | KeyCode::Char('k') if !app.guard_logs.is_empty() => {
                app.guard_idx = (app.guard_idx + app.guard_logs.len() - 1) % app.guard_logs.len();
            }
            KeyCode::Char('Q') => {
                if let Some(entry) = app.guard_logs.get(app.guard_idx)
                    && let Some(finding) = entry.finding.clone()
                {
                    quarantine_finding(app, &finding);
                }
            }
            _ => {}
        },
        Tab::Quarantine => match key.code {
            KeyCode::Down | KeyCode::Char('j') if !app.quarantine_records.is_empty() => {
                app.quarantine_idx = (app.quarantine_idx + 1) % app.quarantine_records.len();
            }
            KeyCode::Up | KeyCode::Char('k') if !app.quarantine_records.is_empty() => {
                app.quarantine_idx = (app.quarantine_idx + app.quarantine_records.len() - 1)
                    % app.quarantine_records.len();
            }
            KeyCode::Char('r') => {
                if let Some(rec) = app.quarantine_records.get(app.quarantine_idx).cloned()
                    && let Some(ref vault) = app.vault
                {
                    match vault.restore(&rec.id) {
                        Ok(restored) => {
                            app.status_message =
                                format!("✓ Restored (SHA-256 verified): {}", restored.display());
                            app.refresh_quarantine();
                        }
                        Err(e) => {
                            app.status_message = format!("Restore failed: {e}");
                        }
                    }
                }
            }
            KeyCode::Char('d') => {
                if let Some(rec) = app.quarantine_records.get(app.quarantine_idx).cloned()
                    && let Some(ref vault) = app.vault
                {
                    match vault.delete(&rec.id) {
                        Ok(()) => {
                            app.status_message = format!("Permanently deleted {}", rec.id);
                            app.refresh_quarantine();
                        }
                        Err(e) => {
                            app.status_message = format!("Delete failed: {e}");
                        }
                    }
                }
            }
            _ => {}
        },
        Tab::Settings => match key.code {
            KeyCode::Down | KeyCode::Char('j') => {
                app.settings_idx = (app.settings_idx + 1) % 6;
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.settings_idx = (app.settings_idx + 5) % 6;
            }
            KeyCode::Enter | KeyCode::Char(' ') => {
                match app.settings_idx {
                    0 => {
                        cycle_power_profile(app);
                        return;
                    }
                    1 => {
                        cycle_theme(app);
                        return;
                    }
                    2 => {
                        app.config.use_scan_cache = !app.config.use_scan_cache;
                    }
                    3 => {
                        app.config.max_file_size_mb = match app.config.max_file_size_mb {
                            0..=25 => 50,
                            26..=50 => 100,
                            51..=100 => 200,
                            _ => 25,
                        };
                    }
                    4 => {
                        app.config.heuristic_threshold = match app.config.heuristic_threshold {
                            0..=55 => 65,
                            56..=70 => 80,
                            _ => 50,
                        };
                    }
                    5 => {
                        spawn_db_update(app);
                        return;
                    }
                    _ => {}
                }
                let _ = app.config.save();
                app.status_message = "✓ Settings saved".into();
            }
            _ => {}
        },
    }
}

fn execute_palette_action(app: &mut App, action: PaletteAction) {
    match action {
        PaletteAction::QuickScan => {
            app.tab = Tab::Scanner;
            trigger_quick_scan(app);
        }
        PaletteAction::CustomScan => {
            app.tab = Tab::Scanner;
            app.modal = Modal::CustomPathInput(String::from("~/Downloads"));
        }
        PaletteAction::CancelScan => cancel_scan(app),
        PaletteAction::RefreshPersistence => {
            app.tab = Tab::Persistence;
            spawn_persistence_audit(app);
        }
        PaletteAction::ToggleGuard => toggle_guard(app),
        PaletteAction::UpdateDb => spawn_db_update(app),
        PaletteAction::CyclePowerProfile => cycle_power_profile(app),
        PaletteAction::CycleTheme => cycle_theme(app),
        PaletteAction::OpenQuarantine => {
            app.tab = Tab::Quarantine;
            app.refresh_quarantine();
        }
        PaletteAction::OpenSettings => app.tab = Tab::Settings,
        PaletteAction::Quit => app.should_quit = true,
    }
}

fn trigger_quick_scan(app: &mut App) {
    let paths = Config::quick_scan_paths();
    start_scan(
        app,
        paths,
        "Quick macOS Scan (Downloads, Desktop, /tmp, LaunchAgents)".into(),
    );
}

fn cancel_scan(app: &mut App) {
    if app.scanning {
        app.scan_cancel.store(true, Ordering::Relaxed);
        app.status_message = "Cancelling scan...".into();
    }
}

fn cycle_power_profile(app: &mut App) {
    app.config.power_profile = app.config.power_profile.next();
    let _ = app.config.save();
    app.status_message = format!("Power profile: {}", app.config.power_profile.label());
}

fn cycle_theme(app: &mut App) {
    app.theme = app.theme.next();
    app.config.theme = app.theme.slug.to_string();
    let _ = app.config.save();
    app.status_message = format!("Theme: {}", app.theme.name);
}

fn start_scan(app: &mut App, paths: Vec<PathBuf>, label: String) {
    if app.scanning {
        app.status_message = "Scan already running · press [x] to stop".into();
        return;
    }

    app.scanning = true;
    app.scan_target_label = label;
    app.threats.clear();
    app.threat_idx = 0;
    app.last_scanned_count = 0;
    app.scan_stats = crate::engine::ScanStats::default();
    app.scan_cancel = Arc::new(AtomicBool::new(false));
    app.status_message = format!(
        "Scanning ({} · {} workers)...",
        app.config.power_profile.short_label(),
        app.config.power_profile.worker_threads()
    );

    let engine = Arc::clone(&app.engine);
    let config = app.config.clone();
    let cancel = Arc::clone(&app.scan_cancel);
    let bg_tx = app.bg_tx.clone();

    thread::spawn(move || {
        let (tx, rx) = mpsc::channel::<ScanEvent>();
        let forward_tx = bg_tx.clone();
        let fwd = thread::spawn(move || {
            while let Ok(ev) = rx.recv() {
                if forward_tx.send(BgMessage::Scan(ev)).is_err() {
                    break;
                }
            }
        });

        let _ = engine.scan_paths(&paths, &config, &cancel, &tx);
        drop(tx);
        let _ = fwd.join();
    });
}

fn toggle_guard(app: &mut App) {
    if let Some(handle) = app.guard_handle.take() {
        handle.stop();
        app.guard_active = false;
        app.status_message = "Guard stopped".into();
        return;
    }

    let (tx, rx) = mpsc::channel::<WatchEvent>();
    let bg_tx = app.bg_tx.clone();
    thread::spawn(move || {
        while let Ok(ev) = rx.recv() {
            if bg_tx.send(BgMessage::Watch(ev)).is_err() {
                break;
            }
        }
    });

    app.guard_handle = Some(watcher::start_guard(
        Arc::clone(&app.engine),
        app.config.clone(),
        tx,
    ));
}

fn spawn_db_update(app: &mut App) {
    if app.updating_db {
        return;
    }
    app.updating_db = true;
    app.status_message = "Downloading SHA-256 signatures over HTTPS...".into();
    let cfg = app.config.clone();
    let tx = app.bg_tx.clone();
    thread::spawn(move || {
        let result = updater::update_databases(&cfg)
            .map_err(|e| e.to_string())
            .and_then(|report| {
                ScanEngine::load()
                    .map(|eng| (report, Arc::new(eng)))
                    .map_err(|e| e.to_string())
            });
        let _ = tx.send(BgMessage::UpdateDone(result));
    });
}

fn spawn_persistence_audit(app: &mut App) {
    if app.persistence_loading {
        return;
    }
    app.persistence_loading = true;
    let tx = app.bg_tx.clone();
    thread::spawn(move || {
        let items = persistence::audit_macos_persistence();
        let _ = tx.send(BgMessage::PersistenceDone(items));
    });
}

fn quarantine_selected_threat(app: &mut App) {
    if let Some(finding) = app.threats.get(app.threat_idx).cloned() {
        quarantine_finding(app, &finding);
        if app.threat_idx < app.threats.len() {
            app.threats.remove(app.threat_idx);
            if app.threat_idx >= app.threats.len() {
                app.threat_idx = app.threats.len().saturating_sub(1);
            }
        }
    }
}

fn quarantine_finding(app: &mut App, finding: &crate::engine::ThreatFinding) {
    let Some(ref vault) = app.vault else {
        app.status_message = "Quarantine vault unavailable".into();
        return;
    };
    match vault.quarantine_threat(finding, app.config.max_file_size_bytes()) {
        Ok(rec) => {
            app.status_message = format!(
                "✓ Quarantined {} (ChaCha20-Poly1305 · {})",
                rec.original_path.display(),
                &rec.id[..8.min(rec.id.len())]
            );
            app.refresh_quarantine();
        }
        Err(e) => {
            app.status_message = format!("Quarantine failed: {e}");
        }
    }
}

fn expand_tilde(raw: &str) -> PathBuf {
    if let Some(rest) = raw.strip_prefix("~/")
        && let Some(home) = dirs::home_dir()
    {
        return home.join(rest);
    }
    if raw == "~"
        && let Some(home) = dirs::home_dir()
    {
        return home;
    }
    PathBuf::from(raw)
}
