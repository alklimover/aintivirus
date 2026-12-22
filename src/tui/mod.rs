//! Interactive TUI event loop with Cyrillic hotkey mapping, full mouse support,
//! animated First-Run Wizard, Allowlist (`a`), Cloud Lookup (`v`), and clean terminal teardown.

pub mod onboarding;
pub mod state;
pub mod theme;
pub mod ui;

use crate::config::Config;
use crate::daemon;
use crate::engine::{ScanEngine, ScanEvent};
use crate::i18n::Tr;
use crate::persistence;
use crate::platform::{self, MacOsPosture};
use crate::reputation;
use crate::tui::state::{
    App, BgMessage, Modal, PaletteAction, Tab, ToastLevel, WatchLogEntry, WizardStep,
};
use crate::updater;
use crate::watcher::{self, WatchEvent};
use chrono::Utc;
use crossterm::event::{
    self, DisableMouseCapture, EnableMouseCapture, Event, KeyCode, KeyEvent, KeyEventKind,
    KeyModifiers, MouseButton, MouseEvent, MouseEventKind,
};
use crossterm::execute;
use crossterm::terminal::{
    EnterAlternateScreen, LeaveAlternateScreen, disable_raw_mode, enable_raw_mode,
};
use ratatui::Terminal;
use ratatui::backend::CrosstermBackend;
use ratatui::layout::Rect;
use std::io;
use std::path::PathBuf;
use std::sync::atomic::{AtomicBool, Ordering};
use std::sync::{Arc, mpsc};
use std::thread;
use std::time::{Duration, Instant};

/// Normalize macOS Russian ЙЦУКЕН Cyrillic letters to physical Latin hotkey equivalents
/// so every single TUI shortcut works seamlessly regardless of active macOS keyboard layout!
pub fn normalize_hotkey_char(c: char) -> char {
    match c {
        'й' => 'q',
        'Й' => 'Q',
        'ц' => 'w',
        'Ц' => 'W',
        'у' => 'e',
        'У' => 'E',
        'к' => 'r',
        'К' => 'R',
        'е' => 't',
        'Е' => 'T',
        'н' => 'y',
        'Н' => 'Y',
        'г' => 'u',
        'Г' => 'U',
        'ш' => 'i',
        'Ш' => 'I',
        'щ' => 'o',
        'Щ' => 'O',
        'з' => 'p',
        'З' => 'P',
        'ф' => 'a',
        'Ф' => 'A',
        'ы' => 's',
        'Ы' => 'S',
        'в' => 'd',
        'В' => 'D',
        'а' => 'f',
        'А' => 'F',
        'п' => 'g',
        'П' => 'G',
        'р' => 'h',
        'Р' => 'H',
        'о' => 'j',
        'О' => 'J',
        'л' => 'k',
        'Л' => 'K',
        'д' => 'l',
        'Д' => 'L',
        'я' => 'z',
        'Я' => 'Z',
        'ч' => 'x',
        'Ч' => 'X',
        'с' => 'c',
        'С' => 'C',
        'м' => 'v',
        'М' => 'V',
        'и' => 'b',
        'И' => 'B',
        'т' => 'n',
        'Т' => 'N',
        'ь' => 'm',
        'Ь' => 'M',
        other => other,
    }
}

fn rect_contains(r: Rect, x: u16, y: u16) -> bool {
    r.width > 0 && r.height > 0 && x >= r.x && x < r.x + r.width && y >= r.y && y < r.y + r.height
}

pub fn run(config: Config, engine: Arc<ScanEngine>, force_wizard: bool) -> io::Result<()> {
    enable_raw_mode()?;
    let mut stdout = io::stdout();
    execute!(stdout, EnterAlternateScreen, EnableMouseCapture)?;
    let backend = CrosstermBackend::new(stdout);
    let mut terminal = Terminal::new(backend)?;

    let mut app = App::new(config, engine, force_wizard);
    spawn_persistence_audit(&mut app);
    spawn_posture_probe(&mut app);
    spawn_daemon_status_probe(&mut app);

    if !app.in_wizard && app.config.auto_start_guard {
        toggle_guard(&mut app);
    }

    let res = run_loop(&mut terminal, &mut app);

    app.scan_cancel.store(true, Ordering::Relaxed);
    if let Some(guard) = app.guard_handle.take() {
        guard.stop();
    }
    disable_raw_mode()?;
    execute!(
        terminal.backend_mut(),
        DisableMouseCapture,
        LeaveAlternateScreen
    )?;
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

        if event::poll(Duration::from_millis(75))? {
            match event::read()? {
                Event::Key(key) if key.kind == KeyEventKind::Press => handle_key(app, key),
                Event::Mouse(mouse) => handle_mouse(app, mouse),
                _ => {}
            }
        }
    }

    Ok(())
}

fn drain_background(app: &mut App) {
    let tr = Tr(app.config.language);
    while let Ok(msg) = app.bg_rx.try_recv() {
        match msg {
            BgMessage::Scan(ev) => match ev {
                ScanEvent::Discovering {
                    files_seen,
                    current_dir,
                } => {
                    app.scan_stats.files_seen = files_seen;
                    app.scan_stats.current_file = current_dir;
                    app.scan_stats.discovering = true;
                }
                ScanEvent::Progress(stats) => {
                    let processed = stats.files_scanned + stats.files_cached;
                    app.push_throughput(processed);
                    app.scan_stats = stats;
                }
                ScanEvent::Threat(finding) => {
                    let msg = if tr.is_ru() {
                        format!(
                            "⚠ УГРОЗА: {} — {}",
                            finding.rule_name,
                            finding.path.display()
                        )
                    } else {
                        format!(
                            "⚠ THREAT: {} in {}",
                            finding.rule_name,
                            finding.path.display()
                        )
                    };
                    app.set_toast(msg, ToastLevel::Error);
                    app.push_threat(finding);
                }
                ScanEvent::Finished(stats) => {
                    app.scanning = false;
                    let processed = stats.files_scanned + stats.files_cached;
                    app.push_throughput(processed);
                    if !stats.cancelled {
                        app.has_completed_scan = true;
                        app.last_scan_at = Some(Utc::now());
                    }
                    let (msg, lvl) = if stats.cancelled {
                        (tr.msg_scan_cancelled().to_string(), ToastLevel::Warning)
                    } else if stats.threats_found > 0 {
                        let m = if tr.is_ru() {
                            format!(
                                "Завершено за {} · найдено угроз: {}",
                                tr.fmt_secs(stats.elapsed_ms),
                                stats.threats_found
                            )
                        } else {
                            format!(
                                "Finished in {} · {} threat(s) found",
                                tr.fmt_secs(stats.elapsed_ms),
                                stats.threats_found
                            )
                        };
                        (m, ToastLevel::Error)
                    } else {
                        let m = if tr.is_ru() {
                            format!(
                                "✓ Чисто · проверено {} (кэш {}) за {}",
                                stats.files_scanned,
                                stats.files_cached,
                                tr.fmt_secs(stats.elapsed_ms)
                            )
                        } else {
                            format!(
                                "✓ Clean · {} scanned ({} cached) in {}",
                                stats.files_scanned,
                                stats.files_cached,
                                tr.fmt_secs(stats.elapsed_ms)
                            )
                        };
                        (m, ToastLevel::Success)
                    };
                    app.set_toast(msg, lvl);
                    app.scan_stats = stats;
                }
            },
            BgMessage::Watch(ev) => match ev {
                WatchEvent::Started(paths) => {
                    app.guard_active = true;
                    app.guard_paths = paths;
                    app.set_toast(tr.msg_guard_started(), ToastLevel::Success);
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
                    let msg = if tr.is_ru() {
                        format!(
                            "⚠ ЗАЩИТА: {} — {}",
                            finding.rule_name,
                            finding.path.display()
                        )
                    } else {
                        format!(
                            "⚠ GUARD ALERT: {} in {}",
                            finding.rule_name,
                            finding.path.display()
                        )
                    };
                    app.set_toast(msg, ToastLevel::Error);
                    app.push_guard_log(WatchLogEntry {
                        timestamp: finding.detected_at,
                        is_threat: true,
                        message: format!("{} — {}", finding.rule_name, finding.path.display()),
                        finding: Some(finding.clone()),
                    });
                    app.push_threat(finding);
                }
                WatchEvent::Error(e) => {
                    let prefix = if tr.is_ru() { "Ошибка" } else { "Error" };
                    app.push_guard_log(WatchLogEntry {
                        timestamp: Utc::now(),
                        is_threat: false,
                        message: format!("{prefix}: {e}"),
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
                        app.last_update_error = None;
                        app.last_update_warning.clone_from(&report.yara_warning);
                        let msg = match (tr.is_ru(), report.yara_rules_updated) {
                            (true, Some(y)) => format!(
                                "✓ Загружено {} SHA-256 хэшей + {y} YARA-правил",
                                report.hashes_loaded
                            ),
                            (true, None) => {
                                format!("✓ Загружено {} SHA-256 сигнатур", report.hashes_loaded)
                            }
                            (false, Some(y)) => format!(
                                "✓ Synced {} SHA-256 hashes + {y} YARA rules",
                                report.hashes_loaded
                            ),
                            (false, None) => format!(
                                "✓ Synced {} SHA-256 malware signatures",
                                report.hashes_loaded
                            ),
                        };
                        app.set_toast(
                            msg,
                            if report.yara_warning.is_some() {
                                ToastLevel::Warning
                            } else {
                                ToastLevel::Success
                            },
                        );
                    }
                    Err(e) => {
                        app.last_update_error = Some(e.clone());
                        let msg = if tr.is_ru() {
                            format!("Ошибка обновления: {e}")
                        } else {
                            format!("Update failed: {e}")
                        };
                        app.set_toast(msg, ToastLevel::Error);
                    }
                }
            }
            BgMessage::PersistenceDone(items) => {
                app.persistence_loading = false;
                let flagged = items.iter().filter(|i| i.severity.is_some()).count();
                app.persistence_items = items;
                app.persistence_idx = 0;
                if flagged > 0 {
                    let msg = if tr.is_ru() {
                        format!("⚠ Автозапуск: {flagged} элемент(ов) требуют внимания")
                    } else {
                        format!("⚠ Persistence audit: {flagged} item(s) need review")
                    };
                    app.set_toast(msg, ToastLevel::Warning);
                }
            }
            BgMessage::PostureDone(posture) => {
                app.posture = Some(posture);
            }
            BgMessage::DaemonStatusDone(st) => {
                app.daemon_status = Some(st);
            }
            BgMessage::DaemonToggleDone(res) => {
                app.daemon_busy = false;
                match res {
                    Ok(st) => {
                        let installed = st.installed;
                        app.daemon_status = Some(st);
                        let msg = match (tr.is_ru(), installed) {
                            (true, true) => {
                                "✓ 24/7 фоновая защита (launchd) установлена — работает без терминала"
                            }
                            (true, false) => "24/7 фоновая защита (launchd) остановлена и удалена",
                            (false, true) => {
                                "✓ 24/7 background Guard (launchd) active — runs even without terminal"
                            }
                            (false, false) => "24/7 background Guard (launchd) removed",
                        };
                        app.set_toast(
                            msg,
                            if installed {
                                ToastLevel::Success
                            } else {
                                ToastLevel::Info
                            },
                        );
                    }
                    Err(e) => {
                        app.set_toast(
                            if tr.is_ru() {
                                format!("Ошибка launchd: {e}")
                            } else {
                                format!("launchd error: {e}")
                            },
                            ToastLevel::Error,
                        );
                    }
                }
            }
            BgMessage::ReputationDone(sha, res) => {
                if app.reputation_loading.as_deref() == Some(sha.as_str()) {
                    app.reputation_loading = None;
                }
                app.reputation_cache.insert(sha, res);
            }
        }
    }
}

pub fn handle_mouse(app: &mut App, mouse: MouseEvent) {
    let (x, y) = (mouse.column, mouse.row);

    match mouse.kind {
        MouseEventKind::ScrollDown => {
            if !app.in_wizard && app.modal == Modal::None {
                move_active_list(app, true);
            }
            return;
        }
        MouseEventKind::ScrollUp => {
            if !app.in_wizard && app.modal == Modal::None {
                move_active_list(app, false);
            }
            return;
        }
        MouseEventKind::Down(MouseButton::Left) => {}
        _ => return,
    }

    if app.in_wizard {
        return;
    }

    // Clicking outside an active modal dismisses it cleanly
    if app.modal != Modal::None {
        if !rect_contains(app.hitboxes.modal_area, x, y) {
            app.modal = Modal::None;
        }
        return;
    }

    // 1. Top bar tabs
    for tab in Tab::ALL {
        if rect_contains(app.hitboxes.tabs[tab.index()], x, y) {
            app.tab = tab;
            if tab == Tab::Quarantine {
                app.refresh_quarantine();
            }
            return;
        }
    }

    // 2. Scanner quick-action cards
    if app.tab == Tab::Scanner {
        for (idx, rect) in app.hitboxes.quick_cards.iter().enumerate() {
            if rect_contains(*rect, x, y) {
                match idx {
                    0 => trigger_quick_scan(app),
                    1 => app.modal = Modal::CustomPathInput(String::from("~/Downloads")),
                    2 => toggle_guard(app),
                    3 => spawn_db_update(app),
                    _ => {}
                }
                return;
            }
        }
    }

    // 3. Status dock pills
    if rect_contains(app.hitboxes.dock_power, x, y) {
        cycle_power_profile(app);
        return;
    }
    if rect_contains(app.hitboxes.dock_guard, x, y) {
        toggle_guard(app);
        return;
    }
    if rect_contains(app.hitboxes.dock_palette, x, y) {
        app.modal = Modal::CommandPalette {
            query: String::new(),
            selected: 0,
        };
        return;
    }
    if rect_contains(app.hitboxes.dock_help, x, y) {
        app.modal = Modal::Help;
        return;
    }
    if rect_contains(app.hitboxes.dock_quit, x, y) {
        app.should_quit = true;
        return;
    }

    // 4. Clicking inside active list selects row
    let list_r = app.hitboxes.list_area;
    if rect_contains(list_r, x, y) && y > list_r.y {
        let row_offset = usize::from(y - list_r.y - 1);
        match app.tab {
            Tab::Scanner if row_offset < app.threats.len() => {
                if app.threat_idx == row_offset {
                    app.modal = Modal::ThreatDetails;
                } else {
                    app.threat_idx = row_offset;
                }
            }
            Tab::Persistence => {
                let len = app.visible_persistence_items().len();
                if row_offset < len {
                    app.persistence_idx = row_offset;
                }
            }
            Tab::Guard if row_offset < app.guard_logs.len() => {
                app.guard_idx = row_offset;
            }
            Tab::Quarantine if row_offset < app.quarantine_records.len() => {
                app.quarantine_idx = row_offset;
            }
            Tab::Settings => {
                let item_idx = row_offset / 2;
                if item_idx < 11 {
                    app.settings_idx = item_idx;
                }
            }
            _ => {}
        }
    }
}

fn move_active_list(app: &mut App, down: bool) {
    let step = |idx: &mut usize, len: usize| {
        if len == 0 {
            return;
        }
        if down {
            *idx = (*idx + 1) % len;
        } else {
            *idx = (*idx + len - 1) % len;
        }
    };
    match app.tab {
        Tab::Scanner => step(&mut app.threat_idx, app.threats.len()),
        Tab::Persistence => {
            let len = app.visible_persistence_items().len();
            step(&mut app.persistence_idx, len);
        }
        Tab::Guard => step(&mut app.guard_idx, app.guard_logs.len()),
        Tab::Quarantine => step(&mut app.quarantine_idx, app.quarantine_records.len()),
        Tab::Settings => step(&mut app.settings_idx, 11),
    }
}

pub fn handle_key(app: &mut App, key: KeyEvent) {
    // Ctrl+C / Ctrl+с always exits cleanly regardless of layout
    if key.modifiers.contains(KeyModifiers::CONTROL)
        && let KeyCode::Char(c) = key.code
    {
        let norm = normalize_hotkey_char(c);
        if norm == 'c' {
            app.should_quit = true;
            return;
        }
        if norm == 'k' && !app.in_wizard {
            app.modal = match app.modal {
                Modal::CommandPalette { .. } => Modal::None,
                _ => Modal::CommandPalette {
                    query: String::new(),
                    selected: 0,
                },
            };
            return;
        }
    }

    if app.in_wizard {
        handle_wizard_key(app, key);
        return;
    }

    // Active modals
    match &mut app.modal {
        Modal::Help => {
            let is_close = match key.code {
                KeyCode::Esc | KeyCode::Enter | KeyCode::Char('?') => true,
                KeyCode::Char(c) => normalize_hotkey_char(c) == 'q',
                _ => false,
            };
            if is_close {
                app.modal = Modal::None;
            }
            return;
        }
        Modal::ConfirmDelete { id, .. } => {
            let target_id = id.clone();
            match key.code {
                KeyCode::Enter => {
                    app.modal = Modal::None;
                    delete_quarantine_id(app, &target_id);
                }
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Char(c) => match normalize_hotkey_char(c) {
                    'y' | 'Y' => {
                        app.modal = Modal::None;
                        delete_quarantine_id(app, &target_id);
                    }
                    'n' | 'N' | 'q' => app.modal = Modal::None,
                    _ => {}
                },
                _ => {}
            }
            return;
        }
        Modal::Allowlist { selected } => {
            let len = app.config.trusted_hashes.len();
            let mut revoked_idx: Option<usize> = None;
            match key.code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Down if len > 0 => *selected = (*selected + 1) % len,
                KeyCode::Up if len > 0 => *selected = (*selected + len - 1) % len,
                KeyCode::Char(c) => match normalize_hotkey_char(c) {
                    'j' if len > 0 => *selected = (*selected + 1) % len,
                    'k' if len > 0 => *selected = (*selected + len - 1) % len,
                    'd' if len > 0 => {
                        let idx = (*selected).min(len - 1);
                        let new_len = len.saturating_sub(1);
                        *selected = idx.min(new_len.saturating_sub(1));
                        revoked_idx = Some(idx);
                    }
                    'q' => app.modal = Modal::None,
                    _ => {}
                },
                _ => {}
            }
            if let Some(idx) = revoked_idx {
                app.config.trusted_hashes.remove(idx);
                let _ = app.config.save();
                app.sync_shared_config();
                let tr = Tr(app.config.language);
                app.set_toast(
                    if tr.is_ru() {
                        "Хэш удален из белого списка"
                    } else {
                        "Hash revoked from allowlist"
                    },
                    ToastLevel::Info,
                );
            }
            return;
        }
        Modal::CommandPalette { query, selected } => {
            let lang = app.config.language;
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && let KeyCode::Char(c) = key.code
            {
                let count = App::filtered_palette_items(query, lang).len();
                match normalize_hotkey_char(c) {
                    'n' if count > 0 => *selected = (*selected + 1) % count,
                    'p' if count > 0 => *selected = (*selected + count - 1) % count,
                    'u' => {
                        query.clear();
                        *selected = 0;
                    }
                    _ => {}
                }
                return;
            }
            match key.code {
                KeyCode::Esc => app.modal = Modal::None,
                KeyCode::Down => {
                    let count = App::filtered_palette_items(query, lang).len();
                    if count > 0 {
                        *selected = (*selected + 1) % count;
                    }
                }
                KeyCode::Up => {
                    let count = App::filtered_palette_items(query, lang).len();
                    if count > 0 {
                        *selected = (*selected + count - 1) % count;
                    }
                }
                KeyCode::Backspace => {
                    query.pop();
                    *selected = 0;
                }
                KeyCode::Enter => {
                    let matches = App::filtered_palette_items(query, lang);
                    let chosen = matches.get(*selected).map(|i| i.action);
                    app.modal = Modal::None;
                    if let Some(action) = chosen {
                        execute_palette_action(app, action);
                    }
                }
                KeyCode::Char(c) if query.chars().count() < 64 => {
                    query.push(c);
                    *selected = 0;
                }
                _ => {}
            }
            return;
        }
        Modal::CustomPathInput(buf) => {
            if key.modifiers.contains(KeyModifiers::CONTROL)
                && let KeyCode::Char(c) = key.code
            {
                match normalize_hotkey_char(c) {
                    'u' => buf.clear(),
                    '1' => *buf = String::from("~/Downloads"),
                    '2' => *buf = String::from("~/Desktop"),
                    '3' => *buf = String::from("/Applications"),
                    '4' => *buf = String::from("/tmp"),
                    _ => {}
                }
                return;
            }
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
                            let tr = Tr(app.config.language);
                            let msg = if tr.is_ru() {
                                format!("Путь не найден: {raw}")
                            } else {
                                format!("Path not found: {raw}")
                            };
                            app.set_toast(msg, ToastLevel::Warning);
                        }
                    }
                }
                KeyCode::Backspace => {
                    buf.pop();
                }
                KeyCode::Char(c) if buf.chars().count() < 512 => {
                    buf.push(c);
                }
                _ => {}
            }
            return;
        }
        Modal::ThreatDetails => {
            match key.code {
                KeyCode::Esc | KeyCode::Enter => app.modal = Modal::None,
                KeyCode::Char(c) => match normalize_hotkey_char(c) {
                    'Q' => {
                        app.modal = Modal::None;
                        quarantine_selected_threat(app);
                    }
                    'a' => {
                        app.modal = Modal::None;
                        trust_selected_threat(app);
                    }
                    'v' => lookup_selected_threat_reputation(app),
                    'q' => app.modal = Modal::None,
                    _ => {}
                },
                _ => {}
            }
            return;
        }
        Modal::None => {}
    }

    // Global navigation & Cyrillic-aware hotkeys
    let norm_code = match key.code {
        KeyCode::Char(c) => KeyCode::Char(normalize_hotkey_char(c)),
        other => other,
    };

    match norm_code {
        KeyCode::Char('q') => {
            app.should_quit = true;
            return;
        }
        KeyCode::Char('?') => {
            app.modal = Modal::Help;
            return;
        }
        KeyCode::Char('/') => {
            app.modal = Modal::CommandPalette {
                query: String::new(),
                selected: 0,
            };
            return;
        }
        KeyCode::Char('w') => {
            app.in_wizard = true;
            app.wizard_step = WizardStep::Language;
            return;
        }
        KeyCode::Char('l') => {
            toggle_language(app);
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
        Tab::Scanner => match norm_code {
            KeyCode::Char('s') => trigger_quick_scan(app),
            KeyCode::Char('f') => {
                app.modal = Modal::CustomPathInput(String::from("~/Downloads"));
            }
            KeyCode::Char('x') => cancel_scan(app),
            KeyCode::Down | KeyCode::Char('j') => move_active_list(app, true),
            KeyCode::Up | KeyCode::Char('k') => move_active_list(app, false),
            KeyCode::Enter if !app.threats.is_empty() => {
                app.modal = Modal::ThreatDetails;
            }
            KeyCode::Char('Q') => quarantine_selected_threat(app),
            KeyCode::Char('a') => trust_selected_threat(app),
            KeyCode::Char('v') if !app.threats.is_empty() => {
                app.modal = Modal::ThreatDetails;
                lookup_selected_threat_reputation(app);
            }
            _ => {}
        },
        Tab::Persistence => match norm_code {
            KeyCode::Char('r') => spawn_persistence_audit(app),
            KeyCode::Char('f') => {
                app.persistence_only_flagged = !app.persistence_only_flagged;
                app.persistence_idx = 0;
            }
            KeyCode::Down | KeyCode::Char('j') => move_active_list(app, true),
            KeyCode::Up | KeyCode::Char('k') => move_active_list(app, false),
            _ => {}
        },
        Tab::Guard => match norm_code {
            KeyCode::Down | KeyCode::Char('j') => move_active_list(app, true),
            KeyCode::Up | KeyCode::Char('k') => move_active_list(app, false),
            KeyCode::Enter => {
                if let Some(entry) = app.guard_logs.get(app.guard_idx)
                    && let Some(ref finding) = entry.finding
                    && let Some(pos) = app
                        .threats
                        .iter()
                        .position(|t| t.path == finding.path && t.rule_name == finding.rule_name)
                {
                    app.threat_idx = pos;
                    app.modal = Modal::ThreatDetails;
                }
            }
            KeyCode::Char('Q') => {
                if let Some(entry) = app.guard_logs.get(app.guard_idx)
                    && let Some(finding) = entry.finding.clone()
                {
                    let _ = quarantine_finding(app, &finding);
                }
            }
            KeyCode::Char('D') => toggle_background_daemon(app),
            _ => {}
        },
        Tab::Quarantine => match norm_code {
            KeyCode::Down | KeyCode::Char('j') => move_active_list(app, true),
            KeyCode::Up | KeyCode::Char('k') => move_active_list(app, false),
            KeyCode::Char('r') => {
                if let Some(rec) = app.quarantine_records.get(app.quarantine_idx).cloned()
                    && let Some(ref vault) = app.vault
                {
                    let tr = Tr(app.config.language);
                    match vault.restore(&rec.id) {
                        Ok(restored) => {
                            let msg = if tr.is_ru() {
                                format!("✓ Восстановлен (SHA-256 ок): {}", restored.display())
                            } else {
                                format!("✓ Restored (SHA-256 verified): {}", restored.display())
                            };
                            app.set_toast(msg, ToastLevel::Success);
                            app.refresh_quarantine();
                        }
                        Err(e) => {
                            let msg = if tr.is_ru() {
                                format!("Ошибка восстановления: {e}")
                            } else {
                                format!("Restore failed: {e}")
                            };
                            app.set_toast(msg, ToastLevel::Error);
                        }
                    }
                }
            }
            KeyCode::Char('d') => {
                if let Some(rec) = app.quarantine_records.get(app.quarantine_idx) {
                    app.modal = Modal::ConfirmDelete {
                        id: rec.id.clone(),
                        filename: rec.original_path.display().to_string(),
                    };
                }
            }
            _ => {}
        },
        Tab::Settings => match norm_code {
            KeyCode::Down | KeyCode::Char('j') => move_active_list(app, true),
            KeyCode::Up | KeyCode::Char('k') => move_active_list(app, false),
            KeyCode::Enter | KeyCode::Char(' ') => {
                match app.settings_idx {
                    0 => {
                        toggle_language(app);
                        return;
                    }
                    1 => {
                        cycle_power_profile(app);
                        return;
                    }
                    2 => {
                        cycle_theme(app);
                        return;
                    }
                    3 => app.config.use_scan_cache = !app.config.use_scan_cache,
                    4 => {
                        app.config.max_file_size_mb = match app.config.max_file_size_mb {
                            0..=25 => 50,
                            26..=50 => 100,
                            51..=100 => 200,
                            _ => 25,
                        };
                    }
                    5 => app.config.yara_macos_only = !app.config.yara_macos_only,
                    6 => app.config.auto_start_guard = !app.config.auto_start_guard,
                    7 => {
                        toggle_background_daemon(app);
                        return;
                    }
                    8 => {
                        app.modal = Modal::Allowlist { selected: 0 };
                        return;
                    }
                    9 => {
                        spawn_db_update(app);
                        return;
                    }
                    10 => {
                        app.in_wizard = true;
                        app.wizard_step = WizardStep::Language;
                        return;
                    }
                    _ => {}
                }
                let _ = app.config.save();
                app.sync_shared_config();
                app.set_toast(
                    Tr(app.config.language).msg_settings_saved(),
                    ToastLevel::Success,
                );
            }
            _ => {}
        },
    }
}

fn handle_wizard_key(app: &mut App, key: KeyEvent) {
    let norm = match key.code {
        KeyCode::Char(c) => KeyCode::Char(normalize_hotkey_char(c)),
        other => other,
    };

    match norm {
        KeyCode::Char('q') => {
            app.should_quit = true;
            return;
        }
        KeyCode::Esc => {
            finish_wizard(app, false);
            return;
        }
        KeyCode::Left | KeyCode::Backspace => {
            if let Some(prev) = app.wizard_step.prev() {
                app.wizard_step = prev;
            }
            return;
        }
        _ => {}
    }

    match app.wizard_step {
        WizardStep::Language => match norm {
            KeyCode::Up | KeyCode::Down | KeyCode::Char('j' | 'k' | ' ') => {
                app.config.language = app.config.language.toggle();
                let tr = Tr(app.config.language);
                app.scan_target_label = tr.idle_target().into();
                app.set_toast(tr.msg_ready(), ToastLevel::Info);
            }
            KeyCode::Enter | KeyCode::Right => app.wizard_step = WizardStep::Theme,
            _ => {}
        },
        WizardStep::Theme => match norm {
            KeyCode::Down | KeyCode::Char('j' | ' ') => {
                app.theme = app.theme.next();
                app.config.theme = app.theme.slug.to_string();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.theme = app.theme.next().next().next();
                app.config.theme = app.theme.slug.to_string();
            }
            KeyCode::Enter | KeyCode::Right => app.wizard_step = WizardStep::PowerAndGuard,
            _ => {}
        },
        WizardStep::PowerAndGuard => match norm {
            KeyCode::Down | KeyCode::Char('j') => {
                app.config.power_profile = app.config.power_profile.next();
            }
            KeyCode::Up | KeyCode::Char('k') => {
                app.config.power_profile = app.config.power_profile.next().next();
            }
            KeyCode::Char(' ') => {
                app.config.auto_start_guard = !app.config.auto_start_guard;
            }
            KeyCode::Enter | KeyCode::Right => app.wizard_step = WizardStep::Databases,
            _ => {}
        },
        WizardStep::Databases => match norm {
            KeyCode::Char('u') => spawn_db_update(app),
            KeyCode::Char('s') | KeyCode::Right => app.wizard_step = WizardStep::Tutorial,
            KeyCode::Enter => {
                if app.engine.hash_count() > 10 {
                    app.wizard_step = WizardStep::Tutorial;
                } else if !app.updating_db {
                    spawn_db_update(app);
                }
            }
            _ => {}
        },
        WizardStep::Tutorial => match norm {
            KeyCode::Enter => finish_wizard(app, true),
            KeyCode::Char('s' | ' ') => finish_wizard(app, false),
            _ => {}
        },
    }
}

fn finish_wizard(app: &mut App, start_quick_scan: bool) {
    app.in_wizard = false;
    app.config.onboarding_done = true;
    let _ = app.config.save();
    app.sync_shared_config();
    let tr = Tr(app.config.language);
    app.scan_target_label = tr.idle_target().into();
    app.set_toast(tr.msg_ready(), ToastLevel::Success);
    if app.config.auto_start_guard && !app.guard_active {
        toggle_guard(app);
    }
    if start_quick_scan {
        trigger_quick_scan(app);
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
        PaletteAction::ToggleBackgroundDaemon => toggle_background_daemon(app),
        PaletteAction::UpdateDb => spawn_db_update(app),
        PaletteAction::CyclePowerProfile => cycle_power_profile(app),
        PaletteAction::CycleTheme => cycle_theme(app),
        PaletteAction::ToggleLanguage => toggle_language(app),
        PaletteAction::OpenAllowlist => app.modal = Modal::Allowlist { selected: 0 },
        PaletteAction::OpenSetupWizard => {
            app.in_wizard = true;
            app.wizard_step = WizardStep::Language;
        }
        PaletteAction::OpenHelp => app.modal = Modal::Help,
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
    let label = Tr(app.config.language).quick_scan_label().to_string();
    start_scan(app, paths, label);
}

fn cancel_scan(app: &mut App) {
    if app.scanning {
        app.scan_cancel.store(true, Ordering::Relaxed);
        app.set_toast(
            Tr(app.config.language).msg_scan_cancelled(),
            ToastLevel::Warning,
        );
    }
}

fn toggle_language(app: &mut App) {
    app.config.language = app.config.language.toggle();
    let _ = app.config.save();
    app.sync_shared_config();
    let tr = Tr(app.config.language);
    if !app.scanning {
        app.scan_target_label = tr.idle_target().into();
    }
    let msg = if tr.is_ru() {
        "Язык переключен: Русский (RU)"
    } else {
        "Language switched: English (EN)"
    };
    app.set_toast(msg, ToastLevel::Info);
}

fn cycle_power_profile(app: &mut App) {
    app.config.power_profile = app.config.power_profile.next();
    let _ = app.config.save();
    app.sync_shared_config();
    let tr = Tr(app.config.language);
    let msg = if tr.is_ru() {
        format!("Режим: {}", tr.profile_label(app.config.power_profile))
    } else {
        format!(
            "Power profile: {}",
            tr.profile_label(app.config.power_profile)
        )
    };
    app.set_toast(msg, ToastLevel::Info);
}

fn cycle_theme(app: &mut App) {
    app.theme = app.theme.next();
    app.config.theme = app.theme.slug.to_string();
    let _ = app.config.save();
    app.sync_shared_config();
    let tr = Tr(app.config.language);
    let msg = if tr.is_ru() {
        format!("Тема: {}", app.theme.name)
    } else {
        format!("Theme: {}", app.theme.name)
    };
    app.set_toast(msg, ToastLevel::Info);
}

fn start_scan(app: &mut App, paths: Vec<PathBuf>, label: String) {
    let tr = Tr(app.config.language);
    if app.scanning {
        app.set_toast(tr.msg_scan_already_running(), ToastLevel::Warning);
        return;
    }

    app.scanning = true;
    app.scan_target_label = label;
    app.threats.clear();
    app.threat_idx = 0;
    app.last_scanned_count = 0;
    app.scan_stats = crate::engine::ScanStats::default();
    app.scan_cancel = Arc::new(AtomicBool::new(false));
    let msg = if tr.is_ru() {
        format!(
            "Сканирую ({} · {} пот.)...",
            tr.profile_short(app.config.power_profile),
            app.config.power_profile.worker_threads()
        )
    } else {
        format!(
            "Scanning ({} · {} workers)...",
            tr.profile_short(app.config.power_profile),
            app.config.power_profile.worker_threads()
        )
    };
    app.set_toast(msg, ToastLevel::Info);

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
    let tr = Tr(app.config.language);
    if let Some(handle) = app.guard_handle.take() {
        handle.stop();
        app.guard_active = false;
        app.set_toast(tr.msg_guard_stopped(), ToastLevel::Info);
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
        Arc::clone(&app.shared_config),
        tx,
    ));
}

fn spawn_db_update(app: &mut App) {
    if app.updating_db {
        return;
    }
    app.updating_db = true;
    app.last_update_error = None;
    app.last_update_warning = None;
    app.set_toast(Tr(app.config.language).msg_updating_db(), ToastLevel::Info);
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

fn spawn_posture_probe(app: &mut App) {
    let tx = app.bg_tx.clone();
    thread::spawn(move || {
        let posture = MacOsPosture::probe();
        let _ = tx.send(BgMessage::PostureDone(posture));
    });
}

fn spawn_daemon_status_probe(app: &mut App) {
    let tx = app.bg_tx.clone();
    thread::spawn(move || {
        let st = daemon::status();
        let _ = tx.send(BgMessage::DaemonStatusDone(st));
    });
}

fn toggle_background_daemon(app: &mut App) {
    if app.daemon_busy {
        return;
    }
    let currently_installed = app.daemon_status.as_ref().is_some_and(|s| s.installed);
    app.daemon_busy = true;
    let tr = Tr(app.config.language);
    app.set_toast(
        if tr.is_ru() {
            if currently_installed {
                "Останавливаю 24/7 фоновую службу (launchd)..."
            } else {
                "Устанавливаю 24/7 фоновую службу macOS (launchd)..."
            }
        } else if currently_installed {
            "Stopping 24/7 macOS background Guard (launchd)..."
        } else {
            "Installing 24/7 macOS background Guard (launchd)..."
        },
        ToastLevel::Info,
    );
    let tx = app.bg_tx.clone();
    thread::spawn(move || {
        let res = if currently_installed {
            daemon::uninstall().map_err(|e| e.to_string())
        } else {
            daemon::install().map_err(|e| e.to_string())
        };
        let _ = tx.send(BgMessage::DaemonToggleDone(res));
    });
}

fn trust_selected_threat(app: &mut App) {
    let Some(finding) = app.threats.get(app.threat_idx).cloned() else {
        return;
    };
    let label = format!("{} ({})", finding.path.display(), finding.rule_name);
    app.config.trust_hash(&finding.sha256, label);
    let _ = app.config.save();
    app.sync_shared_config();

    if app.threat_idx < app.threats.len() {
        app.threats.remove(app.threat_idx);
        if app.threat_idx >= app.threats.len() {
            app.threat_idx = app.threats.len().saturating_sub(1);
        }
    }
    let tr = Tr(app.config.language);
    app.set_toast(
        if tr.is_ru() {
            "✓ SHA-256 добавлен в белый список (файл больше не будет срабатывать)"
        } else {
            "✓ SHA-256 added to allowlist"
        },
        ToastLevel::Success,
    );
}

fn lookup_selected_threat_reputation(app: &mut App) {
    let Some(finding) = app.threats.get(app.threat_idx) else {
        return;
    };
    let sha = finding.sha256.clone();
    if sha.is_empty() || app.reputation_cache.contains_key(&sha) {
        return;
    }
    app.reputation_loading = Some(sha.clone());
    let cfg = app.config.clone();
    let tx = app.bg_tx.clone();
    thread::spawn(move || {
        let res = reputation::lookup_sha256(&sha, &cfg);
        let _ = tx.send(BgMessage::ReputationDone(sha, res));
    });
}

fn quarantine_selected_threat(app: &mut App) {
    if let Some(finding) = app.threats.get(app.threat_idx).cloned()
        && quarantine_finding(app, &finding)
        && app.threat_idx < app.threats.len()
    {
        app.threats.remove(app.threat_idx);
        if app.threat_idx >= app.threats.len() {
            app.threat_idx = app.threats.len().saturating_sub(1);
        }
    }
}

fn quarantine_finding(app: &mut App, finding: &crate::engine::ThreatFinding) -> bool {
    let tr = Tr(app.config.language);
    let Some(ref vault) = app.vault else {
        app.set_toast(tr.msg_vault_unavailable(), ToastLevel::Error);
        return false;
    };
    match vault.quarantine_threat(finding, app.config.max_file_size_bytes()) {
        Ok(rec) => {
            let short_id: String = rec.id.chars().take(8).collect();
            let msg = if tr.is_ru() {
                format!(
                    "✓ В карантине: {} (ChaCha20 · {short_id})",
                    rec.original_path.display()
                )
            } else {
                format!(
                    "✓ Quarantined {} (ChaCha20 · {short_id})",
                    rec.original_path.display()
                )
            };
            app.set_toast(msg, ToastLevel::Success);
            app.refresh_quarantine();
            true
        }
        Err(e) => {
            let msg = if tr.is_ru() {
                format!("Ошибка карантина: {e}")
            } else {
                format!("Quarantine failed: {e}")
            };
            app.set_toast(msg, ToastLevel::Error);
            false
        }
    }
}

fn delete_quarantine_id(app: &mut App, id: &str) {
    let tr = Tr(app.config.language);
    let Some(ref vault) = app.vault else {
        app.set_toast(tr.msg_vault_unavailable(), ToastLevel::Error);
        return;
    };
    match vault.delete(id) {
        Ok(()) => {
            let msg = if tr.is_ru() {
                format!("Удален навсегда: {id}")
            } else {
                format!("Permanently deleted {id}")
            };
            app.set_toast(msg, ToastLevel::Warning);
            app.refresh_quarantine();
        }
        Err(e) => {
            let msg = if tr.is_ru() {
                format!("Ошибка удаления: {e}")
            } else {
                format!("Delete failed: {e}")
            };
            app.set_toast(msg, ToastLevel::Error);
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
