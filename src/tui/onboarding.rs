//! Animated, responsive First-Run Setup Wizard & dedicated Help Modal.
//!
//! Verified to fit cleanly on `80x24`, `100x30`, and `120x35` terminals in both RU and EN.

use crate::config::PowerProfile;
use crate::i18n::{Language, Tr};
use crate::tui::state::{App, WizardStep};
use crate::tui::theme::{SPINNER_FRAMES, Theme};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{Block, BorderType, Borders, Clear, Padding, Paragraph, Wrap};

const LOGO_LINES: &[&str] = &[
    "▄▀▄ █ █▄ █ ▀█▀ █ █ █ █ █▀▄ █ █ ▄▀▀",
    "█▀█ █ █ ▀█  █  █ ▀▄▀ █ █▀▄ █▄█ ▀▀▄",
];

/// Compute a smooth animated RGB wave color along `col` and `tick` (inspired by `oh-my-pi`).
pub fn animated_gradient_color(col: usize, tick: u64, t: Theme) -> Color {
    let palette = [t.accent, t.accent_soft, t.success, t.warning, t.accent_soft];
    let phase = (col / 4 + usize::try_from(tick / 2).unwrap_or(0)) % palette.len();
    palette[phase]
}

/// Render a full-width animated colorful wave bar for loading / scanning states.
pub fn animated_wave_line(width: usize, tick: u64, t: Theme) -> Line<'static> {
    let blocks = [
        '▁', '▂', '▃', '▄', '▅', '▆', '▇', '█', '▇', '▆', '▅', '▄', '▃', '▂',
    ];
    let w = width.clamp(8, 120);
    let mut spans = Vec::with_capacity(w);
    let shift = usize::try_from(tick).unwrap_or(0);
    for i in 0..w {
        let ch = blocks[(i + shift) % blocks.len()];
        let color = animated_gradient_color(i, tick, t);
        spans.push(Span::styled(ch.to_string(), Style::default().fg(color)));
    }
    Line::from(spans)
}

/// Render the animated gradient `AINTIVIRUS` banner.
pub fn gradient_banner_lines(tick: u64, t: Theme) -> Vec<Line<'static>> {
    LOGO_LINES
        .iter()
        .map(|row| {
            let spans: Vec<Span<'static>> = row
                .chars()
                .enumerate()
                .map(|(i, ch)| {
                    Span::styled(
                        ch.to_string(),
                        Style::default()
                            .fg(animated_gradient_color(i, tick, t))
                            .add_modifier(Modifier::BOLD),
                    )
                })
                .collect();
            Line::from(spans)
        })
        .collect()
}

pub fn render_wizard(frame: &mut Frame, app: &mut App) {
    let area = frame.area();
    let t = app.theme;
    let tr = Tr(app.config.language);

    frame.render_widget(
        Block::default().style(Style::default().bg(t.surface_bg).fg(t.text)),
        area,
    );

    // Responsive sizing: maximizes usable space on 80x24 while staying nicely framed on wide monitors
    let box_w = area.width.saturating_sub(2).min(96);
    let box_h = area.height.saturating_sub(2).min(30);
    let outer = centered_fixed(box_w, box_h, area);
    app.hitboxes.modal_area = outer;

    let block = Block::default()
        .title(Span::styled(
            if tr.is_ru() {
                " ◆ Первоначальная настройка aintivirus "
            } else {
                " ◆ aintivirus First-Run Setup "
            },
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::new(1, 1, 0, 0))
        .style(Style::default().bg(t.status_bg))
        .border_style(Style::default().fg(t.border_accent));

    let inner = block.inner(outer);
    frame.render_widget(block, outer);

    let compact_h = inner.height <= 19;
    let banner_h = if compact_h { 2 } else { 3 };
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(banner_h),
            Constraint::Length(1),
            Constraint::Min(8),
            Constraint::Length(2),
        ])
        .split(inner);

    // 1. Animated Banner
    let mut banner = gradient_banner_lines(app.tick, t);
    if !compact_h {
        banner.push(Line::from(Span::styled(
            if tr.is_ru() {
                "Легкий и защищенный изнутри терминальный антивирус для macOS"
            } else {
                "Ultra-lightweight, internally hardened terminal antivirus for macOS"
            },
            Style::default().fg(t.muted),
        )));
    }
    frame.render_widget(Paragraph::new(banner).alignment(Alignment::Center), rows[0]);

    // 2. Responsive Stepper
    render_stepper(frame, app.wizard_step, tr, t, rows[1]);

    // 3. Step Body
    match app.wizard_step {
        WizardStep::Language => render_step_language(frame, app, t, rows[2]),
        WizardStep::Theme => render_step_theme(frame, app, tr, t, rows[2]),
        WizardStep::PowerAndGuard => render_step_power(frame, app, tr, t, rows[2]),
        WizardStep::Databases => render_step_databases(frame, app, tr, t, rows[2]),
        WizardStep::Tutorial => render_step_tutorial(frame, tr, t, rows[2]),
    }

    // 4. Bottom keys
    let nav_hint = match app.wizard_step {
        WizardStep::Language => {
            if tr.is_ru() {
                "[↑/↓] Язык   [Enter] Далее   [Esc] Пропустить"
            } else {
                "[↑/↓] Language   [Enter] Next   [Esc] Skip"
            }
        }
        WizardStep::Theme => {
            if tr.is_ru() {
                "[↑/↓] Тема вживую   [Enter] Далее   [←] Назад"
            } else {
                "[↑/↓] Live Theme   [Enter] Next   [←] Back"
            }
        }
        WizardStep::PowerAndGuard => {
            if tr.is_ru() {
                "[↑/↓] Режим   [Space] Guard   [Enter] Далее   [←] Назад"
            } else {
                "[↑/↓] Profile   [Space] Guard   [Enter] Next   [←] Back"
            }
        }
        WizardStep::Databases => {
            if app.updating_db {
                if tr.is_ru() {
                    "Загрузка и проверка баз по HTTPS..."
                } else {
                    "Downloading & validating feeds over HTTPS..."
                }
            } else if tr.is_ru() {
                "[Enter] Скачать базы   [s/→] Позже (офлайн)   [←] Назад"
            } else {
                "[Enter] Download DBs   [s/→] Skip (offline)   [←] Back"
            }
        }
        WizardStep::Tutorial => {
            if tr.is_ru() {
                "[Enter] Запустить первый скан Mac!   [s] На главный   [←] Назад"
            } else {
                "[Enter] Run First Mac Scan!   [s] Open Dashboard   [←] Back"
            }
        }
    };

    let nav_block = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(rows[3]);
    frame.render_widget(
        Paragraph::new("─".repeat(usize::from(nav_block[0].width)))
            .style(Style::default().fg(t.border_muted)),
        nav_block[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(nav_hint, Style::default().fg(t.accent_soft)))
            .alignment(Alignment::Center),
        nav_block[1],
    );
}

fn render_stepper(frame: &mut Frame, current: WizardStep, tr: Tr, t: Theme, area: Rect) {
    let steps = if tr.is_ru() {
        [
            (WizardStep::Language, "1 Язык"),
            (WizardStep::Theme, "2 Тема"),
            (WizardStep::PowerAndGuard, "3 Режим"),
            (WizardStep::Databases, "4 Базы"),
            (WizardStep::Tutorial, "5 Гид"),
        ]
    } else {
        [
            (WizardStep::Language, "1 Lang"),
            (WizardStep::Theme, "2 Theme"),
            (WizardStep::PowerAndGuard, "3 Power"),
            (WizardStep::Databases, "4 DBs"),
            (WizardStep::Tutorial, "5 Guide"),
        ]
    };

    let compact = area.width < 72;
    let cur_idx = current.index();
    let mut spans = Vec::new();

    for (idx, (_, label)) in steps.iter().enumerate() {
        if idx > 0 {
            spans.push(Span::styled(
                if compact { "·" } else { " ─ " },
                Style::default().fg(t.border_muted),
            ));
        }
        let text = if compact && idx != cur_idx {
            format!("{}", idx + 1)
        } else {
            (*label).to_string()
        };

        match idx.cmp(&cur_idx) {
            std::cmp::Ordering::Equal => {
                spans.push(Span::styled(
                    format!(" ● {text} "),
                    Style::default()
                        .fg(t.badge_fg)
                        .bg(t.accent)
                        .add_modifier(Modifier::BOLD),
                ));
            }
            std::cmp::Ordering::Less => {
                spans.push(Span::styled(
                    format!(" ✓ {text} "),
                    Style::default().fg(t.success),
                ));
            }
            std::cmp::Ordering::Greater => {
                spans.push(Span::styled(
                    format!(" ○ {text} "),
                    Style::default().fg(t.dim),
                ));
            }
        }
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).alignment(Alignment::Center),
        area,
    );
}

fn render_step_language(frame: &mut Frame, app: &App, t: Theme, area: Rect) {
    let is_ru = app.config.language == Language::Ru;
    let mut lines = vec![
        Line::raw(""),
        Line::from(Span::styled(
            "Выбери язык интерфейса  /  Choose your interface language:",
            Style::default().fg(t.text).add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
    ];

    for (lang, title, sub) in [
        (
            Language::Ru,
            "Русский (RU)",
            "Полная русификация интерфейса, вердиктов, CLI и обучения",
        ),
        (
            Language::En,
            "English (EN)",
            "Full English interface, menus, verdicts, CLI & tutorial",
        ),
    ] {
        let selected = app.config.language == lang;
        let prefix = if selected { " ▸ " } else { "   " };
        let bg = if selected { t.selected_bg } else { t.status_bg };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{prefix}{title:<16}"),
                Style::default()
                    .fg(if selected { t.accent_soft } else { t.text })
                    .bg(bg)
                    .add_modifier(if selected {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
            ),
            Span::styled(
                format!(" {sub} "),
                Style::default()
                    .fg(if selected { t.text } else { t.muted })
                    .bg(bg),
            ),
        ]));
        lines.push(Line::raw(""));
    }

    lines.push(Line::from(Span::styled(
        if is_ru {
            "Совет: все горячие клавиши работают и на русской раскладке (ы/а/п/й)!"
        } else {
            "Tip: switch language anytime later by pressing [l]."
        },
        Style::default().fg(t.success),
    )));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_step_theme(frame: &mut Frame, app: &App, tr: Tr, t: Theme, area: Rect) {
    let themes = [
        Theme::tokyo_night(),
        Theme::catppuccin_mocha(),
        Theme::nord(),
        Theme::rose_pine(),
    ];

    let mut lines = vec![
        Line::from(Span::styled(
            if tr.is_ru() {
                "Выбери цветовую тему (перекрашивается в реальном времени):"
            } else {
                "Choose your color theme (previews live as you move):"
            },
            Style::default().fg(t.text).add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
    ];

    for th in themes {
        let selected = app.theme.id == th.id;
        let prefix = if selected { " ▸ " } else { "   " };
        let row_bg = if selected { t.selected_bg } else { t.status_bg };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{prefix}{:<20}", th.name),
                Style::default()
                    .fg(if selected { t.accent_soft } else { t.text })
                    .bg(row_bg)
                    .add_modifier(if selected {
                        Modifier::BOLD
                    } else {
                        Modifier::empty()
                    }),
            ),
            Span::styled(" ██ ", Style::default().fg(th.accent).bg(row_bg)),
            Span::styled("██ ", Style::default().fg(th.accent_soft).bg(row_bg)),
            Span::styled("██ ", Style::default().fg(th.success).bg(row_bg)),
            Span::styled("██ ", Style::default().fg(th.warning).bg(row_bg)),
            Span::styled("██ ", Style::default().fg(th.critical).bg(row_bg)),
        ]));
    }

    lines.push(Line::raw(""));
    lines.push(animated_wave_line(
        usize::from(area.width).saturating_sub(2),
        app.tick,
        t,
    ));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_step_power(frame: &mut Frame, app: &App, tr: Tr, t: Theme, area: Rect) {
    let profiles = [
        PowerProfile::Eco,
        PowerProfile::Balanced,
        PowerProfile::Turbo,
    ];
    let compact = area.height <= 12;
    let mut lines = vec![Line::from(Span::styled(
        if tr.is_ru() {
            "Режим нагрузки на MacBook (переключается на лету клавишей [p]):"
        } else {
            "MacBook power profile (switchable anytime with [p]):"
        },
        Style::default().fg(t.text).add_modifier(Modifier::BOLD),
    ))];
    if !compact {
        lines.push(Line::raw(""));
    }

    for p in profiles {
        let selected = app.config.power_profile == p;
        let prefix = if selected { " ▸ " } else { "   " };
        let color = match p {
            PowerProfile::Eco => t.success,
            PowerProfile::Balanced => t.warning,
            PowerProfile::Turbo => t.critical,
        };
        let bg = if selected { t.selected_bg } else { t.status_bg };
        lines.push(Line::from(vec![
            Span::styled(
                format!("{prefix}[{:<5}] ", tr.profile_short(p)),
                Style::default()
                    .fg(color)
                    .bg(bg)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{} ", tr.profile_label(p)),
                Style::default().fg(t.text).bg(bg),
            ),
        ]));
        if !compact || selected {
            lines.push(Line::from(Span::styled(
                format!("           {}", tr.profile_desc(p)),
                Style::default().fg(t.muted),
            )));
        }
    }

    lines.push(Line::raw(""));
    let guard_box = if app.config.auto_start_guard {
        "[✓]"
    } else {
        "[ ]"
    };
    lines.push(Line::from(vec![
        Span::styled(
            format!(" {guard_box} "),
            Style::default()
                .fg(if app.config.auto_start_guard {
                    t.success
                } else {
                    t.muted
                })
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            if tr.is_ru() {
                "Автозапуск фоновой защиты Guard [Space] (Загрузки + LaunchAgents, ~0% CPU)"
            } else {
                "Auto-start real-time Guard [Space] (Downloads + LaunchAgents, ~0% CPU)"
            },
            Style::default().fg(t.accent_soft),
        ),
    ]));

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_step_databases(frame: &mut Frame, app: &App, tr: Tr, t: Theme, area: Rect) {
    let sp = SPINNER_FRAMES[usize::try_from(app.tick).unwrap_or(0) % SPINNER_FRAMES.len()];

    let mut lines = vec![
        Line::from(Span::styled(
            if tr.is_ru() {
                "Обновление открытых баз угроз (HTTPS · ноль телеметрии)"
            } else {
                "Open-Source Threat Databases (HTTPS · zero telemetry)"
            },
            Style::default().fg(t.text).add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
        Line::from(Span::styled(
            if tr.is_ru() {
                "  • ~68 000+ SHA-256 сигнатур MalwareBazaar + URLhaus (~2 МБ в памяти)"
            } else {
                "  • ~68,000+ MalwareBazaar + URLhaus SHA-256 hashes (~2 MB in RAM)"
            },
            Style::default().fg(t.muted),
        )),
        Line::from(Span::styled(
            if tr.is_ru() {
                "  • YARA Forge Core (авто-фильтр macOS/Unix/Script для экономии RAM)"
            } else {
                "  • YARA Forge Core (auto-filtered for macOS/Unix/Script rules)"
            },
            Style::default().fg(t.muted),
        )),
        Line::raw(""),
    ];

    if app.updating_db {
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                format!("  {sp} Скачиваю и проверяю базы через rustls HTTPS...")
            } else {
                format!("  {sp} Downloading and validating rules over rustls HTTPS...")
            },
            Style::default().fg(t.warning).add_modifier(Modifier::BOLD),
        )));
        lines.push(animated_wave_line(
            usize::from(area.width).saturating_sub(4),
            app.tick,
            t,
        ));
    } else if let Some(ref err) = app.last_update_error {
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                format!("  ✗ Ошибка загрузки: {err}")
            } else {
                format!("  ✗ Download failed: {err}")
            },
            Style::default().fg(t.critical).add_modifier(Modifier::BOLD),
        )));
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                "  Можно повторить [Enter] или нажать [s] — встроенные 16 правил работают офлайн!"
            } else {
                "  Press [Enter] to retry or [s] to skip — 16 built-in rules work offline!"
            },
            Style::default().fg(t.muted),
        )));
    } else if app.engine.hash_count() > 10 {
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                format!(
                    "  ✓ Готово: {} SHA-256 хэшей · {} правил YARA-X!",
                    app.engine.hash_count(),
                    app.engine.yara_rule_count()
                )
            } else {
                format!(
                    "  ✓ Ready: {} SHA-256 hashes · {} YARA-X rules!",
                    app.engine.hash_count(),
                    app.engine.yara_rule_count()
                )
            },
            Style::default().fg(t.success).add_modifier(Modifier::BOLD),
        )));
        if let Some(ref warn) = app.last_update_warning {
            lines.push(Line::from(Span::styled(
                format!("  ⚠ {warn}"),
                Style::default().fg(t.warning),
            )));
        }
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                "  Нажми [Enter] для перехода к краткому обучению (или [u] чтобы обновить снова)."
            } else {
                "  Press [Enter] to continue to the quick guide (or [u] to re-sync)."
            },
            Style::default().fg(t.accent_soft),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                format!(
                    "  ▸ Нажми [Enter], чтобы скачать базы сейчас (или [s] для офлайн-режима с {} YARA).",
                    app.engine.yara_rule_count()
                )
            } else {
                format!(
                    "  ▸ Press [Enter] to download DBs now (or [s] for offline mode with {} YARA).",
                    app.engine.yara_rule_count()
                )
            },
            Style::default()
                .fg(t.success)
                .add_modifier(Modifier::BOLD),
        )));
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn render_step_tutorial(frame: &mut Frame, tr: Tr, t: Theme, area: Rect) {
    let lines = if tr.is_ru() {
        vec![
            Line::from(Span::styled(
                "Как устроен aintivirus (справка [?] доступна в любой момент):",
                Style::default().fg(t.text).add_modifier(Modifier::BOLD),
            )),
            tutorial_row(
                "1 Сканер",
                "[s] / [f]",
                "Быстрый скан Mac, любая папка + ZIP. [Enter] детали, [v] проверка хэша.",
                t.accent,
                t,
            ),
            tutorial_row(
                "2 Автозап.",
                "[r] / [f]",
                "Аудит LaunchAgents, Cron, .zshrc и браузеров (ловит скрытую малварь).",
                t.accent_soft,
                t,
            ),
            tutorial_row(
                "3 Защита",
                "[g]",
                "Тихий FSEvents Guard (0% CPU): проверяет загрузки и новые plist.",
                t.success,
                t,
            ),
            tutorial_row(
                "4 Карантин",
                "[Q] / [r]",
                "Ничего не удаляем сами! [Q] шифрует ChaCha20, [a] добавить в исключения.",
                t.warning,
                t,
            ),
            tutorial_row(
                "Палитра",
                "[Ctrl+K]",
                "Поиск команд, смена темы [t], языка [l], Эко [p] и поддержка мыши!",
                t.critical,
                t,
            ),
            Line::raw(""),
            Line::from(Span::styled(
                "✓ Всё настроено! Нажми [Enter], чтобы сразу запустить первый быстрый скан Mac.",
                Style::default().fg(t.success).add_modifier(Modifier::BOLD),
            )),
        ]
    } else {
        vec![
            Line::from(Span::styled(
                "How aintivirus works (press [?] anytime for shortcuts):",
                Style::default().fg(t.text).add_modifier(Modifier::BOLD),
            )),
            tutorial_row(
                "1 Scanner",
                "[s] / [f]",
                "Quick Mac Scan, custom path + ZIPs. [Enter] inspect, [v] cloud hash check.",
                t.accent,
                t,
            ),
            tutorial_row(
                "2 Persist",
                "[r] / [f]",
                "Audits LaunchAgents, Cron, shell & browser hooks.",
                t.accent_soft,
                t,
            ),
            tutorial_row(
                "3 Guard",
                "[g]",
                "Silent FSEvents Guard (0% idle CPU): watches Downloads & new plists.",
                t.success,
                t,
            ),
            tutorial_row(
                "4 Vault",
                "[Q] / [r]",
                "Never deletes silently! [Q] ChaCha20 encrypt, [a] trust SHA-256.",
                t.warning,
                t,
            ),
            tutorial_row(
                "Palette",
                "[Ctrl+K]",
                "Fuzzy commands, themes [t], language [l], power [p] & mouse clicks!",
                t.critical,
                t,
            ),
            Line::raw(""),
            Line::from(Span::styled(
                "✓ Ready! Press [Enter] to launch your first Quick macOS Scan now.",
                Style::default().fg(t.success).add_modifier(Modifier::BOLD),
            )),
        ]
    };

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), area);
}

fn tutorial_row<'a>(
    badge: &'a str,
    key: &'a str,
    desc: &'a str,
    color: Color,
    t: Theme,
) -> Line<'a> {
    Line::from(vec![
        Span::styled(
            format!(" {badge:<10} "),
            Style::default()
                .fg(t.badge_fg)
                .bg(color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            format!(" {key:<9} "),
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(desc, Style::default().fg(t.text)),
    ])
}

/// Dedicated compact Help & Shortcuts Modal opened anytime with `?` (fits cleanly at `80x24`).
pub fn render_help_modal(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let w = area.width.saturating_sub(4).min(84);
    let h = area.height.saturating_sub(2).min(20);
    let popup = centered_fixed(w, h, area);
    app.hitboxes.modal_area = popup;
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            if tr.is_ru() {
                " ◆ Справка и горячие клавиши aintivirus "
            } else {
                " ◆ aintivirus Help & Shortcuts "
            },
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::new(1, 1, 0, 0))
        .style(Style::default().bg(t.status_bg))
        .border_style(Style::default().fg(t.border_accent));

    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(2)])
        .split(inner);

    let items: Vec<(&str, &str)> = if tr.is_ru() {
        vec![
            ("1–5 / Tab", "Переключение вкладок (работает и клик мышью)"),
            ("s / f / x", "Быстрый скан Mac / Выбрать папку / Стоп"),
            ("Enter", "Инспектор угрозы (SHA-256, слой, причина)"),
            ("Q", "Зашифровать угрозу в карантин (ChaCha20)"),
            ("a", "Доверять файлу по SHA-256 (белый список)"),
            ("v", "Zero-upload проверка SHA-256 (CIRCL / VT)"),
            ("g / u", "Вкл/Выкл защиту FSEvents / Обновить базы"),
            (
                "r / d",
                "Восстановить / Удалить в карантине (с подтверждением)",
            ),
            ("p / t / l", "Режим мощности / Тема / Язык (RU/EN)"),
            ("Ctrl+K / /", "Командная палитра (поддерживает кириллицу)"),
            ("w / q", "Запустить мастер настройки / Выйти"),
        ]
    } else {
        vec![
            ("1–5 / Tab", "Switch tabs (mouse clicks & wheel supported)"),
            ("s / f / x", "Quick Mac Scan / Custom Path / Stop scan"),
            ("Enter", "Inspect selected threat (SHA-256 & details)"),
            ("Q", "Encrypt & quarantine threat (ChaCha20-Poly1305)"),
            ("a", "Trust file by SHA-256 (add to allowlist)"),
            ("v", "Zero-upload SHA-256 lookup (CIRCL / VT)"),
            ("g / u", "Toggle FSEvents Guard / Update threat DBs"),
            ("r / d", "Restore / Delete in Quarantine (confirmed)"),
            ("p / t / l", "Power Profile / Theme / Language (RU/EN)"),
            ("Ctrl+K / /", "Fuzzy Command Palette"),
            ("w / q", "Re-run Setup Wizard / Quit"),
        ]
    };

    let lines: Vec<Line> = items
        .into_iter()
        .map(|(k, desc)| {
            Line::from(vec![
                Span::styled(
                    format!(" {k:<12} "),
                    Style::default()
                        .fg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(desc, Style::default().fg(t.text)),
            ])
        })
        .collect();

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), rows[0]);

    let footer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(rows[1]);
    frame.render_widget(
        Paragraph::new("─".repeat(usize::from(footer[0].width)))
            .style(Style::default().fg(t.border_muted)),
        footer[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            if tr.is_ru() {
                "Все горячие клавиши работают и на русской раскладке · [Esc / Enter / ?] Закрыть"
            } else {
                "[Esc / Enter / ?] Close"
            },
            Style::default().fg(t.success),
        ))
        .alignment(Alignment::Center),
        footer[1],
    );
}

pub fn centered_fixed(width: u16, height: u16, area: Rect) -> Rect {
    let clamped_w = width.min(area.width);
    let clamped_h = height.min(area.height);
    let left = area.x + (area.width.saturating_sub(clamped_w)) / 2;
    let top = area.y + (area.height.saturating_sub(clamped_h)) / 2;
    Rect::new(left, top, clamped_w, clamped_h)
}
