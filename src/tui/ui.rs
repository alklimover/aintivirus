//! Colorful, animated, responsive `oh-my-pi`-inspired Ratatui renderer.
//!
//! Verified cleanly at `80x24`, `100x30`, and `120x35` in both Russian and English.
//! Populates `app.hitboxes` on every draw for full mouse click & wheel interactivity.

use crate::config::{Config, PowerProfile};
use crate::engine::Severity;
use crate::i18n::Tr;
use crate::platform::sanitize_display;
use crate::reputation::{CirclStatus, VtStatus};
use crate::tui::onboarding::{self, animated_gradient_color, animated_wave_line, centered_fixed};
use crate::tui::state::{App, Modal, Tab, ToastLevel, UiHitboxes};
use crate::tui::theme::{SPINNER_FRAMES, Theme};
use ratatui::Frame;
use ratatui::layout::{Alignment, Constraint, Direction, Layout, Rect};
use ratatui::style::{Color, Modifier, Style};
use ratatui::text::{Line, Span};
use ratatui::widgets::{
    Block, BorderType, Borders, Clear, Gauge, List, ListItem, ListState, Padding, Paragraph,
    Sparkline, Wrap,
};
use std::fmt::Write as _;

pub fn render(frame: &mut Frame, app: &mut App) {
    app.hitboxes = UiHitboxes::default();

    if app.in_wizard {
        onboarding::render_wizard(frame, app);
        return;
    }

    let area = frame.area();
    let t = app.theme;

    frame.render_widget(
        Block::default().style(Style::default().bg(t.surface_bg).fg(t.text)),
        area,
    );

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // Responsive top bar
            Constraint::Min(10),   // Main workspace
            Constraint::Length(1), // Semantic toast + contextual hints
            Constraint::Length(1), // Responsive powerline status dock
        ])
        .split(area);

    render_top_bar(frame, app, chunks[0]);

    let padded = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Length(1),
            Constraint::Min(10),
            Constraint::Length(1),
        ])
        .split(chunks[1])[1];

    match app.tab {
        Tab::Scanner => render_scanner(frame, app, padded),
        Tab::Persistence => render_persistence(frame, app, padded),
        Tab::Guard => render_guard(frame, app, padded),
        Tab::Quarantine => render_quarantine(frame, app, padded),
        Tab::Settings => render_settings(frame, app, padded),
    }

    render_toast_bar(frame, app, chunks[2]);
    render_status_dock(frame, app, chunks[3]);

    let modal_clone = app.modal.clone();
    match modal_clone {
        Modal::None => {}
        Modal::CustomPathInput(buf) => render_path_modal(frame, &buf, app, area),
        Modal::ThreatDetails => render_threat_modal(frame, app, area),
        Modal::CommandPalette { query, selected } => {
            render_palette_modal(frame, &query, selected, app, area);
        }
        Modal::Help => onboarding::render_help_modal(frame, app, area),
        Modal::ConfirmDelete { id, filename } => {
            render_confirm_delete_modal(frame, &id, &filename, app, area);
        }
        Modal::Allowlist { selected } => render_allowlist_modal(frame, selected, app, area),
    }
}

fn spinner(app: &App) -> &'static str {
    let idx = usize::try_from(app.tick).unwrap_or(0) % SPINNER_FRAMES.len();
    SPINNER_FRAMES[idx]
}

fn pulse_dot(tick: u64) -> &'static str {
    const DOTS: &[&str] = &["●", "●", "◉", "○", "◉", "●"];
    DOTS[usize::try_from(tick / 3).unwrap_or(0) % DOTS.len()]
}

fn render_top_bar(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let compact = area.width < 96;

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    let brand_bg = animated_gradient_color(0, app.tick / 3, t);
    let brand_text = if compact {
        " ◆ AV "
    } else {
        " ◆ AINTIVIRUS "
    };
    let mut x = rows[0].x + 1;

    let mut spans = vec![
        Span::raw(" "),
        Span::styled(
            brand_text,
            Style::default()
                .fg(t.badge_fg)
                .bg(brand_bg)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            if compact { " " } else { "  " },
            Style::default().bg(t.status_bg),
        ),
    ];
    x = x.saturating_add(brand_text.chars().count() as u16 + if compact { 1 } else { 2 });

    for tab in Tab::ALL {
        let active = app.tab == tab;
        let mut label = format!("{} {}", tab.index() + 1, tab.title(tr));
        if tab == Tab::Scanner && !app.threats.is_empty() {
            let _ = write!(label, "·{}", app.threats.len());
        } else if tab == Tab::Quarantine && !app.quarantine_records.is_empty() {
            let _ = write!(label, "·{}", app.quarantine_records.len());
        } else if tab == Tab::Guard && app.guard_active {
            let _ = write!(label, " {}", pulse_dot(app.tick));
        }

        let formatted = if compact { label } else { format!(" {label} ") };
        let w = formatted.chars().count() as u16;
        app.hitboxes.tabs[tab.index()] = Rect::new(x, rows[0].y, w, 1);
        x = x.saturating_add(w + 1);

        if active {
            spans.push(Span::styled(
                formatted,
                Style::default()
                    .fg(t.accent_soft)
                    .bg(t.selected_bg)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.push(Span::styled(
                formatted,
                Style::default().fg(t.muted).bg(t.status_bg),
            ));
        }
        spans.push(Span::styled(" ", Style::default().bg(t.status_bg)));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(t.status_bg)),
        rows[0],
    );

    let w = usize::from(area.width);
    let rule_spans: Vec<Span<'static>> = (0..w)
        .map(|i| {
            let c = if app.scanning || app.updating_db {
                animated_gradient_color(i, app.tick, t)
            } else {
                t.border_muted
            };
            Span::styled("─", Style::default().fg(c).bg(t.surface_bg))
        })
        .collect();
    frame.render_widget(Paragraph::new(Line::from(rule_spans)), rows[1]);
}

fn render_scanner(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);

    // Responsive quick cards: compact 1-line pills on short terminals (80x24), 4-col cards on wide, 2x2 on medium-tall
    let cards_height = if area.height <= 19 {
        3
    } else if area.width < 104 {
        6
    } else {
        4
    };

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(cards_height),
            Constraint::Min(6),
        ])
        .split(area);

    let top_cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(68),
            Constraint::Length(1),
            Constraint::Percentage(32),
        ])
        .split(rows[0]);

    let stats = &app.scan_stats;
    let processed = stats.files_scanned + stats.files_cached + stats.files_skipped;
    let ratio = if stats.files_seen > 0 {
        (processed as f64 / stats.files_seen as f64).clamp(0.0, 1.0)
    } else if app.scanning {
        0.05
    } else {
        0.0
    };

    let card_title = if app.scanning {
        let phase = if stats.discovering {
            tr.scanner_discovering()
        } else {
            tr.scanner_scanning()
        };
        format!(
            " {} {} · {} ",
            spinner(app),
            phase,
            tr.profile_short(app.config.power_profile)
        )
    } else {
        tr.scanner_title_idle().to_string()
    };

    let progress_block = Block::default()
        .title(Span::styled(
            card_title,
            Style::default()
                .fg(if app.scanning { t.accent_soft } else { t.text })
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(if app.scanning {
            animated_gradient_color(0, app.tick, t)
        } else {
            t.border_accent
        }));

    let inner = progress_block.inner(top_cols[0]);
    frame.render_widget(progress_block, top_cols[0]);

    let inner_rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Length(1),
        ])
        .split(inner);

    let target_clean = sanitize_display(&app.scan_target_label);
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(tr.target_label(), Style::default().fg(t.dim)),
            Span::styled(
                truncate_right(
                    &target_clean,
                    usize::from(inner_rows[0].width).saturating_sub(10),
                ),
                Style::default().fg(t.text),
            ),
        ])),
        inner_rows[0],
    );

    let threat_color = if stats.threats_found > 0 {
        t.critical
    } else {
        t.success
    };
    let sep = if inner.width < 60 { " " } else { "  " };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(tr.stat_scanned(), Style::default().fg(t.dim)),
            Span::styled(
                stats.files_scanned.to_string(),
                Style::default()
                    .fg(t.accent_soft)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{sep}{}", tr.stat_cached().trim()),
                Style::default().fg(t.dim),
            ),
            Span::styled(
                format!(" {}", stats.files_cached),
                Style::default().fg(t.success),
            ),
            Span::styled(
                format!("{sep}{}", tr.stat_skipped().trim()),
                Style::default().fg(t.dim),
            ),
            Span::styled(
                format!(" {}", stats.files_skipped),
                Style::default().fg(t.muted),
            ),
            Span::styled(
                format!("{sep}{}", tr.stat_threats().trim()),
                Style::default().fg(t.dim),
            ),
            Span::styled(
                format!(" {}", stats.threats_found),
                Style::default()
                    .fg(threat_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("{sep}{}", tr.fmt_secs(stats.elapsed_ms)),
                Style::default().fg(t.dim),
            ),
        ])),
        inner_rows[1],
    );

    let cur_file = if stats.current_file.is_empty() {
        truncate_right(
            tr.idle_current(),
            usize::from(inner_rows[2].width).saturating_sub(10),
        )
    } else {
        truncate_left(
            &sanitize_display(&stats.current_file),
            usize::from(inner_rows[2].width).saturating_sub(10),
        )
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(tr.current_label(), Style::default().fg(t.dim)),
            Span::styled(cur_file, Style::default().fg(t.muted)),
        ])),
        inner_rows[2],
    );

    if app.scanning {
        frame.render_widget(
            Paragraph::new(animated_wave_line(
                usize::from(inner_rows[3].width),
                app.tick,
                t,
            )),
            inner_rows[3],
        );
    }

    let gauge = Gauge::default()
        .gauge_style(
            Style::default()
                .fg(if stats.threats_found > 0 {
                    t.critical
                } else {
                    t.accent
                })
                .bg(t.selected_bg),
        )
        .ratio(ratio)
        .use_unicode(true)
        .label(Span::styled(
            format!(
                " {:.0}% · {processed}/{} {} ",
                ratio * 100.0,
                stats.files_seen,
                tr.files_unit()
            ),
            Style::default().fg(t.text).add_modifier(Modifier::BOLD),
        ));
    frame.render_widget(gauge, inner_rows[4]);

    // Right card: Throughput sparkline
    let spark_data: Vec<u64> = app.throughput_history.iter().copied().collect();
    let spark = Sparkline::default()
        .block(
            Block::default()
                .title(Span::styled(
                    tr.activity_title(
                        app.config.power_profile.worker_threads(),
                        top_cols[2].width < 28,
                    ),
                    Style::default().fg(t.muted),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::horizontal(1))
                .style(Style::default().bg(t.surface_bg))
                .border_style(Style::default().fg(t.border_muted)),
        )
        .data(&spark_data)
        .style(Style::default().fg(t.success).bg(t.surface_bg));
    frame.render_widget(spark, top_cols[2]);

    // Middle row: Responsive clickable quick-action cards
    render_quick_cards(frame, app, tr, t, rows[1]);

    // Bottom: Threat list OR Live Mac Security Health Score Card (Mole-inspired!)
    app.hitboxes.list_area = rows[2];
    let list_block = Block::default()
        .title(Span::styled(
            tr.threats_title(app.threats.len()),
            Style::default()
                .fg(if app.threats.is_empty() {
                    t.muted
                } else {
                    t.critical
                })
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(if app.threats.is_empty() {
            t.border_muted
        } else {
            t.critical
        }));

    if app.threats.is_empty() {
        render_scanner_health_hero(frame, app, tr, t, list_block, rows[2]);
    } else {
        let items: Vec<ListItem> = app
            .threats
            .iter()
            .map(|f| {
                let sev_color = severity_color(f.severity, t);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {} ", tr.severity(f.severity)),
                        Style::default()
                            .fg(t.badge_fg)
                            .bg(sev_color)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {:<9} ", tr.layer(f.layer)),
                        Style::default().fg(t.warning),
                    ),
                    Span::styled(
                        format!("{}  ", sanitize_display(&f.rule_name)),
                        Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        sanitize_display(&f.path.display().to_string()),
                        Style::default().fg(t.muted),
                    ),
                ]))
            })
            .collect();

        let mut state = ListState::default();
        state.select(Some(
            app.threat_idx.min(app.threats.len().saturating_sub(1)),
        ));
        let list = List::new(items)
            .block(list_block)
            .highlight_style(
                Style::default()
                    .bg(t.selected_bg)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(list, rows[2], &mut state);
    }
}

/// Live Mac Security Health Score Card (Mole-inspired) — honest pre-scan vs post-scan state!
fn render_scanner_health_hero(
    frame: &mut Frame,
    app: &App,
    tr: Tr,
    t: Theme,
    block: Block<'_>,
    area: Rect,
) {
    let mut lines = Vec::new();

    if app.scanning {
        lines.push(Line::from(Span::styled(
            format!("{} {}", spinner(app), tr.scanning_clean_sub()),
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        )));
        lines.push(animated_wave_line(
            usize::from(area.width).saturating_sub(8),
            app.tick,
            t,
        ));
    } else if app.has_completed_scan {
        let total_checked = app.scan_stats.files_scanned + app.scan_stats.files_cached;
        lines.push(Line::from(Span::styled(
            tr.system_clean_title(total_checked),
            Style::default().fg(t.success).add_modifier(Modifier::BOLD),
        )));
    } else {
        lines.push(Line::from(Span::styled(
            tr.not_scanned_yet_title(),
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        )));
    }

    // Live macOS Security Health Score & Posture chips
    if let (Some(posture), Some(score)) = (&app.posture, app.health_score()) {
        let score_color = if score >= 85 {
            t.success
        } else if score >= 65 {
            t.warning
        } else {
            t.critical
        };
        let filled = usize::from(score / 10).min(10);
        let meter = format!("{}{}", "█".repeat(filled), "░".repeat(10 - filled));

        let chip = |name: &str, state: Option<bool>| -> Span<'static> {
            match state {
                Some(true) => Span::styled(format!(" ✓ {name} "), Style::default().fg(t.success)),
                Some(false) => Span::styled(format!(" ✗ {name} "), Style::default().fg(t.critical)),
                None => Span::styled(format!(" ? {name} "), Style::default().fg(t.dim)),
            }
        };

        let flagged_p = app
            .persistence_items
            .iter()
            .filter(|i| i.severity.is_some())
            .count();

        lines.push(Line::from(vec![
            Span::styled(
                if tr.is_ru() {
                    "Оценка защиты Mac: "
                } else {
                    "Mac Security Score: "
                },
                Style::default().fg(t.muted),
            ),
            Span::styled(
                format!(" {score}/100 "),
                Style::default()
                    .fg(t.badge_fg)
                    .bg(score_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(format!("  {meter}"), Style::default().fg(score_color)),
        ]));

        lines.push(Line::from(vec![
            chip("SIP", posture.sip_enabled),
            Span::styled("·", Style::default().fg(t.border_muted)),
            chip("Gatekeeper", posture.gatekeeper_enabled),
            Span::styled("·", Style::default().fg(t.border_muted)),
            chip("FileVault", posture.filevault_enabled),
            Span::styled("·", Style::default().fg(t.border_muted)),
            Span::styled(
                if tr.is_ru() {
                    format!(" Автозапуск: {flagged_p} угроз ")
                } else {
                    format!(" Startup: {flagged_p} flagged ")
                },
                Style::default().fg(if flagged_p == 0 { t.success } else { t.warning }),
            ),
        ]));

        // Contextual tip if score < 100
        if app.engine.hash_count() <= 1 {
            lines.push(Line::from(Span::styled(
                if tr.is_ru() {
                    "Совет: нажми [u], чтобы загрузить 68 000+ SHA-256 сигнатур (+10 к оценке)"
                } else {
                    "Tip: press [u] to sync 68,000+ SHA-256 malware signatures (+10 score)"
                },
                Style::default().fg(t.warning),
            )));
        } else if flagged_p > 0 {
            lines.push(Line::from(Span::styled(
                if tr.is_ru() {
                    "⚠ Проверь вкладку [2] Автозапуск — найдены подозрительные элементы!"
                } else {
                    "⚠ Review tab [2] Persistence — suspicious startup items flagged!"
                },
                Style::default().fg(t.warning),
            )));
        }
    } else {
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                "Нажми [?] для справки · [w] для мастера настройки · кликай мышью по вкладкам и карточкам"
            } else {
                "Press [?] for help · [w] for Setup Wizard · mouse clicks supported everywhere"
            },
            Style::default().fg(t.dim),
        )));
    }

    frame.render_widget(
        Paragraph::new(lines)
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: false })
            .block(block),
        area,
    );
}

fn render_quick_cards(frame: &mut Frame, app: &mut App, tr: Tr, t: Theme, area: Rect) {
    let (t1, s1) = tr.card_quick_scan();
    let (t2, s2) = tr.card_custom_path();
    let (t3, s3) = tr.card_toggle_guard(app.guard_active);
    let (t4, s4) = tr.card_update_db();

    let cards = [
        (t1, s1, t.accent),
        (t2, s2, t.accent_soft),
        (
            t3,
            s3,
            if app.guard_active {
                t.success
            } else {
                t.warning
            },
        ),
        (
            t4,
            s4,
            if app.updating_db {
                t.warning
            } else {
                t.success
            },
        ),
    ];

    let rects: [Rect; 4] = if area.height >= 6 {
        // 2x2 grid for narrow-tall terminals (no mid-word clipping!)
        let rows = Layout::default()
            .direction(Direction::Vertical)
            .constraints([Constraint::Length(3), Constraint::Length(3)])
            .split(area);
        let r0 = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[0]);
        let r1 = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([Constraint::Percentage(50), Constraint::Percentage(50)])
            .split(rows[1]);
        [r0[0], r0[1], r1[0], r1[1]]
    } else {
        let cols = Layout::default()
            .direction(Direction::Horizontal)
            .constraints([
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Percentage(25),
                Constraint::Percentage(25),
            ])
            .split(area);
        [cols[0], cols[1], cols[2], cols[3]]
    };

    app.hitboxes.quick_cards = rects;
    let show_sub = area.height >= 4 && area.height != 6;

    for (idx, (title, sub, accent)) in cards.iter().enumerate() {
        let content = if show_sub {
            vec![
                Line::from(Span::styled(
                    *title,
                    Style::default().fg(*accent).add_modifier(Modifier::BOLD),
                )),
                Line::from(Span::styled(*sub, Style::default().fg(t.dim))),
            ]
        } else {
            vec![Line::from(Span::styled(
                *title,
                Style::default().fg(*accent).add_modifier(Modifier::BOLD),
            ))]
        };
        frame.render_widget(
            Paragraph::new(content)
                .alignment(if show_sub {
                    Alignment::Left
                } else {
                    Alignment::Center
                })
                .block(
                    Block::default()
                        .borders(Borders::ALL)
                        .border_type(BorderType::Rounded)
                        .style(Style::default().bg(t.status_bg))
                        .border_style(Style::default().fg(t.border_muted)),
                ),
            rects[idx],
        );
    }
}

fn render_persistence(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(54),
            Constraint::Length(1),
            Constraint::Percentage(46),
        ])
        .split(area);

    app.hitboxes.list_area = cols[0];
    let visible = app.visible_persistence_items();

    let title = if app.persistence_loading {
        format!(" {} {} ", spinner(app), tr.persist_loading())
    } else {
        tr.persist_title(visible.len(), app.persistence_only_flagged)
    };

    let list_block = Block::default()
        .title(Span::styled(
            title,
            Style::default().fg(t.text).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(t.border_accent));

    if visible.is_empty() {
        frame.render_widget(
            Paragraph::new(tr.persist_empty(app.persistence_only_flagged))
                .style(Style::default().fg(if app.persistence_only_flagged {
                    t.success
                } else {
                    t.muted
                }))
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: false })
                .block(list_block),
            cols[0],
        );
    } else {
        let items: Vec<ListItem> = visible
            .iter()
            .map(|item| {
                let (badge, color) = match item.severity {
                    Some(s) => (tr.severity(s), severity_color(s, t)),
                    None => ("OK  ", t.success),
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {badge} "),
                        Style::default()
                            .fg(t.badge_fg)
                            .bg(color)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {} ", sanitize_display(&item.label)),
                        Style::default().fg(t.text),
                    ),
                    Span::styled(
                        format!("· {}", tr.localize_persistence_kind(&item.kind)),
                        Style::default().fg(t.dim),
                    ),
                ]))
            })
            .collect();

        let mut state = ListState::default();
        let sel = app.persistence_idx.min(visible.len().saturating_sub(1));
        state.select(Some(sel));
        let list = List::new(items)
            .block(list_block)
            .highlight_style(
                Style::default()
                    .bg(t.selected_bg)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(list, cols[0], &mut state);
    }

    let detail_block = Block::default()
        .title(Span::styled(
            tr.inspector_title(),
            Style::default().fg(t.muted),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::new(1, 1, 1, 0))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(t.border_muted));

    let sel = app.persistence_idx.min(visible.len().saturating_sub(1));
    if let Some(item) = visible.get(sel) {
        let mut lines = vec![
            Line::from(vec![
                Span::styled(tr.lbl_name(), Style::default().fg(t.dim)),
                Span::styled(
                    sanitize_display(&item.label),
                    Style::default()
                        .fg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled(tr.lbl_kind(), Style::default().fg(t.dim)),
                Span::styled(
                    tr.localize_persistence_kind(&item.kind),
                    Style::default().fg(t.text),
                ),
            ]),
            Line::from(vec![
                Span::styled(tr.lbl_autostart(), Style::default().fg(t.dim)),
                Span::styled(
                    if item.run_at_load { tr.yes() } else { tr.no() },
                    Style::default().fg(t.text),
                ),
            ]),
            Line::from(vec![
                Span::styled(tr.lbl_file(), Style::default().fg(t.dim)),
                Span::styled(
                    sanitize_display(&item.plist_path.display().to_string()),
                    Style::default().fg(t.muted),
                ),
            ]),
            Line::raw(""),
            Line::from(Span::styled(tr.lbl_command(), Style::default().fg(t.dim))),
            Line::from(Span::styled(
                sanitize_display(&tr.translate_reason_text(&item.command)),
                Style::default().fg(t.text),
            )),
            Line::raw(""),
        ];

        if item.findings.is_empty() {
            lines.push(Line::from(Span::styled(
                tr.persist_clean(),
                Style::default().fg(t.success),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                tr.persist_flagged(),
                Style::default().fg(t.critical).add_modifier(Modifier::BOLD),
            )));
            for f in &item.findings {
                lines.push(Line::from(Span::styled(
                    format!("  • {}", sanitize_display(&tr.translate_reason_text(f))),
                    Style::default().fg(t.warning),
                )));
            }
        }

        frame.render_widget(
            Paragraph::new(lines)
                .wrap(Wrap { trim: false })
                .block(detail_block),
            cols[2],
        );
    } else {
        frame.render_widget(
            Paragraph::new(tr.persist_select_hint())
                .style(Style::default().fg(t.muted))
                .block(detail_block),
            cols[2],
        );
    }
}

fn render_guard(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(7),
            Constraint::Length(1),
            Constraint::Min(6),
        ])
        .split(area);

    let mut status_text = if app.guard_active {
        let watched: Vec<String> = app
            .guard_paths
            .iter()
            .map(|p| sanitize_display(&p.display().to_string()))
            .collect();
        vec![
            Line::from(vec![
                Span::styled(
                    format!("{} {}", pulse_dot(app.tick), tr.guard_active_word()),
                    Style::default().fg(t.success).add_modifier(Modifier::BOLD),
                ),
                Span::styled(tr.guard_active_desc(), Style::default().fg(t.text)),
            ]),
            Line::from(vec![
                Span::styled(tr.watching_lbl(), Style::default().fg(t.dim)),
                Span::styled(watched.join("  ·  "), Style::default().fg(t.accent_soft)),
            ]),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled(
                    tr.guard_stopped_badge(),
                    Style::default().fg(t.warning).add_modifier(Modifier::BOLD),
                ),
                Span::styled(tr.guard_stopped_hint(), Style::default().fg(t.text)),
            ]),
            Line::from(Span::styled(
                tr.guard_stopped_sub(),
                Style::default().fg(t.muted),
            )),
        ]
    };

    // 24/7 macOS launchd Background Daemon row (works even after closing terminal!)
    let (daemon_badge, daemon_color, daemon_hint) = if app.daemon_busy {
        (
            format!("{} launchd ", spinner(app)),
            t.warning,
            if tr.is_ru() {
                "Применяю настройки фоновой службы..."
            } else {
                "Updating macOS launchd background service..."
            },
        )
    } else if let Some(ref st) = app.daemon_status {
        if st.running {
            (
                if tr.is_ru() {
                    format!("● 24/7 ФОН ВКЛ (PID {}) ", st.pid.unwrap_or(0))
                } else {
                    format!("● 24/7 DAEMON ON (PID {}) ", st.pid.unwrap_or(0))
                },
                t.success,
                if tr.is_ru() {
                    "Работает даже с закрытым терминалом + уведомления macOS · [D] выкл"
                } else {
                    "Runs even with terminal closed + macOS alerts · [D] uninstall"
                },
            )
        } else if st.installed {
            (
                if tr.is_ru() {
                    "◌ 24/7 ФОН УСТАНОВЛЕН ".into()
                } else {
                    "◌ 24/7 DAEMON INSTALLED ".into()
                },
                t.warning,
                if tr.is_ru() {
                    "[D] удалить или перезапустить (`av guard install`)"
                } else {
                    "[D] remove or restart (`av guard install`)"
                },
            )
        } else {
            (
                if tr.is_ru() {
                    "○ 24/7 ФОН ВЫКЛ ".into()
                } else {
                    "○ 24/7 DAEMON OFF ".into()
                },
                t.muted,
                if tr.is_ru() {
                    "Нажми [D], чтобы защита работала даже при закрытом терминале (launchd)"
                } else {
                    "Press [D] to install 24/7 launchd Guard (works when terminal is closed)"
                },
            )
        }
    } else {
        (
            "○ 24/7 launchd ".into(),
            t.dim,
            if tr.is_ru() {
                "Проверяю статус службы..."
            } else {
                "Checking launchd status..."
            },
        )
    };
    status_text.push(Line::raw(""));
    status_text.push(Line::from(vec![
        Span::styled(
            daemon_badge,
            Style::default()
                .fg(daemon_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(daemon_hint, Style::default().fg(t.dim)),
    ]));

    frame.render_widget(
        Paragraph::new(status_text)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(Span::styled(
                        tr.guard_title(),
                        Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                    ))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .padding(Padding::horizontal(1))
                    .style(Style::default().bg(t.surface_bg))
                    .border_style(Style::default().fg(if app.guard_active {
                        t.success
                    } else {
                        t.border_muted
                    })),
            ),
        rows[0],
    );

    app.hitboxes.list_area = rows[2];
    let log_block = Block::default()
        .title(Span::styled(
            tr.guard_events_title(app.guard_logs.len()),
            Style::default().fg(t.muted),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(t.border_muted));

    if app.guard_logs.is_empty() {
        frame.render_widget(
            Paragraph::new(tr.guard_events_empty())
                .style(Style::default().fg(t.muted))
                .alignment(Alignment::Center)
                .wrap(Wrap { trim: false })
                .block(log_block),
            rows[2],
        );
    } else {
        let items: Vec<ListItem> = app
            .guard_logs
            .iter()
            .map(|e| {
                let ts = e.timestamp.format("%H:%M:%S");
                let (tag, color) = if e.is_threat {
                    (tr.tag_threat(), t.critical)
                } else {
                    (tr.tag_clean(), t.success)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{ts} "), Style::default().fg(t.dim)),
                    Span::styled(
                        format!("[{tag}] "),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(sanitize_display(&e.message), Style::default().fg(t.text)),
                ]))
            })
            .collect();

        let mut state = ListState::default();
        state.select(Some(
            app.guard_idx.min(app.guard_logs.len().saturating_sub(1)),
        ));
        let list = List::new(items)
            .block(log_block)
            .highlight_style(Style::default().bg(t.selected_bg))
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(list, rows[2], &mut state);
    }
}

fn render_quarantine(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);

    if app.quarantine_records.is_empty() {
        let block = Block::default()
            .title(Span::styled(
                tr.quarantine_title(0),
                Style::default().fg(t.text).add_modifier(Modifier::BOLD),
            ))
            .borders(Borders::ALL)
            .border_type(BorderType::Rounded)
            .padding(Padding::new(1, 1, 1, 0))
            .style(Style::default().bg(t.surface_bg))
            .border_style(Style::default().fg(t.border_accent));

        frame.render_widget(
            Paragraph::new(vec![
                Line::from(Span::styled(
                    tr.quarantine_empty_title(),
                    Style::default().fg(t.success).add_modifier(Modifier::BOLD),
                )),
                Line::raw(""),
                Line::from(Span::styled(
                    tr.quarantine_empty_1(),
                    Style::default().fg(t.muted),
                )),
                Line::from(Span::styled(
                    tr.quarantine_empty_2(),
                    Style::default().fg(t.dim),
                )),
            ])
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: false })
            .block(block),
            area,
        );
        return;
    }

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(56),
            Constraint::Length(1),
            Constraint::Percentage(44),
        ])
        .split(area);
    app.hitboxes.list_area = cols[0];

    let items: Vec<ListItem> = app
        .quarantine_records
        .iter()
        .map(|r| {
            let short_id: String = r.id.chars().take(8).collect();
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!(" {short_id} "),
                    Style::default()
                        .fg(t.badge_fg)
                        .bg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" {} ", sanitize_display(&r.rule_name)),
                    Style::default().fg(t.warning),
                ),
                Span::styled(
                    format!("({}) ", tr.fmt_bytes(r.size_bytes)),
                    Style::default().fg(t.dim),
                ),
                Span::styled(
                    sanitize_display(&r.original_path.display().to_string()),
                    Style::default().fg(t.text),
                ),
            ]))
        })
        .collect();

    let mut state = ListState::default();
    let sel = app
        .quarantine_idx
        .min(app.quarantine_records.len().saturating_sub(1));
    state.select(Some(sel));
    let list = List::new(items)
        .block(
            Block::default()
                .title(Span::styled(
                    tr.quarantine_title(app.quarantine_records.len()),
                    Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::horizontal(1))
                .style(Style::default().bg(t.surface_bg))
                .border_style(Style::default().fg(t.border_accent)),
        )
        .highlight_style(
            Style::default()
                .bg(t.selected_bg)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, cols[0], &mut state);

    // Right pane: Quarantine Record Inspector
    if let Some(rec) = app.quarantine_records.get(sel) {
        let lines = vec![
            Line::from(vec![
                Span::styled("ID        ", Style::default().fg(t.dim)),
                Span::styled(&rec.id, Style::default().fg(t.accent_soft)),
            ]),
            Line::from(vec![
                Span::styled(
                    if tr.is_ru() {
                        "Правило   "
                    } else {
                        "Rule      "
                    },
                    Style::default().fg(t.dim),
                ),
                Span::styled(
                    sanitize_display(&rec.rule_name),
                    Style::default().fg(t.warning),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    if tr.is_ru() {
                        "Размер    "
                    } else {
                        "Size      "
                    },
                    Style::default().fg(t.dim),
                ),
                Span::styled(
                    format!(
                        "{} (mode {:04o})",
                        tr.fmt_bytes(rec.size_bytes),
                        rec.original_mode
                    ),
                    Style::default().fg(t.text),
                ),
            ]),
            Line::from(vec![
                Span::styled(
                    if tr.is_ru() {
                        "Дата      "
                    } else {
                        "Isolated  "
                    },
                    Style::default().fg(t.dim),
                ),
                Span::styled(
                    rec.quarantined_at.format("%Y-%m-%d %H:%M UTC").to_string(),
                    Style::default().fg(t.muted),
                ),
            ]),
            Line::from(vec![
                Span::styled("SHA-256   ", Style::default().fg(t.dim)),
                Span::styled(&rec.sha256, Style::default().fg(t.accent_soft)),
            ]),
            Line::raw(""),
            Line::from(Span::styled(
                if tr.is_ru() {
                    "Исходный путь:"
                } else {
                    "Original path:"
                },
                Style::default().fg(t.dim),
            )),
            Line::from(Span::styled(
                sanitize_display(&rec.original_path.display().to_string()),
                Style::default().fg(t.text),
            )),
            Line::raw(""),
            Line::from(Span::styled(
                if tr.is_ru() {
                    "[r] Расшифровать и восстановить   [d] Удалить навсегда"
                } else {
                    "[r] Decrypt & Restore (SHA-256)   [d] Delete Permanently"
                },
                Style::default().fg(t.success),
            )),
        ];
        frame.render_widget(
            Paragraph::new(lines).wrap(Wrap { trim: false }).block(
                Block::default()
                    .title(Span::styled(
                        tr.inspector_title(),
                        Style::default().fg(t.muted),
                    ))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .padding(Padding::new(1, 1, 1, 0))
                    .style(Style::default().bg(t.surface_bg))
                    .border_style(Style::default().fg(t.border_muted)),
            ),
            cols[2],
        );
    }
}

fn render_settings(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let left_pct = if area.width < 105 { 62 } else { 56 };
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(left_pct),
            Constraint::Length(1),
            Constraint::Percentage(100 - left_pct),
        ])
        .split(area);
    app.hitboxes.list_area = cols[0];

    let entries: Vec<(&str, String, &str)> = if tr.is_ru() {
        vec![
            (
                "Язык",
                app.config.language.display_name().to_string(),
                "Русский / English (клавиша: l)",
            ),
            (
                "Мощность",
                tr.profile_label(app.config.power_profile).to_string(),
                "Эко -> Баланс -> Турбо (клавиша: p)",
            ),
            (
                "Тема",
                app.theme.name.to_string(),
                "Tokyo Night / Catppuccin / Nord / Rosé Pine (t)",
            ),
            (
                "Кэш файлов",
                if app.config.use_scan_cache {
                    "ВКЛ".into()
                } else {
                    "ВЫКЛ".into()
                },
                "Пропускает неизмененные (mtime+ctime+size)",
            ),
            (
                "Лимит файла",
                format!("{} МБ", app.config.max_file_size_mb),
                "25 / 50 / 100 / 200 МБ",
            ),
            (
                "YARA macOS",
                if app.config.yara_macos_only {
                    "ВКЛ (экономия RAM)".into()
                } else {
                    "ВЫКЛ (все правила)".into()
                },
                "Убирает Windows-правила из YARA Forge",
            ),
            (
                "Авто-Guard",
                if app.config.auto_start_guard {
                    "ВКЛ".into()
                } else {
                    "ВЫКЛ".into()
                },
                "Запускать защиту FSEvents при старте",
            ),
            (
                "24/7 Фон",
                match app.daemon_status.as_ref() {
                    Some(st) if st.running => format!("ВКЛ (PID {})", st.pid.unwrap_or(0)),
                    Some(st) if st.installed => "УСТАНОВЛЕН".into(),
                    _ => "ВЫКЛ (Enter — установить)".into(),
                },
                "macOS launchd — защита работает и без терминала",
            ),
            (
                "Белый список",
                format!("{} хэшей", app.config.trusted_hashes.len()),
                "Enter — открыть и управлять исключениями",
            ),
            (
                "Обновить базы",
                if app.updating_db {
                    format!("{} Загружаю...", spinner(app))
                } else {
                    "Enter — скачать (HTTPS)".into()
                },
                "SHA-256 + YARA Forge Core",
            ),
            (
                "Мастер",
                "Enter — пройти заново".into(),
                "Настройка и туториал (клавиша: w)",
            ),
        ]
    } else {
        vec![
            (
                "Language",
                app.config.language.display_name().to_string(),
                "Русский / English (hotkey: l)",
            ),
            (
                "Power",
                tr.profile_label(app.config.power_profile).to_string(),
                "Eco -> Balanced -> Turbo (hotkey: p)",
            ),
            (
                "Theme",
                app.theme.name.to_string(),
                "Tokyo Night / Catppuccin / Nord / Rosé Pine (t)",
            ),
            (
                "Clean Cache",
                if app.config.use_scan_cache {
                    "ON".into()
                } else {
                    "OFF".into()
                },
                "Skips unchanged files (mtime+ctime+size)",
            ),
            (
                "Max File",
                format!("{} MB", app.config.max_file_size_mb),
                "Cycle 25 / 50 / 100 / 200 MB",
            ),
            (
                "YARA macOS",
                if app.config.yara_macos_only {
                    "ON (low RAM)".into()
                } else {
                    "OFF (all rules)".into()
                },
                "Filters out Windows-only PE/VBS rules",
            ),
            (
                "Auto-Guard",
                if app.config.auto_start_guard {
                    "ON".into()
                } else {
                    "OFF".into()
                },
                "Start FSEvents Guard automatically",
            ),
            (
                "24/7 Daemon",
                match app.daemon_status.as_ref() {
                    Some(st) if st.running => format!("RUNNING (PID {})", st.pid.unwrap_or(0)),
                    Some(st) if st.installed => "INSTALLED".into(),
                    _ => "OFF (Enter — install)".into(),
                },
                "macOS launchd — protects even with terminal closed",
            ),
            (
                "Allowlist",
                format!("{} trusted", app.config.trusted_hashes.len()),
                "Enter — view or revoke trusted SHA-256 hashes",
            ),
            (
                "Update DBs",
                if app.updating_db {
                    format!("{} Syncing...", spinner(app))
                } else {
                    "Enter — sync (HTTPS)".into()
                },
                "SHA-256 + YARA Forge Core",
            ),
            (
                "Wizard",
                "Enter — re-run setup".into(),
                "Interactive setup & tutorial (hotkey: w)",
            ),
        ]
    };

    let key_w = if cols[0].width < 46 { 14 } else { 18 };
    let items: Vec<ListItem> = entries
        .iter()
        .map(|(k, v, hint)| {
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("{k:<key_w$}"),
                        Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(v.clone(), Style::default().fg(t.accent_soft)),
                ]),
                Line::from(Span::styled(
                    format!("  {hint}"),
                    Style::default().fg(t.dim),
                )),
            ])
        })
        .collect();

    let mut state = ListState::default();
    state.select(Some(app.settings_idx.min(entries.len() - 1)));
    let list = List::new(items)
        .block(
            Block::default()
                .title(Span::styled(
                    tr.settings_title(),
                    Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::horizontal(1))
                .style(Style::default().bg(t.surface_bg))
                .border_style(Style::default().fg(t.border_accent)),
        )
        .highlight_style(Style::default().bg(t.selected_bg))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, cols[0], &mut state);

    let mut hardening_info: Vec<Line> = tr
        .hardening_lines()
        .into_iter()
        .map(|line| Line::from(Span::styled(line, Style::default().fg(t.text))))
        .collect();
    hardening_info.push(Line::raw(""));
    hardening_info.push(Line::from(Span::styled(
        tr.storage_paths(),
        Style::default().fg(t.dim),
    )));
    hardening_info.push(Line::from(Span::styled(
        format!(" {}", Config::config_path().display()),
        Style::default().fg(t.muted),
    )));
    hardening_info.push(Line::from(Span::styled(
        format!(" {}", Config::quarantine_dir().display()),
        Style::default().fg(t.muted),
    )));

    frame.render_widget(
        Paragraph::new(hardening_info)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(Span::styled(
                        tr.security_arch_title(),
                        Style::default().fg(t.success).add_modifier(Modifier::BOLD),
                    ))
                    .borders(Borders::ALL)
                    .border_type(BorderType::Rounded)
                    .padding(Padding::new(1, 1, 1, 0))
                    .style(Style::default().bg(t.surface_bg))
                    .border_style(Style::default().fg(t.border_muted)),
            ),
        cols[2],
    );
}

fn render_toast_bar(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let hint = tr.footer_hints(app.tab);

    let toast_color = match app.status_level {
        ToastLevel::Info => t.accent_soft,
        ToastLevel::Success => t.success,
        ToastLevel::Warning => t.warning,
        ToastLevel::Error => t.critical,
    };

    if area.width < 92 {
        // On narrow 80w terminals, prioritize the status toast cleanly with no clipping
        frame.render_widget(
            Paragraph::new(Line::from(vec![
                Span::raw(" "),
                Span::styled(
                    truncate_right(
                        &sanitize_display(&app.status_message),
                        usize::from(area.width).saturating_sub(2),
                    ),
                    Style::default().fg(toast_color),
                ),
            ]))
            .style(Style::default().bg(t.surface_bg)),
            area,
        );
        return;
    }

    let hint_w = (hint.chars().count() as u16 + 2).min(area.width / 2 + 8);
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(hint_w)])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw(" "),
            Span::styled(
                truncate_right(
                    &sanitize_display(&app.status_message),
                    usize::from(cols[0].width).saturating_sub(2),
                ),
                Style::default().fg(toast_color),
            ),
        ]))
        .style(Style::default().bg(t.surface_bg)),
        cols[0],
    );

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(hint, Style::default().fg(t.dim)),
            Span::raw(" "),
        ]))
        .alignment(Alignment::Right)
        .style(Style::default().bg(t.surface_bg)),
        cols[1],
    );
}

fn render_status_dock(frame: &mut Frame, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let compact = area.width < 100;
    let ultra_compact = area.width < 84;

    let profile_color = match app.config.power_profile {
        PowerProfile::Eco => t.success,
        PowerProfile::Balanced => t.warning,
        PowerProfile::Turbo => t.critical,
    };

    let power_txt = format!(" ⚡ {} ", tr.profile_short(app.config.power_profile));
    let guard_txt = if app.guard_active {
        tr.dock_guard_on()
    } else {
        tr.dock_guard_off()
    };
    let ram_txt = format!(" {} ", tr.fmt_ram(app.rss_mb));
    let db_txt = if app.updating_db {
        format!(" {} {} ", spinner(app), tr.dock_updating())
    } else {
        tr.dock_db_summary(
            app.engine.hash_count(),
            app.engine.yara_rule_count(),
            ultra_compact,
        )
    };

    // Track left dock hitboxes
    let pw_w = power_txt.chars().count() as u16;
    let gd_w = guard_txt.chars().count() as u16;
    app.hitboxes.dock_power = Rect::new(area.x, area.y, pw_w, 1);
    app.hitboxes.dock_guard = Rect::new(area.x.saturating_add(pw_w), area.y, gd_w, 1);

    let left_spans = vec![
        Span::styled(
            power_txt,
            Style::default()
                .fg(t.badge_fg)
                .bg(profile_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            guard_txt,
            Style::default()
                .fg(if app.guard_active { t.success } else { t.dim })
                .bg(t.selected_bg),
        ),
        Span::styled(ram_txt, Style::default().fg(t.accent_soft).bg(t.status_bg)),
        Span::styled("│", Style::default().fg(t.border_muted).bg(t.status_bg)),
        Span::styled(db_txt, Style::default().fg(t.muted).bg(t.status_bg)),
    ];

    let mut right_spans = Vec::new();
    if area.width >= 116 {
        right_spans.push(Span::styled(
            format!("{} · {} ", app.config.language.code(), app.theme.name),
            Style::default().fg(t.dim).bg(t.status_bg),
        ));
    } else if !ultra_compact {
        right_spans.push(Span::styled(
            format!("{} ", app.config.language.code()),
            Style::default().fg(t.dim).bg(t.status_bg),
        ));
    }

    right_spans.push(Span::styled(
        " Ctrl+K ",
        Style::default()
            .fg(t.badge_fg)
            .bg(t.accent)
            .add_modifier(Modifier::BOLD),
    ));
    if compact {
        right_spans.push(Span::styled(" ", Style::default().bg(t.status_bg)));
    } else {
        right_spans.push(Span::styled(
            tr.dock_palette(),
            Style::default().fg(t.muted).bg(t.status_bg),
        ));
    }
    right_spans.push(Span::styled(
        "?",
        Style::default().fg(t.accent_soft).bg(t.status_bg),
    ));
    if compact {
        right_spans.push(Span::styled(" ", Style::default().bg(t.status_bg)));
    } else {
        right_spans.push(Span::styled(
            tr.dock_help(),
            Style::default().fg(t.dim).bg(t.status_bg),
        ));
    }
    right_spans.push(Span::styled(
        "q",
        Style::default().fg(t.accent_soft).bg(t.status_bg),
    ));
    if compact {
        right_spans.push(Span::styled(" ", Style::default().bg(t.status_bg)));
    } else {
        right_spans.push(Span::styled(
            tr.dock_quit(),
            Style::default().fg(t.dim).bg(t.status_bg),
        ));
    }

    let right_len: u16 = right_spans
        .iter()
        .map(|s| s.content.chars().count() as u16)
        .sum();
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Min(20), Constraint::Length(right_len)])
        .split(area);

    // Track right dock hitboxes for mouse clicks
    let rx = cols[1].x;
    let r_end = rx.saturating_add(cols[1].width);
    app.hitboxes.dock_quit = Rect::new(
        r_end.saturating_sub(if compact { 2 } else { 7 }),
        area.y,
        if compact { 2 } else { 7 },
        1,
    );
    app.hitboxes.dock_help = Rect::new(
        app.hitboxes
            .dock_quit
            .x
            .saturating_sub(if compact { 2 } else { 9 }),
        area.y,
        if compact { 2 } else { 9 },
        1,
    );
    app.hitboxes.dock_palette = Rect::new(
        app.hitboxes
            .dock_help
            .x
            .saturating_sub(if compact { 9 } else { 14 }),
        area.y,
        if compact { 9 } else { 14 },
        1,
    );

    frame.render_widget(
        Paragraph::new(Line::from(left_spans)).style(Style::default().bg(t.status_bg)),
        cols[0],
    );
    frame.render_widget(
        Paragraph::new(Line::from(right_spans))
            .alignment(Alignment::Right)
            .style(Style::default().bg(t.status_bg)),
        cols[1],
    );
}

fn render_palette_modal(
    frame: &mut Frame,
    query: &str,
    selected: usize,
    app: &mut App,
    area: Rect,
) {
    let t = app.theme;
    let lang = app.config.language;
    let tr = Tr(lang);
    let w = area.width.saturating_sub(4).min(86);
    let h = area.height.saturating_sub(4).min(20);
    let popup = centered_fixed(w, h, area);
    app.hitboxes.modal_area = popup;
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            tr.palette_title(),
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.status_bg))
        .border_style(Style::default().fg(t.border_accent));

    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(1),
            Constraint::Length(1),
            Constraint::Min(4),
        ])
        .split(inner);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled(
                "❯ ",
                Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                if query.is_empty() {
                    tr.palette_placeholder()
                } else {
                    query
                },
                Style::default().fg(if query.is_empty() { t.dim } else { t.text }),
            ),
            Span::styled("█", Style::default().fg(t.accent_soft)),
        ])),
        rows[0],
    );

    let sep = "─".repeat(usize::from(rows[1].width));
    frame.render_widget(
        Paragraph::new(sep).style(Style::default().fg(t.border_muted)),
        rows[1],
    );

    let matches = App::filtered_palette_items(query, lang);
    if matches.is_empty() {
        frame.render_widget(
            Paragraph::new(tr.palette_empty())
                .style(Style::default().fg(t.dim))
                .alignment(Alignment::Center),
            rows[2],
        );
        return;
    }

    let label_w = if inner.width < 60 { 26 } else { 32 };
    let show_hint = inner.width >= 56;
    let items: Vec<ListItem> = matches
        .iter()
        .map(|item| {
            let mut spans = vec![
                Span::styled(
                    format!("{:<label_w$}", item.label(lang)),
                    Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" {:<8} ", item.shortcut),
                    Style::default().fg(t.accent_soft),
                ),
            ];
            if show_hint {
                spans.push(Span::styled(item.hint(lang), Style::default().fg(t.dim)));
            }
            ListItem::new(Line::from(spans))
        })
        .collect();

    let mut state = ListState::default();
    state.select(Some(selected.min(items.len() - 1)));
    let list = List::new(items)
        .highlight_style(Style::default().bg(t.selected_bg))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, rows[2], &mut state);
}

fn render_path_modal(frame: &mut Frame, input: &str, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    // Clamped fixed height (9 rows) so input & hints are ALWAYS visible even at 80x24!
    let w = area.width.saturating_sub(4).min(72);
    let popup = centered_fixed(w, 9, area);
    app.hitboxes.modal_area = popup;
    frame.render_widget(Clear, popup);

    let content = vec![
        Line::from(Span::styled(
            tr.custom_path_prompt(),
            Style::default().fg(t.muted),
        )),
        Line::from(Span::styled(
            " [Ctrl+1] ~/Downloads  [Ctrl+2] ~/Desktop  [Ctrl+3] /Applications  [Ctrl+4] /tmp",
            Style::default().fg(t.dim),
        )),
        Line::raw(""),
        Line::from(vec![
            Span::styled(
                "❯ ",
                Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                input,
                Style::default().fg(t.text).add_modifier(Modifier::BOLD),
            ),
            Span::styled("█", Style::default().fg(t.accent_soft)),
        ]),
        Line::raw(""),
        Line::from(Span::styled(
            tr.custom_path_keys(),
            Style::default().fg(t.success),
        )),
    ];
    frame.render_widget(
        Paragraph::new(content).block(
            Block::default()
                .title(Span::styled(
                    tr.custom_path_title(),
                    Style::default()
                        .fg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::horizontal(1))
                .style(Style::default().bg(t.status_bg))
                .border_style(Style::default().fg(t.border_accent)),
        ),
        popup,
    );
}

fn render_threat_modal(frame: &mut Frame, app: &mut App, area: Rect) {
    let theme = app.theme;
    let tr = Tr(app.config.language);
    let Some(finding) = app.threats.get(app.threat_idx) else {
        return;
    };

    let popup_w = area.width.saturating_sub(4).min(82);
    let popup_h = area.height.saturating_sub(2).min(20);
    let popup = centered_fixed(popup_w, popup_h, area);
    app.hitboxes.modal_area = popup;
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            tr.threat_modal_title(),
            Style::default()
                .fg(theme.critical)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(theme.status_bg))
        .border_style(Style::default().fg(theme.critical));

    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    // Pin bottom action bar so `[Q] / [a] / [v] / [Esc]` NEVER clip even on 80x24!
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(6), Constraint::Length(2)])
        .split(inner);

    let (l_sev, l_layer, l_rule, l_file, l_why, l_rep) = if tr.is_ru() {
        (
            "Опасность ",
            "Слой      ",
            "Правило   ",
            "Файл      ",
            "Почему сработал:",
            "Облачная проверка SHA-256 (без загрузки файла):",
        )
    } else {
        (
            "Severity  ",
            "Layer     ",
            "Rule      ",
            "File      ",
            "Why flagged:",
            "Zero-upload SHA-256 Reputation:",
        )
    };

    let mut lines = vec![
        Line::from(vec![
            Span::styled(l_sev, Style::default().fg(theme.dim)),
            Span::styled(
                format!(
                    " {} · {}/100 ",
                    tr.severity(finding.severity),
                    finding.score
                ),
                Style::default()
                    .fg(theme.badge_fg)
                    .bg(severity_color(finding.severity, theme))
                    .add_modifier(Modifier::BOLD),
            ),
            Span::raw("  "),
            Span::styled(l_layer, Style::default().fg(theme.dim)),
            Span::styled(tr.layer(finding.layer), Style::default().fg(theme.warning)),
        ]),
        Line::from(vec![
            Span::styled(l_rule, Style::default().fg(theme.dim)),
            Span::styled(
                sanitize_display(&finding.rule_name),
                Style::default().fg(theme.text).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled(l_file, Style::default().fg(theme.dim)),
            Span::styled(
                sanitize_display(&finding.path.display().to_string()),
                Style::default().fg(theme.text),
            ),
        ]),
        Line::from(vec![
            Span::styled("SHA-256   ", Style::default().fg(theme.dim)),
            Span::styled(&finding.sha256, Style::default().fg(theme.accent_soft)),
        ]),
        Line::raw(""),
        Line::from(Span::styled(l_why, Style::default().fg(theme.dim))),
        Line::from(Span::styled(
            sanitize_display(&tr.threat_description(finding)),
            Style::default().fg(theme.text),
        )),
    ];

    // Zero-upload Reputation lookup block (`v` key)
    if app.reputation_loading.as_deref() == Some(finding.sha256.as_str()) {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            if tr.is_ru() {
                format!("{} Проверяю SHA-256 в CIRCL HashLookup...", spinner(app))
            } else {
                format!("{} Querying CIRCL HashLookup (hash only)...", spinner(app))
            },
            Style::default().fg(theme.warning),
        )));
    } else if let Some(rep_res) = app.reputation_cache.get(&finding.sha256) {
        lines.push(Line::raw(""));
        lines.push(Line::from(Span::styled(
            l_rep,
            Style::default().fg(theme.dim),
        )));
        match rep_res {
            Ok(rep) => {
                let circl_line = match &rep.circl {
                    CirclStatus::KnownGood {
                        file_name, product, ..
                    } => {
                        let name = file_name.as_deref().unwrap_or("known file");
                        let prod = product.as_deref().unwrap_or("NSRL/Trusted");
                        Span::styled(
                            if tr.is_ru() {
                                format!("  CIRCL: ✓ Известный легитимный файл ({name} · {prod})")
                            } else {
                                format!("  CIRCL: ✓ Known legitimate file ({name} · {prod})")
                            },
                            Style::default().fg(theme.success),
                        )
                    }
                    CirclStatus::Unknown => Span::styled(
                        if tr.is_ru() {
                            "  CIRCL: Не найден в базе известных чистых файлов"
                        } else {
                            "  CIRCL: Not in known-good database"
                        },
                        Style::default().fg(theme.muted),
                    ),
                    CirclStatus::Error(err) => Span::styled(
                        format!("  CIRCL: {err}"),
                        Style::default().fg(theme.warning),
                    ),
                };
                lines.push(Line::from(circl_line));

                let vt_span = match &rep.virustotal {
                    VtStatus::Found {
                        malicious,
                        suspicious,
                        harmless,
                        undetected,
                        label,
                    } => {
                        let total = malicious + suspicious + harmless + undetected;
                        let lbl = label.as_deref().unwrap_or("—");
                        Span::styled(
                            format!(
                                "  VirusTotal: {malicious}/{total} malicious ({suspicious} susp) · {lbl}"
                            ),
                            Style::default().fg(if *malicious > 0 {
                                theme.critical
                            } else {
                                theme.success
                            }),
                        )
                    }
                    VtStatus::NotFound => Span::styled(
                        if tr.is_ru() {
                            "  VirusTotal: Хэш не найден"
                        } else {
                            "  VirusTotal: Hash not found"
                        },
                        Style::default().fg(theme.muted),
                    ),
                    VtStatus::NotConfigured => Span::styled(
                        if tr.is_ru() {
                            "  VirusTotal: не настроен (задай VT_API_KEY для проверки)"
                        } else {
                            "  VirusTotal: not configured (set VT_API_KEY to enable)"
                        },
                        Style::default().fg(theme.dim),
                    ),
                    VtStatus::Error(err) => Span::styled(
                        format!("  VirusTotal: {err}"),
                        Style::default().fg(theme.warning),
                    ),
                };
                lines.push(Line::from(vt_span));
            }
            Err(err) => {
                lines.push(Line::from(Span::styled(
                    format!("  {err}"),
                    Style::default().fg(theme.warning),
                )));
            }
        }
    }

    frame.render_widget(Paragraph::new(lines).wrap(Wrap { trim: false }), rows[0]);

    let footer = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(rows[1]);
    frame.render_widget(
        Paragraph::new("─".repeat(usize::from(footer[0].width)))
            .style(Style::default().fg(theme.border_muted)),
        footer[0],
    );
    frame.render_widget(
        Paragraph::new(Span::styled(
            tr.threat_modal_actions(),
            Style::default()
                .fg(theme.success)
                .add_modifier(Modifier::BOLD),
        ))
        .alignment(Alignment::Center),
        footer[1],
    );
}

fn render_confirm_delete_modal(
    frame: &mut Frame,
    id: &str,
    filename: &str,
    app: &mut App,
    area: Rect,
) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let w = area.width.saturating_sub(4).min(64);
    let popup = centered_fixed(w, 9, area);
    app.hitboxes.modal_area = popup;
    frame.render_widget(Clear, popup);

    let short_id: String = id.chars().take(8).collect();
    let lines = vec![
        Line::from(Span::styled(
            if tr.is_ru() {
                "Удалить файл из карантина НАВСЕГДА? Восстановить его будет нельзя."
            } else {
                "Permanently delete this quarantined file? This cannot be undone."
            },
            Style::default().fg(t.critical).add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
        Line::from(Span::styled(
            format!("ID {short_id} · {}", sanitize_display(filename)),
            Style::default().fg(t.text),
        )),
        Line::raw(""),
        Line::from(Span::styled(
            if tr.is_ru() {
                "[y / Enter] Да, удалить навсегда     [n / Esc] Отмена"
            } else {
                "[y / Enter] Yes, delete permanently     [n / Esc] Cancel"
            },
            Style::default().fg(t.warning),
        )),
    ];

    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(Span::styled(
                    if tr.is_ru() {
                        " ⚠ Подтверждение удаления "
                    } else {
                        " ⚠ Confirm Permanent Delete "
                    },
                    Style::default().fg(t.critical).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::horizontal(1))
                .style(Style::default().bg(t.status_bg))
                .border_style(Style::default().fg(t.critical)),
        ),
        popup,
    );
}

fn render_allowlist_modal(frame: &mut Frame, selected: usize, app: &mut App, area: Rect) {
    let t = app.theme;
    let tr = Tr(app.config.language);
    let w = area.width.saturating_sub(4).min(80);
    let h = area.height.saturating_sub(4).min(18);
    let popup = centered_fixed(w, h, area);
    app.hitboxes.modal_area = popup;
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            if tr.is_ru() {
                format!(
                    " ◆ Белый список · доверенные SHA-256 ({}) ",
                    app.config.trusted_hashes.len()
                )
            } else {
                format!(
                    " ◆ Allowlist · Trusted SHA-256 Hashes ({}) ",
                    app.config.trusted_hashes.len()
                )
            },
            Style::default()
                .fg(t.accent_soft)
                .add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.status_bg))
        .border_style(Style::default().fg(t.border_accent));

    let inner = block.inner(popup);
    frame.render_widget(block, popup);

    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Min(4), Constraint::Length(2)])
        .split(inner);

    if app.config.trusted_hashes.is_empty() {
        frame.render_widget(
            Paragraph::new(if tr.is_ru() {
                "Белый список пуст.\nНажми [a] на ложно сработавшем файле, чтобы добавить его SHA-256 в доверенные."
            } else {
                "Allowlist is empty.\nPress [a] on a verified false positive to trust its exact SHA-256 hash."
            })
            .style(Style::default().fg(t.muted))
            .alignment(Alignment::Center)
            .wrap(Wrap { trim: false }),
            rows[0],
        );
    } else {
        let items: Vec<ListItem> = app
            .config
            .trusted_hashes
            .iter()
            .map(|h| {
                let short: String = h.sha256.chars().take(16).collect();
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{short}…  "), Style::default().fg(t.accent_soft)),
                    Span::styled(sanitize_display(&h.label), Style::default().fg(t.text)),
                ]))
            })
            .collect();
        let mut state = ListState::default();
        state.select(Some(selected.min(items.len() - 1)));
        let list = List::new(items)
            .highlight_style(
                Style::default()
                    .bg(t.selected_bg)
                    .add_modifier(Modifier::BOLD),
            )
            .highlight_symbol("▸ ");
        frame.render_stateful_widget(list, rows[0], &mut state);
    }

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
                "[d] Удалить из белого списка     [Esc] Закрыть"
            } else {
                "[d] Revoke selected hash     [Esc] Close"
            },
            Style::default().fg(t.success),
        ))
        .alignment(Alignment::Center),
        footer[1],
    );
}

fn severity_color(s: Severity, t: Theme) -> Color {
    match s {
        Severity::Critical => t.critical,
        Severity::High => t.error,
        Severity::Medium => t.warning,
        Severity::Low => t.accent_soft,
    }
}

fn truncate_left(s: &str, max_chars: usize) -> String {
    if max_chars < 4 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let tail: String = s.chars().skip(count - (max_chars - 1)).collect();
    format!("…{tail}")
}

fn truncate_right(s: &str, max_chars: usize) -> String {
    if max_chars < 4 {
        return String::new();
    }
    let count = s.chars().count();
    if count <= max_chars {
        return s.to_string();
    }
    let head: String = s.chars().take(max_chars - 1).collect();
    format!("{head}…")
}
