//! `oh-my-pi`-inspired Ratatui renderer:
//! - Semantic theme tokens (`Tokyo Night`, `Catppuccin Mocha`, `Nord`, `Rosé Pine`)
//! - Calm surface hierarchy with breathing room and focus rings
//! - Smooth Braille spinner, Command Palette overlay (`Ctrl+K` / `/`), segmented bottom status bar

use crate::config::{Config, PowerProfile};
use crate::engine::Severity;
use crate::tui::state::{App, Modal, Tab};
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

pub fn render(frame: &mut Frame, app: &App) {
    let area = frame.area();
    let t = app.theme;

    // Subtle full-screen dark surface backdrop
    frame.render_widget(
        Block::default().style(Style::default().bg(t.surface_bg).fg(t.text)),
        area,
    );

    let chunks = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(2), // Clean minimal top bar (brand + tabs + quick badges)
            Constraint::Min(10),   // Main airy workspace
            Constraint::Length(1), // Status toast line
            Constraint::Length(1), // Powerline-style segmented status dock
        ])
        .split(area);

    render_top_bar(frame, app, chunks[0]);

    // Add gentle horizontal breathing room around workspace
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

    match &app.modal {
        Modal::None => {}
        Modal::CustomPathInput(buf) => render_path_modal(frame, buf, t, area),
        Modal::ThreatDetails => render_threat_modal(frame, app, area),
        Modal::CommandPalette { query, selected } => {
            render_palette_modal(frame, query, *selected, t, area);
        }
    }
}

fn spinner(app: &App) -> &'static str {
    let idx = usize::try_from(app.tick).unwrap_or(0) % SPINNER_FRAMES.len();
    SPINNER_FRAMES[idx]
}

fn render_top_bar(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([Constraint::Length(1), Constraint::Length(1)])
        .split(area);

    let mut spans = vec![
        Span::raw(" "),
        Span::styled(
            " ◆ aintivirus ",
            Style::default()
                .fg(t.badge_fg)
                .bg(t.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled("  ", Style::default().bg(t.status_bg)),
    ];

    for tab in Tab::ALL {
        let active = app.tab == tab;
        let mut label = format!("{} {}", tab.index() + 1, tab.title());
        if tab == Tab::Scanner && !app.threats.is_empty() {
            let _ = write!(label, " · {}", app.threats.len());
        } else if tab == Tab::Quarantine && !app.quarantine_records.is_empty() {
            let _ = write!(label, " · {}", app.quarantine_records.len());
        } else if tab == Tab::Guard && app.guard_active {
            label.push_str(" ●");
        }

        if active {
            spans.push(Span::styled(
                format!(" {label} "),
                Style::default()
                    .fg(t.accent_soft)
                    .bg(t.selected_bg)
                    .add_modifier(Modifier::BOLD),
            ));
        } else {
            spans.push(Span::styled(
                format!(" {label} "),
                Style::default().fg(t.muted).bg(t.status_bg),
            ));
        }
        spans.push(Span::styled(" ", Style::default().bg(t.status_bg)));
    }

    frame.render_widget(
        Paragraph::new(Line::from(spans)).style(Style::default().bg(t.status_bg)),
        rows[0],
    );

    // Thin hairline divider underneath header
    let rule = "─".repeat(usize::from(area.width));
    frame.render_widget(
        Paragraph::new(rule).style(Style::default().fg(t.border_muted).bg(t.surface_bg)),
        rows[1],
    );
}

fn render_scanner(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(8), // Hero scan deck + sparkline
            Constraint::Length(1), // Breathing spacer
            Constraint::Min(8),    // Threat findings list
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
        0.04
    } else {
        0.0
    };

    let card_title = if app.scanning {
        format!(
            " {} Scanning · {} ",
            spinner(app),
            app.config.power_profile.label()
        )
    } else {
        " ◆ Scanner Overview ".to_string()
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
            t.border_accent
        } else {
            t.border_muted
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

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Target   ", Style::default().fg(t.dim)),
            Span::styled(&app.scan_target_label, Style::default().fg(t.text)),
        ])),
        inner_rows[0],
    );

    let threat_color = if stats.threats_found > 0 {
        t.critical
    } else {
        t.success
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Scanned  ", Style::default().fg(t.dim)),
            Span::styled(
                stats.files_scanned.to_string(),
                Style::default()
                    .fg(t.accent_soft)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled("   Cached ", Style::default().fg(t.dim)),
            Span::styled(
                stats.files_cached.to_string(),
                Style::default().fg(t.success),
            ),
            Span::styled("   Skipped ", Style::default().fg(t.dim)),
            Span::styled(
                stats.files_skipped.to_string(),
                Style::default().fg(t.muted),
            ),
            Span::styled("   Threats ", Style::default().fg(t.dim)),
            Span::styled(
                stats.threats_found.to_string(),
                Style::default()
                    .fg(threat_color)
                    .add_modifier(Modifier::BOLD),
            ),
            Span::styled(
                format!("   {:.1}s", stats.elapsed_ms as f64 / 1000.0),
                Style::default().fg(t.dim),
            ),
        ])),
        inner_rows[1],
    );

    let cur_file = if stats.current_file.is_empty() {
        String::from("waiting for command · [s] Quick Scan · [f] Custom Path · [Ctrl+K] Palette")
    } else {
        truncate_left(
            &stats.current_file,
            usize::from(inner_rows[2].width).saturating_sub(10),
        )
    };
    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::styled("Current  ", Style::default().fg(t.dim)),
            Span::styled(cur_file, Style::default().fg(t.muted)),
        ])),
        inner_rows[2],
    );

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
                " {:.0}% · {processed}/{} files ",
                ratio * 100.0,
                stats.files_seen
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
                    format!(
                        " ⚡ Activity ({} workers) ",
                        app.config.power_profile.worker_threads()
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

    // Bottom: Findings surface
    let list_block = Block::default()
        .title(Span::styled(
            format!(" Detected Threats ({}) ", app.threats.len()),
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
        .padding(Padding::new(1, 1, 1, 0))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(if app.threats.is_empty() {
            t.border_muted
        } else {
            t.critical
        }));

    if app.threats.is_empty() {
        let lines = if app.scanning {
            vec![
                Line::from(Span::styled(
                    format!("{} Scanning on macOS Efficiency cores...", spinner(app)),
                    Style::default()
                        .fg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                )),
                Line::raw(""),
                Line::from(Span::styled(
                    "No threats detected so far · Disk I/O throttled for silent operation",
                    Style::default().fg(t.muted),
                )),
            ]
        } else {
            vec![
                Line::from(Span::styled(
                    "✓ System Clean",
                    Style::default().fg(t.success).add_modifier(Modifier::BOLD),
                )),
                Line::raw(""),
                Line::from(vec![
                    Span::styled(
                        "[s]",
                        Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" Quick macOS Scan   ", Style::default().fg(t.muted)),
                    Span::styled(
                        "[f]",
                        Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" Custom Path   ", Style::default().fg(t.muted)),
                    Span::styled(
                        "[g]",
                        Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" Toggle Guard   ", Style::default().fg(t.muted)),
                    Span::styled(
                        "[Ctrl+K]",
                        Style::default().fg(t.accent).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(" Command Palette", Style::default().fg(t.muted)),
                ]),
            ]
        };
        frame.render_widget(
            Paragraph::new(lines)
                .alignment(Alignment::Center)
                .block(list_block),
            rows[2],
        );
    } else {
        let items: Vec<ListItem> = app
            .threats
            .iter()
            .map(|f| {
                let sev_color = severity_color(f.severity, t);
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {:<4} ", f.severity.label()),
                        Style::default()
                            .fg(t.badge_fg)
                            .bg(sev_color)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(
                        format!(" {:<9} ", f.layer.label()),
                        Style::default().fg(t.warning),
                    ),
                    Span::styled(
                        format!("{}  ", f.rule_name),
                        Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(f.path.display().to_string(), Style::default().fg(t.muted)),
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

fn render_persistence(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(54),
            Constraint::Length(1),
            Constraint::Percentage(46),
        ])
        .split(area);

    let title = if app.persistence_loading {
        format!(" {} Auditing macOS Startup Items... ", spinner(app))
    } else {
        format!(
            " ◆ LaunchAgents · LaunchDaemons · Shell Hooks ({}) ",
            app.persistence_items.len()
        )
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

    if app.persistence_items.is_empty() {
        frame.render_widget(
            Paragraph::new("Press [r] to run macOS Persistence Audit.")
                .style(Style::default().fg(t.muted))
                .alignment(Alignment::Center)
                .block(list_block),
            cols[0],
        );
    } else {
        let items: Vec<ListItem> = app
            .persistence_items
            .iter()
            .map(|item| {
                let (badge, color) = match item.severity {
                    Some(s) => (s.label(), severity_color(s, t)),
                    None => ("OK", t.success),
                };
                ListItem::new(Line::from(vec![
                    Span::styled(
                        format!(" {badge:<4} "),
                        Style::default()
                            .fg(t.badge_fg)
                            .bg(color)
                            .add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(format!(" {} ", item.label), Style::default().fg(t.text)),
                    Span::styled(format!("· {}", item.kind), Style::default().fg(t.dim)),
                ]))
            })
            .collect();

        let mut state = ListState::default();
        state.select(Some(
            app.persistence_idx
                .min(app.persistence_items.len().saturating_sub(1)),
        ));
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
        .title(Span::styled(" Inspector ", Style::default().fg(t.muted)))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::new(1, 1, 1, 0))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(t.border_muted));

    if let Some(item) = app.persistence_items.get(app.persistence_idx) {
        let mut lines = vec![
            Line::from(vec![
                Span::styled("Label     ", Style::default().fg(t.dim)),
                Span::styled(
                    &item.label,
                    Style::default()
                        .fg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ),
            ]),
            Line::from(vec![
                Span::styled("Kind      ", Style::default().fg(t.dim)),
                Span::styled(&item.kind, Style::default().fg(t.text)),
            ]),
            Line::from(vec![
                Span::styled("RunAtLoad ", Style::default().fg(t.dim)),
                Span::styled(
                    if item.run_at_load { "Yes" } else { "No" },
                    Style::default().fg(t.text),
                ),
            ]),
            Line::from(vec![
                Span::styled("Plist     ", Style::default().fg(t.dim)),
                Span::styled(
                    item.plist_path.display().to_string(),
                    Style::default().fg(t.muted),
                ),
            ]),
            Line::raw(""),
            Line::from(Span::styled("Command", Style::default().fg(t.dim))),
            Line::from(Span::styled(&item.command, Style::default().fg(t.text))),
            Line::raw(""),
        ];

        if item.findings.is_empty() {
            lines.push(Line::from(Span::styled(
                "✓ No suspicious persistence indicators found",
                Style::default().fg(t.success),
            )));
        } else {
            lines.push(Line::from(Span::styled(
                "⚠ Flagged Indicators",
                Style::default().fg(t.critical).add_modifier(Modifier::BOLD),
            )));
            for f in &item.findings {
                lines.push(Line::from(Span::styled(
                    format!("  • {f}"),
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
            Paragraph::new("Select an entry to inspect its launch command.")
                .style(Style::default().fg(t.muted))
                .block(detail_block),
            cols[2],
        );
    }
}

fn render_guard(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let rows = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Length(5),
            Constraint::Length(1),
            Constraint::Min(6),
        ])
        .split(area);

    let status_text = if app.guard_active {
        let watched: Vec<String> = app
            .guard_paths
            .iter()
            .map(|p| p.display().to_string())
            .collect();
        vec![
            Line::from(vec![
                Span::styled(
                    "● ACTIVE ",
                    Style::default().fg(t.success).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "macOS FSEvents · Eco E-core QoS · ~0% idle CPU",
                    Style::default().fg(t.text),
                ),
            ]),
            Line::from(vec![
                Span::styled("Watching  ", Style::default().fg(t.dim)),
                Span::styled(watched.join("  ·  "), Style::default().fg(t.accent_soft)),
            ]),
        ]
    } else {
        vec![
            Line::from(vec![
                Span::styled(
                    "○ STOPPED ",
                    Style::default().fg(t.warning).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    "Press [g] to enable live FSEvents Guard",
                    Style::default().fg(t.text),
                ),
            ]),
            Line::from(Span::styled(
                "Silently scans new downloads in ~/Downloads & ~/Desktop without waking fans.",
                Style::default().fg(t.muted),
            )),
        ]
    };

    frame.render_widget(
        Paragraph::new(status_text).block(
            Block::default()
                .title(Span::styled(
                    " ◆ Real-Time Guard ",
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

    let log_block = Block::default()
        .title(Span::styled(
            format!(" Event Stream ({}) ", app.guard_logs.len()),
            Style::default().fg(t.muted),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::horizontal(1))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(t.border_muted));

    if app.guard_logs.is_empty() {
        frame.render_widget(
            Paragraph::new(
                "No Guard events yet. New files in watched folders appear here automatically.",
            )
            .style(Style::default().fg(t.muted))
            .alignment(Alignment::Center)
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
                    ("THREAT", t.critical)
                } else {
                    ("CLEAN ", t.success)
                };
                ListItem::new(Line::from(vec![
                    Span::styled(format!("{ts} "), Style::default().fg(t.dim)),
                    Span::styled(
                        format!("[{tag}] "),
                        Style::default().fg(color).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(&e.message, Style::default().fg(t.text)),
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

fn render_quarantine(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let block = Block::default()
        .title(Span::styled(
            format!(
                " ◆ Encrypted Quarantine Vault · ChaCha20-Poly1305 ({} items) ",
                app.quarantine_records.len()
            ),
            Style::default().fg(t.text).add_modifier(Modifier::BOLD),
        ))
        .borders(Borders::ALL)
        .border_type(BorderType::Rounded)
        .padding(Padding::new(1, 1, 1, 0))
        .style(Style::default().bg(t.surface_bg))
        .border_style(Style::default().fg(t.border_accent));

    if app.quarantine_records.is_empty() {
        frame.render_widget(
            Paragraph::new(vec![
                Line::from(Span::styled("Vault is empty", Style::default().fg(t.success).add_modifier(Modifier::BOLD))),
                Line::raw(""),
                Line::from(Span::styled(
                    "Press [Q] on any detected threat to encrypt (ChaCha20-Poly1305) and isolate it safely.",
                    Style::default().fg(t.muted),
                )),
                Line::from(Span::styled(
                    "Files can be restored anytime with verified SHA-256 integrity.",
                    Style::default().fg(t.dim),
                )),
            ])
            .alignment(Alignment::Center)
            .block(block),
            area,
        );
        return;
    }

    let items: Vec<ListItem> = app
        .quarantine_records
        .iter()
        .map(|r| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!(" {} ", &r.id[..8.min(r.id.len())]),
                    Style::default()
                        .fg(t.badge_fg)
                        .bg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ),
                Span::styled(format!(" {} ", r.rule_name), Style::default().fg(t.warning)),
                Span::styled(
                    format!("({} B)  ", r.size_bytes),
                    Style::default().fg(t.dim),
                ),
                Span::styled(
                    r.original_path.display().to_string(),
                    Style::default().fg(t.text),
                ),
            ]))
        })
        .collect();

    let mut state = ListState::default();
    state.select(Some(
        app.quarantine_idx
            .min(app.quarantine_records.len().saturating_sub(1)),
    ));
    let list = List::new(items)
        .block(block)
        .highlight_style(
            Style::default()
                .bg(t.selected_bg)
                .add_modifier(Modifier::BOLD),
        )
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, area, &mut state);
}

fn render_settings(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage(55),
            Constraint::Length(1),
            Constraint::Percentage(45),
        ])
        .split(area);

    let entries = [
        (
            "Power Profile",
            app.config.power_profile.label().to_string(),
            "Eco (E-cores, quiet) -> Balanced -> Turbo",
        ),
        (
            "Color Theme",
            app.theme.name.to_string(),
            "Tokyo Night / Catppuccin Mocha / Nord / Rosé Pine (hotkey: t)",
        ),
        (
            "Incremental Clean Cache",
            if app.config.use_scan_cache {
                "ENABLED (skips unchanged files)".into()
            } else {
                "DISABLED".into()
            },
            "Repeat scans finish in seconds",
        ),
        (
            "Max File Size Limit",
            format!("{} MB", app.config.max_file_size_mb),
            "Cycle 25 / 50 / 100 / 200 MB",
        ),
        (
            "Heuristic Sensitivity",
            format!("{}/100 threshold", app.config.heuristic_threshold),
            "50 (Strict) / 65 (Balanced) / 80 (Quiet)",
        ),
        (
            "Update Threat Databases",
            if app.updating_db {
                format!("{} Syncing...", spinner(app))
            } else {
                "Press Enter to sync MalwareBazaar SHA-256".into()
            },
            "HTTPS-only (rustls), atomic swap",
        ),
    ];

    let items: Vec<ListItem> = entries
        .iter()
        .map(|(k, v, hint)| {
            ListItem::new(vec![
                Line::from(vec![
                    Span::styled(
                        format!("{k:<25}"),
                        Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                    ),
                    Span::styled(v, Style::default().fg(t.accent_soft)),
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
                    " ◆ Settings (auto-saved) ",
                    Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::new(1, 1, 1, 0))
                .style(Style::default().bg(t.surface_bg))
                .border_style(Style::default().fg(t.border_accent)),
        )
        .highlight_style(Style::default().bg(t.selected_bg))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, cols[0], &mut state);

    let hardening_info = vec![
        Line::from(Span::styled(
            "Internal Hardening Guarantees",
            Style::default().fg(t.success).add_modifier(Modifier::BOLD),
        )),
        Line::raw(""),
        Line::from(Span::styled(
            " ✓ Pure Rust · #![deny(unsafe_code)]",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ overflow-checks = true in release",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ macOS E-core QoS + IOPOL_THROTTLE",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ O_NOFOLLOW | O_NONBLOCK reads",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ ChaCha20-Poly1305 vault (0700/0600)",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ Zeroize vault keys in memory",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ rustls HTTPS-only validated feeds",
            Style::default().fg(t.text),
        )),
        Line::from(Span::styled(
            " ✓ Zero shell calls · zero telemetry",
            Style::default().fg(t.text),
        )),
        Line::raw(""),
        Line::from(Span::styled("Storage Paths", Style::default().fg(t.dim))),
        Line::from(Span::styled(
            format!(" {}", Config::config_path().display()),
            Style::default().fg(t.muted),
        )),
        Line::from(Span::styled(
            format!(" {}", Config::quarantine_dir().display()),
            Style::default().fg(t.muted),
        )),
    ];

    frame.render_widget(
        Paragraph::new(hardening_info)
            .wrap(Wrap { trim: false })
            .block(
                Block::default()
                    .title(Span::styled(
                        " Security Architecture ",
                        Style::default().fg(t.success),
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
    let hint = match app.tab {
        Tab::Scanner => {
            "[s] Quick Scan  [f] Path  [Enter] Inspect  [Q] Quarantine  [Ctrl+K] Palette"
        }
        Tab::Persistence => "[r] Refresh Audit  [j/k] Navigate  [Ctrl+K] Palette",
        Tab::Guard => "[g] Toggle Guard  [Q] Quarantine Threat  [Ctrl+K] Palette",
        Tab::Quarantine => "[r] Restore (SHA-256)  [d] Delete Permanently  [Ctrl+K] Palette",
        Tab::Settings => "[Enter/Space] Toggle  [t] Theme  [p] Power  [Ctrl+K] Palette",
    };

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(48), Constraint::Percentage(52)])
        .split(area);

    frame.render_widget(
        Paragraph::new(Line::from(vec![
            Span::raw(" "),
            Span::styled(&app.status_message, Style::default().fg(t.accent_soft)),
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

fn render_status_dock(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let profile_color = match app.config.power_profile {
        PowerProfile::Eco => t.success,
        PowerProfile::Balanced => t.warning,
        PowerProfile::Turbo => t.critical,
    };

    let left_spans = vec![
        Span::styled(
            format!(" ⚡ {} ", app.config.power_profile.short_label()),
            Style::default()
                .fg(t.badge_fg)
                .bg(profile_color)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(
            if app.guard_active {
                " ● GUARD "
            } else {
                " ○ GUARD "
            },
            Style::default()
                .fg(if app.guard_active { t.success } else { t.dim })
                .bg(t.selected_bg),
        ),
        Span::styled(
            format!("  RAM {:.1} MB ", app.rss_mb),
            Style::default().fg(t.accent_soft).bg(t.status_bg),
        ),
        Span::styled("│", Style::default().fg(t.border_muted).bg(t.status_bg)),
        Span::styled(
            if app.updating_db {
                format!(" {} updating signatures... ", spinner(app))
            } else {
                format!(
                    " {} hashes · {} YARA ",
                    app.engine.hash_count(),
                    app.engine.yara_rule_count()
                )
            },
            Style::default().fg(t.muted).bg(t.status_bg),
        ),
    ];

    let right_spans = vec![
        Span::styled(
            format!("{}  ", app.theme.name),
            Style::default().fg(t.dim).bg(t.status_bg),
        ),
        Span::styled(
            " Ctrl+K ",
            Style::default()
                .fg(t.badge_fg)
                .bg(t.accent)
                .add_modifier(Modifier::BOLD),
        ),
        Span::styled(" palette  ", Style::default().fg(t.muted).bg(t.status_bg)),
        Span::styled("t", Style::default().fg(t.accent_soft).bg(t.status_bg)),
        Span::styled(" theme  ", Style::default().fg(t.dim).bg(t.status_bg)),
        Span::styled("q", Style::default().fg(t.accent_soft).bg(t.status_bg)),
        Span::styled(" quit ", Style::default().fg(t.dim).bg(t.status_bg)),
    ];

    let cols = Layout::default()
        .direction(Direction::Horizontal)
        .constraints([Constraint::Percentage(60), Constraint::Percentage(40)])
        .split(area);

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

fn render_palette_modal(frame: &mut Frame, query: &str, selected: usize, t: Theme, area: Rect) {
    let popup = centered_rect(64, 58, area);
    frame.render_widget(Clear, popup);

    let block = Block::default()
        .title(Span::styled(
            " ◆ Command Palette ",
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
                    "Type to filter commands..."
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

    let matches = App::filtered_palette_items(query);
    let items: Vec<ListItem> = matches
        .iter()
        .map(|item| {
            ListItem::new(Line::from(vec![
                Span::styled(
                    format!("{:<32}", item.label),
                    Style::default().fg(t.text).add_modifier(Modifier::BOLD),
                ),
                Span::styled(
                    format!(" {:<8} ", item.shortcut),
                    Style::default().fg(t.accent_soft),
                ),
                Span::styled(item.hint, Style::default().fg(t.dim)),
            ]))
        })
        .collect();

    let mut state = ListState::default();
    if !items.is_empty() {
        state.select(Some(selected.min(items.len() - 1)));
    }
    let list = List::new(items)
        .highlight_style(Style::default().bg(t.selected_bg))
        .highlight_symbol("▸ ");
    frame.render_stateful_widget(list, rows[2], &mut state);
}

fn render_path_modal(frame: &mut Frame, input: &str, t: Theme, area: Rect) {
    let popup = centered_rect(64, 24, area);
    frame.render_widget(Clear, popup);
    let content = vec![
        Line::from(Span::styled(
            "Enter file or directory path to scan (supports ~):",
            Style::default().fg(t.muted),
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
            "[Enter] Start Scan    [Esc] Cancel",
            Style::default().fg(t.dim),
        )),
    ];
    frame.render_widget(
        Paragraph::new(content).block(
            Block::default()
                .title(Span::styled(
                    " ◆ Scan Custom Path ",
                    Style::default()
                        .fg(t.accent_soft)
                        .add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::new(1, 1, 1, 0))
                .style(Style::default().bg(t.status_bg))
                .border_style(Style::default().fg(t.border_accent)),
        ),
        popup,
    );
}

fn render_threat_modal(frame: &mut Frame, app: &App, area: Rect) {
    let t = app.theme;
    let Some(f) = app.threats.get(app.threat_idx) else {
        return;
    };
    let popup = centered_rect(76, 56, area);
    frame.render_widget(Clear, popup);

    let lines = vec![
        Line::from(vec![
            Span::styled("Severity  ", Style::default().fg(t.dim)),
            Span::styled(
                format!(" {} · score {}/100 ", f.severity.label(), f.score),
                Style::default()
                    .fg(t.badge_fg)
                    .bg(severity_color(f.severity, t))
                    .add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("Layer     ", Style::default().fg(t.dim)),
            Span::styled(f.layer.label(), Style::default().fg(t.warning)),
        ]),
        Line::from(vec![
            Span::styled("Rule      ", Style::default().fg(t.dim)),
            Span::styled(
                &f.rule_name,
                Style::default().fg(t.text).add_modifier(Modifier::BOLD),
            ),
        ]),
        Line::from(vec![
            Span::styled("File      ", Style::default().fg(t.dim)),
            Span::styled(f.path.display().to_string(), Style::default().fg(t.text)),
        ]),
        Line::from(vec![
            Span::styled("SHA-256   ", Style::default().fg(t.dim)),
            Span::styled(&f.sha256, Style::default().fg(t.accent_soft)),
        ]),
        Line::raw(""),
        Line::from(Span::styled("Why flagged", Style::default().fg(t.dim))),
        Line::from(Span::styled(&f.description, Style::default().fg(t.text))),
        Line::raw(""),
        Line::from(Span::styled(
            "[Q] Encrypt & Quarantine (ChaCha20-Poly1305)    [Esc / Enter] Close",
            Style::default().fg(t.success),
        )),
    ];

    frame.render_widget(
        Paragraph::new(lines).wrap(Wrap { trim: false }).block(
            Block::default()
                .title(Span::styled(
                    " ⚠ Threat Inspector ",
                    Style::default().fg(t.critical).add_modifier(Modifier::BOLD),
                ))
                .borders(Borders::ALL)
                .border_type(BorderType::Rounded)
                .padding(Padding::new(1, 1, 1, 0))
                .style(Style::default().bg(t.status_bg))
                .border_style(Style::default().fg(t.critical)),
        ),
        popup,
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

fn centered_rect(percent_x: u16, percent_y: u16, r: Rect) -> Rect {
    let vert = Layout::default()
        .direction(Direction::Vertical)
        .constraints([
            Constraint::Percentage((100 - percent_y) / 2),
            Constraint::Percentage(percent_y),
            Constraint::Percentage((100 - percent_y) / 2),
        ])
        .split(r);

    Layout::default()
        .direction(Direction::Horizontal)
        .constraints([
            Constraint::Percentage((100 - percent_x) / 2),
            Constraint::Percentage(percent_x),
            Constraint::Percentage((100 - percent_x) / 2),
        ])
        .split(vert[1])[1]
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
