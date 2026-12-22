//! `aintivirus` CLI and interactive TUI entry point (localized RU/EN, ANSI/BiDi sanitized).

use aintivirus::ai_shield::{self, AiSurface};
use aintivirus::bench;
use aintivirus::config::{Config, PowerProfile};
use aintivirus::daemon;
use aintivirus::engine::{ScanEngine, ScanEvent};
use aintivirus::i18n::Tr;
use aintivirus::persistence;
use aintivirus::platform::{self, sanitize_display};
use aintivirus::quarantine::QuarantineVault;
use aintivirus::reputation::{self, CirclStatus, VtStatus};
use aintivirus::tui;
use aintivirus::updater;
use aintivirus::watcher::{self, WatchEvent};
use clap::{Parser, Subcommand, ValueEnum};
use sha2::{Digest, Sha256};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock, mpsc};

#[derive(Debug, Parser)]
#[command(
    name = "aintivirus",
    version,
    about = "Ultra-lightweight, internally hardened terminal antivirus for macOS"
)]
struct Cli {
    #[command(subcommand)]
    command: Option<Command>,
}

#[derive(Debug, Clone, Copy, ValueEnum)]
enum CliProfile {
    Eco,
    Balanced,
    Turbo,
}

impl From<CliProfile> for PowerProfile {
    fn from(p: CliProfile) -> Self {
        match p {
            CliProfile::Eco => Self::Eco,
            CliProfile::Balanced => Self::Balanced,
            CliProfile::Turbo => Self::Turbo,
        }
    }
}

#[derive(Debug, Subcommand)]
enum Command {
    /// Launch the interactive First-Run Setup Wizard & Tutorial
    Setup,
    /// Scan one or more files/folders (defaults to Quick macOS Scan if no paths given)
    Scan {
        /// Paths to scan
        paths: Vec<PathBuf>,
        /// Resource profile: eco (E-cores), balanced, or turbo
        #[arg(long, value_enum)]
        profile: Option<CliProfile>,
        /// Disable incremental clean-file cache for this scan
        #[arg(long)]
        no_cache: bool,
        /// Output findings as JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit macOS LaunchAgents, LaunchDaemons, Crontab, shell hooks, browser hosts & MCP servers
    Audit {
        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },
    /// Audit Vibe-Coding & AI surfaces: MCP server configs, agent rules/skills, npm & git hooks
    #[command(alias = "mcp")]
    AiAudit {
        /// Optional project directory to audit (also checks .mcp.json, CLAUDE.md, .cursorrules, package.json, .git/hooks)
        path: Option<PathBuf>,
        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage the 24/7 macOS background Guard service (launchd — works even when terminal is closed)
    Guard {
        #[command(subcommand)]
        action: GuardCmd,
    },
    /// Run lightweight FSEvents Guard in the terminal
    Watch {
        /// Only log detected threats (recommended for background services / launchd logs)
        #[arg(long)]
        threats_only: bool,
        /// Send native macOS Notification Center alerts when threats are detected
        #[arg(long)]
        notify: bool,
    },
    /// Download fresh open-source malware hashes & YARA Forge rules over HTTPS
    Update,
    /// Zero-upload SHA-256 reputation check via CIRCL HashLookup (+ optional VirusTotal)
    Lookup {
        /// File path or 64-character hex SHA-256 digest
        target: String,
        /// Output as JSON
        #[arg(long)]
        json: bool,
    },
    /// Manage the encrypted ChaCha20-Poly1305 quarantine vault
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
    },
    /// Manage trusted SHA-256 allowlist entries
    Allowlist {
        #[command(subcommand)]
        action: AllowlistCmd,
    },
    /// Show Mac security health score, posture (SIP/Gatekeeper/FileVault), DB & RAM footprint
    #[command(alias = "doctor")]
    Status,
    /// Run reproducible TPR (detection), FPR (false-positive), speed & RAM benchmarks
    Bench {
        /// Clean macOS directory for false-positive & speed testing (defaults to /usr/bin)
        #[arg(long, default_value = "/usr/bin")]
        corpus: PathBuf,
        /// Output benchmark report as JSON
        #[arg(long)]
        json: bool,
    },
}

#[derive(Debug, Subcommand)]
enum QuarantineCmd {
    /// List quarantined items
    List,
    /// Decrypt, verify SHA-256, and restore an item by ID
    Restore { id: String },
    /// Permanently delete an item from the vault
    Delete { id: String },
}

#[derive(Debug, Subcommand)]
enum AllowlistCmd {
    /// List trusted SHA-256 hashes
    List,
    /// Remove a trusted SHA-256 hash by prefix or full digest
    Remove { sha256: String },
}

#[derive(Debug, Subcommand)]
enum GuardCmd {
    /// Install & start 24/7 macOS launchd background Guard (survives closing terminal & reboots)
    Install,
    /// Stop & remove the 24/7 macOS launchd background Guard
    Uninstall,
    /// Check whether 24/7 macOS launchd background Guard is installed and running
    Status,
}

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut config = Config::load();
    let tr = Tr(config.language);

    match cli.command {
        None => run_tui_entry(config, false),
        Some(Command::Setup) => run_tui_entry(config, true),
        Some(Command::Scan {
            paths,
            profile,
            no_cache,
            json,
        }) => {
            if let Some(p) = profile {
                config.power_profile = p.into();
            }
            if no_cache {
                config.use_scan_cache = false;
            }
            let engine = match ScanEngine::load() {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Engine error: {e}");
                    return ExitCode::from(2);
                }
            };

            let targets = if paths.is_empty() {
                Config::quick_scan_paths()
            } else {
                paths
            };

            let (tx, rx) = mpsc::channel();
            let cancel = Arc::new(AtomicBool::new(false));
            let stats = engine.scan_paths(&targets, &config, &cancel, &tx);

            let mut findings = Vec::new();
            while let Ok(ev) = rx.try_recv() {
                if let ScanEvent::Threat(f) = ev {
                    findings.push(f);
                }
            }

            if json {
                if let Ok(out) = serde_json::to_string_pretty(&findings) {
                    println!("{out}");
                }
            } else {
                for f in &findings {
                    println!(
                        "[{}] [{}] {} — {}\n    SHA-256: {}\n    {}:  {}",
                        tr.severity(f.severity),
                        tr.layer(f.layer),
                        sanitize_display(&f.rule_name),
                        sanitize_display(&f.path.display().to_string()),
                        f.sha256,
                        if tr.is_ru() {
                            "Причина"
                        } else {
                            "Detail "
                        },
                        sanitize_display(&tr.threat_description(f))
                    );
                }
                if tr.is_ru() {
                    println!(
                        "Готово за {} · проверено={} кэш={} пропущено={} угроз={} · RAM={}",
                        tr.fmt_secs(stats.elapsed_ms),
                        stats.files_scanned,
                        stats.files_cached,
                        stats.files_skipped,
                        stats.threats_found,
                        tr.fmt_ram(platform::current_rss_mb())
                    );
                } else {
                    println!(
                        "Done in {} · scanned={} cached={} skipped={} threats={} · RAM={}",
                        tr.fmt_secs(stats.elapsed_ms),
                        stats.files_scanned,
                        stats.files_cached,
                        stats.files_skipped,
                        stats.threats_found,
                        tr.fmt_ram(platform::current_rss_mb())
                    );
                }
            }

            if findings.is_empty() {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(Command::Audit { json }) => {
            let items = persistence::audit_macos_persistence();
            let flagged = items.iter().filter(|i| i.severity.is_some()).count();

            if json {
                if let Ok(out) = serde_json::to_string_pretty(&items) {
                    println!("{out}");
                }
            } else {
                for item in &items {
                    let badge = item.severity.map_or("OK  ", |s| tr.severity(s));
                    println!(
                        "[{badge}] ({}) {} -> {}",
                        tr.localize_persistence_kind(&item.kind),
                        sanitize_display(&item.label),
                        sanitize_display(&tr.translate_reason_text(&item.command))
                    );
                    for f in &item.findings {
                        println!(
                            "       ! {}",
                            sanitize_display(&tr.translate_reason_text(f))
                        );
                    }
                }
                if tr.is_ru() {
                    println!(
                        "Проверено элементов автозапуска: {} (подозрительных: {flagged})",
                        items.len()
                    );
                } else {
                    println!("Audited {} startup items ({flagged} flagged)", items.len());
                }
            }

            if flagged == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(Command::AiAudit { path, json }) => {
            let ws = path.or_else(|| std::env::current_dir().ok());
            let report = ai_shield::audit_ai_shield(ws.as_deref());
            if json {
                if let Ok(out) = serde_json::to_string_pretty(&report) {
                    println!("{out}");
                }
            } else {
                if tr.is_ru() {
                    println!(
                        "◆ aintivirus AI Shield — Аудит MCP, AI-агентов и хуков ({} MCP · {} правил/скиллов · {} хуков)",
                        report.mcp_servers_audited,
                        report.rules_and_skills_audited,
                        report.hooks_and_scripts_audited
                    );
                } else {
                    println!(
                        "◆ aintivirus AI Shield — MCP, Agent Rules & Hooks Audit ({} MCP · {} rules/skills · {} hooks)",
                        report.mcp_servers_audited,
                        report.rules_and_skills_audited,
                        report.hooks_and_scripts_audited
                    );
                }
                for item in &report.items {
                    // Always print MCP servers and hooks, plus any flagged rule/skill
                    if item.surface == AiSurface::AgentRuleOrSkill && item.severity.is_none() {
                        continue;
                    }
                    let tag = item
                        .severity
                        .map_or_else(|| "OK  ".to_string(), |s| tr.severity(s).to_string());
                    println!(
                        "[{tag}] ({}) {} -> {}",
                        sanitize_display(&item.client),
                        sanitize_display(&item.name),
                        sanitize_display(&item.summary)
                    );
                    for f in &item.findings {
                        println!("       ! {}", sanitize_display(f));
                    }
                }
                if tr.is_ru() {
                    println!(
                        "Итого проверено AI-объектов: {} (подозрительных: {})",
                        report.items.len(),
                        report.flagged_count
                    );
                } else {
                    println!(
                        "Total AI surfaces audited: {} (flagged: {})",
                        report.items.len(),
                        report.flagged_count
                    );
                }
            }

            if report.flagged_count == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(Command::Guard { action }) => match action {
            GuardCmd::Install => match daemon::install() {
                Ok(st) => {
                    if tr.is_ru() {
                        println!("✓ 24/7 фоновая защита macOS (launchd) установлена и запущена");
                        println!("  Служба:   {}", st.label);
                        println!(
                            "  Статус:   {}",
                            if st.running {
                                format!("РАБОТАЕТ (PID {})", st.pid.unwrap_or(0))
                            } else {
                                "ЗАГРУЖЕНА".into()
                            }
                        );
                        println!("  Plist:    {}", st.plist_path.display());
                        println!("  Лог:      {}", st.log_path.display());
                        println!(
                            "  Работает на E-ядрах даже после закрытия терминала и перезагрузки."
                        );
                    } else {
                        println!("✓ 24/7 macOS background Guard (launchd) installed & running");
                        println!("  Service:  {}", st.label);
                        println!(
                            "  Status:   {}",
                            if st.running {
                                format!("RUNNING (PID {})", st.pid.unwrap_or(0))
                            } else {
                                "LOADED".into()
                            }
                        );
                        println!("  Plist:    {}", st.plist_path.display());
                        println!("  Log:      {}", st.log_path.display());
                        println!(
                            "  Runs on macOS E-cores even after closing the terminal or rebooting."
                        );
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Guard install failed: {e}");
                    ExitCode::from(2)
                }
            },
            GuardCmd::Uninstall => match daemon::uninstall() {
                Ok(_) => {
                    if tr.is_ru() {
                        println!("✓ 24/7 фоновая защита macOS (launchd) остановлена и удалена");
                    } else {
                        println!("✓ 24/7 macOS background Guard (launchd) stopped & removed");
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Guard uninstall failed: {e}");
                    ExitCode::from(2)
                }
            },
            GuardCmd::Status => {
                let st = daemon::status();
                if tr.is_ru() {
                    println!("◆ aintivirus 24/7 Guard ({})", st.label);
                    println!("  Установлен: {}", if st.installed { "Да" } else { "Нет" });
                    println!(
                        "  Статус:     {}",
                        if st.running {
                            format!("РАБОТАЕТ (PID {})", st.pid.unwrap_or(0))
                        } else {
                            "ОСТАНОВЛЕН".into()
                        }
                    );
                    println!("  Plist:      {}", st.plist_path.display());
                    println!("  Лог:        {}", st.log_path.display());
                    if !st.installed {
                        println!(
                            "  Подсказка:  запусти `av guard install`, чтобы защита работала при закрытом терминале."
                        );
                    }
                } else {
                    println!("◆ aintivirus 24/7 Guard ({})", st.label);
                    println!("  Installed:  {}", if st.installed { "Yes" } else { "No" });
                    println!(
                        "  State:      {}",
                        if st.running {
                            format!("RUNNING (PID {})", st.pid.unwrap_or(0))
                        } else {
                            "STOPPED".into()
                        }
                    );
                    println!("  Plist:      {}", st.plist_path.display());
                    println!("  Log:        {}", st.log_path.display());
                    if !st.installed {
                        println!(
                            "  Tip:        run `av guard install` to keep real-time Guard running after closing terminal."
                        );
                    }
                }
                ExitCode::SUCCESS
            }
        },
        Some(Command::Watch {
            threats_only,
            notify,
        }) => {
            let engine = match ScanEngine::load() {
                Ok(e) => Arc::new(e),
                Err(e) => {
                    eprintln!("Engine error: {e}");
                    return ExitCode::from(2);
                }
            };
            let shared = Arc::new(RwLock::new(config));
            let (tx, rx) = mpsc::channel();
            let _guard = watcher::start_guard(engine, shared, tx);
            let mut last_notify = std::time::Instant::now()
                .checked_sub(std::time::Duration::from_secs(10))
                .unwrap_or_else(std::time::Instant::now);
            if tr.is_ru() {
                println!("aintivirus Guard запущен в Эко-режиме (Ctrl+C для остановки)...");
            } else {
                println!("aintivirus Guard running in Eco mode (Ctrl+C to stop)...");
            }
            while let Ok(ev) = rx.recv() {
                match ev {
                    WatchEvent::Started(paths) if !threats_only => {
                        for p in paths {
                            println!("  watch: {}", sanitize_display(&p.display().to_string()));
                        }
                    }
                    WatchEvent::CleanFile { path, checked_at } if !threats_only => {
                        println!(
                            "[{}] {} {}",
                            checked_at.format("%H:%M:%S"),
                            tr.tag_clean(),
                            sanitize_display(&path.display().to_string())
                        );
                    }
                    WatchEvent::Threat(f) => {
                        eprintln!(
                            "[{}] {} [{}] {} — {}",
                            f.detected_at.format("%H:%M:%S"),
                            tr.tag_threat(),
                            tr.severity(f.severity),
                            sanitize_display(&f.rule_name),
                            sanitize_display(&f.path.display().to_string())
                        );
                        if notify && last_notify.elapsed() >= std::time::Duration::from_secs(3) {
                            last_notify = std::time::Instant::now();
                            let title = if tr.is_ru() {
                                format!("aintivirus · Угроза [{}]", tr.severity(f.severity))
                            } else {
                                format!("aintivirus · Threat [{}]", tr.severity(f.severity))
                            };
                            let body = format!("{} — {}", f.rule_name, f.path.display());
                            daemon::notify_macos_threat(&title, &body);
                        }
                    }
                    WatchEvent::Error(e) => eprintln!("WARN: {}", sanitize_display(&e)),
                    WatchEvent::Stopped => break,
                    _ => {}
                }
            }
            ExitCode::SUCCESS
        }
        Some(Command::Update) => match updater::update_databases(&config) {
            Ok(report) => {
                let sig_note = if report.signature_verified {
                    " [Ed25519 verified]"
                } else {
                    ""
                };
                if tr.is_ru() {
                    println!(
                        "Обновлена база хэшей{sig_note}: {} SHA-256 сигнатур",
                        report.hashes_loaded
                    );
                    if let Some(y) = report.yara_rules_updated {
                        println!("Обновлены правила YARA-X: {y} правил проверено и установлено");
                    }
                } else {
                    println!(
                        "Updated open-source hash DB{sig_note}: {} SHA-256 malware signatures",
                        report.hashes_loaded
                    );
                    if let Some(y) = report.yara_rules_updated {
                        println!("Updated community YARA-X rules: {y} rules validated & installed");
                    }
                }
                if let Some(w) = report.yara_warning {
                    eprintln!("Note (YARA feed): {}", sanitize_display(&w));
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Update failed: {e}");
                ExitCode::from(2)
            }
        },
        Some(Command::Lookup { target, json }) => {
            let sha = if target.len() == 64 && target.chars().all(|c| c.is_ascii_hexdigit()) {
                target
            } else {
                let p = PathBuf::from(&target);
                if let Ok(Some(snap)) =
                    platform::read_regular_file_bounded(&p, config.max_file_size_bytes())
                {
                    hex::encode(Sha256::digest(&snap.bytes))
                } else {
                    eprintln!(
                        "Cannot read file or invalid SHA-256: {}",
                        sanitize_display(&target)
                    );
                    return ExitCode::from(2);
                }
            };

            match reputation::lookup_sha256(&sha, &config) {
                Ok(rep) => {
                    if json {
                        if let Ok(out) = serde_json::to_string_pretty(&rep) {
                            println!("{out}");
                        }
                    } else {
                        println!("SHA-256: {}", rep.sha256);
                        match rep.circl {
                            CirclStatus::KnownGood {
                                file_name, product, ..
                            } => println!(
                                "CIRCL:      KNOWN GOOD ({} · {})",
                                file_name.as_deref().unwrap_or("—"),
                                product.as_deref().unwrap_or("—")
                            ),
                            CirclStatus::Unknown => println!("CIRCL:      Unknown"),
                            CirclStatus::Error(e) => println!("CIRCL:      Error ({e})"),
                        }
                        match rep.virustotal {
                            VtStatus::Found {
                                malicious,
                                suspicious,
                                harmless,
                                undetected,
                                label,
                            } => println!(
                                "VirusTotal: {malicious}/{} malicious ({suspicious} suspicious) · {}",
                                malicious + suspicious + harmless + undetected,
                                label.as_deref().unwrap_or("—")
                            ),
                            VtStatus::NotFound => println!("VirusTotal: Not found"),
                            VtStatus::NotConfigured => {
                                println!("VirusTotal: Not configured (set VT_API_KEY env var)");
                            }
                            VtStatus::Error(e) => println!("VirusTotal: Error ({e})"),
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Lookup failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
        Some(Command::Quarantine { action }) => {
            let vault = match QuarantineVault::open_default() {
                Ok(v) => v,
                Err(e) => {
                    eprintln!("Vault error: {e}");
                    return ExitCode::from(2);
                }
            };
            match action {
                QuarantineCmd::List => match vault.list() {
                    Ok(items) if items.is_empty() => println!("{}", tr.quarantine_empty_title()),
                    Ok(items) => {
                        for r in items {
                            println!(
                                "{}  {}  ({})  {}",
                                r.id,
                                sanitize_display(&r.rule_name),
                                tr.fmt_bytes(r.size_bytes),
                                sanitize_display(&r.original_path.display().to_string())
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to read vault: {e}");
                        return ExitCode::from(2);
                    }
                },
                QuarantineCmd::Restore { id } => match vault.restore(&id) {
                    Ok(path) => {
                        println!(
                            "✓ {} {}",
                            if tr.is_ru() {
                                "Восстановлен (SHA-256 ок):"
                            } else {
                                "Restored (SHA-256 verified):"
                            },
                            sanitize_display(&path.display().to_string())
                        );
                    }
                    Err(e) => {
                        eprintln!("Restore failed: {e}");
                        return ExitCode::from(2);
                    }
                },
                QuarantineCmd::Delete { id } => match vault.delete(&id) {
                    Ok(()) => println!("Deleted {id}"),
                    Err(e) => {
                        eprintln!("Delete failed: {e}");
                        return ExitCode::from(2);
                    }
                },
            }
            ExitCode::SUCCESS
        }
        Some(Command::Allowlist { action }) => match action {
            AllowlistCmd::List => {
                if config.trusted_hashes.is_empty() {
                    println!(
                        "{}",
                        if tr.is_ru() {
                            "Белый список пуст."
                        } else {
                            "Allowlist is empty."
                        }
                    );
                } else {
                    for h in &config.trusted_hashes {
                        println!("{}  {}", h.sha256, sanitize_display(&h.label));
                    }
                }
                ExitCode::SUCCESS
            }
            AllowlistCmd::Remove { sha256 } => {
                let needle = sha256.to_ascii_lowercase();
                let before = config.trusted_hashes.len();
                config
                    .trusted_hashes
                    .retain(|h| !h.sha256.starts_with(&needle));
                let removed = before - config.trusted_hashes.len();
                if removed > 0 {
                    let _ = config.save();
                }
                println!("Removed {removed} entry(ies)");
                ExitCode::SUCCESS
            }
        },
        Some(Command::Status) => {
            let engine = ScanEngine::load();
            let posture = platform::MacOsPosture::probe();
            let persist = persistence::audit_macos_persistence();
            let daemon_st = daemon::status();
            let flagged = persist.iter().filter(|i| i.severity.is_some()).count();
            let hash_count = engine.as_ref().map_or(0, ScanEngine::hash_count);
            let score = posture.health_score(flagged, hash_count);

            let fmt_opt = |v: Option<bool>| match (tr.is_ru(), v) {
                (true, Some(true)) => "ВКЛ",
                (true, Some(false)) => "ВЫКЛ",
                (true, None) => "неизвестно",
                (false, Some(true)) => "ON",
                (false, Some(false)) => "OFF",
                (false, None) => "unknown",
            };

            if tr.is_ru() {
                println!(
                    "◆ aintivirus v{} — Статус безопасности macOS",
                    env!("CARGO_PKG_VERSION")
                );
                println!("  Индекс защиты:  {score}/100");
                println!(
                    "  Защита macOS:   SIP={} · Gatekeeper={} · FileVault={}",
                    fmt_opt(posture.sip_enabled),
                    fmt_opt(posture.gatekeeper_enabled),
                    fmt_opt(posture.filevault_enabled)
                );
                println!(
                    "  Автозапуск/MCP: {} проверено ({flagged} подозрительных)",
                    persist.len()
                );
                println!(
                    "  24/7 Guard:     {}",
                    if daemon_st.running {
                        format!("РАБОТАЕТ (launchd · PID {})", daemon_st.pid.unwrap_or(0))
                    } else if daemon_st.installed {
                        "УСТАНОВЛЕН (остановлен)".into()
                    } else {
                        "НЕ УСТАНОВЛЕН (включи: av guard install)".into()
                    }
                );
                println!(
                    "  Профиль CPU:    {} ({} поток(а))",
                    tr.profile_label(config.power_profile),
                    config.power_profile.worker_threads()
                );
                println!(
                    "  Память (RSS):   {}",
                    tr.fmt_ram(platform::current_rss_mb())
                );
                println!("  Конфиг:         {}", Config::config_path().display());
                println!("  Карантин:       {}", Config::quarantine_dir().display());
                match engine {
                    Ok(e) => {
                        println!("  База хэшей:     {} SHA-256 сигнатур", e.hash_count());
                        println!("  Движок YARA-X:  {} правил загружено", e.yara_rule_count());
                    }
                    Err(e) => println!("  Движок:         ОШИБКА ({e})"),
                }
                println!(
                    "  Защита внутри:  deny(unsafe_code) · overflow-checks · O_NOFOLLOW|O_NONBLOCK · ChaCha20-Poly1305 · rustls"
                );
            } else {
                println!(
                    "◆ aintivirus v{} — macOS Security Status",
                    env!("CARGO_PKG_VERSION")
                );
                println!("  Health Score:   {score}/100");
                println!(
                    "  macOS Posture:  SIP={} · Gatekeeper={} · FileVault={}",
                    fmt_opt(posture.sip_enabled),
                    fmt_opt(posture.gatekeeper_enabled),
                    fmt_opt(posture.filevault_enabled)
                );
                println!(
                    "  Startup / MCP:  {} audited ({flagged} flagged)",
                    persist.len()
                );
                println!(
                    "  24/7 Guard:     {}",
                    if daemon_st.running {
                        format!("RUNNING (launchd · PID {})", daemon_st.pid.unwrap_or(0))
                    } else if daemon_st.installed {
                        "INSTALLED (stopped)".into()
                    } else {
                        "NOT INSTALLED (enable via: av guard install)".into()
                    }
                );
                println!(
                    "  Power Profile:  {} ({} worker threads)",
                    tr.profile_label(config.power_profile),
                    config.power_profile.worker_threads()
                );
                println!(
                    "  Process RSS:    {}",
                    tr.fmt_ram(platform::current_rss_mb())
                );
                println!("  Config Path:    {}", Config::config_path().display());
                println!("  Vault Path:     {}", Config::quarantine_dir().display());
                match engine {
                    Ok(e) => {
                        println!("  Hash DB:        {} SHA-256 signatures", e.hash_count());
                        println!("  YARA-X Engine:  {} rules loaded", e.yara_rule_count());
                    }
                    Err(e) => println!("  Engine Status:  ERROR ({e})"),
                }
                println!(
                    "  Hardening:      deny(unsafe_code) · overflow-checks · O_NOFOLLOW|O_NONBLOCK · ChaCha20-Poly1305 · rustls"
                );
            }
            ExitCode::SUCCESS
        }
        Some(Command::Bench { corpus, json }) => {
            let engine = match ScanEngine::load() {
                Ok(e) => e,
                Err(e) => {
                    eprintln!("Engine error: {e}");
                    return ExitCode::from(2);
                }
            };
            match bench::run_benchmark(&engine, &config, &corpus) {
                Ok(report) => {
                    if json {
                        if let Ok(out) = serde_json::to_string_pretty(&report) {
                            println!("{out}");
                        }
                    } else {
                        println!(
                            "◆ aintivirus v{} — Reproducible Benchmark Report",
                            env!("CARGO_PKG_VERSION")
                        );
                        println!(
                            "\n1. Synthetic macOS Detection Suite (TPR): {}/{} ({:.0}%)",
                            report.tpr_detected,
                            report.tpr_total,
                            (report.tpr_detected as f64 / report.tpr_total.max(1) as f64) * 100.0
                        );
                        for c in &report.tpr_cases {
                            let mark = if c.detected { "✓" } else { "✗" };
                            let rule = c.matched_rule.as_deref().unwrap_or("MISSED");
                            println!("   {mark} {:<32} -> {rule}", c.name);
                        }
                        println!(
                            "\n2. Clean Corpus Speed, RAM & False-Positive Test ({})",
                            report.clean_corpus_path
                        );
                        println!(
                            "   {:<18} {:>7} {:>8} {:>8} {:>6} {:>9} {:>10} {:>8}",
                            "Profile",
                            "Threads",
                            "Scanned",
                            "Cached",
                            "FPs",
                            "Time(ms)",
                            "Files/s",
                            "RSS(MB)"
                        );
                        for t in &report.timings {
                            println!(
                                "   {:<18} {:>7} {:>8} {:>8} {:>6} {:>9} {:>10.1} {:>8.1}",
                                t.profile,
                                t.threads,
                                t.files_scanned,
                                t.files_cached,
                                t.false_positives,
                                t.elapsed_ms,
                                t.files_per_sec,
                                t.rss_mb
                            );
                        }
                        if !report.false_positive_files.is_empty() {
                            println!("\n   Flagged files on clean corpus:");
                            for f in &report.false_positive_files {
                                println!("     ! {}", sanitize_display(f));
                            }
                        }
                    }
                    ExitCode::SUCCESS
                }
                Err(e) => {
                    eprintln!("Benchmark failed: {e}");
                    ExitCode::from(2)
                }
            }
        }
    }
}

fn run_tui_entry(config: Config, force_wizard: bool) -> ExitCode {
    let engine = match ScanEngine::load() {
        Ok(e) => Arc::new(e),
        Err(e) => {
            eprintln!("Failed to initialize detection engine: {e}");
            return ExitCode::from(2);
        }
    };
    if let Err(e) = tui::run(config, engine, force_wizard) {
        eprintln!("TUI error: {e}");
        return ExitCode::from(2);
    }
    ExitCode::SUCCESS
}
