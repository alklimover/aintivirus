//! `aintivirus` CLI and interactive TUI entry point.

use aintivirus::bench;
use aintivirus::config::{Config, PowerProfile};
use aintivirus::engine::{ScanEngine, ScanEvent};
use aintivirus::persistence;
use aintivirus::platform;
use aintivirus::quarantine::QuarantineVault;
use aintivirus::tui;
use aintivirus::updater;
use aintivirus::watcher::{self, WatchEvent};
use clap::{Parser, Subcommand, ValueEnum};
use std::path::PathBuf;
use std::process::ExitCode;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};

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
    /// Audit macOS LaunchAgents, LaunchDaemons, and shell profiles
    Audit {
        /// Output results as JSON
        #[arg(long)]
        json: bool,
    },
    /// Run lightweight FSEvents Guard in the terminal
    Watch,
    /// Download fresh open-source malware hashes & YARA rules over HTTPS
    Update,
    /// Manage the encrypted ChaCha20-Poly1305 quarantine vault
    Quarantine {
        #[command(subcommand)]
        action: QuarantineCmd,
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

fn main() -> ExitCode {
    let cli = Cli::parse();
    let mut config = Config::load();

    match cli.command {
        None => {
            let engine = match ScanEngine::load() {
                Ok(e) => Arc::new(e),
                Err(e) => {
                    eprintln!("Failed to initialize detection engine: {e}");
                    return ExitCode::from(2);
                }
            };
            if let Err(e) = tui::run(config, engine) {
                eprintln!("TUI error: {e}");
                return ExitCode::from(2);
            }
            ExitCode::SUCCESS
        }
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
                        "[{}] [{}] {} — {}\n    SHA-256: {}\n    Detail:  {}",
                        f.severity.label(),
                        f.layer.label(),
                        f.rule_name,
                        f.path.display(),
                        f.sha256,
                        f.description
                    );
                }
                println!(
                    "Done in {:.2}s · scanned={} cached={} skipped={} threats={} · RAM={:.1}MB",
                    stats.elapsed_ms as f64 / 1000.0,
                    stats.files_scanned,
                    stats.files_cached,
                    stats.files_skipped,
                    stats.threats_found,
                    platform::current_rss_mb()
                );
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
                    let badge = item.severity.map_or("OK  ", |s| s.label());
                    println!(
                        "[{badge}] ({}) {} -> {}",
                        item.kind, item.label, item.command
                    );
                    for f in &item.findings {
                        println!("       ! {f}");
                    }
                }
                println!("Audited {} startup items ({flagged} flagged)", items.len());
            }

            if flagged == 0 {
                ExitCode::SUCCESS
            } else {
                ExitCode::from(1)
            }
        }
        Some(Command::Watch) => {
            let engine = match ScanEngine::load() {
                Ok(e) => Arc::new(e),
                Err(e) => {
                    eprintln!("Engine error: {e}");
                    return ExitCode::from(2);
                }
            };
            let (tx, rx) = mpsc::channel();
            let _guard = watcher::start_guard(engine, config, tx);
            println!("aintivirus Guard running in Eco mode (Ctrl+C to stop)...");
            while let Ok(ev) = rx.recv() {
                match ev {
                    WatchEvent::Started(paths) => {
                        for p in paths {
                            println!("  watching: {}", p.display());
                        }
                    }
                    WatchEvent::CleanFile { path, checked_at } => {
                        println!(
                            "[{}] CLEAN  {}",
                            checked_at.format("%H:%M:%S"),
                            path.display()
                        );
                    }
                    WatchEvent::Threat(f) => {
                        eprintln!(
                            "[{}] THREAT [{}] {} — {}",
                            f.detected_at.format("%H:%M:%S"),
                            f.severity.label(),
                            f.rule_name,
                            f.path.display()
                        );
                    }
                    WatchEvent::Error(e) => eprintln!("WARN: {e}"),
                    WatchEvent::Stopped => break,
                }
            }
            ExitCode::SUCCESS
        }
        Some(Command::Update) => match updater::update_databases(&config) {
            Ok(report) => {
                println!(
                    "Updated open-source hash DB: {} SHA-256 malware signatures",
                    report.hashes_loaded
                );
                if let Some(y) = report.yara_rules_updated {
                    println!("Updated community YARA-X rules: {y} rules validated & installed");
                }
                if let Some(w) = report.yara_warning {
                    eprintln!("Note (YARA feed): {w}");
                }
                ExitCode::SUCCESS
            }
            Err(e) => {
                eprintln!("Update failed: {e}");
                ExitCode::from(2)
            }
        },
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
                    Ok(items) if items.is_empty() => println!("Quarantine vault is empty."),
                    Ok(items) => {
                        for r in items {
                            println!(
                                "{}  {}  ({} B)  {}",
                                r.id,
                                r.rule_name,
                                r.size_bytes,
                                r.original_path.display()
                            );
                        }
                    }
                    Err(e) => {
                        eprintln!("Failed to read vault: {e}");
                        return ExitCode::from(2);
                    }
                },
                QuarantineCmd::Restore { id } => match vault.restore(&id) {
                    Ok(path) => println!("Restored (SHA-256 verified): {}", path.display()),
                    Err(e) => {
                        eprintln!("Restore failed: {e}");
                        return ExitCode::from(2);
                    }
                },
                QuarantineCmd::Delete { id } => match vault.delete(&id) {
                    Ok(()) => println!("Permanently deleted {id}"),
                    Err(e) => {
                        eprintln!("Delete failed: {e}");
                        return ExitCode::from(2);
                    }
                },
            }
            ExitCode::SUCCESS
        }
        Some(Command::Status) => {
            let engine = ScanEngine::load();
            let posture = platform::MacOsPosture::probe();
            let persist = persistence::audit_macos_persistence();
            let flagged = persist.iter().filter(|i| i.severity.is_some()).count();
            let hash_count = engine.as_ref().map_or(0, ScanEngine::hash_count);
            let score = posture.health_score(flagged, hash_count);

            let fmt_opt = |v: Option<bool>| match v {
                Some(true) => "ON",
                Some(false) => "OFF",
                None => "unknown",
            };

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
                "  Persistence:    {} startup items audited ({flagged} flagged)",
                persist.len()
            );
            println!(
                "  Power Profile:  {} ({} worker threads)",
                config.power_profile.label(),
                config.power_profile.worker_threads()
            );
            println!("  Process RSS:    {:.1} MB", platform::current_rss_mb());
            println!("  Config Path:    {}", Config::config_path().display());
            println!("  Vault Path:     {}", Config::quarantine_dir().display());
            match engine {
                Ok(e) => {
                    println!(
                        "  Hash DB:        {} SHA-256 signatures (mmap)",
                        e.hash_count()
                    );
                    println!("  YARA-X Engine:  {} rules loaded", e.yara_rule_count());
                }
                Err(e) => println!("  Engine Status:  ERROR ({e})"),
            }
            println!(
                "  Hardening:      deny(unsafe_code) · overflow-checks · O_NOFOLLOW|O_NONBLOCK · ChaCha20-Poly1305 vault · rustls"
            );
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
                            println!("   {mark} {:<30} -> {rule}", c.name);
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
                                println!("     ! {f}");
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
