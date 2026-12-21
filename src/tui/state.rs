//! Application state for the Ratatui interactive terminal interface.

use crate::config::Config;
use crate::engine::{ScanEngine, ScanEvent, ScanStats, ThreatFinding};
use crate::persistence::PersistenceItem;
use crate::quarantine::{QuarantineRecord, QuarantineVault};
use crate::tui::theme::Theme;
use crate::updater::UpdateReport;
use crate::watcher::{GuardHandle, WatchEvent};
use chrono::{DateTime, Utc};
use std::collections::VecDeque;
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, mpsc};

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum Tab {
    Scanner,
    Persistence,
    Guard,
    Quarantine,
    Settings,
}

impl Tab {
    pub const ALL: [Self; 5] = [
        Self::Scanner,
        Self::Persistence,
        Self::Guard,
        Self::Quarantine,
        Self::Settings,
    ];

    pub fn index(self) -> usize {
        match self {
            Self::Scanner => 0,
            Self::Persistence => 1,
            Self::Guard => 2,
            Self::Quarantine => 3,
            Self::Settings => 4,
        }
    }

    pub fn title(self) -> &'static str {
        match self {
            Self::Scanner => "Scanner",
            Self::Persistence => "Persistence",
            Self::Guard => "Guard",
            Self::Quarantine => "Quarantine",
            Self::Settings => "Settings",
        }
    }

    pub fn next(self) -> Self {
        let i = (self.index() + 1) % Self::ALL.len();
        Self::ALL[i]
    }

    pub fn prev(self) -> Self {
        let i = (self.index() + Self::ALL.len() - 1) % Self::ALL.len();
        Self::ALL[i]
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteAction {
    QuickScan,
    CustomScan,
    CancelScan,
    RefreshPersistence,
    ToggleGuard,
    UpdateDb,
    CyclePowerProfile,
    CycleTheme,
    OpenQuarantine,
    OpenSettings,
    Quit,
}

#[derive(Debug, Clone, Copy)]
pub struct PaletteItem {
    pub action: PaletteAction,
    pub label: &'static str,
    pub shortcut: &'static str,
    pub hint: &'static str,
}

pub const PALETTE_ITEMS: &[PaletteItem] = &[
    PaletteItem {
        action: PaletteAction::QuickScan,
        label: "Quick macOS Scan",
        shortcut: "s",
        hint: "Downloads, Desktop, /tmp, LaunchAgents",
    },
    PaletteItem {
        action: PaletteAction::CustomScan,
        label: "Scan Custom Path...",
        shortcut: "f",
        hint: "Pick any folder or file",
    },
    PaletteItem {
        action: PaletteAction::CancelScan,
        label: "Cancel Active Scan",
        shortcut: "x",
        hint: "Stop running scanner workers",
    },
    PaletteItem {
        action: PaletteAction::RefreshPersistence,
        label: "Run macOS Persistence Audit",
        shortcut: "2 -> r",
        hint: "Inspect LaunchAgents, Daemons & shell profiles",
    },
    PaletteItem {
        action: PaletteAction::ToggleGuard,
        label: "Toggle Real-Time FSEvents Guard",
        shortcut: "g",
        hint: "Watch Downloads & Desktop on E-cores (~0% idle CPU)",
    },
    PaletteItem {
        action: PaletteAction::UpdateDb,
        label: "Update Threat Databases (HTTPS)",
        shortcut: "u",
        hint: "Sync MalwareBazaar SHA-256 signatures",
    },
    PaletteItem {
        action: PaletteAction::CyclePowerProfile,
        label: "Cycle Power Profile",
        shortcut: "p",
        hint: "Eco (E-cores) / Balanced / Turbo",
    },
    PaletteItem {
        action: PaletteAction::CycleTheme,
        label: "Switch TUI Theme",
        shortcut: "t",
        hint: "Tokyo Night / Catppuccin Mocha / Nord / Rosé Pine",
    },
    PaletteItem {
        action: PaletteAction::OpenQuarantine,
        label: "Open Encrypted Quarantine Vault",
        shortcut: "4",
        hint: "ChaCha20-Poly1305 isolated files",
    },
    PaletteItem {
        action: PaletteAction::OpenSettings,
        label: "Open Settings & Hardening Info",
        shortcut: "5",
        hint: "Configure limits & inspect security guarantees",
    },
    PaletteItem {
        action: PaletteAction::Quit,
        label: "Quit aintivirus",
        shortcut: "q",
        hint: "Exit cleanly",
    },
];

#[derive(Debug, Clone)]
pub struct WatchLogEntry {
    pub timestamp: DateTime<Utc>,
    pub is_threat: bool,
    pub message: String,
    pub finding: Option<ThreatFinding>,
}

#[derive(Debug, Clone, PartialEq, Eq)]
pub enum Modal {
    None,
    CustomPathInput(String),
    ThreatDetails,
    CommandPalette { query: String, selected: usize },
}

pub enum BgMessage {
    Scan(ScanEvent),
    Watch(WatchEvent),
    UpdateDone(Result<(UpdateReport, Arc<ScanEngine>), String>),
    PersistenceDone(Vec<PersistenceItem>),
}

pub struct App {
    pub tab: Tab,
    pub theme: Theme,
    pub tick: u64,
    pub config: Config,
    pub engine: Arc<ScanEngine>,
    pub vault: Option<QuarantineVault>,

    // Live system & scan state
    pub rss_mb: f64,
    pub scanning: bool,
    pub scan_cancel: Arc<AtomicBool>,
    pub scan_stats: ScanStats,
    pub scan_target_label: String,
    pub throughput_history: VecDeque<u64>,
    pub last_scanned_count: u64,

    // Threats
    pub threats: Vec<ThreatFinding>,
    pub threat_idx: usize,

    // Persistence audit
    pub persistence_items: Vec<PersistenceItem>,
    pub persistence_idx: usize,
    pub persistence_loading: bool,

    // Guard / FSEvents Watch
    pub guard_handle: Option<GuardHandle>,
    pub guard_active: bool,
    pub guard_paths: Vec<PathBuf>,
    pub guard_logs: VecDeque<WatchLogEntry>,
    pub guard_idx: usize,

    // Quarantine
    pub quarantine_records: Vec<QuarantineRecord>,
    pub quarantine_idx: usize,

    // Settings
    pub settings_idx: usize,
    pub updating_db: bool,

    // Modals & toast
    pub modal: Modal,
    pub status_message: String,
    pub should_quit: bool,

    // Background messaging
    pub bg_tx: mpsc::Sender<BgMessage>,
    pub bg_rx: mpsc::Receiver<BgMessage>,
}

impl App {
    pub fn new(config: Config, engine: Arc<ScanEngine>) -> Self {
        let (bg_tx, bg_rx) = mpsc::channel();
        let theme = Theme::from_slug(&config.theme);
        let vault = QuarantineVault::open_default().ok();
        let quarantine_records = vault
            .as_ref()
            .and_then(|v| v.list().ok())
            .unwrap_or_default();

        let mut throughput_history = VecDeque::with_capacity(48);
        for _ in 0..40 {
            throughput_history.push_back(0);
        }

        Self {
            tab: Tab::Scanner,
            theme,
            tick: 0,
            config,
            engine,
            vault,
            rss_mb: crate::platform::current_rss_mb(),
            scanning: false,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_stats: ScanStats::default(),
            scan_target_label: "Idle · press [s] for Quick macOS Scan or [Ctrl+K] for Palette"
                .into(),
            throughput_history,
            last_scanned_count: 0,
            threats: Vec::new(),
            threat_idx: 0,
            persistence_items: Vec::new(),
            persistence_idx: 0,
            persistence_loading: false,
            guard_handle: None,
            guard_active: false,
            guard_paths: Vec::new(),
            guard_logs: VecDeque::with_capacity(200),
            guard_idx: 0,
            quarantine_records,
            quarantine_idx: 0,
            settings_idx: 0,
            updating_db: false,
            modal: Modal::None,
            status_message: "Ready · Eco mode active on macOS E-cores".into(),
            should_quit: false,
            bg_tx,
            bg_rx,
        }
    }

    pub fn filtered_palette_items(query: &str) -> Vec<&'static PaletteItem> {
        let q = query.trim().to_ascii_lowercase();
        if q.is_empty() {
            return PALETTE_ITEMS.iter().collect();
        }
        PALETTE_ITEMS
            .iter()
            .filter(|item| {
                item.label.to_ascii_lowercase().contains(&q)
                    || item.hint.to_ascii_lowercase().contains(&q)
            })
            .collect()
    }

    pub fn refresh_quarantine(&mut self) {
        if let Some(ref v) = self.vault
            && let Ok(list) = v.list()
        {
            self.quarantine_records = list;
            if self.quarantine_idx >= self.quarantine_records.len() {
                self.quarantine_idx = self.quarantine_records.len().saturating_sub(1);
            }
        }
    }

    pub fn push_throughput(&mut self, current_total: u64) {
        let delta = current_total.saturating_sub(self.last_scanned_count);
        self.last_scanned_count = current_total;
        if self.throughput_history.len() >= 48 {
            self.throughput_history.pop_front();
        }
        self.throughput_history.push_back(delta);
    }

    pub fn push_guard_log(&mut self, entry: WatchLogEntry) {
        if self.guard_logs.len() >= 200 {
            self.guard_logs.pop_back();
        }
        self.guard_logs.push_front(entry);
    }
}
