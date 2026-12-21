//! Application state, mouse hitboxes, semantic toasts, and allowlist/reputation tracking.

use crate::config::Config;
use crate::daemon::DaemonStatus;
use crate::engine::{ScanEngine, ScanEvent, ScanStats, ThreatFinding};
use crate::i18n::{Language, Tr};
use crate::persistence::PersistenceItem;
use crate::platform::MacOsPosture;
use crate::quarantine::{QuarantineRecord, QuarantineVault};
use crate::reputation::ReputationReport;
use crate::tui::theme::Theme;
use crate::updater::UpdateReport;
use crate::watcher::{GuardHandle, WatchEvent};
use chrono::{DateTime, Utc};
use ratatui::layout::Rect;
use std::collections::{HashMap, VecDeque};
use std::path::PathBuf;
use std::sync::atomic::AtomicBool;
use std::sync::{Arc, RwLock, mpsc};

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

    pub fn title(self, tr: Tr) -> &'static str {
        match self {
            Self::Scanner => tr.tab_scanner(),
            Self::Persistence => tr.tab_persistence(),
            Self::Guard => tr.tab_guard(),
            Self::Quarantine => tr.tab_quarantine(),
            Self::Settings => tr.tab_settings(),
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
pub enum WizardStep {
    Language,
    Theme,
    PowerAndGuard,
    Databases,
    Tutorial,
}

impl WizardStep {
    pub fn index(self) -> usize {
        match self {
            Self::Language => 0,
            Self::Theme => 1,
            Self::PowerAndGuard => 2,
            Self::Databases => 3,
            Self::Tutorial => 4,
        }
    }

    pub fn next(self) -> Option<Self> {
        match self {
            Self::Language => Some(Self::Theme),
            Self::Theme => Some(Self::PowerAndGuard),
            Self::PowerAndGuard => Some(Self::Databases),
            Self::Databases => Some(Self::Tutorial),
            Self::Tutorial => None,
        }
    }

    pub fn prev(self) -> Option<Self> {
        match self {
            Self::Language => None,
            Self::Theme => Some(Self::Language),
            Self::PowerAndGuard => Some(Self::Theme),
            Self::Databases => Some(Self::PowerAndGuard),
            Self::Tutorial => Some(Self::Databases),
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ToastLevel {
    Info,
    Success,
    Warning,
    Error,
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum PaletteAction {
    QuickScan,
    CustomScan,
    CancelScan,
    RefreshPersistence,
    ToggleGuard,
    ToggleBackgroundDaemon,
    UpdateDb,
    CyclePowerProfile,
    CycleTheme,
    ToggleLanguage,
    OpenAllowlist,
    OpenSetupWizard,
    OpenHelp,
    OpenQuarantine,
    OpenSettings,
    Quit,
}

#[derive(Debug, Clone, Copy)]
pub struct PaletteItem {
    pub action: PaletteAction,
    pub label_ru: &'static str,
    pub label_en: &'static str,
    pub shortcut: &'static str,
    pub hint_ru: &'static str,
    pub hint_en: &'static str,
}

impl PaletteItem {
    pub fn label(&self, lang: Language) -> &'static str {
        if lang == Language::Ru {
            self.label_ru
        } else {
            self.label_en
        }
    }

    pub fn hint(&self, lang: Language) -> &'static str {
        if lang == Language::Ru {
            self.hint_ru
        } else {
            self.hint_en
        }
    }
}

pub const PALETTE_ITEMS: &[PaletteItem] = &[
    PaletteItem {
        action: PaletteAction::QuickScan,
        label_ru: "Быстрый скан Mac",
        label_en: "Quick macOS Scan",
        shortcut: "s",
        hint_ru: "Загрузки, Рабочий стол, /tmp, LaunchAgents",
        hint_en: "Downloads, Desktop, /tmp, LaunchAgents",
    },
    PaletteItem {
        action: PaletteAction::CustomScan,
        label_ru: "Проверить папку или файл...",
        label_en: "Scan Custom Path...",
        shortcut: "f",
        hint_ru: "Указать любой путь",
        hint_en: "Pick any folder or file",
    },
    PaletteItem {
        action: PaletteAction::CancelScan,
        label_ru: "Остановить сканирование",
        label_en: "Cancel Active Scan",
        shortcut: "x",
        hint_ru: "Прервать текущую проверку",
        hint_en: "Stop running scanner workers",
    },
    PaletteItem {
        action: PaletteAction::RefreshPersistence,
        label_ru: "Аудит автозапуска macOS",
        label_en: "Run macOS Persistence Audit",
        shortcut: "2 -> r",
        hint_ru: "LaunchAgents, Cron, Shell и браузеры",
        hint_en: "Inspect LaunchAgents, Cron, Shell & Browsers",
    },
    PaletteItem {
        action: PaletteAction::ToggleGuard,
        label_ru: "Вкл/Выкл защиту (Guard)",
        label_en: "Toggle Real-Time FSEvents Guard",
        shortcut: "g",
        hint_ru: "Мониторинг загрузок, plist и MCP-конфигов",
        hint_en: "Watch Downloads, LaunchAgents & MCP configs",
    },
    PaletteItem {
        action: PaletteAction::ToggleBackgroundDaemon,
        label_ru: "24/7 фоновая защита (launchd)",
        label_en: "Install/Remove 24/7 Background Guard (launchd)",
        shortcut: "3 -> D",
        hint_ru: "Работает даже при закрытом терминале",
        hint_en: "Stays active even when terminal is closed",
    },
    PaletteItem {
        action: PaletteAction::UpdateDb,
        label_ru: "Обновить базы угроз (HTTPS)",
        label_en: "Update Threat Databases (HTTPS)",
        shortcut: "u",
        hint_ru: "SHA-256 + YARA Forge Core",
        hint_en: "Sync SHA-256 + YARA Forge Core",
    },
    PaletteItem {
        action: PaletteAction::CyclePowerProfile,
        label_ru: "Сменить режим мощности",
        label_en: "Cycle Power Profile",
        shortcut: "p",
        hint_ru: "Эко (E-ядра) / Баланс / Турбо",
        hint_en: "Eco (E-cores) / Balanced / Turbo",
    },
    PaletteItem {
        action: PaletteAction::CycleTheme,
        label_ru: "Сменить цветовую тему",
        label_en: "Switch TUI Theme",
        shortcut: "t",
        hint_ru: "Tokyo Night / Catppuccin / Nord / Rosé Pine",
        hint_en: "Tokyo Night / Catppuccin / Nord / Rosé Pine",
    },
    PaletteItem {
        action: PaletteAction::ToggleLanguage,
        label_ru: "Переключить язык (RU / EN)",
        label_en: "Switch Language (EN / RU)",
        shortcut: "l",
        hint_ru: "Русский <-> English",
        hint_en: "English <-> Русский",
    },
    PaletteItem {
        action: PaletteAction::OpenAllowlist,
        label_ru: "Белый список (доверенные SHA-256)",
        label_en: "Manage Allowlist (Trusted SHA-256)",
        shortcut: "5",
        hint_ru: "Просмотр и удаление исключений",
        hint_en: "View or revoke trusted hashes",
    },
    PaletteItem {
        action: PaletteAction::OpenSetupWizard,
        label_ru: "Запустить мастер настройки",
        label_en: "Run Setup Wizard",
        shortcut: "w",
        hint_ru: "Первоначальная настройка и туториал",
        hint_en: "Re-run onboarding wizard & tutorial",
    },
    PaletteItem {
        action: PaletteAction::OpenHelp,
        label_ru: "Справка и горячие клавиши",
        label_en: "Help & Shortcuts",
        shortcut: "?",
        hint_ru: "Все вкладки и управление",
        hint_en: "Overview of tabs & shortcuts",
    },
    PaletteItem {
        action: PaletteAction::OpenQuarantine,
        label_ru: "Открыть шифрованный карантин",
        label_en: "Open Encrypted Quarantine Vault",
        shortcut: "4",
        hint_ru: "ChaCha20-Poly1305, восстановление по SHA-256",
        hint_en: "ChaCha20-Poly1305 isolated files",
    },
    PaletteItem {
        action: PaletteAction::OpenSettings,
        label_ru: "Открыть настройки",
        label_en: "Open Settings & Hardening",
        shortcut: "5",
        hint_ru: "Параметры сканера и защита изнутри",
        hint_en: "Configure limits & inspect hardening",
    },
    PaletteItem {
        action: PaletteAction::Quit,
        label_ru: "Выйти из aintivirus",
        label_en: "Quit aintivirus",
        shortcut: "q",
        hint_ru: "Завершить работу",
        hint_en: "Exit cleanly",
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
    Help,
    ConfirmDelete { id: String, filename: String },
    Allowlist { selected: usize },
}

/// Interactive clickable hitboxes populated during every `ui::render` pass for mouse support.
#[derive(Debug, Default, Clone)]
pub struct UiHitboxes {
    pub tabs: [Rect; 5],
    pub quick_cards: [Rect; 4],
    pub list_area: Rect,
    pub dock_power: Rect,
    pub dock_guard: Rect,
    pub dock_palette: Rect,
    pub dock_help: Rect,
    pub dock_quit: Rect,
    pub modal_area: Rect,
}

pub enum BgMessage {
    Scan(ScanEvent),
    Watch(WatchEvent),
    UpdateDone(Result<(UpdateReport, Arc<ScanEngine>), String>),
    PersistenceDone(Vec<PersistenceItem>),
    PostureDone(MacOsPosture),
    DaemonStatusDone(DaemonStatus),
    DaemonToggleDone(Result<DaemonStatus, String>),
    ReputationDone(String, Result<ReputationReport, String>),
}

pub struct App {
    pub tab: Tab,
    pub theme: Theme,
    pub tick: u64,
    pub config: Config,
    pub shared_config: Arc<RwLock<Config>>,
    pub engine: Arc<ScanEngine>,
    pub vault: Option<QuarantineVault>,

    // Live macOS Security Posture (for Health Score Card)
    pub posture: Option<MacOsPosture>,

    // First-run setup wizard state
    pub in_wizard: bool,
    pub wizard_step: WizardStep,

    // Live system & scan state
    pub rss_mb: f64,
    pub scanning: bool,
    pub has_completed_scan: bool,
    pub last_scan_at: Option<DateTime<Utc>>,
    pub scan_cancel: Arc<AtomicBool>,
    pub scan_stats: ScanStats,
    pub scan_target_label: String,
    pub throughput_history: VecDeque<u64>,
    pub last_scanned_count: u64,

    // Threats & Cloud Reputation cache
    pub threats: Vec<ThreatFinding>,
    pub threat_idx: usize,
    pub reputation_cache: HashMap<String, Result<ReputationReport, String>>,
    pub reputation_loading: Option<String>,

    // Persistence audit
    pub persistence_items: Vec<PersistenceItem>,
    pub persistence_idx: usize,
    pub persistence_loading: bool,
    pub persistence_only_flagged: bool,

    // Guard / FSEvents Watch & 24/7 launchd Background Service
    pub guard_handle: Option<GuardHandle>,
    pub guard_active: bool,
    pub guard_paths: Vec<PathBuf>,
    pub guard_logs: VecDeque<WatchLogEntry>,
    pub guard_idx: usize,
    pub daemon_status: Option<DaemonStatus>,
    pub daemon_busy: bool,

    // Quarantine
    pub quarantine_records: Vec<QuarantineRecord>,
    pub quarantine_idx: usize,

    // Settings & Updater feedback
    pub settings_idx: usize,
    pub updating_db: bool,
    pub last_update_error: Option<String>,
    pub last_update_warning: Option<String>,

    // Modals, semantic toast & mouse hitboxes
    pub modal: Modal,
    pub status_message: String,
    pub status_level: ToastLevel,
    pub hitboxes: UiHitboxes,
    pub should_quit: bool,

    // Background messaging
    pub bg_tx: mpsc::Sender<BgMessage>,
    pub bg_rx: mpsc::Receiver<BgMessage>,
}

impl App {
    pub fn new(config: Config, engine: Arc<ScanEngine>, force_wizard: bool) -> Self {
        let (bg_tx, bg_rx) = mpsc::channel();
        let tr = Tr(config.language);
        let theme = Theme::from_slug(&config.theme);
        let in_wizard = force_wizard || !config.onboarding_done;
        let shared_config = Arc::new(RwLock::new(config.clone()));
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
            shared_config,
            engine,
            vault,
            posture: None,
            in_wizard,
            wizard_step: WizardStep::Language,
            rss_mb: crate::platform::current_rss_mb(),
            scanning: false,
            has_completed_scan: false,
            last_scan_at: None,
            scan_cancel: Arc::new(AtomicBool::new(false)),
            scan_stats: ScanStats::default(),
            scan_target_label: tr.idle_target().into(),
            throughput_history,
            last_scanned_count: 0,
            threats: Vec::new(),
            threat_idx: 0,
            reputation_cache: HashMap::new(),
            reputation_loading: None,
            persistence_items: Vec::new(),
            persistence_idx: 0,
            persistence_loading: false,
            persistence_only_flagged: false,
            guard_handle: None,
            guard_active: false,
            guard_paths: Vec::new(),
            guard_logs: VecDeque::with_capacity(200),
            guard_idx: 0,
            daemon_status: None,
            daemon_busy: false,
            quarantine_records,
            quarantine_idx: 0,
            settings_idx: 0,
            updating_db: false,
            last_update_error: None,
            last_update_warning: None,
            modal: Modal::None,
            status_message: tr.msg_ready().into(),
            status_level: ToastLevel::Info,
            hitboxes: UiHitboxes::default(),
            should_quit: false,
            bg_tx,
            bg_rx,
        }
    }

    pub fn set_toast(&mut self, msg: impl Into<String>, level: ToastLevel) {
        self.status_message = msg.into();
        self.status_level = level;
    }

    pub fn sync_shared_config(&self) {
        if let Ok(mut guard) = self.shared_config.write() {
            *guard = self.config.clone();
        }
    }

    pub fn visible_persistence_items(&self) -> Vec<&PersistenceItem> {
        if self.persistence_only_flagged {
            self.persistence_items
                .iter()
                .filter(|i| i.severity.is_some())
                .collect()
        } else {
            self.persistence_items.iter().collect()
        }
    }

    pub fn health_score(&self) -> Option<u8> {
        let posture = self.posture.as_ref()?;
        let flagged = self
            .persistence_items
            .iter()
            .filter(|i| i.severity.is_some())
            .count();
        Some(posture.health_score(flagged, self.engine.hash_count()))
    }

    pub fn filtered_palette_items(query: &str, lang: Language) -> Vec<&'static PaletteItem> {
        // Unicode-aware `.to_lowercase()` so Cyrillic queries like "Скан" match "Быстрый скан"
        let q = query.trim().to_lowercase();
        if q.is_empty() {
            return PALETTE_ITEMS.iter().collect();
        }
        PALETTE_ITEMS
            .iter()
            .filter(|item| {
                item.label(lang).to_lowercase().contains(&q)
                    || item.hint(lang).to_lowercase().contains(&q)
                    || item.label_en.to_lowercase().contains(&q)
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
        if self.guard_idx > 0 && self.guard_idx + 1 < self.guard_logs.len() {
            self.guard_idx += 1;
        }
    }

    pub fn push_threat(&mut self, finding: ThreatFinding) {
        // Deduplicate by path + rule_name and cap at 2,000 entries to prevent UI flood OOM
        if self
            .threats
            .iter()
            .any(|t| t.path == finding.path && t.rule_name == finding.rule_name)
        {
            return;
        }
        if self.threats.len() < 2000 {
            self.threats.push(finding);
        }
    }
}
