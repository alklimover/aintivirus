//! Complete Russian (`ru`) and English (`en`) localization for `aintivirus`.
//!
//! Covers TUI, Onboarding Wizard, Help Modal, Command Palette, Threat/Persistence/Heuristic
//! explanations, Reputation verdicts, Errors, Units, and CLI human output.

use crate::config::PowerProfile;
use crate::engine::{DetectionLayer, Severity, ThreatFinding};
use serde::{Deserialize, Serialize};

#[derive(Debug, Clone, Copy, PartialEq, Eq, Serialize, Deserialize, Default)]
#[serde(rename_all = "lowercase")]
pub enum Language {
    #[default]
    Ru,
    En,
}

impl Language {
    pub fn toggle(self) -> Self {
        match self {
            Self::Ru => Self::En,
            Self::En => Self::Ru,
        }
    }

    pub fn display_name(self) -> &'static str {
        match self {
            Self::Ru => "Русский (RU)",
            Self::En => "English (EN)",
        }
    }

    pub fn code(self) -> &'static str {
        match self {
            Self::Ru => "RU",
            Self::En => "EN",
        }
    }
}

/// Centralized dictionary returning crisp native Russian or English UI strings.
#[derive(Debug, Clone, Copy)]
pub struct Tr(pub Language);

impl Tr {
    pub fn is_ru(self) -> bool {
        self.0 == Language::Ru
    }

    // --- Human-friendly units ---
    pub fn fmt_bytes(self, bytes: u64) -> String {
        const KB: f64 = 1024.0;
        const MB: f64 = 1024.0 * 1024.0;
        let b = bytes as f64;
        if self.is_ru() {
            if b >= MB {
                format!("{:.1} МБ", b / MB)
            } else if b >= KB {
                format!("{:.1} КБ", b / KB)
            } else {
                format!("{bytes} Б")
            }
        } else if b >= MB {
            format!("{:.1} MB", b / MB)
        } else if b >= KB {
            format!("{:.1} KB", b / KB)
        } else {
            format!("{bytes} B")
        }
    }

    pub fn fmt_secs(self, ms: u64) -> String {
        let s = ms as f64 / 1000.0;
        if self.is_ru() {
            format!("{s:.1}с")
        } else {
            format!("{s:.1}s")
        }
    }

    pub fn fmt_ram(self, mb: f64) -> String {
        if self.is_ru() {
            format!("{mb:.1} МБ")
        } else {
            format!("{mb:.1} MB")
        }
    }

    // --- Tabs ---
    pub fn tab_scanner(self) -> &'static str {
        if self.is_ru() {
            "Сканер"
        } else {
            "Scanner"
        }
    }
    pub fn tab_persistence(self) -> &'static str {
        if self.is_ru() {
            "Автозапуск"
        } else {
            "Persistence"
        }
    }
    pub fn tab_guard(self) -> &'static str {
        if self.is_ru() {
            "Защита"
        } else {
            "Guard"
        }
    }
    pub fn tab_quarantine(self) -> &'static str {
        if self.is_ru() {
            "Карантин"
        } else {
            "Quarantine"
        }
    }
    pub fn tab_settings(self) -> &'static str {
        if self.is_ru() {
            "Настройки"
        } else {
            "Settings"
        }
    }

    // --- Power profiles ---
    pub fn profile_label(self, p: PowerProfile) -> &'static str {
        match (self.0, p) {
            (Language::Ru, PowerProfile::Eco) => "Эко (E-ядра, тихий)",
            (Language::Ru, PowerProfile::Balanced) => "Баланс (оптимальный)",
            (Language::Ru, PowerProfile::Turbo) => "Турбо (макс. скорость)",
            (Language::En, PowerProfile::Eco) => "Eco (E-cores, quiet)",
            (Language::En, PowerProfile::Balanced) => "Balanced (optimal)",
            (Language::En, PowerProfile::Turbo) => "Turbo (max speed)",
        }
    }

    pub fn profile_short(self, p: PowerProfile) -> &'static str {
        match (self.0, p) {
            (Language::Ru, PowerProfile::Eco) => "ЭКО",
            (Language::Ru, PowerProfile::Balanced) => "БАЛ",
            (Language::Ru, PowerProfile::Turbo) => "ТУРБО",
            (Language::En, PowerProfile::Eco) => "ECO",
            (Language::En, PowerProfile::Balanced) => "BAL",
            (Language::En, PowerProfile::Turbo) => "TURBO",
        }
    }

    pub fn profile_desc(self, p: PowerProfile) -> &'static str {
        match (self.0, p) {
            (Language::Ru, PowerProfile::Eco) => {
                "1 поток на E-ядрах Mac + троттлинг диска. Вентиляторы молчат."
            }
            (Language::Ru, PowerProfile::Balanced) => {
                "2–4 потока, мягкий приоритет. Быстро и комфортно в фоне."
            }
            (Language::Ru, PowerProfile::Turbo) => {
                "До 8 потоков на полную — когда нужна срочная глубокая проверка."
            }
            (Language::En, PowerProfile::Eco) => {
                "1 worker on macOS E-cores + disk I/O throttle. Silent on any MacBook."
            }
            (Language::En, PowerProfile::Balanced) => {
                "2–4 workers with utility QoS. Fast and smooth alongside daily apps."
            }
            (Language::En, PowerProfile::Turbo) => {
                "Up to 8 workers at full throttle for urgent deep folder scans."
            }
        }
    }

    // --- Severity & Layers ---
    pub fn severity(self, s: Severity) -> &'static str {
        match (self.0, s) {
            (Language::Ru, Severity::Critical) => "КРИТ",
            (Language::Ru, Severity::High) => "ВЫС ",
            (Language::Ru, Severity::Medium) => "СРЕД",
            (Language::Ru, Severity::Low) => "НИЗК",
            (Language::En, Severity::Critical) => "CRIT",
            (Language::En, Severity::High) => "HIGH",
            (Language::En, Severity::Medium) => "MED ",
            (Language::En, Severity::Low) => "LOW ",
        }
    }

    pub fn layer(self, l: DetectionLayer) -> &'static str {
        match (self.0, l) {
            (Language::Ru, DetectionLayer::HashDb) => "ХЭШ-БАЗА",
            (Language::Ru | Language::En, DetectionLayer::Yara) => "YARA-X",
            (Language::Ru, DetectionLayer::Heuristic) => "ЭВРИСТИКА",
            (Language::Ru, DetectionLayer::Persistence) => "АВТОЗАП.",
            (Language::En, DetectionLayer::HashDb) => "SHA-256",
            (Language::En, DetectionLayer::Heuristic) => "HEURISTIC",
            (Language::En, DetectionLayer::Persistence) => "PERSIST",
        }
    }

    /// Resolve localized threat description (prefers `description_ru`, translates common heuristic reasons).
    pub fn threat_description(self, f: &ThreatFinding) -> String {
        if !self.is_ru() {
            return f.description.clone();
        }
        if let Some(ref ru) = f.description_ru {
            return ru.clone();
        }
        self.translate_reason_text(&f.description)
    }

    pub fn localize_persistence_kind(self, kind: &str) -> String {
        if !self.is_ru() {
            return kind.to_string();
        }
        match kind {
            "User LaunchAgent" => "Агент пользователя".into(),
            "System LaunchAgent" => "Системный агент".into(),
            "System LaunchDaemon" => "Системный демон".into(),
            "Shell Profile" => "Профиль шелла".into(),
            "User Crontab" => "Crontab пользователя".into(),
            "System Crontab" => "Системный Crontab".into(),
            "Chrome NativeMessaging" => "Расширение Chrome".into(),
            "Brave NativeMessaging" => "Расширение Brave".into(),
            "Arc NativeMessaging" => "Расширение Arc".into(),
            "Edge NativeMessaging" => "Расширение Edge".into(),
            "Firefox NativeMessaging" => "Расширение Firefox".into(),
            other => other.to_string(),
        }
    }

    pub fn translate_reason_text(self, text: &str) -> String {
        if !self.is_ru() {
            return text.to_string();
        }
        let replacements = [
            (
                "Filename contains Unicode BiDi override character (extension spoofing)",
                "Имя файла содержит скрытый символ Unicode BiDi (подмена расширения)",
            ),
            (
                "Masquerading double extension",
                "Маскирующее двойное расширение",
            ),
            (
                "Hidden executable file inside Downloads/Desktop/tmp",
                "Скрытый исполняемый файл в Загрузках / на Рабочем столе / в /tmp",
            ),
            (
                "Apple code signature INVALID (binary tampered or corrupted)",
                "Подпись Apple НЕДЕЙСТВИТЕЛЬНА (бинарник изменен или поврежден)",
            ),
            (
                "Self-signed (untrusted) Mach-O binary in Downloads/Desktop/tmp",
                "Самоподписанный (недоверенный) Mach-O бинарник в Загрузках / /tmp",
            ),
            (
                "Unsigned or ad-hoc signed Mach-O binary in Downloads/Desktop/tmp",
                "Неподписанный или ad-hoc Mach-O бинарник в Загрузках / /tmp",
            ),
            (
                "Very high Mach-O entropy",
                "Аномально высокая энтропия Mach-O (возможен упаковщик)",
            ),
            (
                "Unsigned/ad-hoc Mach-O imports sensitive macOS APIs:",
                "Неподписанный Mach-O импортирует опасные API macOS:",
            ),
            (
                "Downloaded from internet (com.apple.quarantine) & not Apple-signed",
                "Скачан из интернета (com.apple.quarantine) без подписи Apple",
            ),
            (
                "Downloads and pipes remote script directly into shell",
                "Скачивает удаленный скрипт и сразу передает его в шелл",
            ),
            (
                "Attempts to strip macOS Gatekeeper quarantine attribute",
                "Пытается снять карантин macOS Gatekeeper (xattr)",
            ),
            (
                "Uses osascript hidden password dialog (credential phishing)",
                "Показывает скрытое окно ввода пароля через osascript (фишинг)",
            ),
            (
                "Decodes and executes obfuscated base64 payload",
                "Декодирует и выполняет скрытый base64-код",
            ),
            (
                "Uses DYLD_INSERT_LIBRARIES dylib injection",
                "Использует инъекцию библиотек DYLD_INSERT_LIBRARIES",
            ),
            (
                "Installs or loads macOS LaunchAgent persistence",
                "Устанавливает или запускает автозапуск LaunchAgent",
            ),
            (
                "Reads macOS Keychain passwords programmatically",
                "Программно извлекает пароли из macOS Keychain",
            ),
            (
                "Executes remote command downloaded via curl/wget",
                "Выполняет удаленную команду, загруженную через curl/wget",
            ),
            (
                "Runs base64-obfuscated inline payload",
                "Запускает обфусцированный base64-скрипт",
            ),
            (
                "Runs AppleScript hidden password prompt",
                "Запускает фишинговое окно пароля AppleScript",
            ),
            (
                "Strips macOS Gatekeeper quarantine attribute",
                "Снимает атрибут карантина macOS Gatekeeper",
            ),
            (
                "Injects dynamic library via DYLD_INSERT_LIBRARIES",
                "Внедряет dylib через DYLD_INSERT_LIBRARIES",
            ),
            (
                "Launches executable from staging directory",
                "Запускает файл из временной папки / Загрузок",
            ),
            (
                "Launches from hidden path",
                "Запускает файл из скрытой папки",
            ),
            (
                "Inline interpreter persistence executing dynamic script",
                "Выполняет динамический скрипт прямо из автозапуска",
            ),
            (
                "Cron job executes file from staging directory",
                "Задача cron запускает файл из временной папки / Загрузок",
            ),
            (
                "Interactive shell startup hook",
                "Хук запуска интерактивного шелла",
            ),
            (
                "Sets dangerous persistence env var",
                "Задает опасную переменную окружения",
            ),
            (
                "App bundle LSEnvironment sets",
                "LSEnvironment в .app-бандле задает",
            ),
            (
                "App CFBundleExecutable",
                "Исполняемый файл .app (CFBundleExecutable)",
            ),
            ("is a dropper script", "— подозрительный скрипт-дроппер"),
            (
                "Script executable inside zipped .app/Contents/MacOS/ bundle",
                "Скрипт вместо бинарника внутри ZIP-архива .app/Contents/MacOS/",
            ),
        ];

        let mut out = text.to_string();
        for (en, ru) in replacements {
            if out.contains(en) {
                out = out.replace(en, ru);
            }
        }
        out
    }

    // --- Scanner Tab ---
    pub fn scanner_title_idle(self) -> &'static str {
        if self.is_ru() {
            " ◆ Центр сканирования "
        } else {
            " ◆ Scanner Overview "
        }
    }
    pub fn scanner_scanning(self) -> &'static str {
        if self.is_ru() {
            "Сканирую"
        } else {
            "Scanning"
        }
    }
    pub fn scanner_discovering(self) -> &'static str {
        if self.is_ru() {
            "Индексирую файлы"
        } else {
            "Discovering files"
        }
    }
    pub fn target_label(self) -> &'static str {
        if self.is_ru() {
            "Цель     "
        } else {
            "Target   "
        }
    }
    pub fn current_label(self) -> &'static str {
        if self.is_ru() {
            "Файл     "
        } else {
            "Current  "
        }
    }
    pub fn idle_target(self) -> &'static str {
        if self.is_ru() {
            "Готов · [s] Быстрый скан Mac · [f] Папка · [Ctrl+K] Меню"
        } else {
            "Ready · [s] Quick macOS Scan · [f] Path · [Ctrl+K] Palette"
        }
    }
    pub fn idle_current(self) -> &'static str {
        if self.is_ru() {
            "Нажми [s] для первой проверки или [?] для справки"
        } else {
            "Press [s] for your first scan or [?] for help"
        }
    }
    pub fn stat_scanned(self) -> &'static str {
        if self.is_ru() {
            "Проверено "
        } else {
            "Scanned "
        }
    }
    pub fn stat_cached(self) -> &'static str {
        if self.is_ru() { " Кэш " } else { " Cached " }
    }
    pub fn stat_skipped(self) -> &'static str {
        if self.is_ru() {
            " Проп. "
        } else {
            " Skip "
        }
    }
    pub fn stat_threats(self) -> &'static str {
        if self.is_ru() {
            " Угрозы "
        } else {
            " Threats "
        }
    }
    pub fn files_unit(self) -> &'static str {
        if self.is_ru() {
            "файлов"
        } else {
            "files"
        }
    }
    pub fn activity_title(self, workers: usize, compact: bool) -> String {
        if compact {
            if self.is_ru() {
                format!(" ⚡ {workers} пот. ")
            } else {
                format!(" ⚡ {workers}w ")
            }
        } else if self.is_ru() {
            format!(" ⚡ Активность ({workers} пот.) ")
        } else {
            format!(" ⚡ Activity ({workers} workers) ")
        }
    }
    pub fn threats_title(self, count: usize) -> String {
        if self.is_ru() {
            format!(" Обнаруженные угрозы ({count}) ")
        } else {
            format!(" Detected Threats ({count}) ")
        }
    }
    pub fn system_clean_title(self, scanned: u64) -> String {
        if self.is_ru() {
            format!("✓ Система чиста — проверено {scanned} файлов, угроз нет")
        } else {
            format!("✓ System Clean — {scanned} files checked, 0 threats")
        }
    }
    pub fn not_scanned_yet_title(self) -> &'static str {
        if self.is_ru() {
            "Готов к первой проверке Mac — нажми [s]"
        } else {
            "Ready for your first Mac scan — press [s]"
        }
    }
    pub fn scanning_clean_sub(self) -> &'static str {
        if self.is_ru() {
            "Сканирование идет тихо на энергоэффективных E-ядрах macOS..."
        } else {
            "Scanning quietly on macOS Efficiency cores with disk I/O throttling..."
        }
    }
    pub fn quick_scan_label(self) -> &'static str {
        if self.is_ru() {
            "Быстрая проверка Mac (Загрузки, Рабочий стол, /tmp, Автозапуск)"
        } else {
            "Quick macOS Scan (Downloads, Desktop, /tmp, LaunchAgents)"
        }
    }

    // Compact Quick Action Cards (fit cleanly even at 80w in 2x2 or 110w in 4-col!)
    pub fn card_quick_scan(self) -> (&'static str, &'static str) {
        if self.is_ru() {
            ("[s] Быстрый скан", "Загрузки, /tmp, plist")
        } else {
            ("[s] Quick Scan", "Downloads, /tmp, plist")
        }
    }
    pub fn card_custom_path(self) -> (&'static str, &'static str) {
        if self.is_ru() {
            ("[f] Выбор папки", "Любой путь или файл")
        } else {
            ("[f] Custom Path", "Any folder or file")
        }
    }
    pub fn card_toggle_guard(self, active: bool) -> (&'static str, &'static str) {
        match (self.0, active) {
            (Language::Ru, true) => ("[g] Защита: ВКЛ", "FSEvents · 0% CPU"),
            (Language::Ru, false) => ("[g] Вкл. защиту", "Загрузки и автозапуск"),
            (Language::En, true) => ("[g] Guard: ON", "FSEvents · 0% CPU"),
            (Language::En, false) => ("[g] Enable Guard", "Downloads & startup"),
        }
    }
    pub fn card_update_db(self) -> (&'static str, &'static str) {
        if self.is_ru() {
            ("[u] Обновить базы", "Хэши + YARA (HTTPS)")
        } else {
            ("[u] Update DBs", "Hashes + YARA (HTTPS)")
        }
    }

    // --- Persistence Tab ---
    pub fn persist_loading(self) -> &'static str {
        if self.is_ru() {
            "Проверяю автозапуск macOS..."
        } else {
            "Auditing macOS Startup Items..."
        }
    }
    pub fn persist_title(self, count: usize, only_flagged: bool) -> String {
        if self.is_ru() {
            if only_flagged {
                format!(" ◆ Подозрительный автозапуск ({count}) [f: все] ")
            } else {
                format!(" ◆ Автозапуск macOS · LaunchAgents / Cron / Браузеры ({count}) ")
            }
        } else if only_flagged {
            format!(" ◆ Flagged Startup Items ({count}) [f: all] ")
        } else {
            format!(" ◆ LaunchAgents · Cron · Shell · Browsers ({count}) ")
        }
    }
    pub fn persist_empty(self, only_flagged: bool) -> &'static str {
        match (self.0, only_flagged) {
            (Language::Ru, true) => {
                "✓ Подозрительных элементов автозапуска нет! Нажми [f] для полного списка."
            }
            (Language::Ru, false) => "Нажми [r], чтобы просканировать элементы автозапуска macOS.",
            (Language::En, true) => {
                "✓ No suspicious persistence items found! Press [f] to show all."
            }
            (Language::En, false) => "Press [r] to run macOS Persistence Audit.",
        }
    }
    pub fn inspector_title(self) -> &'static str {
        if self.is_ru() {
            " Инспектор элемента "
        } else {
            " Inspector "
        }
    }
    pub fn persist_clean(self) -> &'static str {
        if self.is_ru() {
            "✓ Подозрительных признаков не найдено"
        } else {
            "✓ No suspicious persistence indicators found"
        }
    }
    pub fn persist_flagged(self) -> &'static str {
        if self.is_ru() {
            "⚠ Найдены подозрительные признаки:"
        } else {
            "⚠ Flagged Indicators:"
        }
    }
    pub fn persist_select_hint(self) -> &'static str {
        if self.is_ru() {
            "Выбери элемент слева, чтобы увидеть путь и команду запуска."
        } else {
            "Select an entry to inspect its path and launch command."
        }
    }
    pub fn lbl_name(self) -> &'static str {
        if self.is_ru() {
            "Имя       "
        } else {
            "Label     "
        }
    }
    pub fn lbl_kind(self) -> &'static str {
        if self.is_ru() {
            "Тип       "
        } else {
            "Kind      "
        }
    }
    pub fn lbl_autostart(self) -> &'static str {
        if self.is_ru() {
            "При старте"
        } else {
            "RunAtLoad "
        }
    }
    pub fn lbl_file(self) -> &'static str {
        if self.is_ru() {
            "Файл      "
        } else {
            "Path      "
        }
    }
    pub fn lbl_command(self) -> &'static str {
        if self.is_ru() {
            "Команда запуска:"
        } else {
            "Command:"
        }
    }
    pub fn yes(self) -> &'static str {
        if self.is_ru() { "Да" } else { "Yes" }
    }
    pub fn no(self) -> &'static str {
        if self.is_ru() { "Нет" } else { "No" }
    }

    // --- Guard Tab ---
    pub fn guard_title(self) -> &'static str {
        if self.is_ru() {
            " ◆ Защита в реальном времени (macOS FSEvents) "
        } else {
            " ◆ Real-Time Guard (macOS FSEvents) "
        }
    }
    pub fn guard_active_desc(self) -> &'static str {
        if self.is_ru() {
            "macOS FSEvents · Эко-режим на E-ядрах · ~0% CPU в простое"
        } else {
            "macOS FSEvents · Eco E-core QoS · ~0% idle CPU"
        }
    }
    pub fn guard_active_word(self) -> &'static str {
        if self.is_ru() {
            "АКТИВНА "
        } else {
            "ACTIVE "
        }
    }
    pub fn guard_stopped_badge(self) -> &'static str {
        if self.is_ru() {
            "○ ВЫКЛЮЧЕНА "
        } else {
            "○ STOPPED "
        }
    }
    pub fn guard_stopped_hint(self) -> &'static str {
        if self.is_ru() {
            "Нажми [g], чтобы включить фоновую защиту загрузок и автозапуска"
        } else {
            "Press [g] to enable live FSEvents Guard"
        }
    }
    pub fn guard_stopped_sub(self) -> &'static str {
        if self.is_ru() {
            "Тихо проверяет новые файлы в ~/Downloads, ~/Desktop, LaunchAgents и .zshrc/.zshenv."
        } else {
            "Silently scans new downloads in ~/Downloads, ~/Desktop, LaunchAgents & shell profiles."
        }
    }
    pub fn watching_lbl(self) -> &'static str {
        if self.is_ru() {
            "Под защитой "
        } else {
            "Watching    "
        }
    }
    pub fn guard_events_title(self, count: usize) -> String {
        if self.is_ru() {
            format!(" Журнал событий защиты ({count}) ")
        } else {
            format!(" Guard Event Stream ({count}) ")
        }
    }
    pub fn guard_events_empty(self) -> &'static str {
        if self.is_ru() {
            "Событий пока нет. Скачай или создай файл в ~/Downloads — он сразу появится здесь."
        } else {
            "No Guard events yet. New files in watched folders appear here automatically."
        }
    }
    pub fn tag_threat(self) -> &'static str {
        if self.is_ru() {
            "УГРОЗА"
        } else {
            "THREAT"
        }
    }
    pub fn tag_clean(self) -> &'static str {
        if self.is_ru() {
            "ЧИСТО "
        } else {
            "CLEAN "
        }
    }

    // --- Quarantine Tab ---
    pub fn quarantine_title(self, count: usize) -> String {
        if self.is_ru() {
            format!(" ◆ Шифрованный карантин · ChaCha20-Poly1305 ({count}) ")
        } else {
            format!(" ◆ Encrypted Quarantine Vault · ChaCha20-Poly1305 ({count}) ")
        }
    }
    pub fn quarantine_empty_title(self) -> &'static str {
        if self.is_ru() {
            "Карантин пуст"
        } else {
            "Vault is empty"
        }
    }
    pub fn quarantine_empty_1(self) -> &'static str {
        if self.is_ru() {
            "Нажми [Q] на любой угрозе, чтобы зашифровать (ChaCha20-Poly1305) и безопасно изолировать файл."
        } else {
            "Press [Q] on any detected threat to encrypt (ChaCha20-Poly1305) and isolate it safely."
        }
    }
    pub fn quarantine_empty_2(self) -> &'static str {
        if self.is_ru() {
            "Файл никогда не удаляется сам — его можно восстановить в любой момент с проверкой SHA-256."
        } else {
            "Files are never deleted silently — restore anytime with verified SHA-256 integrity."
        }
    }

    // --- Settings Tab ---
    pub fn settings_title(self) -> &'static str {
        if self.is_ru() {
            " ◆ Настройки (сохраняются автоматически) "
        } else {
            " ◆ Settings (auto-saved) "
        }
    }
    pub fn security_arch_title(self) -> &'static str {
        if self.is_ru() {
            " Защита изнутри "
        } else {
            " Internal Hardening "
        }
    }
    pub fn hardening_lines(self) -> [&'static str; 8] {
        if self.is_ru() {
            [
                " ✓ Чистый Rust · #![deny(unsafe_code)]",
                " ✓ Проверка переполнений (overflow-checks)",
                " ✓ E-ядра macOS + IOPOL_THROTTLE",
                " ✓ Защита от симлинков/FIFO (O_NOFOLLOW)",
                " ✓ Карантин ChaCha20-Poly1305 (0700/0600)",
                " ✓ Затирание ключей в RAM (Zeroize)",
                " ✓ HTTPS-only (rustls) + Ed25519 (по ключу)",
                " ✓ Ноль телеметрии · защита от ANSI/BiDi",
            ]
        } else {
            [
                " ✓ Pure Rust · #![deny(unsafe_code)]",
                " ✓ overflow-checks = true in release",
                " ✓ macOS E-core QoS + IOPOL_THROTTLE",
                " ✓ Symlink & FIFO guard (O_NOFOLLOW)",
                " ✓ ChaCha20-Poly1305 vault (0700/0600)",
                " ✓ Zeroize vault keys in RAM",
                " ✓ rustls HTTPS-only + Ed25519 manifest",
                " ✓ Zero telemetry · ANSI/BiDi sanitized",
            ]
        }
    }
    pub fn storage_paths(self) -> &'static str {
        if self.is_ru() {
            "Пути хранения:"
        } else {
            "Storage Paths:"
        }
    }

    // --- Status Dock & Footer ---
    pub fn dock_guard_on(self) -> &'static str {
        if self.is_ru() {
            " ● ЗАЩИТА "
        } else {
            " ● GUARD "
        }
    }
    pub fn dock_guard_off(self) -> &'static str {
        if self.is_ru() {
            " ○ ЗАЩИТА "
        } else {
            " ○ GUARD "
        }
    }
    pub fn dock_updating(self) -> &'static str {
        if self.is_ru() {
            "обновляю базы..."
        } else {
            "updating DB..."
        }
    }
    pub fn dock_db_summary(self, hashes: usize, yara: usize, compact: bool) -> String {
        if compact {
            format!(" {hashes}h·{yara}y ")
        } else if self.is_ru() {
            format!(" {hashes} хэш · {yara} YARA ")
        } else {
            format!(" {hashes} hash · {yara} YARA ")
        }
    }
    pub fn dock_palette(self) -> &'static str {
        if self.is_ru() { " меню " } else { " menu " }
    }
    pub fn dock_help(self) -> &'static str {
        if self.is_ru() {
            " справка "
        } else {
            " help "
        }
    }
    pub fn dock_quit(self) -> &'static str {
        if self.is_ru() {
            " выход "
        } else {
            " quit "
        }
    }

    pub fn footer_hints(self, tab: crate::tui::state::Tab) -> &'static str {
        use crate::tui::state::Tab;
        match (self.0, tab) {
            (Language::Ru, Tab::Scanner) => {
                "[s] Скан [f] Папка [Enter] Детали [Q] Карантин [a] Доверять [v] Хэш"
            }
            (Language::Ru, Tab::Persistence) => {
                "[r] Обновить [f] Только угрозы [j/k] Листать [?] Справка"
            }
            (Language::Ru, Tab::Guard) => "[g] Вкл/Выкл [Enter] Детали [Q] Карантин [?] Справка",
            (Language::Ru, Tab::Quarantine) => {
                "[r] Восстановить [d] Удалить навсегда [j/k] Листать"
            }
            (Language::Ru, Tab::Settings) => "[Enter/Space] Изменить [t] Тема [l] Язык [w] Мастер",
            (Language::En, Tab::Scanner) => {
                "[s] Scan [f] Path [Enter] Inspect [Q] Vault [a] Trust [v] Lookup"
            }
            (Language::En, Tab::Persistence) => "[r] Refresh [f] Flagged only [j/k] Move [?] Help",
            (Language::En, Tab::Guard) => "[g] Toggle [Enter] Inspect [Q] Quarantine [?] Help",
            (Language::En, Tab::Quarantine) => {
                "[r] Restore (SHA-256) [d] Delete permanently [j/k] Move"
            }
            (Language::En, Tab::Settings) => {
                "[Enter/Space] Toggle [t] Theme [l] Lang [w] Setup Wizard"
            }
        }
    }

    // --- Modals ---
    pub fn palette_title(self) -> &'static str {
        if self.is_ru() {
            " ◆ Командная палитра "
        } else {
            " ◆ Command Palette "
        }
    }
    pub fn palette_placeholder(self) -> &'static str {
        if self.is_ru() {
            "Начни вводить команду..."
        } else {
            "Type to filter commands..."
        }
    }
    pub fn palette_empty(self) -> &'static str {
        if self.is_ru() {
            "Ничего не найдено — попробуй другой запрос"
        } else {
            "No matching commands"
        }
    }
    pub fn custom_path_title(self) -> &'static str {
        if self.is_ru() {
            " ◆ Проверить папку или файл "
        } else {
            " ◆ Scan Custom Path "
        }
    }
    pub fn custom_path_prompt(self) -> &'static str {
        if self.is_ru() {
            "Введи путь (~ поддерживается) или выбери пресет [Ctrl+1..4]:"
        } else {
            "Enter path (~ supported) or pick preset [Ctrl+1..4]:"
        }
    }
    pub fn custom_path_keys(self) -> &'static str {
        if self.is_ru() {
            "[Enter] Начать   [Ctrl+U] Очистить   [Esc] Отмена"
        } else {
            "[Enter] Scan   [Ctrl+U] Clear   [Esc] Cancel"
        }
    }
    pub fn threat_modal_title(self) -> &'static str {
        if self.is_ru() {
            " ⚠ Инспектор угрозы "
        } else {
            " ⚠ Threat Inspector "
        }
    }
    pub fn threat_modal_actions(self) -> &'static str {
        if self.is_ru() {
            "[Q] Карантин  [a] Доверять SHA-256  [v] Проверить хэш  [Esc] Закрыть"
        } else {
            "[Q] Quarantine  [a] Trust SHA-256  [v] Cloud Lookup  [Esc] Close"
        }
    }

    // --- Status Toast Messages ---
    pub fn msg_ready(self) -> &'static str {
        if self.is_ru() {
            "Готов · Эко-режим на E-ядрах macOS"
        } else {
            "Ready · Eco mode on macOS E-cores"
        }
    }
    pub fn msg_scan_cancelled(self) -> &'static str {
        if self.is_ru() {
            "Сканирование остановлено"
        } else {
            "Scan cancelled"
        }
    }
    pub fn msg_scan_already_running(self) -> &'static str {
        if self.is_ru() {
            "Скан уже идет · нажми [x] для остановки"
        } else {
            "Scan already running · press [x] to stop"
        }
    }
    pub fn msg_guard_started(self) -> &'static str {
        if self.is_ru() {
            "● Защита активна (macOS FSEvents · Эко-режим)"
        } else {
            "● Guard active (macOS FSEvents · Eco mode)"
        }
    }
    pub fn msg_guard_stopped(self) -> &'static str {
        if self.is_ru() {
            "Фоновая защита выключена"
        } else {
            "Guard stopped"
        }
    }
    pub fn msg_updating_db(self) -> &'static str {
        if self.is_ru() {
            "Загружаю свежие базы угроз по HTTPS..."
        } else {
            "Downloading fresh threat databases over HTTPS..."
        }
    }
    pub fn msg_settings_saved(self) -> &'static str {
        if self.is_ru() {
            "✓ Настройки сохранены"
        } else {
            "✓ Settings saved"
        }
    }
    pub fn msg_vault_unavailable(self) -> &'static str {
        if self.is_ru() {
            "Хранилище карантина недоступно"
        } else {
            "Quarantine vault unavailable"
        }
    }
}
