# aintivirus

**Ultra-lightweight, internally hardened terminal antivirus for macOS written in pure Rust.**

Built to run silently on even the weakest MacBook — installs via Homebrew or the animated installer in seconds, uses **16.6 MB idle RAM** (**40.9 MB** with 68,729 SHA-256 hashes + 356 YARA-X rules loaded) and **~40–58 MB peak memory footprint even across 40,000+ real files**, runs on Apple Silicon Efficiency cores, and wraps everything in an `oh-my-pi`-inspired animated TUI with a First-Run Setup Wizard, full **Russian (`RU`) & English (`EN`)** localization, mouse support, and Cyrillic keyboard layout hotkeys.

## Why aintivirus?

| Tool | Pain Point | How `aintivirus` Differs |
| --- | --- | --- |
| **ClamAV / ClamUI** | 1–1.5 GB RAM, daemon setup (`freshclam` + `clamd`), slow cold start | **16.6–40.9 MB idle / ~40–58 MB scan**, zero config, instant startup with authenticated `.yrx` rule cache |
| **Loki-RS / Hacksguard** | Built for SOC/DFIR analysts, noisy IOC output | Calm, developer-friendly animated TUI, interactive First-Run Wizard & Tutorial, one-key reversible quarantine |
| **PRX-SD / Raspirus** | Heavy desktop GUI stacks (Electron/Tauri) | Single **18 MB** native Rust binary with **macOS E-core QoS + disk I/O throttling** |
| **CLI-only scanners** | No interactive triage, weak vault hardening | `ChaCha20-Poly1305` encrypted vault, `O_NOFOLLOW\|O_NONBLOCK`, `unlinkat` `(dev, ino)` verification, `#![deny(unsafe_code)]`, optional fail-closed Ed25519 feed verification |

## Verified Benchmarks (macOS arm64, release build)

Reproduce anytime on your own Mac with `av bench` or `./bench/run_bench.sh`:

| Benchmark | Result | Notes |
| --- | --- | --- |
| **Cold Start (`av status`, built-in)** | **16.6 MB** RSS | SIP, Gatekeeper, FileVault, persistence audit & 16 curated macOS rules |
| **Cold Start (`av status`, live community feeds)** | **40.9 MB** RSS | **68,729** SHA-256 signatures + **356** YARA-X rules (16 built-in + 340 macOS-lean YARA Forge Core) |
| **Synthetic macOS Detection Suite (TPR)** | **18 / 18 (100%)** | EICAR, zipped EICAR, AMOS/Odyssey stealer, Gatekeeper bypass, zipped dropper, ClickFix, JXA, obfuscated Python, `DYLD_INSERT_LIBRARIES`, Keychain/SSH/Wallet/Clipboard stealers, reverse shell, `.pdf.command`, BiDi RLO spoofing, malicious LaunchAgent plist, fake `.app` script bundle |
| **Clean macOS `/usr/bin` (892 Mach-O binaries)** | **0 / 892 FPs (0.00%)** · **1.62s** Eco / **0.28s** Turbo (**3,209 files/s**) | **39.9 MB** RSS (`Eco`, built-in) · **50.3 MB** RSS (`Eco`, full 356 YARA rules + 68.7k hashes) |
| **Clean Homebrew Cellar (39,485 files)** | **0 / 39,485 FPs (0.00%)** · **15.3s** Eco | **58.5 MB** peak memory footprint (`67.9 MB` RSS, persistent workers + streaming ZIP) |
| **Warm Cache Repeat Scan (`/usr/bin`)** | **3 ms** (**297,333 files/s**) | Incremental `(dev, ino, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, size)` cache (`AINTICC2`) |

## Install

### Option 1: Animated Local Installer (macOS)

```bash
./install.sh              # Auto-detects RU/EN locale (or pass --lang ru / --lang en)
av                        # Launch interactive First-Run Setup Wizard & TUI
```

### Option 2: Homebrew

```bash
brew install alklimover/tap/aintivirus
av                        # Launch interactive TUI (short alias for aintivirus)
```

Optional background Guard via Homebrew services (runs on macOS Efficiency cores at ~0% idle CPU, logging threats only):

```bash
brew services start aintivirus
```

### Option 3: Build from Source

```bash
cargo build --release
./target/release/aintivirus
```

## Features

- **Modern Animated TUI (`ratatui`, inspired by `oh-my-pi` + `Mole`)**:
  - **First-Run Setup Wizard & Tutorial (`av setup`)**: choose language (`Русский` / `English`), live-preview color themes, configure Eco/Balanced/Turbo + Guard, sync threat databases, and review a quick guide before launching your first scan.
  - **100% RU & EN Localization** (TUI, Wizard, CLI, threat reasons, persistence alerts, and installer) + automatic **macOS Russian (ЙЦУКЕН) keyboard layout hotkey support** (`й`→`q`, `ы`→`s`, `д`→`l`, `Ctrl+л`→`Ctrl+K`, etc.).
  - **Full Mouse Support** (click tabs, Hero action cards, list rows, status dock pills, and modal overlays; scroll wheel navigation) + responsive layouts verified down to `80×24`.
  - **4 Semantic Dark Themes** (`Tokyo Night`, `Catppuccin Mocha`, `Nord`, `Rosé Pine`) switchable live with `t`, fuzzy **Command Palette** (`Ctrl+K` or `/`), Braille scan spinner, throughput sparkline, and **Live Mac Security Health Score** (`SIP`, `Gatekeeper`, `FileVault`, Persistence, DB status).
- **Silent on Any MacBook**:
  - Native macOS `QOS_CLASS_BACKGROUND` / `QOS_CLASS_UTILITY` (Apple Silicon E-cores) + `IOPOL_THROTTLE` disk yielding.
  - One-key **Eco / Balanced / Turbo** power profiles (`p`), persistent fixed workers with lazy `yara_x::Scanner` (zero scanner allocation on warm-cache scans), and flat RAM reusable buffers.
  - **macOS-Lean YARA Filter (`yara_macos_only: true`)**: stateful YARA lexer filters Windows-only PE/VBS/PowerShell rules from YARA Forge Core while preserving transitive `private rule` dependencies, cutting community-feed idle RAM from ~159 MB to **40.9 MB**.
- **Zero-Day & Multi-Layer macOS Detection (Pure Rust)**:
  1. **SHA-256 Hash DB**: 100% safe owned sorted index (~2.1 MB RAM) synced over HTTPS from daily zero-key threat feeds + built-in EICAR digest, plus **SHA-256 Allowlist** (`av allowlist`) that immediately re-alerts if a trusted file changes by even 1 byte.
  2. **YARA-X Engine + YARA Forge Core**: 16 curated macOS rules (AMOS/Odyssey, ClickFix, `DYLD_INSERT_LIBRARIES`, JXA, obfuscated Python, Gatekeeper bypass, Keychain/SSH/Wallet/Clipboard stealers, `.app` `Info.plist` abuse, reflective Mach-O loaders) + 340 macOS-relevant YARA Forge Core rules.
  3. **Deep macOS Heuristics & Apple Code-Signing**: Pure-Rust `LC_CODE_SIGNATURE` `CS_ADHOC` (`0x0002`) blob parser, Apple `codesign -R="anchor apple generic"` verification, `goblin` Mach-O API & per-section peak entropy inspection, `.app/Contents/Info.plist` + `CFBundleExecutable` script checks, Unicode BiDi RLO filename spoofing, and magic-byte peeking on media extensions (catches scripts/Mach-O disguised as `.mp4`).
  4. **In-Memory Streaming ZIP Scanner**: Inspects archive payloads without extracting to disk, with O(N log N) checked-arithmetic overlap/zip-bomb protection.
  5. **BlockBlock-Style Persistence Auditor & Guard**: Audits and watches `LaunchAgents`, `LaunchDaemons` (including `EnvironmentVariables` `DYLD_INSERT_LIBRARIES` & `com.apple.*` label masquerading), `crontabs`, extended shell profiles (`.zshrc`, `.zshenv`, `.zprofile`, `.zlogin`, `.bashrc`, `.profile`), and browser `NativeMessagingHosts`.
  6. **Zero-Upload Cloud Hash Reputation (`av lookup` / `v` key)**: Optional on-demand SHA-256 lookup via CIRCL HashLookup and VirusTotal v3 (`VT_API_KEY`) — sends only the hash, never uploads files.

## CLI Usage

```bash
av                                 # Launch interactive TUI (or Setup Wizard on first run)
av setup                           # Re-open the interactive Setup Wizard & Tutorial
av scan                            # Quick macOS scan (Downloads, Desktop, /tmp, LaunchAgents)
av scan ~/Downloads                # Scan a specific folder or file
av audit                           # Audit macOS LaunchAgents, LaunchDaemons, crontabs, shell & browser hooks
av watch [--threats-only]          # Run lightweight FSEvents Guard (Downloads + LaunchAgents + shell hooks)
av update                          # Sync SHA-256 hash feed + macOS-lean YARA Forge Core over HTTPS
av lookup <FILE_OR_SHA256>         # Zero-upload CIRCL HashLookup + optional VirusTotal v3 check
av status                          # Mac security health score (SIP/Gatekeeper/FileVault), RAM & hardening
av bench                           # Run reproducible 18-case TPR / FPR / throughput / RAM benchmark
av quarantine list|restore|delete  # Manage ChaCha20-Poly1305 encrypted quarantine vault
av allowlist list|remove           # Manage SHA-256 allowlist entries
```

## TUI Shortcuts (Latin & Russian ЙЦУКЕН supported)

| Key | Action |
| --- | --- |
| `Ctrl+K` / `/` | Open Command Palette |
| `?` | Open Keyboard Shortcuts & Help modal |
| `1`–`5` / `Tab` | Switch tabs (Scanner, Persistence, Guard, Quarantine, Settings) |
| `s` / `f` / `x` | Quick macOS Scan / Custom Path / Stop Scan |
| `Enter` / `Q` / `a` / `v` | Inspect threat / Quarantine / Allowlist SHA-256 / Cloud Hash Lookup |
| `p` / `t` / `l` | Cycle Power Profile / Switch Color Theme / Toggle RU↔EN |
| `g` / `u` / `w` | Toggle FSEvents Guard / Update DBs / Re-open Setup Wizard |
| `q` | Quit |

## Security & License

See [SECURITY.md](SECURITY.md) for our internal hardening architecture and vulnerability disclosure policy.
Licensed under the [MIT License](LICENSE).
