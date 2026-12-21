# aintivirus

**Ultra-lightweight, internally hardened terminal antivirus for macOS written in pure Rust.**

Built to run silently on even the weakest MacBook — installs via Homebrew in seconds, uses **14.7 MB idle RAM** and **~48–94 MB peak footprint even across 40,000+ files**, runs on Apple Silicon Efficiency cores, and wraps everything in an `oh-my-pi`-inspired TUI with live themes and a Command Palette.

## Why aintivirus?

| Tool | Pain Point | How `aintivirus` Differs |
| --- | --- | --- |
| **ClamAV / ClamUI** | 1–1.5 GB RAM, daemon setup (`freshclam` + `clamd`), slow cold start | **14.7 MB idle / ~48 MB scan**, zero config, **10 ms** cold start (`mmap` hash DB + cached YARA-X rules) |
| **Loki-RS / Hacksguard** | Built for SOC/DFIR analysts, noisy IOC output | Calm, developer-friendly TUI with clear verdicts & one-key reversible quarantine |
| **PRX-SD / Raspirus** | Heavy desktop GUI stacks (Electron/Tauri) | Single **18 MB** native Rust binary with **macOS E-core QoS + disk I/O throttling** |
| **CLI-only scanners** | No interactive triage, weak vault hardening | `ChaCha20-Poly1305` encrypted vault, `O_NOFOLLOW\|O_NONBLOCK`, `#![deny(unsafe_code)]`, Ed25519 signed feed support |

## Verified Benchmarks (macOS arm64, release build)

Reproduce anytime on your own Mac with `aintivirus bench` or `./bench/run_bench.sh`:

| Benchmark | Result | Notes |
| --- | --- | --- |
| **Cold Start (`aintivirus status`)** | **10 ms** · **14.7 MB** peak RSS | Checks SIP, Gatekeeper, FileVault, persistence & DBs |
| **Synthetic macOS Detection Suite (TPR)** | **10 / 10 (100%)** | EICAR, zipped EICAR, AMOS infostealer, Gatekeeper bypass, zipped dropper, Keychain/SSH exfil, reverse shell, `.pdf.command`, malicious LaunchAgent plist |
| **Clean macOS `/usr/bin` (892 binaries)** | **0 / 892 FPs (0.00%)** · **1.51s** Eco / **0.27s** Turbo (**3,304 files/s**) | **48.1 MB** peak memory footprint (`Eco`) |
| **Clean Homebrew Cellar (39,485 files)** | **0 / 39,485 FPs (0.00%)** · **3.96s** Balanced / **14.67s** Eco | **93.6 MB** peak memory footprint (`Eco`, reusable per-thread buffers + streaming ZIP) |
| **Warm Cache Repeat Scan (`/usr/bin`)** | **4 ms** (**223,000 files/s**) | Incremental `(dev, ino, mtime, size)` cache |

## Install (Homebrew)

Once published to your Homebrew tap:

```bash
brew install alklimover/tap/aintivirus
av                                 # Launch interactive TUI (short alias for aintivirus)
```

Optional background Guard via Homebrew services (runs on macOS Efficiency cores at ~0% idle CPU):

```bash
brew services start aintivirus
```

### Build from Source

```bash
cargo build --release
./target/release/aintivirus
```

## Features

- **Modern TUI (`ratatui`, inspired by `oh-my-pi`)**:
  - 4 semantic dark themes (`Tokyo Night`, `Catppuccin Mocha`, `Nord`, `Rosé Pine`) switchable live with `t`.
  - Fuzzy **Command Palette** (`Ctrl+K` or `/`), Braille scan spinner, throughput sparkline, and segmented powerline status dock.
- **Silent on Any MacBook**:
  - Native macOS `QOS_CLASS_BACKGROUND` / `QOS_CLASS_UTILITY` (Apple Silicon E-cores) + `IOPOL_THROTTLE` disk yielding.
  - One-key **Eco / Balanced / Turbo** power profiles (`p`).
  - Memory-mapped (`mmap`) sorted SHA-256 index (~0 heap RAM), per-thread reusable read buffers, and incremental clean-file cache.
- **Zero-Day & Multi-Layer macOS Detection (Pure Rust)**:
  1. **SHA-256 Hash DB**: Instant O(log N) lookup against open-source MalwareBazaar signatures + built-in EICAR digest.
  2. **YARA-X Engine + YARA Forge Core**: VirusTotal's pure-Rust YARA engine with curated built-in macOS rules + one-key HTTPS sync of **YARA Forge Core**.
  3. **Deep macOS Heuristics & Apple Code-Signing**: `goblin` Mach-O inspection for suspicious spyware/keylogger/injection imports (`SecItemCopyMatching`, `CGEventTapCreate`, `mach_vm_write`, `task_for_pid`), native Apple `codesign` tampering verification for staging binaries, Shannon entropy, and masquerading double extensions (`.pdf.command`).
  4. **In-Memory Streaming ZIP Scanner**: Inspects archive payloads without extracting to disk, with anti-zip-bomb defenses (`has_overlapping_files()`, strict entry & byte caps).
  5. **BlockBlock-Style Persistence Guard & Auditor**: Audits and watches `LaunchAgents`, `LaunchDaemons`, and shell profiles (`.zshrc`, `.bashrc`) in real time.
- **Hardened From the Inside**:
  - `#![deny(unsafe_code)]` crate-wide + `overflow-checks = true` in release builds.
  - `O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file verification + bounded reads (anti-symlink/TOCTOU/FIFO DoS).
  - Encrypted Quarantine Vault (`ChaCha20-Poly1305`, `0700`/`0600` permissions, `Zeroize` keys, SHA-256 verified restore, path-traversal protection).
  - Pure-Rust TLS (`rustls`), HTTPS-only updates, strict **Ed25519** (`verify_strict`) signature verification for signed threat feeds, in-memory YARA validation before atomic swap, zero shell interpolation, zero telemetry.

## CLI Usage

```bash
aintivirus                         # Launch interactive TUI
aintivirus scan                    # Quick macOS scan (Downloads, Desktop, /tmp, LaunchAgents)
aintivirus scan ~/Downloads        # Scan a specific folder or file
aintivirus audit                   # Audit macOS LaunchAgents, LaunchDaemons & shell hooks
aintivirus watch                   # Run lightweight FSEvents Guard (Downloads + LaunchAgents)
aintivirus update                  # Sync MalwareBazaar SHA-256 + YARA Forge Core over HTTPS
aintivirus status                  # Mac security health score (SIP/Gatekeeper/FileVault), RAM & hardening
aintivirus bench                   # Run reproducible TPR / FPR / throughput / RAM benchmark
aintivirus quarantine list         # List encrypted quarantine vault items
aintivirus quarantine restore <ID> # Decrypt, verify SHA-256, and restore
```

## TUI Shortcuts

| Key | Action |
| --- | --- |
| `Ctrl+K` / `/` | Open Command Palette |
| `1`–`5` / `Tab` | Switch tabs (Scanner, Persistence, Guard, Quarantine, Settings) |
| `s` / `f` / `x` | Quick macOS Scan / Custom Path / Stop Scan |
| `Enter` / `Q` | Inspect threat / Encrypt & Quarantine selected threat |
| `p` / `t` | Cycle Power Profile / Switch Color Theme |
| `g` / `u` | Toggle FSEvents Guard / Update open-source DBs |
| `q` | Quit |

## Security & License

See [SECURITY.md](SECURITY.md) for our internal hardening architecture and vulnerability disclosure policy.
Licensed under the [MIT License](LICENSE).
