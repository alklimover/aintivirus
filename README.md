# aintivirus

**Ultra-lightweight, internally hardened terminal antivirus for macOS written in pure Rust.**

Built to run silently on even the weakest MacBook — installs via Homebrew in seconds, uses ~25–45 MB RAM, runs on Apple Silicon Efficiency cores, and wraps everything in an `oh-my-pi`-inspired TUI with live themes and a Command Palette.

## Why aintivirus?

| Tool | Pain Point | How `aintivirus` Differs |
| --- | --- | --- |
| **ClamAV / ClamUI** | 1–1.5 GB RAM, daemon setup (`freshclam` + `clamd`), dated UX | **~25–45 MB RAM**, zero config, instant start (`mmap` hash DB + cached YARA-X rules) |
| **Loki-RS / Hacksguard** | Built for SOC/DFIR analysts, noisy IOC output | Calm, developer-friendly TUI with clear verdicts & one-key reversible quarantine |
| **PRX-SD / Raspirus** | Heavy desktop GUI stacks (Electron/Tauri) | Single native Rust binary with **macOS E-core QoS + disk I/O throttling** |
| **CLI-only scanners** | No interactive triage, weak vault hardening | `ChaCha20-Poly1305` encrypted vault, `O_NOFOLLOW\|O_NONBLOCK`, `#![deny(unsafe_code)]` |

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
  - Memory-mapped (`mmap`) sorted SHA-256 index (~0 heap RAM) and incremental `(dev, ino, mtime, size)` clean-file cache.
- **4-Layer Pure-Rust Detection**:
  1. **SHA-256 Hash DB**: Instant O(log N) lookup against open-source MalwareBazaar signatures + built-in EICAR digest.
  2. **YARA-X Engine**: VirusTotal's Rust YARA engine with curated built-in macOS rules (AMOS/Poseidon infostealers, Gatekeeper quarantine bypass droppers, Keychain/SSH exfil, reverse shells, inline LaunchAgent droppers).
  3. **macOS Heuristics**: `goblin` Mach-O signature & Shannon entropy checks, double-extension tricks (`.pdf.command`), suspicious shell/AppleScript patterns.
  4. **macOS Persistence Audit**: Inspects `LaunchAgents`, `LaunchDaemons`, and shell profiles (`.zshrc`, `.bashrc`).
- **Hardened From the Inside**:
  - `#![deny(unsafe_code)]` crate-wide + `overflow-checks = true` in release builds.
  - `O_NOFOLLOW | O_NONBLOCK` + `fstat` regular-file verification + bounded reads (anti-symlink/TOCTOU/FIFO DoS).
  - Encrypted Quarantine Vault (`ChaCha20-Poly1305`, `0700`/`0600` permissions, `Zeroize` keys, SHA-256 verified restore, path-traversal protection).
  - Pure-Rust TLS (`rustls`), HTTPS-only signature updates, in-memory YARA validation before atomic swap, zero shell interpolation, zero telemetry.

## CLI Usage

```bash
aintivirus                         # Launch interactive TUI
aintivirus scan                    # Quick macOS scan (Downloads, Desktop, /tmp, LaunchAgents)
aintivirus scan ~/Downloads        # Scan a specific folder or file
aintivirus audit                   # Audit macOS LaunchAgents, LaunchDaemons & shell hooks
aintivirus watch                   # Run lightweight FSEvents Guard in terminal
aintivirus update                  # Sync MalwareBazaar SHA-256 signatures over HTTPS
aintivirus quarantine list         # List encrypted quarantine vault items
aintivirus quarantine restore <ID> # Decrypt, verify SHA-256, and restore
aintivirus status                  # Mac security health score (SIP/Gatekeeper/FileVault), RAM & hardening status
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
