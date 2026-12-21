# Security Policy

Security is the core mission of `aintivirus`. Because an antivirus engine parses untrusted and potentially malicious files, we treat vulnerabilities in the scanner, parser, updater, or quarantine vault as high-priority issues.

## Internal Hardening Architecture

`aintivirus` applies defense-in-depth internally:

- **Memory safety**: Written in Rust with `#![deny(unsafe_code)]` crate-wide (`unwrap_used = "deny"`, `overflow-checks = true` even in `--release`). All hash database lookups run over safe owned memory (zero `unsafe` `mmap` / `SIGBUS` hazards). Minimal, audited `unsafe` is strictly isolated in `src/platform.rs` for macOS QoS/I/O-throttling, `task_info`, `fgetxattr`, `flock`, and `unlinkat` syscalls.
- **No symlink, FIFO, or TOCTOU traps**: Directory walking never follows symlinks (`follow_links(false)`, `max_depth(64)`). Files are opened with `O_NOFOLLOW | O_NONBLOCK`, verified via `fstat` (`S_ISREG`) on the open descriptor, and read with strict byte caps. Quarantine deletion uses directory-fd `O_DIRECTORY | O_NOFOLLOW` + `fstatat` `(dev, ino)` verification + `unlinkat` under an exclusive `flock`.
- **Hardened private storage**: Config, vault keys, quarantine blobs, and cache writes use randomized `OsRng` temporary filenames created atomically with `O_CREAT | O_EXCL | O_NOFOLLOW` and `0o600` permissions (zero `0644` window), refusing symlinked directories or untrusted `CWD` fallbacks.
- **Parser & archive DoS immunity**:
  - **ZIP**: Safe O(N log N) checked-arithmetic overlap/zip-bomb detection (avoids `u64` wraparound panics in archive readers), 4,096-entry directory cap, and 1-entry-at-a-time streaming inspection.
  - **Plist**: Custom bounded `serde` deserializer capping visited nodes (`MAX_PLIST_NODES = 4096`) to neutralize `bplist00` DAG / XML billion-laughs bombs.
  - **Mach-O**: Pure-Rust `LC_CODE_SIGNATURE` `CS_ADHOC` parser, Fat-64 deduplication capped at 8 slices, and symbol inspection capped at 100,000 entries.
- **Terminal & UI sanitization**: Untrusted file paths, plist values, and YARA metadata are stripped of ANSI CSI/OSC escape sequences, C0/C1 control bytes, and Unicode BiDi override characters (`U+202A..U+202E`, `U+2066..U+2069`) before rendering to CLI or TUI.
- **Zero shell execution**: No shell (`sh -c`) or interpolated `osascript` is ever invoked. Fixed system binaries (`/usr/bin/codesign`, `/usr/bin/csrutil`, `/usr/sbin/spctl`, `/usr/bin/fdesetup`, `/usr/bin/crontab`) run with `stdin(Stdio::null())`, `env_clear()`, `LC_ALL=C`, and bounded timeouts.
- **Encrypted & isolated quarantine**: Quarantined payloads are encrypted with `ChaCha20-Poly1305` (authenticated encryption with a `Zeroize`-protected vault key under `0700`/`0600` permissions), wrapped with a non-executable header, and verified by SHA-256 before restoration. Path traversal and symlink overwrites on restore are blocked.
- **Authenticated updates & cache**:
  - Signature updates enforce HTTPS-only (`rustls`, max 5 redirects, strict byte caps & timeouts), reject empty/0-rule downgrade feeds, and compile/validate YARA-X rules in isolated namespaces in memory before atomic swap.
  - When `feed_public_key_hex` is configured in `config.toml`, the updater operates in **fail-closed Ed25519 mode** (`verify_strict` over the downloaded signed manifest + SHA-256 verification of feed payloads). Without a pinned key, community feeds rely on HTTPS/TLS + in-memory validation.
  - Pre-compiled `.yrx` rule caches are framed with `AINTIYRX` + SHA-256 digest verification; clean-file caches (`AINTICC2`) track `(dev, ino, mtime_sec, mtime_nsec, ctime_sec, ctime_nsec, size)` and never cache truncated or allowlisted files.
- **Zero telemetry**: `aintivirus` never uploads files or sends usage metrics. Optional reputation checks (`av lookup` / `v` key) transmit only the SHA-256 digest on explicit user request.

## Supported Versions

| Version | Supported |
| ------- | --------- |
| `0.1.x` | Yes       |

## Reporting a Vulnerability

Please **do not** open a public GitHub issue for security vulnerabilities.

Instead, report vulnerabilities via GitHub Private Vulnerability Reporting (Security tab -> Advisories -> Report a vulnerability). Include:

1. A description of the vulnerability and potential impact.
2. Steps to reproduce or a minimal proof-of-concept file/rule.
3. Your macOS version and `aintivirus --version` output.

We aim to acknowledge reports within 48 hours and provide a fix or mitigation plan promptly.
