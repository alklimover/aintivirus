# Security Policy

Security is the core mission of `aintivirus`. Because an antivirus engine parses untrusted and potentially malicious files, we treat vulnerabilities in the scanner, parser, updater, or quarantine vault as high-priority issues.

## Internal Hardening Architecture

`aintivirus` applies defense-in-depth internally:

- **Memory safety**: Written in Rust with `#![deny(unsafe_code)]` crate-wide. Minimal, audited `unsafe` is strictly confined to macOS QoS/I/O-throttling FFI calls and read-only `mmap` of our local hash index.
- **Overflow protection**: Integer `overflow-checks = true` are enabled even in `--release` builds.
- **No symlink / TOCTOU traps**: Directory walking never follows symlinks (`follow_links(false)`). Files are opened with `O_NOFOLLOW | O_NONBLOCK`, verified via `fstat` (`S_ISREG`), and bounded with strict maximum byte limits to prevent FIFO hangs, device reads, or OOM attacks.
- **Zero shell execution**: No shell (`sh -c`) or interpolated `osascript` is ever invoked on untrusted file paths.
- **Encrypted & isolated quarantine**: Quarantined payloads are encrypted with `ChaCha20-Poly1305` (authenticated encryption with a locally stored vault key under `0700`/`0600` permissions), wrapped with a non-executable header, and verified by SHA-256 before restoration. Path traversal and symlink overwrites on restore are blocked.
- **Safe updates**: Signature updates use pure-Rust TLS (`rustls`), enforce strict size limits and timeouts, compile and validate downloaded YARA-X rules in memory before atomically swapping them, and never execute downloaded code.
- **Zero telemetry**: `aintivirus` never uploads files or sends usage metrics.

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
