# Contributing to aintivirus

Thank you for your interest in contributing to `aintivirus`!

## Development Requirements

- macOS (Apple Silicon or Intel)
- Rust toolchain (stable)

## Security & Code Quality Rules

Because `aintivirus` parses hostile inputs, every pull request must follow these rules:

1. **No panics on untrusted input**: Never use `.unwrap()` or `.expect()` when parsing files, paths, plists, Mach-O binaries, or network responses.
2. **No new `unsafe` code** without explicit justification, `SAFETY:` comments, and review.
3. **No shell interpolation**: Never pass file paths into `sh -c` or string-formatted scripts.
4. **Stay lightweight**: Keep memory allocations bounded and respect Eco/Balanced/Turbo resource limits.

## Running Checks Locally

```bash
cargo fmt --all -- --check
cargo clippy --all-targets -- -D warnings
cargo test
```

## Pull Request Process

1. Create a feature branch from `main`.
2. Add unit/integration tests for new detection rules, parsers, or security invariants.
3. Ensure all CI checks pass before requesting review.
