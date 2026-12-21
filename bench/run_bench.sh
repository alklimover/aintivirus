#!/usr/bin/env bash
set -euo pipefail

# Reproducible macOS benchmark runner for aintivirus
# Measures Peak RSS via /usr/bin/time -l, TPR, FPR, and scan speed.

CORPUS="${1:-/usr/bin}"

echo "Building release binary..."
cargo build --release --quiet

BIN="./target/release/aintivirus"

echo ""
echo "=== 1. Running built-in TPR / FPR / Throughput benchmark on ${CORPUS} ==="
"$BIN" bench --corpus "$CORPUS"

echo ""
echo "=== 2. Measuring Cold-Start Peak RSS via /usr/bin/time -l ==="
/usr/bin/time -l "$BIN" scan --no-cache --profile eco "$CORPUS" 2>&1 | grep -E "(Done in|maximum resident set size|real )"
