#!/usr/bin/env bash
set -euo pipefail

# Gorgeous, animated, bilingual (RU/EN) hardened installer for aintivirus (macOS).
# Fixes BSD mktemp trailing-X template, UTF-8 column alignment, and atomic Apple Silicon install.

CYAN="\033[38;2;125;207;255m"
BLUE="\033[38;2;122;162;247m"
PURPLE="\033[38;2;203;166;247m"
GREEN="\033[38;2;158;206;106m"
AMBER="\033[38;2;224;175;104m"
CORAL="\033[38;2;247;118;142m"
DIM="\033[38;2;130;144;184m"
BOLD="\033[1m"
CLR="\033[K"
RESET="\033[0m"

REBUILD=0
UI_LANG="auto"
while [[ $# -gt 0 ]]; do
  case "$1" in
    --rebuild) REBUILD=1; shift ;;
    --lang) UI_LANG="${2:-auto}"; shift 2 ;;
    *) shift ;;
  esac
done

if [[ "$UI_LANG" == "auto" ]]; then
  if [[ "${LC_ALL:-${LANG:-}}" == ru* ]] || defaults read -g AppleLanguages 2>/dev/null | head -n 3 | grep -qi '"ru'; then
    UI_LANG="ru"
  else
    UI_LANG="en"
  fi
fi

t() {
  local ru="$1"
  local en="$2"
  if [[ "$UI_LANG" == "en" ]]; then
    printf '%s' "$en"
  else
    printf '%s' "$ru"
  fi
}

# UTF-8 character-count padding (avoids printf %-Ns byte-length misalignment on Cyrillic!)
pad_label() {
  local text="$1"
  local target_chars="$2"
  local len="${#text}"
  local pad=$((target_chars - len))
  printf '%s' "$text"
  if (( pad > 0 )); then
    printf '%*s' "$pad" ""
  fi
}

TMP_FILES=()
cleanup() {
  for f in "${TMP_FILES[@]:-}"; do
    [[ -n "$f" ]] && rm -f "$f"
  done
}
trap cleanup EXIT

print_banner() {
  echo ""
  printf "  ${BLUE}${BOLD}▄▀▄ █ █▄ █ ▀█▀ ${CYAN}█ █ █ █ █▀▄ ${PURPLE}█ █ ▄▀▀${RESET}\n"
  printf "  ${BLUE}${BOLD}█▀█ █ █ ▀█  █  ${CYAN}█ ▀▄▀ █ █▀▄ ${PURPLE}█▄█ ▀▀▄${RESET}\n"
  printf "  ${DIM}%s${RESET}\n" "$(t "Ультралегкий и защищенный терминальный антивирус для macOS" "Ultra-lightweight, internally hardened terminal antivirus for macOS")"
  echo ""
}

animate_progress() {
  local label="$1"
  local padded
  padded="$(pad_label "$label" 44)"
  local width=26
  local frames=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")
  for ((i = 1; i <= width; i++)); do
    local pct=$((i * 100 / width))
    local filled=""
    local empty=""
    for ((j = 0; j < i; j++)); do filled+="█"; done
    for ((j = i; j < width; j++)); do empty+="░"; done
    local sp="${frames[$((i % ${#frames[@]}))]}"
    printf "\r  ${CYAN}%s${RESET} %s ${BLUE}%s${DIM}%s${RESET} ${BOLD}%3d%%${RESET}${CLR}" "$sp" "$padded" "$filled" "$empty" "$pct"
    sleep 0.014
  done
  printf "\r  ${GREEN}✓${RESET} %s ${GREEN}██████████████████████████${RESET} ${GREEN}${BOLD}100%%${RESET}${CLR}\n" "$padded"
}

run_with_spinner() {
  local label="$1"
  shift
  local padded
  padded="$(pad_label "$label" 44)"
  local frames=("⠋" "⠙" "⠹" "⠸" "⠼" "⠴" "⠦" "⠧" "⠇" "⠏")
  local log_file
  # macOS BSD mktemp requires trailing X's (no suffix after XXXXXX)
  log_file="$(mktemp "${TMPDIR:-/tmp}/aintivirus_install.XXXXXXXXXX")"
  TMP_FILES+=("$log_file")

  ("$@" >"$log_file" 2>&1) &
  local pid=$!
  local i=0
  while kill -0 "$pid" 2>/dev/null; do
    local sp="${frames[$((i % ${#frames[@]}))]}"
    printf "\r  ${CYAN}%s${RESET} %s...${CLR}" "$sp" "$label"
    i=$((i + 1))
    sleep 0.08
  done
  if wait "$pid"; then
    printf "\r  ${GREEN}✓${RESET} %s ${GREEN}%s${RESET}${CLR}\n" "$padded" "$(t "готово" "done")"
  else
    printf "\r  ${CORAL}✗${RESET} %s ${CORAL}%s${RESET}${CLR}\n" "$padded" "$(t "ошибка" "failed")"
    cat "$log_file"
    exit 1
  fi
}

print_banner

ARCH="$(uname -m)"
OS="$(uname -s)"
if [[ "$OS" != "Darwin" ]]; then
  printf "  ${CORAL}✗${RESET} %s (%s)\n" "$(t "Сейчас поддерживается только macOS" "Only macOS is currently supported")" "$OS"
  exit 1
fi

if [[ -d "/opt/homebrew/bin" && -w "/opt/homebrew/bin" ]]; then
  INSTALL_DIR="/opt/homebrew/bin"
elif [[ -d "/usr/local/bin" && -w "/usr/local/bin" ]]; then
  INSTALL_DIR="/usr/local/bin"
else
  INSTALL_DIR="${HOME}/.local/bin"
  mkdir -p "$INSTALL_DIR"
fi

animate_progress "$(t "Проверка macOS (${ARCH})" "Checking macOS (${ARCH})")"

SCRIPT_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RELEASE_BIN="${SCRIPT_DIR}/target/release/aintivirus"

if [[ -x "$RELEASE_BIN" && "$REBUILD" -eq 0 ]]; then
  animate_progress "$(t "Проверка release-бинарника" "Verifying release binary")"
else
  if ! command -v cargo >/dev/null 2>&1; then
    printf "  ${CORAL}✗${RESET} %s\n" "$(t "Нужен Rust (cargo) или установка через Homebrew." "Rust toolchain (cargo) or Homebrew is required.")"
    exit 1
  fi
  run_with_spinner "$(t "Сборка оптимизированного бинарника (Rust)" "Building hardened release binary (Rust)")" \
    cargo build --release --locked --manifest-path "${SCRIPT_DIR}/Cargo.toml"
fi

# Atomic install + relative symlink (never SIGKILLs a running Apple Silicon process!)
animate_progress "$(t "Атомарная установка в ${INSTALL_DIR}" "Installing atomically into ${INSTALL_DIR}")"
TMP_BIN="${INSTALL_DIR}/.aintivirus.install.$$"
TMP_FILES+=("$TMP_BIN")
install -m 755 "$RELEASE_BIN" "$TMP_BIN"
mv -f "$TMP_BIN" "${INSTALL_DIR}/aintivirus"
ln -sf "aintivirus" "${INSTALL_DIR}/av"

VER="$("${INSTALL_DIR}/aintivirus" --version)"
animate_progress "$(t "Проверка готовности (${VER})" "Verifying installation (${VER})")"

echo ""
printf "  ${GREEN}${BOLD}╭──────────────────────────────────────────────────────────╮${RESET}\n"
printf "  ${GREEN}${BOLD}│${RESET}  ${CYAN}${BOLD}%s${RESET}  ${GREEN}${BOLD}│${RESET}\n" "$(pad_label "$(t "◆ aintivirus успешно установлен!" "◆ aintivirus installed successfully!")" 54)"
printf "  ${GREEN}${BOLD}│${RESET}                                                          ${GREEN}${BOLD}│${RESET}\n"
printf "  ${GREEN}${BOLD}│${RESET}  %s  ${GREEN}${BOLD}│${RESET}\n" "$(pad_label "$(t "Запусти интерактивный мастер настройки и TUI:" "Launch the interactive Setup Wizard & TUI:")" 54)"
printf "  ${GREEN}${BOLD}│${RESET}    ${AMBER}${BOLD}av${RESET}                  ${DIM}%s${RESET}  ${GREEN}${BOLD}│${RESET}\n" "$(pad_label "$(t "# мастер настройки, язык и гид" "# setup wizard, themes & guide")" 32)"
printf "  ${GREEN}${BOLD}│${RESET}    ${AMBER}${BOLD}av status${RESET}           ${DIM}%s${RESET}  ${GREEN}${BOLD}│${RESET}\n" "$(pad_label "$(t "# оценка безопасности Mac" "# macOS security health score")" 32)"
printf "  ${GREEN}${BOLD}│${RESET}    ${AMBER}${BOLD}av scan ~/Downloads${RESET} ${DIM}%s${RESET}  ${GREEN}${BOLD}│${RESET}\n" "$(pad_label "$(t "# быстрая проверка папки" "# quick folder scan")" 32)"
printf "  ${GREEN}${BOLD}╰──────────────────────────────────────────────────────────╯${RESET}\n"
echo ""

if [[ ":$PATH:" != *":${INSTALL_DIR}:"* ]]; then
  printf "  ${AMBER}!${RESET} %s: export PATH=\"%s:\$PATH\"\n\n" "$(t "Добавь в PATH" "Add to PATH")" "$INSTALL_DIR"
fi
