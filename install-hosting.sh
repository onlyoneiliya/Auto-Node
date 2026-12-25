#!/usr/bin/env bash
#
# Auto Node (PasarGuard / Rebecca node installer bot) hosting installer.
#
# For shared hosting (cPanel / DirectAdmin) or any Linux account without
# root/systemd. It downloads the latest source, creates a local virtualenv,
# asks for BOT_TOKEN and ADMIN_ID, writes .env (mode 600), generates background
# runner/control scripts and installs a cron watchdog when crontab is available.
#
# Usage:
#   bash install-hosting.sh
#   AUTO_NODE_DIR="$HOME/auto-node" bash install-hosting.sh
#   BOT_TOKEN="123456789:AA..." ADMIN_ID="123456789" bash install-hosting.sh
#
# Environment overrides:
#   AUTO_NODE_DIR         install directory (default: script dir for a source
#                         clone, otherwise $HOME/auto-node)
#   AUTO_NODE_REPO        GitHub repository URL
#   AUTO_NODE_REF         branch or tag to download (default: main)
#   PYTHON_BIN            Python 3.10+ interpreter if auto-detection fails
#   AUTO_NODE_SKIP_CRON   set to 1 to skip automatic cron watchdog setup
#   AUTO_NODE_NO_START    set to 1 to prepare files without starting the bot
#   AUTO_NODE_SOURCE_DIR  use a local source directory instead of downloading
#
# Existing .env and data/ are always preserved.
set -euo pipefail

DEFAULT_REPO_URL="https://github.com/onlyoneiliya/Auto-Node"
REPO_URL="${AUTO_NODE_REPO:-$DEFAULT_REPO_URL}"
REF="${AUTO_NODE_REF:-main}"
REPO_URL="${REPO_URL%/}"
REPO_URL="${REPO_URL%.git}"
SCRIPT_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)

if [[ -n "${AUTO_NODE_DIR:-}" ]]; then
  APP_DIR="$AUTO_NODE_DIR"
elif [[ -f "$SCRIPT_DIR/bot.py" && -f "$SCRIPT_DIR/requirements.txt" ]]; then
  APP_DIR="$SCRIPT_DIR"
else
  APP_DIR="$HOME/auto-node"
fi

say() { printf '\n\033[1;96m==> %s\033[0m\n' "$*"; }
ok() { printf '\033[1;92m%s\033[0m\n' "$*"; }
warn() { printf '\033[1;93m%s\033[0m\n' "$*" >&2; }
die() { printf '\n\033[1;91m[error] %s\033[0m\n' "$*" >&2; exit 1; }

has_env_value() {
  [[ -f "$ENV_FILE" ]] && grep -Eq "^[[:space:]]*$1=.+" "$ENV_FILE"
}

trim_value() {
  local value="$1"
  value="${value//[[:space:]]/}"
  printf '%s' "$value"
}

is_python_310() {
  "$1" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' >/dev/null 2>&1
}

python_version() {
  "$1" -c 'import sys; print(".".join(map(str, sys.version_info[:3])))' 2>/dev/null || true
}

mkdir -p "$APP_DIR" || die "Cannot create install directory: $APP_DIR"
APP_DIR=$(cd "$APP_DIR" && pwd)
[[ -w "$APP_DIR" ]] || die "Install directory is not writable: $APP_DIR"
ENV_FILE="$APP_DIR/.env"

REQUESTED_PYTHON="${PYTHON_BIN:-}"
PYTHON_BIN=""
if [[ -n "$REQUESTED_PYTHON" ]]; then
  command -v "$REQUESTED_PYTHON" >/dev/null 2>&1 || die "PYTHON_BIN not found: $REQUESTED_PYTHON"
  is_python_310 "$REQUESTED_PYTHON" || die "PYTHON_BIN must be Python 3.10 or newer (found $(python_version "$REQUESTED_PYTHON")): $REQUESTED_PYTHON"
  PYTHON_BIN=$(command -v "$REQUESTED_PYTHON")
else
  for candidate in python3 python3.13 python3.12 python3.11 python3.10 python; do
    if command -v "$candidate" >/dev/null 2>&1 && is_python_310 "$candidate"; then
      PYTHON_BIN=$(command -v "$candidate")
      break
    fi
  done
fi
if [[ -z "$PYTHON_BIN" ]]; then
  found=""
  if command -v python3 >/dev/null 2>&1; then
    found=$(python_version python3)
  fi
  die "Python 3.10+ is required (found: ${found:-not installed}). Select a newer Python in your hosting panel or set PYTHON_BIN=/path/to/python3.10 and retry."
fi

say "Auto Node - hosting installer"
echo "  dir   : $APP_DIR"
echo "  python: $PYTHON_BIN ($(python_version "$PYTHON_BIN"))"
echo "  repo  : $REPO_URL"
echo "  ref   : $REF"

TOKEN_VALUE=""
ADMIN_VALUE=""

# Collect missing credentials before download/install so a fresh setup needs
# one command and no manual .env editing.
if ! has_env_value BOT_TOKEN; then
  TOKEN_VALUE="${BOT_TOKEN:-}"
  if [[ -n "$TOKEN_VALUE" ]]; then
    TOKEN_VALUE=$(trim_value "$TOKEN_VALUE")
    [[ "$TOKEN_VALUE" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]] || die "Invalid BOT_TOKEN value."
  elif [[ -t 0 ]]; then
    while true; do
      read -rsp "bot token: " TOKEN_VALUE || die "No BOT_TOKEN input received."
      printf '\n'
      TOKEN_VALUE=$(trim_value "$TOKEN_VALUE")
      [[ "$TOKEN_VALUE" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]] && break
      warn "Invalid token format. Example: 123456789:AAH... Try again."
    done
  else
    die "BOT_TOKEN is not set. Run the installer interactively or pass BOT_TOKEN=..."
  fi
fi

if ! has_env_value ADMIN_ID; then
  ADMIN_VALUE="${ADMIN_ID:-}"
  if [[ -n "$ADMIN_VALUE" ]]; then
    ADMIN_VALUE=$(trim_value "$ADMIN_VALUE")
    [[ "$ADMIN_VALUE" =~ ^[0-9]{5,15}$ ]] || die "Invalid ADMIN_ID value (digits only, 5 to 15 digits)."
  elif [[ -t 0 ]]; then
    while true; do
      read -rp "admin id: " ADMIN_VALUE || die "No ADMIN_ID input received."
      ADMIN_VALUE=$(trim_value "$ADMIN_VALUE")
      [[ "$ADMIN_VALUE" =~ ^[0-9]{5,15}$ ]] && break
      warn "Invalid admin id. Enter digits only (for example 123456789)."
    done
  else
    die "ADMIN_ID is not set. Run the installer interactively or pass ADMIN_ID=..."
  fi
fi

if [[ -z "$TOKEN_VALUE" && -z "$ADMIN_VALUE" ]]; then
  ok "BOT_TOKEN and ADMIN_ID found in the existing .env; keeping them unchanged."
fi

TMP_DIR=$(mktemp -d "${TMPDIR:-/tmp}/auto-node-hosting.XXXXXX")
trap 'rm -rf "$TMP_DIR"' EXIT

download_file() {
  local url="$1" out="$2"
  if command -v curl >/dev/null 2>&1; then
    curl -fsSL --retry 3 --connect-timeout 20 --max-time 300 "$url" -o "$out"
  elif command -v wget >/dev/null 2>&1; then
    wget -q -O "$out" --timeout=300 "$url"
  else
    return 1
  fi
}

say "1/4 Preparing source files"
if [[ -n "${AUTO_NODE_SOURCE_DIR:-}" ]]; then
  SRC_DIR=$(cd "$AUTO_NODE_SOURCE_DIR" && pwd) || die "Source directory not found: $AUTO_NODE_SOURCE_DIR"
elif [[ -f "$SCRIPT_DIR/bot.py" && -f "$SCRIPT_DIR/requirements.txt" ]]; then
  SRC_DIR="$SCRIPT_DIR"
else
  if ! command -v curl >/dev/null 2>&1 && ! command -v wget >/dev/null 2>&1; then
    die "curl or wget is required to download the source."
  fi
  ARCHIVE="$TMP_DIR/source.tar.gz"
  downloaded=0
  for url in \
    "$REPO_URL/archive/refs/heads/$REF.tar.gz" \
    "$REPO_URL/archive/refs/tags/$REF.tar.gz" \
    "$REPO_URL/archive/$REF.tar.gz"; do
    if download_file "$url" "$ARCHIVE"; then
      downloaded=1
      break
    fi
  done
  [[ $downloaded -eq 1 ]] || die "Downloading source from GitHub failed. Check the repository URL, that the repository is public, and the branch name ($REF)."
  mkdir -p "$TMP_DIR/src"
  tar -xzf "$ARCHIVE" -C "$TMP_DIR/src" || die "Could not extract the downloaded archive."
  BOT_PATH=$(find "$TMP_DIR/src" -maxdepth 3 -type f -name bot.py | head -n 1 || true)
  [[ -n "$BOT_PATH" ]] || die "bot.py was not found in the downloaded archive."
  SRC_DIR=$(dirname "$BOT_PATH")
fi
[[ -f "$SRC_DIR/bot.py" && -f "$SRC_DIR/requirements.txt" ]] || die "Source directory is missing bot.py or requirements.txt: $SRC_DIR"

if [[ "$SRC_DIR" != "$APP_DIR" ]]; then
  for f in \
    bot.py storage.py ssh_runner.py panel.py rebecca_panel.py monitor.py backup.py \
    requirements.txt .env.example README.md REVIEW_PACKAGE.md setup-vps.sh \
    install.sh install-hosting.sh auto-node.service; do
    if [[ -f "$SRC_DIR/$f" ]]; then
      install -m 0644 "$SRC_DIR/$f" "$APP_DIR/$f"
    fi
  done
fi
[[ -f "$APP_DIR/bot.py" && -f "$APP_DIR/requirements.txt" ]] || die "Project files were not installed into $APP_DIR."

if [[ ! -f "$ENV_FILE" && -f "$APP_DIR/.env.example" ]]; then
  install -m 0600 "$APP_DIR/.env.example" "$ENV_FILE"
fi
mkdir -p "$APP_DIR/data"
chmod 700 "$APP_DIR/data" 2>/dev/null || true
if [[ -f "$ENV_FILE" ]]; then
  chmod 600 "$ENV_FILE" 2>/dev/null || true
fi

say "2/4 Creating virtualenv and installing dependencies"
VENV="$APP_DIR/venv"
if [[ ! -x "$VENV/bin/python" ]]; then
  "$PYTHON_BIN" -m venv "$VENV" || die "Could not create virtualenv at $VENV. Make sure Python venv/ensurepip is available, or create a Python app in your hosting panel and set PYTHON_BIN to its Python interpreter."
fi
"$VENV/bin/python" -c 'import sys; raise SystemExit(0 if sys.version_info >= (3, 10) else 1)' || die "Virtualenv Python must be 3.10 or newer. Remove $VENV and rerun with PYTHON_BIN=/path/to/python3.10."
"$VENV/bin/python" -m pip install --quiet --upgrade pip setuptools wheel || warn "Could not upgrade pip/setuptools/wheel; continuing with the existing versions."
"$VENV/bin/python" -m pip install --quiet -r "$APP_DIR/requirements.txt" || die "Installing Python dependencies failed. Check that pip and outbound internet access are available."
"$VENV/bin/python" -W ignore -c 'import aiogram, asyncssh, dotenv' || die "Python dependencies installed but failed to import."

if [[ -n "$TOKEN_VALUE" || -n "$ADMIN_VALUE" ]]; then
  say "Saving BOT_TOKEN and ADMIN_ID to .env"
  BOT_TOKEN_VALUE="$TOKEN_VALUE" ADMIN_ID_VALUE="$ADMIN_VALUE" \
    "$VENV/bin/python" - "$ENV_FILE" <<'PY'
import os
import re
import sys

path = sys.argv[1]
with open(path, encoding="utf-8") as fh:
    lines = fh.read().splitlines()

specs = (
    ("BOT_TOKEN", "BOT_TOKEN_VALUE", r"^[0-9]{5,}:[A-Za-z0-9_-]{20,}$"),
    ("ADMIN_ID", "ADMIN_ID_VALUE", r"^[0-9]{5,15}$"),
)
updates = {}
for key, env_name, pattern in specs:
    value = (os.environ.get(env_name) or "").strip()
    if not value:
        continue
    if not re.fullmatch(pattern, value):
        print(f"[error] Invalid {key} value.", file=sys.stderr)
        sys.exit(2)
    updates[key] = value

remaining = dict(updates)
for index, line in enumerate(lines):
    match = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*)\s*=(.*)$", line)
    if not match or match.group(1) not in remaining:
        continue
    key = match.group(1)
    if not match.group(2).strip():
        lines[index] = f"{key}={remaining.pop(key)}"
    else:
        # Never overwrite a value that is already configured in a live .env.
        remaining.pop(key, None)

for key, value in remaining.items():
    lines.append(f"{key}={value}")

with open(path, "w", encoding="utf-8", newline="\n") as fh:
    fh.write("\n".join(lines).rstrip("\n") + "\n")
os.chmod(path, 0o600)
print("ENV_SAVED")
PY
fi

say "3/4 Creating background runner and control script"
RUNNER="$APP_DIR/auto-node-host-run.sh"
CTL="$APP_DIR/auto-node-host-ctl.sh"

cat > "$RUNNER" <<'RUNNER_EOF'
#!/usr/bin/env bash
# Auto Node keepalive runner (generated by install-hosting.sh).
# Starts bot.py, restarts it after crashes or a restore (exit 75), and exits
# cleanly when auto-node-host-ctl.sh stop creates data/.auto-node-stop.
set -u
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
cd "$APP_DIR" || exit 1
mkdir -p "$APP_DIR/data"
LOCK_FILE="$APP_DIR/data/.auto-node-host.lock"
STOP_FILE="$APP_DIR/data/.auto-node-stop"
BOT_PID_FILE="$APP_DIR/data/.auto-node-bot.pid"
LOG_FILE="$APP_DIR/data/console.log"
if command -v flock >/dev/null 2>&1; then
  exec 9>"$LOCK_FILE"
  flock -n 9 || exit 0
fi
child=""
cleanup() {
  if [ -n "$child" ] && kill -0 "$child" 2>/dev/null; then
    kill "$child" 2>/dev/null || true
    wait "$child" 2>/dev/null || true
  fi
  rm -f "$BOT_PID_FILE"
  exit 0
}
trap cleanup TERM INT HUP
while [ ! -f "$STOP_FILE" ]; do
  if [ -f "$LOG_FILE" ]; then
    size=$(wc -c < "$LOG_FILE" 2>/dev/null || echo 0)
    if [ "${size:-0}" -gt 5242880 ]; then
      tail -c 1048576 "$LOG_FILE" > "$LOG_FILE.tmp" 2>/dev/null && mv -f "$LOG_FILE.tmp" "$LOG_FILE" || rm -f "$LOG_FILE.tmp"
    fi
  fi
  started=$(date +%s)
  "$APP_DIR/venv/bin/python" "$APP_DIR/bot.py" >> "$LOG_FILE" 2>&1 &
  child=$!
  echo "$child" > "$BOT_PID_FILE"
  wait "$child"
  rc=$?
  rm -f "$BOT_PID_FILE"
  child=""
  [ -f "$STOP_FILE" ] && break
  now=$(date +%s)
  if [ $((now - started)) -lt 5 ]; then
    sleep 5
  else
    sleep 3
  fi
done
exit 0
RUNNER_EOF
chmod 0755 "$RUNNER"

cat > "$CTL" <<'CTL_EOF'
#!/usr/bin/env bash
# Auto Node hosting control script (generated by install-hosting.sh).
# Usage: bash auto-node-host-ctl.sh {start|stop|restart|status|logs|watchdog}
set -u
APP_DIR="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
RUNNER="$APP_DIR/auto-node-host-run.sh"
LOG_FILE="$APP_DIR/data/console.log"
RUN_PID_FILE="$APP_DIR/data/.auto-node-host.pid"
BOT_PID_FILE="$APP_DIR/data/.auto-node-bot.pid"
STOP_FILE="$APP_DIR/data/.auto-node-stop"

is_running() {
  [ -f "$RUN_PID_FILE" ] || return 1
  pid=$(cat "$RUN_PID_FILE" 2>/dev/null || true)
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

bot_running() {
  [ -f "$BOT_PID_FILE" ] || return 1
  pid=$(cat "$BOT_PID_FILE" 2>/dev/null || true)
  [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null
}

kill_orphan_bot() {
  if [ -f "$BOT_PID_FILE" ]; then
    pid=$(cat "$BOT_PID_FILE" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
      sleep 1
      kill -9 "$pid" 2>/dev/null || true
    fi
    rm -f "$BOT_PID_FILE"
  fi
}

start() {
  if is_running; then
    echo "Auto Node is already running (PID $(cat "$RUN_PID_FILE"))."
    return 0
  fi
  mkdir -p "$APP_DIR/data"
  kill_orphan_bot
  rm -f "$STOP_FILE" "$RUN_PID_FILE"
  if [ ! -x "$RUNNER" ]; then
    echo "[error] Runner not found: $RUNNER" >&2
    return 1
  fi
  touch "$LOG_FILE" 2>/dev/null || true
  nohup "$RUNNER" >> "$LOG_FILE" 2>&1 &
  pid=$!
  echo "$pid" > "$RUN_PID_FILE"
  sleep 2
  if is_running; then
    echo "Auto Node started (PID $pid)."
    return 0
  fi
  echo "[error] Auto Node did not stay running. Last log lines:" >&2
  tail -n 20 "$LOG_FILE" 2>/dev/null || true
  return 1
}

stop() {
  was_running=0
  if is_running || [ -f "$BOT_PID_FILE" ]; then
    was_running=1
  fi
  touch "$STOP_FILE"
  if [ -f "$RUN_PID_FILE" ]; then
    pid=$(cat "$RUN_PID_FILE" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  fi
  if [ -f "$BOT_PID_FILE" ]; then
    pid=$(cat "$BOT_PID_FILE" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill "$pid" 2>/dev/null || true
    fi
  fi
  sleep 1
  if [ -f "$RUN_PID_FILE" ]; then
    pid=$(cat "$RUN_PID_FILE" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  if [ -f "$BOT_PID_FILE" ]; then
    pid=$(cat "$BOT_PID_FILE" 2>/dev/null || true)
    if [ -n "$pid" ] && kill -0 "$pid" 2>/dev/null; then
      kill -9 "$pid" 2>/dev/null || true
    fi
  fi
  rm -f "$RUN_PID_FILE" "$BOT_PID_FILE"
  if [ "$was_running" -eq 1 ]; then
    echo "Auto Node stopped."
  fi
}

status() {
  if ! is_running; then
    echo "Auto Node is stopped."
    return 3
  fi
  rpid=$(cat "$RUN_PID_FILE" 2>/dev/null || true)
  if bot_running; then
    bpid=$(cat "$BOT_PID_FILE" 2>/dev/null || true)
    echo "Auto Node is running (supervisor PID $rpid, bot PID $bpid)."
    return 0
  fi
  echo "Auto Node supervisor is running (PID $rpid), bot is starting or restarting."
  return 1
}

case "${1:-status}" in
  start) start ;;
  stop) stop ;;
  restart) stop; start ;;
  status) status ;;
  logs)
    touch "$LOG_FILE" 2>/dev/null || true
    tail -n 80 -f "$LOG_FILE"
    ;;
  watchdog)
    [ -f "$STOP_FILE" ] && exit 0
    if ! is_running; then
      start >/dev/null 2>&1 || true
    fi
    ;;
  *)
    echo "Usage: $0 {start|stop|restart|status|logs|watchdog}" >&2
    exit 2
    ;;
esac
CTL_EOF
chmod 0755 "$CTL"

CRON_LINE="* * * * * \"$CTL\" watchdog >/dev/null 2>&1"
if [[ "${AUTO_NODE_SKIP_CRON:-0}" == "1" ]]; then
  warn "Skipped cron watchdog setup (AUTO_NODE_SKIP_CRON=1)."
elif command -v crontab >/dev/null 2>&1; then
  current="$TMP_DIR/crontab.current"
  next="$TMP_DIR/crontab.next"
  if ! crontab -l > "$current" 2>/dev/null; then
    : > "$current"
  fi
  {
    grep -vF "# auto-node-host-watchdog" "$current" | grep -vF "$CTL" || true
    echo "# auto-node-host-watchdog"
    echo "$CRON_LINE"
  } > "$next"
  if crontab "$next" 2>/dev/null; then
    ok "Cron watchdog installed (runs every minute)."
  else
    warn "Could not install the cron watchdog automatically. Add this line in your hosting cron panel:"
    echo "  $CRON_LINE"
  fi
else
  warn "crontab not found. Add this cron job in your hosting panel if background processes are stopped:"
  echo "  $CRON_LINE"
fi

say "4/4 Starting Auto Node"
if [[ "${AUTO_NODE_NO_START:-0}" == "1" ]]; then
  ok "Auto Node is installed in $APP_DIR (start skipped: AUTO_NODE_NO_START=1)."
  echo "   Start  : bash \"$CTL\" start"
  echo "   Status : bash \"$CTL\" status"
  echo "   Logs   : bash \"$CTL\" logs"
  exit 0
fi

"$CTL" restart || die "Could not start Auto Node. Check the log: $APP_DIR/data/console.log"
ready=0
for _ in $(seq 1 20); do
  if "$CTL" status >/dev/null 2>&1; then
    ready=1
    break
  fi
  sleep 1
done
if [[ $ready -eq 1 ]]; then
  ok "Auto Node installed and started successfully."
  echo "   Open the bot in Telegram and send /start."
  echo "   Status : bash \"$CTL\" status"
  echo "   Restart: bash \"$CTL\" restart"
  echo "   Logs   : bash \"$CTL\" logs"
  echo "   Stop   : bash \"$CTL\" stop"
  echo "   Config : $ENV_FILE"
else
  warn "Auto Node did not start correctly. Last 20 log lines:"
  tail -n 20 "$APP_DIR/data/console.log" 2>/dev/null || true
  die "Startup failed. Check the log above and fix .env if needed, then run: bash \"$CTL\" restart"
fi
