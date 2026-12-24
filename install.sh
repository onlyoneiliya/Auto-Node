#!/usr/bin/env bash
#
# Auto Node (PasarGuard / Rebecca node installer bot) one-command installer
# for a fresh Ubuntu 22.04/24.04 (or Debian) VPS.
#
# Usage:
#   sudo bash install.sh
#   sudo bash install.sh https://github.com/onlyoneiliya/Auto-Node
#   sudo AUTO_NODE_REPO="https://github.com/onlyoneiliya/Auto-Node" \
#        AUTO_NODE_REF="main" bash install.sh
#
# The installer asks for BOT_TOKEN and ADMIN_ID when they are missing, then
# starts the service automatically. Non-interactive setup is also supported:
#   sudo BOT_TOKEN="123456789:AA..." ADMIN_ID="123456789" bash install.sh
#
# Existing /opt/auto-node/.env and /opt/auto-node/data/ are preserved.
set -euo pipefail

DEFAULT_REPO_URL="https://github.com/onlyoneiliya/Auto-Node"
REPO_URL="${1:-${AUTO_NODE_REPO:-$DEFAULT_REPO_URL}}"
REF="${AUTO_NODE_REF:-main}"
APP_DIR=/opt/auto-node
APP_USER=autonode
SERVICE=auto-node
ENV_FILE="$APP_DIR/.env"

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

[[ $EUID -eq 0 ]] || die "This installer must be run as root: sudo bash install.sh"

if [[ "$REPO_URL" == *YOUR_GITHUB_USERNAME* ]]; then
  die "Specify the GitHub repository URL: sudo bash install.sh https://github.com/<user>/<repo>"
fi

if ! command -v apt-get >/dev/null 2>&1; then
  die "This installer is for Ubuntu/Debian servers (apt-get)."
fi

REPO_URL="${REPO_URL%/}"
REPO_URL="${REPO_URL%.git}"

say "Auto Node - installer"
echo "  repo: $REPO_URL"
echo "  ref : $REF"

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

TMP_DIR=$(mktemp -d /tmp/auto-node-install.XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT

say "1/3 Installing prerequisites and downloading source"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl tar

ARCHIVE="$TMP_DIR/source.tar.gz"
downloaded=0
for url in \
  "$REPO_URL/archive/refs/heads/$REF.tar.gz" \
  "$REPO_URL/archive/refs/tags/$REF.tar.gz" \
  "$REPO_URL/archive/$REF.tar.gz"; do
  if curl -fsSL --retry 3 --connect-timeout 20 --max-time 300 "$url" -o "$ARCHIVE"; then
    downloaded=1
    break
  fi
done
[[ $downloaded -eq 1 ]] || die "Downloading source from GitHub failed. Check the repository URL, that the repository is public, and the branch name ($REF)."

mkdir -p "$TMP_DIR/src"
tar -xzf "$ARCHIVE" -C "$TMP_DIR/src"
SRC_DIR=$(find "$TMP_DIR/src" -maxdepth 3 -type f -name setup-vps.sh -printf '%h\n' | head -n 1 || true)
[[ -n "$SRC_DIR" && -f "$SRC_DIR/setup-vps.sh" ]] || die "setup-vps.sh was not found in the downloaded archive."

say "2/3 Installing files, virtualenv and systemd service"
bash "$SRC_DIR/setup-vps.sh"
[[ -f "$ENV_FILE" ]] || die "$ENV_FILE was not created."

if [[ -n "$TOKEN_VALUE" || -n "$ADMIN_VALUE" ]]; then
  say "Saving BOT_TOKEN and ADMIN_ID to .env"
  SERVICE_USER="$APP_USER" BOT_TOKEN_VALUE="$TOKEN_VALUE" ADMIN_ID_VALUE="$ADMIN_VALUE" \
    "$APP_DIR/venv/bin/python" - "$ENV_FILE" <<'PY'
import os
import pwd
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
try:
    account = pwd.getpwnam(os.environ.get("SERVICE_USER") or "autonode")
    os.chown(path, account.pw_uid, account.pw_gid)
except KeyError:
    pass
print("ENV_SAVED")
PY
fi

if has_env_value BOT_TOKEN && grep -Eq '^[[:space:]]*ADMIN_ID=[0-9]{5,15}[[:space:]]*$' "$ENV_FILE"; then
  say "3/3 Starting service ${SERVICE}"
  systemctl enable "$SERVICE" >/dev/null 2>&1 || true
  systemctl restart "$SERVICE"
  ready=0
  for _ in $(seq 1 30); do
    if systemctl is-active --quiet "$SERVICE"; then
      ready=1
      break
    fi
    sleep 1
  done
  if [[ $ready -eq 1 ]]; then
    ok "Auto Node installed and started successfully."
    echo "   Open the bot in Telegram and send /start."
    echo "   Live log : journalctl -u $SERVICE -f"
    echo "   Restart  : systemctl restart $SERVICE"
    echo "   Config   : $ENV_FILE"
  else
    warn "Service ${SERVICE} did not become active; last 20 log lines:"
    journalctl -u "$SERVICE" -n 20 --no-pager -o cat || true
    die "Startup failed. Check BOT_TOKEN and ADMIN_ID, then try again."
  fi
else
  die "BOT_TOKEN or ADMIN_ID is missing from $ENV_FILE. Check the values and run the installer again."
fi
