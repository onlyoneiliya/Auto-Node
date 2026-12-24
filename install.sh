#!/usr/bin/env bash
#
# Download and install Auto Node (PasarGuard / Rebecca node installer bot) on a fresh
# Ubuntu 22.04/24.04 (or Debian) VPS.
#
# Usage:
#   sudo bash install.sh
#   sudo bash install.sh https://github.com/onlyoneiliya/Auto-Node
#   sudo PG_NODE_BOT_REPO="https://github.com/onlyoneiliya/Auto-Node" \
#        PG_NODE_BOT_REF="main" bash install.sh
#
# Optional non-interactive .env setup (only fills EMPTY values; never overwrites
# an existing live .env):
#   sudo BOT_TOKEN="123456789:AA..." ADMIN_ID="123456789" bash install.sh
#
# Existing /opt/pg-node-bot/.env and /opt/pg-node-bot/data/ are preserved.
set -euo pipefail

DEFAULT_REPO_URL="https://github.com/onlyoneiliya/Auto-Node"
REPO_URL="${1:-${PG_NODE_BOT_REPO:-$DEFAULT_REPO_URL}}"
REF="${PG_NODE_BOT_REF:-main}"
APP_DIR=/opt/pg-node-bot
SERVICE=pg-node-bot

say() { printf '\n\033[1;96m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;91m[error] %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "این اسکریپت باید با root اجرا شود: sudo bash install.sh"

if [[ "$REPO_URL" == *YOUR_GITHUB_USERNAME* ]]; then
  die "آدرس مخزن GitHub را مشخص کنید: sudo bash install.sh https://github.com/<user>/<repo> (یا PG_NODE_BOT_REPO=...)"
fi

if ! command -v apt-get >/dev/null 2>&1; then
  die "این نصب‌کننده برای سرورهای Ubuntu/Debian (apt-get) است."
fi

TMP_DIR=$(mktemp -d /tmp/pg-node-bot-install.XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT

say "Installing download prerequisites"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq ca-certificates curl tar

REPO_URL="${REPO_URL%/}"
REPO_URL="${REPO_URL%.git}"
say "Downloading project source"
echo "  repo: $REPO_URL"
echo "  ref : $REF"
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
[[ $downloaded -eq 1 ]] || die "دانلود سورس از GitHub ناموفق بود. آدرس مخزن، دسترسی عمومی بودن ریپو و نام شاخه ($REF) را بررسی کنید."

mkdir -p "$TMP_DIR/src"
tar -xzf "$ARCHIVE" -C "$TMP_DIR/src"
SRC_DIR=$(find "$TMP_DIR/src" -maxdepth 3 -type f -name setup-vps.sh -printf '%h\n' | head -n 1 || true)
[[ -n "$SRC_DIR" && -f "$SRC_DIR/setup-vps.sh" ]] || die "فایل setup-vps.sh در آرشیو دانلودشده پیدا نشد."

say "Installing bot files, virtualenv and systemd service"
bash "$SRC_DIR/setup-vps.sh"

ENV_FILE="$APP_DIR/.env"
[[ -f "$ENV_FILE" ]] || die "$ENV_FILE ساخته نشد."

has_env_value() {
  grep -Eq "^[[:space:]]*$1=.+" "$ENV_FILE"
}

TOKEN_VALUE="${BOT_TOKEN:-}"
ADMIN_VALUE="${ADMIN_ID:-}"

if ! has_env_value BOT_TOKEN && [[ -z "$TOKEN_VALUE" && -t 0 ]]; then
  printf 'BOT_TOKEN (از @BotFather): '
  read -rsp '' TOKEN_VALUE
  printf '\n'
fi
if ! has_env_value ADMIN_ID && [[ -z "$ADMIN_VALUE" && -t 0 ]]; then
  printf 'ADMIN_ID (آیدی عددی تلگرام شما): '
  read -rp '' ADMIN_VALUE
fi

if [[ -n "$TOKEN_VALUE" || -n "$ADMIN_VALUE" ]]; then
  say "Saving empty .env fields"
  BOT_TOKEN_VALUE="$TOKEN_VALUE" ADMIN_ID_VALUE="$ADMIN_VALUE" \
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
        print(f"[error] مقدار {key} معتبر نیست.", file=sys.stderr)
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
    account = pwd.getpwnam("pgbot")
    os.chown(path, account.pw_uid, account.pw_gid)
except KeyError:
    pass
print("ENV_SAVED")
PY
fi

if has_env_value BOT_TOKEN && grep -Eq '^[[:space:]]*ADMIN_ID=[0-9]+' "$ENV_FILE"; then
  say "Starting ${SERVICE}"
  systemctl enable "$SERVICE" >/dev/null 2>&1 || true
  systemctl restart "$SERVICE"
  sleep 3
  systemctl --no-pager --lines=15 status "$SERVICE" || true
else
  say "BOT_TOKEN / ADMIN_ID هنوز خالی هستند"
  echo "  فایل $ENV_FILE را ویرایش کنید، سپس:"
  echo "    systemctl restart $SERVICE"
fi

say "Done"
echo "  logs   : journalctl -u $SERVICE -f"
echo "  restart: systemctl restart $SERVICE"
echo "  config : nano $ENV_FILE"
