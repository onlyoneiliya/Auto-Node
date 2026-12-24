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

[[ $EUID -eq 0 ]] || die "این نصب‌کننده باید با root اجرا شود: sudo bash install.sh"

if [[ "$REPO_URL" == *YOUR_GITHUB_USERNAME* ]]; then
  die "آدرس مخزن GitHub را مشخص کنید: sudo bash install.sh https://github.com/<user>/<repo>"
fi

if ! command -v apt-get >/dev/null 2>&1; then
  die "این نصب‌کننده برای سرورهای Ubuntu/Debian (apt-get) است."
fi

REPO_URL="${REPO_URL%/}"
REPO_URL="${REPO_URL%.git}"

say "Auto Node — نصب‌کننده ربات"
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
    [[ "$TOKEN_VALUE" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]] || die "مقدار BOT_TOKEN معتبر نیست."
  elif [[ -t 0 ]]; then
    echo
    echo "🔑 توکن ربات را از @BotFather بگیرید (دستور /newbot)."
    while true; do
      read -rsp "   BOT_TOKEN: " TOKEN_VALUE || die "ورودی توکن دریافت نشد."
      printf '\n'
      TOKEN_VALUE=$(trim_value "$TOKEN_VALUE")
      [[ "$TOKEN_VALUE" =~ ^[0-9]{5,}:[A-Za-z0-9_-]{20,}$ ]] && break
      warn "❌ فرمت توکن معتبر نیست؛ نمونه: 123456789:AAH... (دوباره وارد کنید)"
    done
  else
    die "BOT_TOKEN تنظیم نشده است. اسکریپت را تعاملی اجرا کنید یا BOT_TOKEN=... بدهید."
  fi
fi

if ! has_env_value ADMIN_ID; then
  ADMIN_VALUE="${ADMIN_ID:-}"
  if [[ -n "$ADMIN_VALUE" ]]; then
    ADMIN_VALUE=$(trim_value "$ADMIN_VALUE")
    [[ "$ADMIN_VALUE" =~ ^[0-9]{5,15}$ ]] || die "مقدار ADMIN_ID معتبر نیست (فقط عدد، ۵ تا ۱۵ رقم)."
  elif [[ -t 0 ]]; then
    echo
    echo "🆔 آیدی عددی خود را از @userinfobot بگیرید."
    while true; do
      read -rp "   ADMIN_ID: " ADMIN_VALUE || die "ورودی ADMIN_ID دریافت نشد."
      ADMIN_VALUE=$(trim_value "$ADMIN_VALUE")
      [[ "$ADMIN_VALUE" =~ ^[0-9]{5,15}$ ]] && break
      warn "❌ آیدی عددی معتبر نیست؛ فقط رقم وارد کنید (مثلاً 123456789)"
    done
  else
    die "ADMIN_ID تنظیم نشده است. اسکریپت را تعاملی اجرا کنید یا ADMIN_ID=... بدهید."
  fi
fi

if [[ -z "$TOKEN_VALUE" && -z "$ADMIN_VALUE" ]]; then
  ok "✅ BOT_TOKEN و ADMIN_ID از .env قبلی خوانده می‌شوند و تغییری نمی‌کنند."
fi

TMP_DIR=$(mktemp -d /tmp/auto-node-install.XXXXXX)
trap 'rm -rf "$TMP_DIR"' EXIT

say "1/3 نصب پیش‌نیازها و دانلود سورس"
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
[[ $downloaded -eq 1 ]] || die "دانلود سورس از GitHub ناموفق بود. آدرس مخزن، عمومی بودن ریپو و نام شاخه ($REF) را بررسی کنید."

mkdir -p "$TMP_DIR/src"
tar -xzf "$ARCHIVE" -C "$TMP_DIR/src"
SRC_DIR=$(find "$TMP_DIR/src" -maxdepth 3 -type f -name setup-vps.sh -printf '%h\n' | head -n 1 || true)
[[ -n "$SRC_DIR" && -f "$SRC_DIR/setup-vps.sh" ]] || die "فایل setup-vps.sh در آرشیو دانلودشده پیدا نشد."

say "2/3 نصب فایل‌ها، virtualenv و سرویس systemd"
bash "$SRC_DIR/setup-vps.sh"
[[ -f "$ENV_FILE" ]] || die "$ENV_FILE ساخته نشد."

if [[ -n "$TOKEN_VALUE" || -n "$ADMIN_VALUE" ]]; then
  say "ذخیره BOT_TOKEN و ADMIN_ID در .env"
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
    account = pwd.getpwnam(os.environ.get("SERVICE_USER") or "autonode")
    os.chown(path, account.pw_uid, account.pw_gid)
except KeyError:
    pass
print("ENV_SAVED")
PY
fi

if has_env_value BOT_TOKEN && grep -Eq '^[[:space:]]*ADMIN_ID=[0-9]{5,15}[[:space:]]*$' "$ENV_FILE"; then
  say "3/3 راه‌اندازی سرویس ${SERVICE}"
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
    ok "✅ Auto Node با موفقیت نصب و راه‌اندازی شد."
    echo "   ربات را در تلگرام باز کنید و /start بزنید."
    echo "   لاگ زنده : journalctl -u $SERVICE -f"
    echo "   ری‌استارت: systemctl restart $SERVICE"
    echo "   تنظیمات  : $ENV_FILE"
  else
    warn "⚠️ سرویس ${SERVICE} فعال نشد؛ ۲۰ خط آخر لاگ:"
    journalctl -u "$SERVICE" -n 20 --no-pager -o cat || true
    die "راه‌اندازی ناموفق بود. BOT_TOKEN و ADMIN_ID را بررسی کنید و دوباره تلاش کنید."
  fi
else
  die "BOT_TOKEN یا ADMIN_ID در $ENV_FILE کامل نیست. مقدارها را بررسی و اسکریپت را دوباره اجرا کنید."
fi
