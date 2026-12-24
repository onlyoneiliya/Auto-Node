#!/usr/bin/env bash
#
# One-shot VPS setup for Auto Node (PasarGuard / Rebecca node installer bot).
# Run on the BOT server (Ubuntu 22.04/24.04) as root, from the project folder:
#
#     sudo bash setup-vps.sh
#
# To download the project from GitHub and install it in one step, use:
#
#     sudo bash install.sh https://github.com/onlyoneiliya/Auto-Node
#
# It is idempotent: re-running only refreshes dependencies and the unit file,
# and never overwrites an existing .env or the data/ directory.
set -euo pipefail

APP_DIR=/opt/pg-node-bot
APP_USER=pgbot
SERVICE=pg-node-bot

say() { printf '\n\033[1;96m==> %s\033[0m\n' "$*"; }
die() { printf '\n\033[1;91m[error] %s\033[0m\n' "$*" >&2; exit 1; }

[[ $EUID -eq 0 ]] || die "این اسکریپت باید با root اجرا شود."

say "Installing system packages"
export DEBIAN_FRONTEND=noninteractive
apt-get update -qq
apt-get install -y -qq python3 python3-venv python3-pip ca-certificates curl

say "Creating service user ${APP_USER}"
if ! id -u "$APP_USER" >/dev/null 2>&1; then
  useradd --system --create-home --home-dir /opt/pg-node-bot --shell /usr/sbin/nologin "$APP_USER"
fi

say "Syncing project files to ${APP_DIR}"
mkdir -p "$APP_DIR"
SRC_DIR=$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)
for f in bot.py storage.py ssh_runner.py panel.py rebecca_panel.py monitor.py backup.py \
         requirements.txt pg-node-bot.service .env.example README.md REVIEW_PACKAGE.md \
         setup-vps.sh install.sh; do
  if [[ -f "$SRC_DIR/$f" && "$SRC_DIR" != "$APP_DIR" ]]; then
    install -m 0644 "$SRC_DIR/$f" "$APP_DIR/$f"
  fi
done
# Never overwrite a live .env
if [[ ! -f "$APP_DIR/.env" ]]; then
  install -m 0600 "$APP_DIR/.env.example" "$APP_DIR/.env"
  echo "  -> created $APP_DIR/.env from .env.example (fill in BOT_TOKEN and ADMIN_ID)"
fi

say "Creating virtualenv"
if [[ ! -x "$APP_DIR/venv/bin/python" ]]; then
  python3 -m venv "$APP_DIR/venv"
fi
"$APP_DIR/venv/bin/pip" install --quiet --upgrade pip wheel
"$APP_DIR/venv/bin/pip" install --quiet -r "$APP_DIR/requirements.txt"
install -d -o "$APP_USER" -g "$APP_USER" -m 0750 "$APP_DIR/data"
chown -R "$APP_USER:$APP_USER" "$APP_DIR"
chmod 600 "$APP_DIR/.env"

say "Compiling sources (syntax check)"
"$APP_DIR/venv/bin/python" -m py_compile \
  "$APP_DIR/bot.py" "$APP_DIR/ssh_runner.py" "$APP_DIR/storage.py" \
  "$APP_DIR/monitor.py" "$APP_DIR/backup.py" "$APP_DIR/panel.py" \
  "$APP_DIR/rebecca_panel.py"

say "Installing systemd unit"
install -m 0644 "$APP_DIR/pg-node-bot.service" /etc/systemd/system/pg-node-bot.service
systemctl daemon-reload
systemctl enable "$SERVICE" >/dev/null

if grep -qE '^BOT_TOKEN=.+' "$APP_DIR/.env" && grep -qE '^ADMIN_ID=[0-9]+' "$APP_DIR/.env"; then
  say "Starting ${SERVICE}"
  systemctl restart "$SERVICE"
  sleep 2
  systemctl --no-pager --lines=10 status "$SERVICE" || true
else
  say "BOT_TOKEN / ADMIN_ID are still empty — edit ${APP_DIR}/.env then run:"
  echo "    systemctl restart ${SERVICE}"
fi

say "Done"
echo "  logs : journalctl -u ${SERVICE} -f"
echo "  restart: systemctl restart ${SERVICE}"
echo "  config : nano ${APP_DIR}/.env"
