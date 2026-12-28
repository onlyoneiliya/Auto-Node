# Auto Node

**Auto Node** is a **private, single-owner** Telegram bot for installing and managing **PasarGuard** and **Rebecca** nodes on Ubuntu servers over SSH. The bot asks for the node name, server address, root password, and service/API ports, performs the installation non-interactively, shows live status, and sends the connection details and SSL certificate at the end.

This public edition includes node installation and management, multi-panel management, server monitoring, and backup/restore. All buttons are inline, and only the owner (and admins designated by the owner) can access the bot.

> ✅ Can be installed on a **server / VPS (Ubuntu / Debian)** and **shared hosting (cPanel / DirectAdmin)** — no root required on hosting.
>
> ⭐ If you find this project useful, please give [Auto-Node](https://github.com/onlyoneiliya/Auto-Node) a star on GitHub.

---

## Quick Server Installation (3 Steps)

1. In Telegram, get a bot token from [@BotFather](https://t.me/BotFather) using `/newbot`.
2. Get your numeric account ID from [@userinfobot](https://t.me/userinfobot); this number is `ADMIN_ID`.
3. On your VPS (Ubuntu 22.04/24.04 or Debian) with root access, run this one-line command:

```bash
curl -fsSL https://raw.githubusercontent.com/onlyoneiliya/Auto-Node/main/install.sh -o /tmp/auto-node-install.sh && bash /tmp/auto-node-install.sh
```

> If you are logged in as a regular user (not root), use `sudo bash` instead of `bash`.

The script asks for **BOT_TOKEN** (hidden) and **ADMIN_ID**, validates their format, creates `.env` with mode `600`, installs prerequisites, the virtualenv, and the systemd service, and starts the service at the end. After seeing the success message, open the bot in Telegram and send `/start`.

Unattended installation (optional):

```bash
BOT_TOKEN="123456789:AA..." ADMIN_ID="123456789" bash /tmp/auto-node-install.sh
```

Or from a cloned copy:

```bash
git clone https://github.com/onlyoneiliya/Auto-Node.git && cd Auto-Node && bash install.sh
```

> `install.sh` and `setup-vps.sh` never overwrite an existing `.env` or `data/` directory. If `BOT_TOKEN` and `ADMIN_ID` are already set, they are not asked again.

### Service Management

```bash
systemctl status auto-node --no-pager
journalctl -u auto-node -f                    # live logs
systemctl restart auto-node                  # after changing .env
```

| `.env` key | Description |
| --- | --- |
| `BOT_TOKEN` | Bot token from BotFather |
| `ADMIN_ID` | Numeric ID of the bot owner |
| `LOG_LEVEL` | `DEBUG`, `INFO`, or `WARNING` (also changeable from bot Settings) |
| `DATA_DIR` | Optional; data path (default: `<project folder>/data`) |

### Hosting Installation (no root / systemd)

For shared hosting (cPanel / DirectAdmin) or any Linux account without root and systemd:

```bash
curl -fsSL https://raw.githubusercontent.com/onlyoneiliya/Auto-Node/main/install-hosting.sh -o /tmp/auto-node-hosting.sh && bash /tmp/auto-node-hosting.sh
```

- Default install location is `~/auto-node` (change with `AUTO_NODE_DIR=/path`).
- Steps are the same as on a server: `bot token` and `admin id` are requested, `.env` is created with mode `600`, dependencies are installed in a virtualenv, and the bot runs in the background.
- Requirements: **Python 3.10+**, pip/venv, outbound internet access to Telegram and SSH access to target servers, and the ability to run background processes or cron. If the host's default Python is old: `PYTHON_BIN=/path/to/python3.10`.
- Management on hosting:
  ```bash
  bash ~/auto-node/auto-node-host-ctl.sh status
  bash ~/auto-node/auto-node-host-ctl.sh restart
  bash ~/auto-node/auto-node-host-ctl.sh logs
  bash ~/auto-node/auto-node-host-ctl.sh stop
  ```
- If `crontab` is available, a cron watchdog is added to run every minute so the bot comes back after a restore or unexpected stop (disable with `AUTO_NODE_SKIP_CRON=1`).
- Unattended installation: `BOT_TOKEN="123456789:AA..." ADMIN_ID="123456789" bash /tmp/auto-node-hosting.sh`
- Existing `.env` and `data/` are preserved; re-running the script updates the code version and restarts the bot.

---

## Using the Bot

Send `/start` or `/menu` in Telegram. The main menu includes:

- **🚀 Add Node** → **🚀 PasarGuard Node** or **🦀 Rebecca Node**
- **🖥 Servers** → list of saved servers, add/edit server, view password, and per-server monitoring
- **📊 Monitoring** → resource status and server online/offline state
- Owner only: **🌐 Panels**, **👥 Admins**, **⚙️ Settings**, **💾 Backup Settings**

> The bot interface itself is in Persian; the button names below are translated into English.

### PasarGuard Node Installation

Steps: node name → server address (`IP` or `IP:PORT`) → root password → **Service Port** → **API Port** → mirror (ArvanCloud domestic or direct).

- There are no default or suggested ports; service and API ports must be different and reachable from the panel.
- The root password is deleted from chat after receipt and exists only in memory during the operation.
- At the end, a connection details message (`Node Name / Server IP / SSH Port / Service Port / API Port / API Key`) and the `ssl_cert.pem` certificate (as text and a `.pem` file) are sent.
- If a complete panel is configured, the **🌐 Register Node in Panel** button is shown to create the node in the panel.
- **♻️ Replace Another Node in Panel:** registers the new node in place of an existing node in the same panel; the old node's `Node ID`, Core, and `disabled/limited` state are preserved, and only the name, address, ports, certificate, and API Key are replaced with the new node's values.

### Rebecca Node Installation

**🚀 Add Node** → **🦀 Rebecca Node**. Steps: node name → release channel (`latest` or `dev`) → SSH address and password (if no saved session) → `SERVICE_PORT` → `XRAY_API_PORT` → certificate method:

- **📋 Manually enter bundle:** paste the certificate text and private key, or send a `.pem`/`.txt` file.
- **🌐 Fetch certificate from Rebecca panel:** the bot gets the certificate/key and `certificate_token` from the panel and, after installation, registers the node in the same issuing panel.

At the end, connection details, certificate CN and SHA-256, and a `.pem` file are sent. If you regenerate the node certificate in the panel, reinstall the new bundle with the bot.

- **♻️ Replace Another Rebecca Node:** by selecting an existing node, the old node's certificate and private key are read from the Rebecca panel and installed on the new node's server; then the same node is updated with the new name, address, and ports. On a definitive panel error, the new server's previous certificate is restored.

### Panels (Owner Only)

- In **🌐 Panels**, you can add, edit, set as default, or delete any number of PasarGuard and Rebecca panels.
- Use **🔌 Test Connection** to check a panel connection and **⭐️ Default** to choose the preferred panel.
- When registering a node, if multiple panels are complete, the target panel is requested. Duplicate name errors (409) are shown with an appropriate message.
- Panel passwords are never printed in messages, and any message containing a password is deleted from chat.

### Access Control

| Role | Determined by | Access |
| --- | --- | --- |
| 👑 Owner | `ADMIN_ID` in `.env` | Everything: installation, servers, monitoring, panels, logs, settings, backup/restore, admin management |
| 👤 Admin | Added from the Admins menu | Node installation, server management, node registration in panels, and monitoring |
| ⛔️ Others | — | Receive no response; middleware drops them |

**Owner Settings:** manage **Log Level**, **Monitoring Interval** (30/60/120/300 seconds), **Daily Backup**, **Restore**, and open **Logs** (Bot Logs and Install History).

**Monitoring:** every 60 seconds (default) over SSH without installing an agent on servers; CPU, RAM, disk, Load, and offline status. Alerts are sent only to the owner.

---

## Backup and Restore

### Backup

- **Automatic sending:** enabled by default with a 24-hour interval. The **“🔁 Send Interval”** button opens an hour picker where you can choose `6, 12, 24, 48, 72, 168` hours. The current option is marked with ✅.
- **Retention:** the **“🗂 Retention”** button lets you choose among the last `3, 5, 7, 14, 30` files (default 7). Older backups are deleted immediately.
- **Manual send:** **Backup Settings** → **“📤 Send Backup Now”**; the ZIP file is sent immediately to the owner's private chat.
- If sending fails, the next attempt is made 15 minutes later.

### Backup Contents

The ZIP file is named `auto-node-backup-<UTC>.zip` with mode `0600` and contains:

1. Project root files (code, docs, scripts, and **`.env`** if present)
2. Six data files: `admins.json`, `settings.json`, `servers.json`, `last_install.json`, `monitor_state.json`, `history.json`
3. A `manifest.json` file containing the time, SHA-256, and size of each file

`venv/`, `data/backups/`, `data/backup_state.json`, `data/bot.log`, and caches are excluded from backups.

> ⚠️ **The backup file contains `.env`, the bot token, and panel/server passwords.** Keep it only in a secure place (such as the bot's own private chat) and never place it on GitHub, in public chats, or alongside code.

### How to Restore

Only the owner can restore, via one of these two paths:

- **Backup Settings** → **“♻️ Restore from Backup File”**
- **⚙️ Settings** → **“♻️ Restore”**

Then:

1. Send the **ZIP** file created by this bot to the bot as a **Document / file** (photos, text, or regular messages are not accepted).
2. The maximum file size is **25 MB**; larger files are rejected before download.
3. The bot validates the entire archive **before any change**: ZIP format, safe paths (no `..` or absolute paths), manifest, SHA-256 and file sizes, validity of data JSON, and Python file syntax. If anything is invalid, no files are changed.
4. If everything is valid, an **automatic safety backup** of the current state is first created in `data/backups/`.
5. Project files, `.env`, and the six data files are replaced atomically. Data files not present in the backup are removed, but `bot.log`, `data/backups/`, and `data/backup_state.json` are left untouched.
6. The bot shows a success message and restarts itself to come up with the new files and `.env`.

> After restore, settings, panels, servers, admins, and history return exactly to the state of that backup. If the bot does not start, check `journalctl -u auto-node -n 50 --no-pager -o cat` on a server or `bash ~/auto-node/auto-node-host-ctl.sh logs` on hosting; the safety backup created in `data/backups/` can be used for the next attempt.

---

## Data and Security

| Path | Content |
| --- | --- |
| `data/admins.json` | Added admins |
| `data/settings.json` | Settings, panels, backup settings (mode `600`) |
| `data/servers.json` | Saved servers and their root passwords (mode `600`) |
| `data/last_install.json` | Installs pending panel registration (mode `600`) |
| `data/monitor_state.json` | Last server status and metrics |
| `data/history.json` | Installation history |
| `data/backups/` | Backup ZIP archives (mode `600`) |
| `data/bot.log` | Rotating log (1 MB × 4) |

- Ownership of `/opt/auto-node` must be `autonode:autonode` and `data/` permissions `750`; `setup-vps.sh` sets this.
- Never commit `.env`, `data/`, backups, `bot.log`, `venv/`, or caches to Git. `.gitignore` covers these.
- Node paths on the target server: PasarGuard in `/opt/<NODE_NAME>` and service `<NODE_NAME>-service`; Rebecca in `/opt/<NAME>/bin/rebecca-node` and service `<NAME>.service`.
- `SERVICE_PORT` and `API_PORT` must be reachable from the panel (open them in any cloud firewall).

---

## Troubleshooting

| Symptom | Solution |
| --- | --- |
| Installer rejects the token/ID | Token must be in `123456789:AA...` format and the ID must be numeric only; enter them again |
| `BOT_TOKEN / ADMIN_ID are still empty` | `nano /opt/auto-node/.env` then `systemctl restart auto-node` |
| Service did not start after installation | Check `journalctl -u auto-node -n 30 --no-pager -o cat` |
| `SSH connection failed` | Wrong IP/port/password, or password login is disabled in the target server's `sshd_config` |
| `Target OS must be Ubuntu` | The node must be installed on an Ubuntu server |
| `Port ... already in use` | The service or API port is occupied; choose another port |
| Bot does not start after restore | Check `systemctl status auto-node` and the journal logs; a safety backup is in `data/backups/` |
| Bot does not start on hosting | Check `bash ~/auto-node/auto-node-host-ctl.sh logs`; Python must be 3.10+ and set `PYTHON_BIN` if needed |
| Old menu buttons still appear in Telegram | Send `/menu` to regenerate the fresh menu |

---

## Project Structure

`bot.py` (menus, FSM, backup/restore), `storage.py` (JSON storage), `panel.py` and `rebecca_panel.py` (API clients), `ssh_runner.py` (installation over SSH), `monitor.py` (metrics), `backup.py` (ZIP create/validate/restore), `install.sh` and `setup-vps.sh` (VPS installation), `install-hosting.sh` (rootless hosting installation).
