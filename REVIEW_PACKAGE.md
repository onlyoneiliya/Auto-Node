# Auto Node — Review Package

This document is for an independent reviewer (human or AI) who verifies the
project before trusting it on a live VPS. It describes project scope, how to
run the offline tests, what they cover, and what still requires live
credentials.

## 1. What this project is

A private, single-owner Telegram bot (`aiogram` 3, Python 3.10+) that installs
and manages PasarGuard and Rebecca nodes on remote Ubuntu servers over SSH.
It also monitors stored servers, keeps multi-panel PasarGuard/Rebecca
settings, can replace an existing panel node in place with a freshly installed
node, and sends automatic ZIP backups to the bot owner with a guarded
restore flow.

The public GitHub edition is limited to the node installer, multi-panel
management, monitoring, and backup/restore scope. There are no extra panel or
tunnel integrations and no callbacks, handlers, settings, or documentation for
any such feature.

The main menu and every submenu use inline keyboards only. Node type and panel
type are chosen through dedicated chooser screens, default service/API port
settings are absent, and the Logs section lives under owner-only Settings.

Access control is strict:

- `ADMIN_ID` in `.env` is the owner.
- Extra admins can be added from the owner-only `Admins` menu.
- Everyone else is dropped by `AccessMiddleware`.
- All settings, panel management, Logs, admin management, backup controls, and
  backup restore (including Settings → `ری استور`) are **owner-only**.

## 2. Package contents

```
Auto-Node/
├── bot.py                  # Telegram handlers, FSM, menus, backup scheduler/UI, Settings restore
├── storage.py              # JSON storage, multi-panel migration, backup state
├── backup.py               # ZIP create/validate/restore/prune/list
├── ssh_runner.py           # SSH installers for PasarGuard and Rebecca nodes
├── panel.py                # PasarGuard API client
├── rebecca_panel.py        # Rebecca API client (cert/token, node creation)
├── monitor.py              # Server metric collection and offline detection
├── requirements.txt        # Pinned dependencies
├── .env.example            # Configuration template (placeholders only)
├── .gitignore              # Excludes .env, data/, venv/, logs, ZIPs, caches
├── auto-node.service     # systemd unit (Restart=always)
├── setup-vps.sh            # Idempotent VPS setup/sync script; preserves .env and data/
├── install.sh              # GitHub tarball download + one-step VPS installer
├── install-hosting.sh      # One-step shared-hosting installer (no root/systemd)
├── README.md               # Full operator documentation (Persian)
├── REVIEW_PACKAGE.md       # This file
├── panel-test.py           # Full offline test suite (mocks only)
└── compile-check.py        # Portable syntax check for the 7 runtime modules
```

`.env` and `data/` are NOT included in the source/review package. Live backups,
`data/backups/`, logs, caches, virtualenvs, and rendered service files are
also excluded. `.env.example` contains placeholders only; test fixtures contain
mock values. A backup archive created by the bot contains `.env` and sensitive
data files — treat it as a credential, not as source code, and never attach it
to a code review package.

## 3. Offline test suite (no Telegram / no live VPS)

Requirements: Python 3.10+ and the `openssl` CLI. Tests start local mock HTTP
servers on `127.0.0.1` and use temporary directories. They do not read or write
the project's real `data/` directory and do not contact Telegram.

```bash
cd Auto-Node
python3 -m venv venv
. venv/bin/activate
pip install -r requirements.txt

PYTHONDONTWRITEBYTECODE=1 python compile-check.py
PYTHONDONTWRITEBYTECODE=1 python panel-test.py
```

Expected successful output markers (in order):

```text
COMPILE_OK
STORAGE_OK
URL_OK
CLIENT_OK
REBECCA_CLIENT_OK
RB_BUNDLE_REQUIRED_OK
BOT_OK
BACKUP_ARCHIVE_RESTORE_OK
BACKUP_SCHEDULER_OK
BACKUP_HANDLERS_OK
HANDLERS_OK
REBECCA_HANDLERS_OK
MULTIPANEL_STORAGE_OK
MULTIPANEL_HANDLERS_OK
UI_NAVIGATION_AND_LOG_SECURITY_OK
REBECCA_CERT_SWAP_OK
PANEL_REPLACE_OK
ALL_PANEL_TESTS_OK
```

### Expected noise in test output

The suite deliberately exercises failure paths. You will see lines such as:

- `backup send failed` with a Python traceback (`RuntimeError: telegram down`,
  `connection reset`, `boom`) — the fake bot fails on purpose.
- `panel register failed for ...` / `Rebecca panel register failed ...` — mock
  panel 409/401 negative tests.
- `Rebecca certificate token rejected ... retrying with node certificate/key`.
- `panel replace failed for ...` / `Rebecca panel replace failed ...` and the
  rollback-failure traceback `بازگردانی تست شکست خورد` — mock replacement
  failure/rollback paths.
- `UserWarning: Duplicate name: 'bot.py'` — the duplicate-entry ZIP test.
- `backup restore failed: ... ZIP ...` — invalid restore test.

None of these are test failures. The process must exit with code `0` and print
`ALL_PANEL_TESTS_OK`.

## 4. What the tests verify

### 4.1 Storage and multi-panel migration (`MULTIPANEL_STORAGE_OK`)

- Legacy single-panel `settings.json` (`panel_url`, `panel_username`,
  `panel_password`, `panel_core_id`, `rebecca_panel_*`) is migrated in memory to
  panel ID `1` (`pasarguard_panels` / `rebecca_panels`) with default ID `1` and
  next ID `2`.
- Add/update/remove/default/clear panel methods, numeric ID validation, no ID
  reuse after deletion, incomplete panels excluded from `configured_panels()`.
- Legacy single-panel keys are mirrored to the current default panel.
- Corrupt or hand-edited panel lists are cleaned, duplicate IDs removed, bad
  `core_id` values sanitized, and missing default/next counters repaired.
- Legacy `set_setting("panel_url", ...)` edits the default panel.

### 4.2 Backup archive and restore (`BACKUP_ARCHIVE_RESTORE_OK`)

- ZIP contains allowed root project files (including `.env`), the six selected
  `data/*.json` files, and `manifest.json` with correct `format`, `version`,
  timestamps, per-file SHA-256/size, `data_files`, and `has_env`.
- Excludes `.env` when `include_env=False`; excludes `data/backups`,
  `backup_state.json`, `bot.log`, unknown data files, `bot.py.bak`, and caches.
- Archive file mode is `0600`; `inspect_backup` accepts path and bytes.
- `prune_backups` / `list_backup_files` keep newest N and sort correctly.
- Missing required project files refuse to back up.
- Tampered archives are rejected before any write:
  - non-ZIP, empty, and truncated archives;
  - wrong format/version, missing or invalid manifest, invalid file list;
  - missing required project files;
  - extra archive file not in manifest, or manifest entry missing from archive;
  - SHA-256 mismatch, size mismatch, bad hash format, bad manifest field types;
  - invalid `data_files` / `has_env`;
  - invalid JSON data, `history.json` not a list, Python syntax error;
  - duplicate ZIP entries, directory entries, encrypted-entry flag;
  - path traversal and unallowed paths (`../evil.py`, `/tmp/evil.py`,
    `data/unknown.json`, `data/backups/x.zip`, `nested/bot.py`,
    `data/../bot.py`, backslashes);
  - declared file/total/archive size limits and max file count;
  - `_read_member_limited` enforces the actual extracted-byte limit, and
    `_validate_archive` enforces `MAX_TOTAL_BYTES` across entries.
- Restore into a mutated project:
  - restores project source files, `.env`, and all selected data files;
  - removes a data file absent from the snapshot (`history.json`);
  - leaves excluded/non-data files (`bot.log`, `data/backups/*`,
    `backup_state.json`, `data/scratch.json`) untouched;
  - preserves modes (`.env`/data `0600`, `.sh` `0755`, `.py` `0644`);
  - creates a valid safety backup of the pre-restore state in `safety_dir`;
  - leaves no `.restore-*.tmp` files;
  - rejects invalid archives with no project/data changes and no safety backup.

### 4.3 Backup scheduler (`BACKUP_SCHEDULER_OK`)

- Defaults: `backup_enabled=True`, `backup_interval_hours=24`, `backup_keep=7`;
  check interval 60 s; retry delay 15 min.
- First automatic cycle sends immediately and records `last_sent_at`,
  `last_attempt_at`, `last_file`, `last_size`, clearing `last_error`; file has
  mode `0600`; caption says automatic, includes the `.env` warning, and leaks no
  secrets.
- Not due again until interval expires; `run_backup_cycle` returns `None`.
- Failed send records `last_attempt_at`/`last_error`, keeps `last_sent_at`, and
  schedules retry at the later of the next interval or 15 minutes after the
  failed attempt; retry succeeds and clears the error.
- First-ever failure schedules retry 15 minutes later (`last_sent_at=0`).
- Disabling `backup_enabled` makes `_backup_due_at()` `None` and cycles no-op.
- Missing bot (`None`) raises a safe `BackupError` and records it.
- Status text contains schedule/keep/archive info without leaking secrets.

### 4.4 Backup Telegram handlers and Settings `ری استور` (`BACKUP_HANDLERS_OK`)

- `backup:menu`, `backup:toggle`, `backup:interval`, `backup:interval:<hours>`,
  `backup:keep`, `backup:send`, and `backup:restore` all enforce owner-only access.
- Main menu for owner contains the exact button `("تنظیمات بکاپ", "backup:menu")`
  (checked in **MULTIPANEL_HANDLERS_OK**), and non-owner menus omit it.
- Toggle flips state; `backup:interval` opens an inline hour picker with
  `6/12/24/48/72/168` choices (current marked `✅`, 3 per row, back to
  `backup:menu`); owner selection via `backup:interval:<hours>` updates the
  setting and returns to the updated status menu; non-owner and invalid choices
  change nothing and keep the picker; keep cycles `30 -> 3` and prunes archives
  immediately; manual send reaches the owner chat and reports failures.
- Restore start sets `BackupFlow.waiting_file`; invalid upload rejected with a
  friendly error; oversized upload rejected before download; download error
  keeps the upload state; non-owner upload/text ignored with denial; text in
  file state gets a hint.
- **Settings → `♻️ ری استور` (`set:restore`):**
  - `settings_kb()` includes a button labeled `ری استور` with callback
    `set:restore`; `settings_text()` explains the full restore and restart.
  - Non-owner callback is denied with `فقط مالک`, does not change the existing
    FSM state, and produces no prompt edit.
  - Owner callback clears stale state, sets `BackupFlow.waiting_file`, edits the
    message with the restore prompt and cancel keyboard (`flow:cancel`), and
    does not trigger a restore by itself.
  - It shares the same restore/validation/safety-backup/restart flow as
    `backup:restore`.
- Valid owner Document upload restores files, removes stale data, edits status
  with result, and calls the patched `RESTORE_RESTART_HOOK` (never really exits
  in tests).
- **Important:** production restore calls `os._exit(75)` after a short delay so
  systemd restarts the bot. Tests MUST patch `bot.RESTORE_RESTART_HOOK` before a
  successful restore; the suite does this.

### 4.5 Multi-panel UI, registration, Rebecca certificates (`MULTIPANEL_HANDLERS_OK`)

- Owner main menu backup button label/callback are exact; hidden from
  non-owner menus.
- Panel list/detail UI for both kinds: add via FSM, edit (name/url/user/pass),
  default selection, test connection against selected panel, delete with
  confirmation, incomplete panels excluded from pickers, secrets not printed.
- PasarGuard registration: picker shown only when multiple complete panels
  exist; `pg:panel:pick:<id>` preview and `pg:panel:go:<id>` register in the
  chosen panel; history records `panel_id`/`panel_name`; legacy `pg:panel:go`
  uses the default panel.
- Rebecca registration: a manual cert with multiple panels shows the picker;
  a panel-issued cert forces the issuing panel (`cert_panel_id`), rejects other
  panels in both `go` and `pick` callbacks, and legacy no-ID `go` uses the
  issuing panel rather than the default.
- Missing/incomplete issuing panel: preview/go/pick all show the specific
  "issuing panel is not in settings" message instead of silently falling back
  to another panel, and no node is created.
- Rebecca certificate FSM: multiple complete panels show `rb:cert:panel` picker;
  invalid ID re-renders picker without contacting a panel; choosing
  `rb:cert:panel:<id>` fetches from that panel, stores `cert_source="panel"` and
  `cert_panel_id`.
- `cert_panel_id` round-trips through `_remember_rebecca_install` /
  `last_install.json` / `_restore_last_installs` / `RebeccaResult` /
  `RebeccaRunner`.
- Follow-up keyboards contain only the pending panel-registration button (when
  applicable) and `🏠 منوی اصلی` (`menu:main`).

### 4.6 Unified UI, choosers, default-port removal and Logs security (`UI_NAVIGATION_AND_LOG_SECURITY_OK`)

- Main menu is inline and contains one add-node button (`nodes:new`), servers,
  monitoring, and (owner only) one `panels:menu` button, Admins, Settings, and
  backup settings. It contains no direct `pg:new`/`rb:new` button, no separate
  `panel:menu`/`rbpanel:menu` buttons, and no `menu:logs` entry.
- `nodes:new` opens the node-type chooser with `pg:new` and `rb:new` for both
  owner and admin users; legacy direct callbacks still work for old chats.
- `panels:menu` is owner-only and shows both panel kinds, count/completeness/
  default summary, and entries for managing PasarGuard panels, managing Rebecca
  panels, and adding a panel. `panels:add` asks which panel type first
  (`panels:add:pg` / `panels:add:rb`). Panel-list add buttons use the generic
  chooser and navigate back to `panels:menu` / main menu.
- Settings exposes `menu:logs`, `panels:menu`, and `set:restore`; Logs back
  navigation returns to `menu:settings`. Logs callback entry, bot logs,
  history, last-failure details, and `/logs` all reject non-owners with a
  denial and return no data.
- Default-port settings are fully removed: no `default_service_port` or
  `default_api_port` in `DEFAULT_SETTINGS`, sanitization, or validation; legacy
  keys in old `settings.json` are ignored on read and `set_setting` raises
  `KeyError`; `SettingsFlow`, `set:service_port`, and `set:api_port` handlers and
  all default-port suggestions in PasarGuard/Rebecca install prompts are gone.

### 4.7 Existing regression tests

`STORAGE_OK`, `URL_OK`, `CLIENT_OK`, `REBECCA_CLIENT_OK`,
`RB_BUNDLE_REQUIRED_OK`, `BOT_OK`, `HANDLERS_OK`, and `REBECCA_HANDLERS_OK` keep
covering the pre-existing single-panel flows, URL normalization (`/dashboard`),
panel clients, resume bundle validation, and Telegram handlers.

### 4.8 Node replacement in panel (`REBECCA_CERT_SWAP_OK`, `PANEL_REPLACE_OK`)

- PasarGuard client `modify_node` sends `PUT /api/node/{id}` with only the new
  name/address/ports/certificate/API key/connection type, preserves
  `core_config_id` and `disabled`/`limited` status, retries after `401`, and
  surfaces `404`/`409`/`422` errors without leaking the API key.
- Rebecca client `update_node` sends `PUT /api/node/{id}` with
  `name/address/port/control_port/api_port` and no certificate fields; the panel
  stored certificate pair stays unchanged. `list_nodes` exposes the node
  certificate pair for the replacement flow.
- Rebecca SSH certificate helpers validate PEM input before connecting, keep the
  previous pair as a backup, install the old node pair on the new server with
  restricted permissions, restart and verify the service, and restore the
  original new-server pair if installation or restart fails.
- Bot previews for both panel types expose the replace entry. Pickers exclude
  `deleted` nodes, handle empty lists/errors, and flag Rebecca nodes missing a
  certificate pair. Confirmation screens show old vs new details without
  certificates, private keys, API keys, or passwords.
- PasarGuard replacement preserves Node ID/Core/disabled status, records safe
  install history, clears pending registration on success, and handles missing
  cert/API key, 409 duplicate names, and panel failures with retry buttons.
- Rebecca replacement installs the old node pair on the new server first, then
  updates the node in place. Definitive panel errors trigger restoring the
  new-server backup pair; ambiguous errors (no HTTP status) leave the pair
  untouched and warn the owner/admin. Missing SSH password is recorded as failed
  history without swapping or calling the panel. History/logs/messages never
  contain private keys, API keys, or passwords.

### 4.9 Shell installers

Run syntax checks before publishing or deploying:

```bash
bash -n install.sh
bash -n setup-vps.sh
bash -n install-hosting.sh
```

`install.sh` downloads a GitHub repository tarball, validates required inputs,
runs `setup-vps.sh`, fills only empty `BOT_TOKEN`/`ADMIN_ID` values in
`/opt/auto-node/.env` (validated format, mode `0600`, owner `autonode`), preserves
existing values, and starts/restarts the systemd service when credentials are
present. `setup-vps.sh` is idempotent and never overwrites a live `.env` or
`data/`. Do not run these destructive setup paths during review; use a
disposable VPS or VM.

`install-hosting.sh` is the no-root/no-systemd path for shared hosting. It
downloads (or copies) the same source tree, validates `BOT_TOKEN`/`ADMIN_ID`
with the same prompts, creates a local `venv` with Python 3.10+, writes `.env`
(mode `0600`), and generates `auto-node-host-run.sh` plus
`auto-node-host-ctl.sh` in the install directory. The runner restarts the bot
after crashes or restore exit code 75; the control script supports
`start|stop|restart|status|logs|watchdog`. If `crontab` exists, the installer
adds one marked watchdog entry (unless `AUTO_NODE_SKIP_CRON=1`). It never
overwrites an existing `.env` or `data/`. For automated review use
`AUTO_NODE_NO_START=1 AUTO_NODE_SKIP_CRON=1` to avoid launching a live bot or
touching cron.

## 5. Deployment and verification on a live VPS

The standard install path is `/opt/auto-node` (service `auto-node.service`,
user `autonode`). **Never overwrite `.env` or `data/` during deployment.** Deploy
only runtime files (`bot.py`, `storage.py`, `ssh_runner.py`, `panel.py`,
`rebecca_panel.py`, `monitor.py`, `backup.py`, `requirements.txt`) with owner
`autonode:autonode` and mode `0640`; take a backup of the previous runtime files
first, excluding `venv` and `data/backups`.

```bash
# 1) Upload runtime files from the release folder to /tmp/pgdeploy on the VPS
# 2) Backup current runtime files (not data/.env) and install new ones
# 3) Compile all 7 modules using /opt/auto-node/venv/bin/python -m py_compile
# 4) sudo systemctl restart auto-node.service
# 5) Verify:
systemctl is-active auto-node.service
systemctl show auto-node.service -p Restart
journalctl -u auto-node -n 40 --no-pager -o cat
```

Expected live checks after restart:

- `auto-node.service` is `active`; `Restart=always`.
- Journal shows `starting as @<bot>, owner=<id>...`, monitor loop started,
  backup loop started, polling started, with no traceback.
- `sha256sum /opt/auto-node/<runtime files>` matches the release files.
- Source contains the owner menu item `تنظیمات بکاپ`, Settings items including
  `set:restore`/`ری استور`, and no default-port setting labels.
- Owner sends `/menu` to the bot and sees the inline `افزودن نود` and `پنل‌ها`
  buttons; Settings contains `لاگ‌ها` and `ری استور`; old Telegram messages
  keep their old keyboards until regenerated with `/menu`.
- Non-owner cannot open Logs, panel management, Settings, Admins, backup
  controls, or `set:restore`, and receives the owner-only denial.
- Within ~10–70 seconds after restart the first automatic backup is sent to the
  owner chat and `data/backups/` contains a mode-600 ZIP; `data/backup_state.json`
  records `last_sent_at` and `last_file` (or `last_error` if Telegram sending
  fails).
- Existing `data/settings.json` panel configuration, `data/last_install.json`,
  and other data are preserved.

## 6. Review checklist

- [ ] `python compile-check.py` prints `COMPILE_OK`.
- [ ] `python panel-test.py` exits 0 and prints all markers including
      `BACKUP_SCHEDULER_OK`, `BACKUP_HANDLERS_OK`, `MULTIPANEL_STORAGE_OK`,
      `MULTIPANEL_HANDLERS_OK`, `UI_NAVIGATION_AND_LOG_SECURITY_OK`,
      `ALL_PANEL_TESTS_OK`.
- [ ] `bash -n install.sh`, `bash -n setup-vps.sh`, and
      `bash -n install-hosting.sh` succeed.
- [ ] Read `backup.py` restore validation order: no project/data write before
      full validation + safety backup creation.
- [ ] Confirm Settings → `ری استور` and every backup/panel/Logs/admin/settings
      callback enforce owner-only access; confirm non-owners cannot trigger a
      restore or read bot logs/install history.
- [ ] Confirm backup archive contains secrets by design and archive/data files
      are mode `0600`.
- [ ] Confirm the source/review archive excludes `.env`, `data/`,
      `data/backups/`, logs, live tokens/passwords, and backup ZIPs; unpack it
      and list entries before sharing.
- [ ] Confirm no test writes to a live `/opt/auto-node/data` directory (tests
      use temp dirs and monkeypatch `BASE_DIR`/`DATA_DIR`/`store`/`BOT`).
- [ ] Starting from a clean extraction of the source archive, run
      `compile-check.py` and `panel-test.py`; verify no `__pycache__` or `.pyc`
      files are produced (`PYTHONDONTWRITEBYTECODE=1`).
- [ ] Deploy and verify the live service, menu, Logs placement, Settings →
      `ری استور`, and first backup as in section 5.

## 7. Known limitations / live-test boundaries

- Offline tests use local mock HTTP panel servers for PasarGuard and Rebecca;
  before production use, test both flows against real panel credentials and a
  disposable Ubuntu VPS.
- Live node installation requires an Ubuntu target reachable over SSH with root
  password authentication (or a preconfigured environment) and outbound network
  access to the official installers.
- Backups contain plaintext secrets (`.env`, panel passwords, server root
  passwords). They are meant for the owner's private chat and private storage
  only.

## 8. Independent security review focus

Use this checklist for the full security review before trusting the package on
a live VPS:

- [ ] **No live secrets in the public/review package:** verify the archive entry
  list contains no `.env`, `data/`, `data/backups/`, backup ZIPs, `bot.log`,
  `venv/`, caches, tokens, private keys, or production credentials. Only
  `.env.example` (placeholders) and test-fixture mock values may be present.
  Real backup archives contain `.env` and secrets and must never be shared
  outside owner-private storage.
- [ ] **Access control:** inspect `AccessMiddleware` and every owner-guarded
  handler (Settings, `set:restore`, Logs, Admins, panels, backups). Confirm
  non-owners get no data from logs/history/configuration and cannot reach
  install or destructive actions beyond their role.
- [ ] **Secret handling in code:** confirm incoming root/panel passwords are
  deleted from Telegram where supported, never printed in status/summary texts,
  written only to owner-only local files with restrictive modes, and not logged.
- [ ] **Credential and pending-state storage:** verify `.env`, `data/*.json`,
  `data/last_install.json` (including Rebecca temporary cert/key/token),
  `data/backups/` archives, and panel/server data are owner/`autonode`-only and not
  world-readable.
- [ ] **SSH and target-server execution:** review command construction and
  quoting in `ssh_runner.py`, host/port validation, password handling,
  interactive prompt handling, timeouts, and cleanup.
- [ ] **Panel clients:** review `panel.py` and `rebecca_panel.py` URL/path
  normalization, authentication handling, certificate/token fallback, error
  messages (no secret leakage), and issuing-panel enforcement for Rebecca.
- [ ] **Backup restore safety:** independently trace validation order, archive
  size/count/extraction limits, path traversal defenses, manifest/SHA-256
  checks, symlink/duplicate/encrypted-entry rejection, JSON/Python validation,
  atomic replacement, and the pre-restore safety backup.
- [ ] **Installer safety:** confirm `install.sh` refuses non-root and placeholder
  repository URLs, only fills empty `.env` values, validates token/admin formats,
  never overwrites a configured `.env`, sets mode `0600` with `autonode` ownership,
  and preserves `data/`. Confirm `setup-vps.sh` is idempotent.
- [ ] **Deployment hygiene:** verify deployment updates only runtime files,
  preserves live `.env` and `data/`, backs up previous runtime files, applies
  `autonode:autonode` ownership and least-privilege modes, compiles all modules, and
  checks service state/logs without dumping secrets.
- [ ] **Network exposure:** review remote automation/SSH/panel calls for
  unintended inbound listeners or hard-coded secrets, and confirm systemd/unit
  and setup scripts do not weaken host security.

If any checklist item reveals a real security issue, do not deploy until it is
fixed and the offline suite plus targeted checks pass again.
