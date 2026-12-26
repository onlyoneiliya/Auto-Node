"""Private multi-admin Telegram bot that installs PasarGuard nodes via SSH.

Features
  * access limited to the owner (ADMIN_ID) plus admins added from the bot
  * FSM wizard: node name -> IP[:port] -> root password -> service port -> API port
  * live progress in one edited message, two copyable result messages
  * menus for admins; owner-only logs (bot log + install history) and settings
  * systemd friendly: logs go to stderr (journald) and to data/bot.log

Run with:  python bot.py     (see auto-node.service for the systemd unit)
"""

from __future__ import annotations

import asyncio
import hashlib
import html
import io
import logging
import os
import re
import time
import warnings
from collections import deque
from logging.handlers import RotatingFileHandler
from typing import Any, Callable, Optional

# asyncssh + cryptography on Python 3.10 emit noisy DSA deprecation warnings
warnings.filterwarnings("ignore", message=r".*DSA is deprecated.*")
warnings.filterwarnings("ignore", module=r"asyncssh\..*")

from aiogram import BaseMiddleware, Bot, Dispatcher, F, Router
from aiogram.client.default import DefaultBotProperties
from aiogram.enums import ParseMode
from aiogram.exceptions import TelegramBadRequest
from aiogram.filters import Command, CommandStart
from aiogram.fsm.context import FSMContext
from aiogram.fsm.state import State, StatesGroup
from aiogram.types import (
    BufferedInputFile,
    CallbackQuery,
    FSInputFile,
    InlineKeyboardMarkup,
    Message,
)
from aiogram.utils.keyboard import InlineKeyboardBuilder
from dotenv import load_dotenv

from backup import (
    BACKUP_FORMAT,
    BackupError,
    BackupInfo,
    RestoreInfo,
    create_backup,
    inspect_backup,
    list_backup_files,
    prune_backups,
    restore_backup,
)
from monitor import METRICS_LABELS, Metrics, MonitorError, breached
from monitor import collect as collect_metrics
from panel import PanelError, PasarGuardPanel, normalize_panel_url
from rebecca_panel import RebeccaPanel
from ssh_runner import (
    InstallError,
    InstallResult,
    NodeInstaller,
    NodeTarget,
    RebeccaError,
    RebeccaResult,
    RebeccaRunner,
    RebeccaTarget,
    parse_host_port,
    restore_rebecca_certificate,
    swap_rebecca_certificate,
    validate_node_name,
    validate_port,
)
from storage import LOG_LEVELS, MONITOR_INTERVALS, Store

try:  # optional: stronger Rebecca bundle validation / certificate summary
    from cryptography import x509 as _x509
    from cryptography.hazmat.primitives import serialization as _serialization
except Exception:  # noqa: BLE001 - bot still runs without cryptography
    _x509 = None
    _serialization = None

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #

BASE_DIR = os.path.dirname(os.path.abspath(__file__))
load_dotenv(os.path.join(BASE_DIR, ".env"))

BOT_TOKEN = (os.getenv("BOT_TOKEN") or "").strip()
ADMIN_ID_RAW = (os.getenv("ADMIN_ID") or "").strip()
LOG_LEVEL = (os.getenv("LOG_LEVEL") or "INFO").upper()
DATA_DIR = os.getenv("DATA_DIR") or os.path.join(BASE_DIR, "data")

TELEGRAM_LIMIT = 4096
CERT_CHUNK = 3400

router = Router()
install_lock = asyncio.Lock()
backup_lock = asyncio.Lock()

BACKUP_CHECK_SECONDS = 60
BACKUP_RETRY_SECONDS = 15 * 60
BACKUP_INTERVAL_CHOICES = (6, 12, 24, 48, 72, 168)
BACKUP_KEEP_CHOICES = (3, 5, 7, 14, 30)
BACKUP_MAX_UPLOAD_BYTES = 25 * 1024 * 1024

log = logging.getLogger("auto-node")

# filled in main()
OWNER_ID: int = 0
store: Store
BOT: Optional[Bot] = None

# Connection details of the last server the admin worked on, per chat.
# Kept in memory only: a bot restart clears it (passwords never hit the disk).
SESSIONS: dict[int, NodeTarget] = {}

# Result of the last successful node install per chat; used by the
# "add node to panel" button that follows the install messages. Also persisted
# to data/last_install.json (mode 600) so a restart does not lose the pending
# registration.
LAST_INSTALL: dict[int, InstallResult] = {}
LAST_REBECCA: dict[int, RebeccaResult] = {}
# chats currently fetching a node certificate from the Rebecca panel
_RB_CERT_FETCHING: set[int] = set()


def _remember_install(chat_id: int, result: InstallResult) -> None:
    LAST_INSTALL[chat_id] = result
    try:
        store.save_last_install(
            chat_id,
            {
                "node_name": result.node_name,
                "host": result.host,
                "ssh_port": result.ssh_port,
                "service_port": result.service_port,
                "api_port": result.api_port,
                "api_key": result.api_key,
                "cert_pem": result.cert_pem,
                "cert_path": result.cert_path,
                "service_name": result.service_name,
                "service_state": result.service_state,
                "container": result.container,
                "saved_at": int(time.time()),
            },
        )
    except Exception:  # noqa: BLE001 - never break an install over persistence
        log.exception("could not persist last install for panel registration")


def _remember_rebecca_install(chat_id: int, result: RebeccaResult) -> None:
    LAST_REBECCA[chat_id] = result
    try:
        store.save_last_install(
            chat_id,
            {
                "node_name": result.node_name,
                "host": result.host,
                "ssh_port": result.ssh_port,
                "service_port": result.service_port,
                "api_port": result.api_port,
                "channel": result.channel,
                "version": result.version,
                "xray_version": result.xray_version,
                "cert_pem": result.cert_pem,
                "cert_key_pem": result.cert_key_pem,
                "cert_token": result.cert_token,
                "cert_source": result.cert_source,
                "cert_panel_id": int(result.cert_panel_id or 0),
                "cert_path": result.cert_path,
                "service_name": result.service_name,
                "service_state": result.service_state,
                "reinstalled": bool(result.reinstalled),
                "saved_at": int(time.time()),
            },
            kind="rebecca",
        )
    except Exception:  # noqa: BLE001 - never break an install over persistence
        log.exception("could not persist last Rebecca install for panel registration")


def _restore_last_installs() -> None:
    """Reload pending installs saved before a restart so the panel buttons work."""
    try:
        saved = store.last_installs()
    except Exception:  # noqa: BLE001
        log.exception("could not load persisted last installs")
        saved = {}
    restored = 0
    for chat_id, data in saved.items():
        try:
            LAST_INSTALL[chat_id] = InstallResult(
                node_name=str(data["node_name"]),
                host=str(data["host"]),
                ssh_port=int(data.get("ssh_port") or 22),
                service_port=int(data["service_port"]),
                api_port=int(data["api_port"]),
                api_key=str(data["api_key"]),
                cert_pem=str(data["cert_pem"]),
                cert_path=str(data.get("cert_path") or ""),
                service_name=str(data.get("service_name") or ""),
                service_state=str(data.get("service_state") or ""),
                container=str(data.get("container") or ""),
            )
            restored += 1
        except Exception:  # noqa: BLE001
            log.warning("skipping invalid saved install for chat %s", chat_id)
    try:
        saved_rebecca = store.last_installs("rebecca")
    except Exception:  # noqa: BLE001
        log.exception("could not load persisted Rebecca installs")
        saved_rebecca = {}
    for chat_id, data in saved_rebecca.items():
        try:
            LAST_REBECCA[chat_id] = RebeccaResult(
                node_name=str(data["node_name"]),
                host=str(data["host"]),
                ssh_port=int(data.get("ssh_port") or 22),
                service_port=int(data["service_port"]),
                api_port=int(data["api_port"]),
                channel=str(data.get("channel") or "latest"),
                version=str(data.get("version") or ""),
                xray_version=str(data.get("xray_version") or ""),
                cert_pem=str(data["cert_pem"]),
                cert_path=str(data.get("cert_path") or ""),
                service_name=str(data.get("service_name") or ""),
                service_state=str(data.get("service_state") or ""),
                reinstalled=bool(data.get("reinstalled")),
                cert_key_pem=str(data.get("cert_key_pem") or ""),
                cert_token=str(data.get("cert_token") or ""),
                cert_source=str(data.get("cert_source") or ""),
                cert_panel_id=int(data.get("cert_panel_id") or 0),
            )
            restored += 1
        except Exception:  # noqa: BLE001
            log.warning("skipping invalid saved Rebecca install for chat %s", chat_id)
    if restored:
        log.info("restored %s pending install(s) from disk", restored)


def setup_logging(log_level: str, log_dir: str) -> None:
    os.makedirs(log_dir, exist_ok=True)
    formatter = logging.Formatter(
        "%(asctime)s %(levelname)-8s %(name)s: %(message)s"
    )
    root = logging.getLogger()
    root.setLevel(getattr(logging, log_level, logging.INFO))
    for handler in list(root.handlers):
        root.removeHandler(handler)
    stream = logging.StreamHandler()
    stream.setFormatter(formatter)
    root.addHandler(stream)
    rolling = RotatingFileHandler(
        os.path.join(log_dir, "bot.log"), maxBytes=1_000_000, backupCount=3, encoding="utf-8"
    )
    rolling.setFormatter(formatter)
    root.addHandler(rolling)
    # asyncssh logs every connection at INFO; keep the journal readable
    logging.getLogger("asyncssh").setLevel(logging.WARNING)


def is_owner(user_id: int) -> bool:
    return OWNER_ID != 0 and int(user_id) == OWNER_ID


# --------------------------------------------------------------------------- #
# Access control
# --------------------------------------------------------------------------- #


class AccessMiddleware(BaseMiddleware):
    """Drop every update that does not come from the owner or a stored admin."""

    def __init__(self, db: Store) -> None:
        self.db = db

    async def __call__(self, handler, event, data):
        user = data.get("event_from_user")
        if user is None or not self.db.is_admin(user.id):
            log.debug("ignored update from user %s", getattr(user, "id", None))
            return None
        data["is_owner"] = self.db.is_owner(user.id)
        return await handler(event, data)


# --------------------------------------------------------------------------- #
# FSM
# --------------------------------------------------------------------------- #


class Setup(StatesGroup):
    node_name = State()
    host = State()
    password = State()
    service_port = State()
    api_port = State()
    mirror = State()


class AdminFlow(StatesGroup):
    waiting_id = State()


class PanelFlow(StatesGroup):
    waiting_name = State()
    waiting_url = State()
    waiting_username = State()
    waiting_password = State()


class RebeccaPanelFlow(StatesGroup):
    waiting_name = State()
    waiting_url = State()
    waiting_username = State()
    waiting_password = State()


class BackupFlow(StatesGroup):
    waiting_file = State()


class ServersFlow(StatesGroup):
    srv_host = State()
    srv_password = State()
    srv_country = State()
    srv_country_edit = State()


class MonitorFlow(StatesGroup):
    mon_value = State()


class RebeccaFlow(StatesGroup):
    rb_node_name = State()
    rb_channel = State()
    rb_host = State()
    rb_password = State()
    rb_service_port = State()
    rb_api_port = State()
    rb_cert = State()
    rb_bundle = State()


# --------------------------------------------------------------------------- #
# Keyboards
# --------------------------------------------------------------------------- #


def make_kb(*rows: list[tuple[str, str]]) -> InlineKeyboardMarkup:
    builder = InlineKeyboardBuilder()
    for row in rows:
        for text, data in row:
            builder.button(text=text, callback_data=data)
    builder.adjust(*[len(row) for row in rows])
    return builder.as_markup()


def main_menu_kb(show_admin_tools: bool = True) -> InlineKeyboardMarkup:
    rows: list[list[tuple[str, str]]] = [
        [("🚀 افزودن نود", "nodes:new")],
        [("🖥 سرورها", "srv:list")],
        [("📊 مانیتورینگ", "mon:list")],
    ]
    if show_admin_tools:
        rows.append([("🌐 پنل‌ها", "panels:menu")])
        rows.append([("👥 Admins", "menu:admins"), ("⚙️ Settings", "menu:settings")])
        rows.append([("تنظیمات بکاپ", "backup:menu")])
    return make_kb(*rows)


def add_node_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("🚀 نود PasarGuard", "pg:new"), ("🦀 نود Rebecca", "rb:new")],
        [("⬅️ منوی اصلی", "menu:main")],
    )


def cancel_kb() -> InlineKeyboardMarkup:
    return make_kb([("✖️ Cancel", "flow:cancel")])


def rebecca_channel_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("🌍 latest", "rb:channel:latest"), ("🧪 dev", "rb:channel:dev")],
        [("✖️ Cancel", "flow:cancel")],
    )


def rebecca_cert_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("📋 وارد کردن دستی bundle", "rb:cert:manual")],
        [("🌐 دریافت گواهی از پنل Rebecca", "rb:cert:panel")],
        [("✖️ Cancel", "flow:cancel")],
    )


def rebecca_manual_bundle_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("🌐 دریافت گواهی از پنل Rebecca", "rb:cert:panel")],
        [("✖️ Cancel", "flow:cancel")],
    )


def mirror_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("🇮🇷 بله، میرور داخلی", "pg:mirror:yes"), ("🌍 نه، مستقیم", "pg:mirror:no")],
        [("✖️ Cancel", "flow:cancel")],
    )


def followup_kb(chat_id: Optional[int] = None) -> InlineKeyboardMarkup:
    rows: list[list[tuple[str, str]]] = []
    if chat_id is not None and chat_id in LAST_INSTALL:
        rows.append([("🌐 ثبت نود در پنل", "pg:panel")])
    if chat_id is not None and chat_id in LAST_REBECCA:
        rows.append([("🌐 ثبت نود در پنل Rebecca", "rb:panel")])
    rows.append([("🏠 منوی اصلی", "menu:main")])
    return make_kb(*rows)


def back_kb() -> InlineKeyboardMarkup:
    return make_kb([("⬅️ Back", "menu:main")])


def admins_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("➕ Add Admin", "adm:add"), ("➖ Remove Admin", "adm:remove")],
        [("🧾 List Admins", "adm:list")],
        [("⬅️ Back", "menu:main")],
    )


def remove_admins_kb() -> InlineKeyboardMarkup:
    rows: list[list[tuple[str, str]]] = []
    for uid, meta in sorted(store.admins().items(), key=lambda kv: int(kv[0])):
        rows.append([(f"❌ {uid}", f"adm:del:{uid}")])
    rows.append([("⬅️ Back", "menu:admins")])
    return make_kb(*rows)


def logs_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("📄 Bot Logs", "logs:bot"), ("🧾 Install History", "logs:history")],
        [("⬅️ تنظیمات", "menu:settings")],
    )


def settings_kb() -> InlineKeyboardMarkup:
    s = store.settings()
    return make_kb(
        [(f"🐛 Log Level: {s['log_level']}", "set:log_level")],
        [(f"⏱ بازه مانیتورینگ: {s['monitor_interval']}s", "set:interval")],
        [("📜 لاگ‌ها", "menu:logs")],
        [("🌐 پنل‌ها", "panels:menu")],
        [
            (
                f"💾 بکاپ روزانه: {'✅ فعال' if s['backup_enabled'] else '⛔️ غیرفعال'} · "
                f"هر {s['backup_interval_hours']} ساعت",
                "backup:menu",
            )
        ],
        [("♻️ ری استور", "set:restore")],
        [("⬅️ Back", "menu:main")],
    )


# --------------------------------------------------------------------------- #
# Formatting helpers
# --------------------------------------------------------------------------- #


def esc(text: object) -> str:
    return html.escape(str(text), quote=False)


def chunk_lines(text: str, size: int) -> list[str]:
    """Split text into blocks of at most ``size`` chars, on line boundaries."""
    blocks: list[str] = []
    current: list[str] = []
    length = 0
    for line in text.splitlines():
        if current and length + len(line) + 1 > size:
            blocks.append("\n".join(current))
            current, length = [], 0
        current.append(line)
        length += len(line) + 1
    if current:
        blocks.append("\n".join(current))
    return blocks or [""]


def pre_block(text: str) -> str:
    return f"<pre><code>{esc(text)}</code></pre>"


def main_menu_text() -> str:
    return (
        "<b>پنل مدیریت Auto Node</b>\n\n"
        f"👤 ادمین‌ها: <b>{len(store.admins()) + 1}</b>\n"
        f"🖥 سرورهای ذخیره‌شده: <b>{len(store.servers())}</b>\n"
        f"🌐 پنل‌ها: PasarGuard <b>{len(store.panels('pasarguard'))}</b> · "
        f"Rebecca <b>{len(store.panels('rebecca'))}</b>\n\n"
        "از دکمه‌های زیر استفاده کنید."
    )


def admins_text() -> str:
    lines = [f"<b>👥 ادمین‌ها</b>\n", f"👑 مالک: <code>{OWNER_ID}</code>"]
    admins = store.admins()
    if not admins:
        lines.append("\nادمین اضافه‌ای ثبت نشده است.")
    else:
        lines.append("")
        for index, (uid, meta) in enumerate(sorted(admins.items(), key=lambda kv: int(kv[0])), 1):
            added = time.strftime("%Y-%m-%d", time.gmtime(int(meta.get("added_at", 0))))
            lines.append(f"{index}. <code>{esc(uid)}</code> — افزوده‌شده در {added}")
    return "\n".join(lines)


def settings_text() -> str:
    s = store.settings()
    return (
        "<b>⚙️ تنظیمات</b>\n\n"
        f"🐛 سطح لاگ: <code>{s['log_level']}</code>\n\n"
        f"📊 بازه مانیتورینگ: <code>{s['monitor_interval']}s</code> · "
        f"آستانه پیش‌فرض: CPU {s['alert_cpu']:.0f}% / RAM {s['alert_mem']:.0f}% / "
        f"دیسک {s['alert_disk']:.0f}% / Load {s['alert_load']:.2f}\n"
        f"⏱ تکرار هشدار: هر {s['alert_repeat_minutes']} دقیقه · آفلاین بعد از "
        f"{s['offline_after']} خطا\n\n"
        "♻️ <b>ری استور:</b> با زدن دکمه «ری استور» فایل ZIP بکاپ را بفرستید تا "
        "کل ربات، تنظیمات، پنل‌ها و داده‌ها به همان وضعیت بکاپ برگردند و ربات "
        "دوباره راه‌اندازی شود.\n\n"
        "<i>پورت‌های سرویس و API هنگام نصب هر نود از شما پرسیده می‌شوند.</i>"
    )


def format_history(entries: list[dict]) -> str:
    if not entries:
        return "تاریخچه‌ای ثبت نشده است."
    labels = {
        "node": "نود",
        "rebecca-node": "نود Rebecca",
    }
    lines: list[str] = []
    for index, entry in enumerate(entries, 1):
        stamp = time.strftime("%Y-%m-%d %H:%M", time.gmtime(int(entry.get("ts", 0))))
        ok = entry.get("status") == "ok"
        action = entry.get("action") or "node"
        label = labels.get(action, action)
        line = (
            f"{index}. {'✅' if ok else '❌'} {label} · {entry.get('node_name', '?')} @ "
            f"{entry.get('host', '?')}:{entry.get('ssh_port', 22)}"
        )
        if entry.get("service_port"):
            line += f" | s:{entry['service_port']} a:{entry.get('api_port', '?')}"
        line += f" | {stamp}Z"
        lines.append(line)
        if not ok and entry.get("error"):
            lines.append(f"   ↳ {entry['error'][:200]}")
    return "\n".join(lines)


def last_failure_detail(entries: list[dict]) -> str:
    """Return the stored installer output of the most recent failed install."""
    for entry in entries:
        if entry.get("status") != "ok" and entry.get("log"):
            return str(entry["log"])
    return ""


# --------------------------------------------------------------------------- #
# Saved servers
# --------------------------------------------------------------------------- #


def server_sort_key(item: tuple[str, dict]) -> tuple[str, str]:
    _, data = item
    return (str(data.get("country") or "").lower(), str(data.get("host") or ""))


def servers_text() -> str:
    servers = store.servers()
    if not servers:
        return (
            "<b>🖥 سرورها</b>\n\n"
            "هنوز سروری ذخیره نشده است.\n"
            "با «➕ افزودن سرور» اضافه کنید؛ نصب موفق نود هم سرور را خودکار ذخیره می‌کند."
        )
    lines = [f"<b>🖥 سرورها</b> — {len(servers)} مورد\n"]
    for index, (key, data) in enumerate(sorted(servers.items(), key=server_sort_key), 1):
        country = data.get("country") or "—"
        node = f" · نود <code>{esc(data['node_name'])}</code>" if data.get("node_name") else ""
        lines.append(
            f"{index}. 🌍 <b>{esc(country)}</b> — "
            f"<code>{esc(data.get('host', key))}:{data.get('ssh_port', 22)}</code>{node}"
        )
    return "\n".join(lines)


def servers_kb() -> InlineKeyboardMarkup:
    rows: list[list[tuple[str, str]]] = []
    for key, data in sorted(store.servers().items(), key=server_sort_key):
        country = data.get("country") or "?"
        host = data.get("host", key)
        rows.append([(f"🌍 {country} — {host}", f"srv:open:{key}")])
    rows.append([("➕ افزودن سرور", "srv:add")])
    rows.append([("⬅️ Back", "menu:main")])
    return make_kb(*rows)


def server_text(key: str) -> str:
    data = store.get_server(key)
    if not data:
        return "<b>🖥 سرور</b>\n\nاین سرور پیدا نشد."
    password = data.get("password") or ""
    masked = ("•" * min(len(password), 10)) if password else "(ذخیره نشده)"
    return (
        f"<b>🖥 {esc(data.get('host', key))}</b>\n\n"
        f"Host      : <code>{esc(data.get('host', ''))}</code>\n"
        f"SSH Port  : <code>{data.get('ssh_port', 22)}</code>\n"
        f"کشور      : <b>{esc(data.get('country') or '—')}</b>\n"
        f"نود       : <code>{esc(data.get('node_name') or '—')}</code>\n"
        f"رمز       : <code>{masked}</code>\n\n"
        "<i>رمز به‌صورت متن ساده در <code>data/servers.json</code> (مود 600) است؛ "
        "برای دیدن و کپی، «👁 نمایش رمز» را بزنید.</i>"
    )


def server_kb(key: str, chat_id: int = 0) -> InlineKeyboardMarkup:
    return make_kb(
        [("🚀 PasarGuard", f"srv:node:{key}"), ("🦀 Rebecca", f"srv:rbnode:{key}")],
        [("📈 مانیتورینگ", f"mon:cfg:{key}"), ("👁 نمایش رمز", f"srv:secret:{key}")],
        [("✏️ تغییر کشور", f"srv:country:{key}"), ("🗑 حذف", f"srv:del:{key}")],
        [("⬅️ بازگشت", "srv:list")],
    )


def server_secret_text(key: str) -> str:
    data = store.get_server(key) or {}
    return "\n".join(
        [
            f"Host     : {data.get('host', '')}",
            f"Port     : {data.get('ssh_port', 22)}",
            "Username : root",
            f"Password : {data.get('password', '')}",
        ]
    )


class StatusBoard:
    """One Telegram message, edited live while the installer runs."""

    def __init__(self, message: Message, label: str = "") -> None:
        self.message = message
        self.label = label
        self.step = "شروع نصب…"
        self.lines: deque[str] = deque(maxlen=60)
        self.last_edit = 0.0
        self.interval = 2.5
        self.elapsed = 0

    def _render(self) -> str:
        head = f"<b>⏳ {esc(self.step)}</b>"
        if self.elapsed >= 1:
            head += f" — {self.elapsed} دقیقه"
        if self.elapsed >= 4:
            head += "\n<i>نصب Docker روی سرور هدف گاهی چند دقیقه طول می‌کشد؛ صبر کنید.</i>"
        tail = "\n".join(self.lines)
        if not tail.strip():
            return head
        inner = esc(tail[-2800:])
        body = f"{head}\n<pre><code>{inner}</code></pre>"
        if len(body) > TELEGRAM_LIMIT:
            body = body[: TELEGRAM_LIMIT - 40].rsplit("\n", 1)[0] + "\n…</code></pre>"
        return body

    async def heartbeat(self, every: float = 30.0) -> None:
        """Keep the status message alive even while the installer is silent."""
        start = time.monotonic()
        try:
            while True:
                await asyncio.sleep(every)
                self.elapsed = int((time.monotonic() - start) // 60)
                await self._edit(self._render())
        except asyncio.CancelledError:
            pass

    async def _edit(self, text: str) -> None:
        try:
            await self.message.edit_text(text)
        except TelegramBadRequest as exc:
            if "message is not modified" not in str(exc):
                log.warning("status edit failed: %s", exc)

    async def new_step(self, text: str) -> None:
        self.step = text
        self.last_edit = time.monotonic()
        await self._edit(self._render())

    async def log_line(self, line: str) -> None:
        self.lines.append(line)
        if self.label:
            log.debug("install[%s] %s", self.label, line)
        now = time.monotonic()
        if now - self.last_edit >= self.interval:
            self.last_edit = now
            await self._edit(self._render())

    async def finish(self, text: str) -> None:
        await self._edit(text)

    async def fail(self, error: str, log_tail: str = "") -> None:
        tail = f"\n{log_tail}" if log_tail.strip() else ""
        inner = esc((error + tail)[-1500:])
        text = f"<b>❌ نصب ناموفق بود</b>\n<pre><code>{inner}</code></pre>"
        await self._edit(text[:TELEGRAM_LIMIT])


# --------------------------------------------------------------------------- #
# Navigation
# --------------------------------------------------------------------------- #


async def show_main_menu(call: CallbackQuery, state: FSMContext) -> None:
    await state.clear()
    if call.message:
        await call.message.edit_text(
            main_menu_text(), reply_markup=main_menu_kb(is_owner(call.from_user.id))
        )


@router.callback_query(F.data == "menu:main")
async def cb_menu_main(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await show_main_menu(call, state)


@router.callback_query(F.data == "flow:cancel")
async def cb_cancel(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer("لغو شد")
    await state.clear()
    if call.message:
        await call.message.edit_text(
            main_menu_text(), reply_markup=main_menu_kb(is_owner(call.from_user.id))
        )


@router.callback_query(F.data == "menu:admins")
async def cb_menu_admins(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات به این بخش دسترسی دارد.")
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(admins_text(), reply_markup=admins_kb())


@router.callback_query(F.data == "nodes:new")
async def cb_nodes_new(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    await call.message.edit_text(
        "<b>🚀 افزودن نود</b>\n\nنوع نود را انتخاب کنید:",
        reply_markup=add_node_kb(),
    )


@router.callback_query(F.data == "menu:logs")
async def cb_menu_logs(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(
            "<b>📜 لاگ‌ها</b>\n\nلاگ اجرای ربات یا تاریخچه نصب‌ها را ببینید.",
            reply_markup=logs_kb(),
        )


@router.callback_query(F.data == "menu:settings")
async def cb_menu_settings(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات به این بخش دسترسی دارد.")
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(settings_text(), reply_markup=settings_kb())


# --------------------------------------------------------------------------- #
# Logs
# --------------------------------------------------------------------------- #


@router.callback_query(F.data == "logs:bot")
async def cb_logs_bot(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    tail = store.log_tail(150).strip()
    if not tail:
        await call.message.answer("لاگی ثبت نشده است.")
        return
    blocks = chunk_lines(tail, 3300)
    await call.message.answer(f"<b>📄 آخرین لاگ ربات</b>\n{pre_block(blocks[0])}")
    for index, block in enumerate(blocks[1:3], start=2):
        await call.message.answer(f"<b>بخش {index}</b>\n{pre_block(block)}")
    if len(blocks) > 1:
        await call.message.answer_document(
            BufferedInputFile(tail.encode(), filename="bot-log-tail.txt"),
            caption=f"{len(blocks)} بخش — فایل کامل ۱۵۰ خط آخر",
        )


@router.callback_query(F.data == "logs:history")
async def cb_logs_history(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    entries = store.history(10)
    text = format_history(entries)
    keyboard = (
        make_kb(
            [("🔎 جزئیات آخرین خطا", "logs:lastfail")],
            [("⬅️ Back", "menu:logs")],
        )
        if last_failure_detail(entries)
        else logs_kb()
    )
    await call.message.answer(
        f"<b>🧾 تاریخچه نصب (۱۰ مورد آخر)</b>\n{pre_block(text)}",
        reply_markup=keyboard,
    )


@router.callback_query(F.data == "logs:lastfail")
async def cb_logs_lastfail(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    detail = last_failure_detail(store.history(50))
    if not detail:
        await call.message.answer("خطای ذخیره‌شده‌ای وجود ندارد.")
        return
    blocks = chunk_lines(detail, 3300)
    await call.message.answer(
        f"<b>🔎 خروجی آخرین نصب ناموفق</b>\n{pre_block(blocks[0])}"
    )
    for index, block in enumerate(blocks[1:3], start=2):
        await call.message.answer(f"<b>بخش {index}</b>\n{pre_block(block)}")


# --------------------------------------------------------------------------- #
# Admins management
# --------------------------------------------------------------------------- #


@router.callback_query(F.data == "adm:list")
async def cb_adm_list(call: CallbackQuery) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات به این بخش دسترسی دارد.")
        return
    await call.message.edit_text(admins_text(), reply_markup=admins_kb())


@router.callback_query(F.data == "adm:add")
async def cb_adm_add(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات می‌تواند ادمین اضافه کند.")
        return
    await state.set_state(AdminFlow.waiting_id)
    await call.message.answer(
        "<b>➕ افزودن ادمین</b>\n\n"
        "آیدی عددی کاربر تلگرام را بفرستید.\n"
        "کاربر مورد نظر می‌تواند با ارسال <code>/id</code> به هر رباتی آیدی خود را ببیند "
        "(یا از @userinfobot بگیرد).\n\n"
        "<i>ادمین جدید به نصب نود، مدیریت سرورها و مانیتورینگ دسترسی دارد؛ "
        "تنظیمات، پنل‌ها، لاگ‌ها و مدیریت ادمین‌ها فقط برای مالک است.</i>",
        reply_markup=cancel_kb(),
    )


@router.message(AdminFlow.waiting_id, F.text)
async def step_admin_id(message: Message, state: FSMContext) -> None:
    if not is_owner(message.from_user.id):
        await state.clear()
        return
    raw = (message.text or "").strip()
    if not raw.isdigit() or not (5 <= len(raw) <= 15):
        await message.answer(
            "⚠️ آیدی باید فقط عدد باشد (مثل <code>1234567890</code>).",
            reply_markup=cancel_kb(),
        )
        return
    user_id = int(raw)
    if is_owner(user_id):
        await message.answer("ℹ️ این کاربر خودِ مالک ربات است.", reply_markup=cancel_kb())
        return
    if not store.add_admin(user_id, added_by=message.from_user.id):
        await message.answer(
            "ℹ️ این کاربر از قبل ادمین است.", reply_markup=cancel_kb()
        )
        return
    await state.clear()
    log.info("admin %s added by %s", user_id, message.from_user.id)
    await message.answer(
        f"✅ کاربر <code>{user_id}</code> به ادمین‌ها اضافه شد.\n\n" + admins_text(),
        reply_markup=admins_kb(),
    )


@router.callback_query(F.data == "adm:remove")
async def cb_adm_remove(call: CallbackQuery) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات می‌تواند ادمین حذف کند.")
        return
    if not store.admins():
        await call.message.edit_text(
            "<b>➖ حذف ادمین</b>\n\nادمین اضافه‌ای برای حذف وجود ندارد.",
            reply_markup=admins_kb(),
        )
        return
    await call.message.edit_text(
        "<b>➖ حذف ادمین</b>\n\nروی کاربر مورد نظر بزنید:",
        reply_markup=remove_admins_kb(),
    )


@router.callback_query(F.data.startswith("adm:del:"))
async def cb_adm_delete(call: CallbackQuery) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات می‌تواند ادمین حذف کند.")
        return
    try:
        user_id = int(call.data.split(":")[2])
    except (IndexError, ValueError):
        return
    if store.remove_admin(user_id):
        log.info("admin %s removed by %s", user_id, call.from_user.id)
        notice = f"🗑 کاربر <code>{user_id}</code> حذف شد.\n\n"
    else:
        notice = "ℹ️ این کاربر ادمین نبود.\n\n"
    if not store.admins():
        await call.message.edit_text(
            notice + admins_text(), reply_markup=admins_kb()
        )
    else:
        await call.message.edit_text(
            notice + "<b>➖ حذف ادمین</b>\n\nروی کاربر مورد نظر بزنید:",
            reply_markup=remove_admins_kb(),
        )


# --------------------------------------------------------------------------- #
# Settings
# --------------------------------------------------------------------------- #


@router.callback_query(F.data == "set:log_level")
async def cb_set_log_level(call: CallbackQuery) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات به تنظیمات دسترسی دارد.")
        return
    current = store.settings()["log_level"]
    new_level = LOG_LEVELS[(LOG_LEVELS.index(current) + 1) % len(LOG_LEVELS)]
    store.set_setting("log_level", new_level)
    logging.getLogger().setLevel(getattr(logging, new_level, logging.INFO))
    log.info("log level changed to %s by %s", new_level, call.from_user.id)
    await call.message.edit_text(
        settings_text() + f"\n\n✅ سطح لاگ به <code>{new_level}</code> تغییر کرد.",
        reply_markup=settings_kb(),
    )


@router.callback_query(F.data == "set:interval")
async def cb_set_interval(call: CallbackQuery) -> None:
    await call.answer()
    if not is_owner(call.from_user.id):
        await call.message.answer("⛔️ فقط مالک ربات به تنظیمات دسترسی دارد.")
        return
    current = store.settings()["monitor_interval"]
    order = list(MONITOR_INTERVALS)
    index = order.index(current) if current in order else 0
    new_value = order[(index + 1) % len(order)]
    store.set_setting("monitor_interval", new_value)
    log.info("monitor interval set to %ss by %s", new_value, call.from_user.id)
    await call.message.edit_text(
        settings_text() + f"\n\n✅ بازه مانیتورینگ شد <code>{new_value}s</code>.",
        reply_markup=settings_kb(),
    )


# --------------------------------------------------------------------------- #
# Panels: multi-panel management (PasarGuard + Rebecca)
# --------------------------------------------------------------------------- #

PANEL_KIND_TITLES = {"pasarguard": "PasarGuard", "rebecca": "Rebecca"}
_PANEL_CODE_KIND = {"pg": "pasarguard", "rb": "rebecca"}
_PANEL_KIND_CODE = {"pasarguard": "pg", "rebecca": "rb"}
_PANEL_EDIT_FIELDS = {"name": "name", "url": "url", "user": "username", "pass": "password"}
_PANEL_FIELD_TO_EDIT = {"name": "name", "url": "url", "username": "user", "password": "pass"}
_PANEL_STATE_ATTR = {
    "name": "waiting_name",
    "url": "waiting_url",
    "username": "waiting_username",
    "password": "waiting_password",
}


def _panel_flow_group(kind: str):
    return PanelFlow if kind == "pasarguard" else RebeccaPanelFlow


def _panel_state(kind: str, field: str):
    return getattr(_panel_flow_group(kind), _PANEL_STATE_ATTR[field])


def _panel_kind_from_code(code: str) -> Optional[str]:
    return _PANEL_CODE_KIND.get((code or "").strip().lower())


def _panel_settings_keys(kind: str) -> tuple[str, str, str]:
    if kind == "pasarguard":
        return (
            "pasarguard_panels",
            "pasarguard_default_panel_id",
            "pasarguard_next_panel_id",
        )
    return ("rebecca_panels", "rebecca_default_panel_id", "rebecca_next_panel_id")


def _panel_default_id(kind: str) -> int:
    return int(store.settings()[_panel_settings_keys(kind)[1]] or 0)


def _panel_title(kind: str) -> str:
    return "پنل PasarGuard" if kind == "pasarguard" else "پنل Rebecca"


def _panel_client_for(panel: dict) -> PasarGuardPanel:
    return PasarGuardPanel(panel["url"], panel["username"], panel["password"])


def _rebecca_panel_client_for(panel: dict) -> RebeccaPanel:
    return RebeccaPanel(panel["url"], panel["username"], panel["password"])


def _panel_client() -> PasarGuardPanel:
    cfg = store.panel_config()
    return PasarGuardPanel(cfg["url"], cfg["username"], cfg["password"])


def _rebecca_panel_client() -> RebeccaPanel:
    cfg = store.rebecca_panel_config()
    return RebeccaPanel(cfg["url"], cfg["username"], cfg["password"])


def _resolve_complete_panel(
    kind: str, panel_id: Any = None, preferred_id: Any = None
) -> Optional[dict]:
    """Pick a complete configured panel by explicit id, preferred id, or sole panel."""
    complete = store.configured_panels(kind)
    by_id = {panel["id"]: panel for panel in complete}
    if panel_id is not None:
        if isinstance(panel_id, bool):
            return None
        try:
            return by_id.get(int(panel_id))
        except (TypeError, ValueError):
            return None
    if preferred_id:
        if isinstance(preferred_id, bool):
            preferred_id = 0
        try:
            preferred = int(preferred_id)
        except (TypeError, ValueError):
            preferred = 0
        if preferred in by_id:
            return by_id[preferred]
    if len(complete) == 1:
        return complete[0]
    return None


async def _owner_guard(call: CallbackQuery) -> bool:
    if is_owner(call.from_user.id):
        return True
    if call.message:
        await call.message.answer("⛔️ فقط مالک ربات به تنظیمات دسترسی دارد.")
    return False


def panels_home_text() -> str:
    pg = store.panels("pasarguard")
    rb = store.panels("rebecca")
    pg_ok = len(store.configured_panels("pasarguard"))
    rb_ok = len(store.configured_panels("rebecca"))
    pg_default = store.default_panel("pasarguard")
    rb_default = store.default_panel("rebecca")
    return (
        "<b>🌐 پنل‌ها</b>\n\n"
        f"🌐 PasarGuard: <b>{len(pg)}</b> پنل ({pg_ok} کامل) · پیش‌فرض: "
        f"{esc(pg_default['name']) if pg_default else '—'}\n"
        f"🦀 Rebecca: <b>{len(rb)}</b> پنل ({rb_ok} کامل) · پیش‌فرض: "
        f"{esc(rb_default['name']) if rb_default else '—'}\n\n"
        "برای مدیریت هر نوع پنل را انتخاب کنید یا با «➕ افزودن پنل» پنل جدید بسازید."
    )


def panels_home_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("🌐 مدیریت پنل‌های PasarGuard", "panel:menu")],
        [("🦀 مدیریت پنل‌های Rebecca", "rbpanel:menu")],
        [("➕ افزودن پنل", "panels:add")],
        [("⬅️ تنظیمات", "menu:settings"), ("🏠 منوی اصلی", "menu:main")],
    )


def panel_add_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("🌐 پنل PasarGuard", "panels:add:pg"), ("🦀 پنل Rebecca", "panels:add:rb")],
        [("⬅️ پنل‌ها", "panels:menu")],
    )


@router.callback_query(F.data == "panels:menu")
async def cb_panels_menu(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(panels_home_text(), reply_markup=panels_home_kb())


@router.callback_query(F.data == "panels:add")
async def cb_panels_add_choose(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(
            "<b>➕ افزودن پنل</b>\n\nچه پنلی را می‌خواهید اضافه کنید؟",
            reply_markup=panel_add_kb(),
        )


def panels_summary_text(kind: str) -> str:
    title = (
        "🌐 پنل‌های PasarGuard"
        if kind == "pasarguard"
        else "🌐 پنل‌های Rebecca"
    )
    panels = store.panels(kind)
    default_id = _panel_default_id(kind)
    if not panels:
        return (
            f"<b>{title}</b>\n\n"
            f"هنوز پنلی برای {PANEL_KIND_TITLES[kind]} تنظیم نشده است.\n\n"
            "با «➕ افزودن پنل» آدرس، نام کاربری و رمز پنل را ذخیره کنید. "
            "می‌توانید هر تعداد پنل اضافه کنید و هنگام ثبت نود پنل مقصد را انتخاب کنید."
        )
    lines = [f"<b>{title}</b>", ""]
    for index, panel in enumerate(panels, 1):
        badge = "✅" if store.panel_is_complete(panel) else "⚠️"
        suffix = " · ⭐️ پیش‌فرض" if panel["id"] == default_id else ""
        lines.append(
            f"{index}. {badge} <b>{esc(panel['name'])}</b> "
            f"(#<code>{panel['id']}</code>){suffix}"
        )
        lines.append(f"   آدرس: <code>{esc(panel['url'] or '—')}</code>")
        lines.append(
            f"   کاربر: <code>{esc(panel['username'] or '—')}</code> · "
            f"رمز: {'✅ ذخیره شده' if panel['password'] else '—'}"
        )
    lines += [
        "",
        "<i>پس از هر نصب موفق، هنگام ثبت نود پنل مقصد را انتخاب می‌کنید.</i>",
    ]
    return "\n".join(lines)


def panels_list_kb(kind: str) -> InlineKeyboardMarkup:
    code = _PANEL_KIND_CODE[kind]
    rows: list[list[tuple[str, str]]] = []
    default_id = _panel_default_id(kind)
    for panel in store.panels(kind):
        badge = "✅" if store.panel_is_complete(panel) else "⚠️"
        star = "⭐️ " if panel["id"] == default_id else ""
        rows.append(
            [(f"{badge} {star}{panel['name']}"[:60], f"panels:open:{code}:{panel['id']}")]
        )
    rows.append(
        [("➕ افزودن پنل", "panels:add")]
    )
    legacy = "panel" if kind == "pasarguard" else "rbpanel"
    rows.append(
        [
            ("🔌 تست پنل پیش‌فرض", f"{legacy}:test"),
            ("🧹 پاک کردن همه", f"{legacy}:clear"),
        ]
    )
    rows.append([("⬅️ پنل‌ها", "panels:menu"), ("🏠 منوی اصلی", "menu:main")])
    return make_kb(*rows)


def panel_detail_text(kind: str, panel: dict) -> str:
    complete = store.panel_is_complete(panel)
    is_default = panel["id"] == _panel_default_id(kind)
    lines = [
        f"<b>🌐 {_panel_title(kind)} — {esc(panel['name'])}</b>",
        "",
        f"شناسه: <code>{panel['id']}</code> · وضعیت: "
        + ("✅ کامل" if complete else "⚠️ ناقص (آدرس، نام کاربری و رمز را کامل کنید)"),
        f"پیش‌فرض: {'✅ بله' if is_default else '—'}",
        f"آدرس: <code>{esc(panel['url'] or '—')}</code>",
        f"نام کاربری: <code>{esc(panel['username'] or '—')}</code>",
        f"رمز: {'✅ ذخیره شده' if panel['password'] else '—'}",
        "",
        "<i>رمز هرگز در پیام‌ها نمایش داده نمی‌شود.</i>",
    ]
    return "\n".join(lines)


def panel_detail_kb(kind: str, panel_id: int) -> InlineKeyboardMarkup:
    code = _PANEL_KIND_CODE[kind]
    return make_kb(
        [
            ("✏️ نام", f"panels:edit:{code}:{panel_id}:name"),
            ("✏️ آدرس", f"panels:edit:{code}:{panel_id}:url"),
        ],
        [
            ("👤 نام کاربری", f"panels:edit:{code}:{panel_id}:user"),
            ("🔑 رمز", f"panels:edit:{code}:{panel_id}:pass"),
        ],
        [
            ("🔌 تست اتصال", f"panels:test:{code}:{panel_id}"),
            ("⭐️ پیش‌فرض", f"panels:default:{code}:{panel_id}"),
        ],
        [("🗑 حذف پنل", f"panels:del:{code}:{panel_id}")],
        [
            ("⬅️ لیست پنل‌ها", f"panels:list:{code}"),
            ("🏠 منوی اصلی", "menu:main"),
        ],
    )


def _pick_panel_kb(
    kind: str, callback_prefix: str, title: str = "🌐 انتخاب پنل مقصد"
) -> InlineKeyboardMarkup:
    code = _PANEL_KIND_CODE[kind]
    rows: list[list[tuple[str, str]]] = []
    for panel in store.configured_panels(kind):
        label = f"{panel['name']} — {panel['url']}"[:60]
        rows.append([(label, f"{callback_prefix}:{panel['id']}")])
    legacy = "panel" if kind == "pasarguard" else "rbpanel"
    rows.append(
        [
            ("⚙️ تنظیمات پنل", f"{legacy}:menu"),
            ("✖️ لغو", f"{legacy}:cancel"),
        ]
    )
    return make_kb(*rows)


def _pick_panel_text(kind: str, header: str, note: str = "") -> str:
    panels = store.configured_panels(kind)
    lines = ["<b>" + header + "</b>", ""]
    if note:
        lines += [note, ""]
    lines.append("پنلی که نود در آن ثبت شود را انتخاب کنید:")
    lines.append("")
    for panel in panels:
        lines.append(
            f"• <b>{esc(panel['name'])}</b> (#<code>{panel['id']}</code>) — "
            f"<code>{esc(panel['url'])}</code>"
        )
    return "\n".join(lines)


async def _show_panels_list(call: CallbackQuery, state: FSMContext, kind: str) -> None:
    if not await _owner_guard(call):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(
            panels_summary_text(kind), reply_markup=panels_list_kb(kind)
        )


@router.callback_query(F.data.startswith("panels:list:"))
async def cb_panels_list(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    kind = _panel_kind_from_code(call.data.split(":", 2)[2] if ":" in call.data else "")
    if kind is None:
        return
    await _show_panels_list(call, state, kind)


@router.callback_query(F.data.startswith("panels:add:"))
async def cb_panels_add(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    kind = _panel_kind_from_code(call.data.split(":", 2)[2] if ":" in call.data else "")
    if kind is None or not await _owner_guard(call):
        return
    await state.clear()
    await state.update_data(
        panel_kind=kind, panel_add=True, new_name="", new_url="", new_username=""
    )
    await state.set_state(_panel_state(kind, "name"))
    await call.message.answer(
        f"<b>➕ افزودن {_panel_title(kind)}</b>\n\n"
        "مرحله ۱ از ۴ — <b>نام پنل</b>\n"
        "یک نام کوتاه برای شناسایی این پنل بفرستید (مثلاً <code>آلمان</code>).\n"
        "<i>برای نام خودکار، علامت <code>-</code> را بفرستید.</i>",
        reply_markup=cancel_kb(),
    )


@router.callback_query(F.data.startswith("panels:open:"))
async def cb_panels_open(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    parts = call.data.split(":")
    if len(parts) != 4:
        return
    kind = _panel_kind_from_code(parts[2])
    if kind is None or not await _owner_guard(call):
        return
    try:
        panel_id = int(parts[3])
    except ValueError:
        return
    panel = store.get_panel(kind, panel_id)
    if panel is None:
        await call.message.answer("⚠️ پنل پیدا نشد؛ لیست پنل‌ها را دوباره باز کنید.")
        return
    await state.clear()
    await call.message.edit_text(
        panel_detail_text(kind, panel), reply_markup=panel_detail_kb(kind, panel_id)
    )


_FIELD_PROMPT_LABELS = {
    "name": "نام پنل",
    "url": "آدرس پنل",
    "username": "نام کاربری پنل",
    "password": "رمز پنل",
}


def _panel_field_prompt(kind: str, panel: Optional[dict], field: str) -> str:
    title = _panel_title(kind)
    current = panel or {}
    if field == "name":
        return (
            f"<b>✏️ نام {title}</b>\n\n"
            f"مقدار فعلی: <code>{esc(current.get('name') or '—')}</code>\n"
            "نام جدید پنل را بفرستید."
        )
    if field == "url":
        return (
            f"<b>✏️ آدرس {title}</b>\n\n"
            f"مقدار فعلی: <code>{esc(current.get('url') or '—')}</code>\n"
            "آدرس پنل را بفرستید؛ مثل <code>https://panel.example.com:8000</code> "
            "یا <code>http://1.2.3.4:8000</code>.\n"
            "اگر آدرس را با <code>/dashboard</code> کپی می‌کنید همان‌طور ذخیره می‌شود و "
            "اتصال به API خودکار تشخیص داده می‌شود.\n"
            "<i>اگر بدون http/https بفرستید، https در نظر گرفته می‌شود.</i>"
        )
    if field == "username":
        return (
            f"<b>👤 نام کاربری {title}</b>\n\n"
            f"مقدار فعلی: <code>{esc(current.get('username') or '—')}</code>\n"
            "نام کاربری ادمین پنل را بفرستید."
        )
    return (
        f"<b>🔑 رمز {title}</b>\n\n"
        f"وضعیت فعلی: {'✅ ذخیره شده' if current.get('password') else '—'}\n"
        "رمز ادمین پنل را بفرستید؛ پیام حاوی رمز بلافاصله حذف می‌شود و رمز "
        "در <code>data/settings.json</code> (مود 600) ذخیره می‌شود."
    )


@router.callback_query(F.data.startswith("panels:edit:"))
async def cb_panels_edit(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    parts = call.data.split(":")
    if len(parts) != 5:
        return
    kind = _panel_kind_from_code(parts[2])
    field = _PANEL_EDIT_FIELDS.get(parts[4])
    if kind is None or field is None or not await _owner_guard(call):
        return
    try:
        panel_id = int(parts[3])
    except ValueError:
        return
    panel = store.get_panel(kind, panel_id)
    if panel is None:
        await call.message.answer("⚠️ پنل پیدا نشد؛ لیست پنل‌ها را دوباره باز کنید.")
        return
    await state.clear()
    await state.update_data(panel_kind=kind, panel_id=panel_id, panel_edit=field)
    await state.set_state(_panel_state(kind, field))
    await call.message.answer(
        _panel_field_prompt(kind, panel, field), reply_markup=cancel_kb()
    )


@router.callback_query(F.data.startswith("panels:test:"))
async def cb_panels_test(call: CallbackQuery) -> None:
    await call.answer()
    if not call.message:
        return
    parts = call.data.split(":")
    if len(parts) != 4:
        return
    kind = _panel_kind_from_code(parts[2])
    if kind is None or not await _owner_guard(call):
        return
    try:
        panel_id = int(parts[3])
    except ValueError:
        return
    panel = store.get_panel(kind, panel_id)
    if panel is None:
        await call.message.answer("⚠️ پنل پیدا نشد؛ لیست پنل‌ها را دوباره باز کنید.")
        return
    if not store.panel_is_complete(panel):
        await call.message.answer(
            "⚠️ اول آدرس، نام کاربری و رمز این پنل را کامل کنید.",
            reply_markup=panel_detail_kb(kind, panel_id),
        )
        return
    status = await call.message.answer(
        f"⏳ در حال تست اتصال به {_panel_title(kind)} «{esc(panel['name'])}»…"
    )
    client = (
        _panel_client_for(panel)
        if kind == "pasarguard"
        else _rebecca_panel_client_for(panel)
    )
    try:
        await client.login()
    except PanelError as exc:
        await status.edit_text(
            f"❌ <b>اتصال ناموفق</b>\n{esc(str(exc))}",
            reply_markup=panel_detail_kb(kind, panel_id),
        )
        return
    await status.edit_text(
        f"✅ <b>اتصال موفق</b>\n"
        f"پنل: <code>{esc(client.base_url)}</code>\n"
        f"کاربر: <code>{esc(client.username)}</code>\n"
        f"نام: <code>{esc(panel['name'])}</code>",
        reply_markup=panel_detail_kb(kind, panel_id),
    )


@router.callback_query(F.data.startswith("panels:default:"))
async def cb_panels_default(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    parts = call.data.split(":")
    if len(parts) != 4:
        return
    kind = _panel_kind_from_code(parts[2])
    if kind is None or not await _owner_guard(call):
        return
    try:
        panel_id = int(parts[3])
    except ValueError:
        return
    if not store.set_default_panel(kind, panel_id):
        await call.message.answer("⚠️ پنل پیدا نشد؛ لیست پنل‌ها را دوباره باز کنید.")
        return
    await state.clear()
    log.info("%s panel %s set as default by %s", kind, panel_id, call.from_user.id)
    panel = store.get_panel(kind, panel_id)
    if panel is not None:
        await call.message.edit_text(
            panel_detail_text(kind, panel), reply_markup=panel_detail_kb(kind, panel_id)
        )


@router.callback_query(F.data.startswith("panels:del:"))
async def cb_panels_delete(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    parts = call.data.split(":")
    if len(parts) != 4:
        return
    kind = _panel_kind_from_code(parts[2])
    if kind is None or not await _owner_guard(call):
        return
    try:
        panel_id = int(parts[3])
    except ValueError:
        return
    panel = store.get_panel(kind, panel_id)
    if panel is None:
        await call.message.answer("⚠️ پنل پیدا نشد؛ لیست پنل‌ها را دوباره باز کنید.")
        return
    await state.clear()
    code = _PANEL_KIND_CODE[kind]
    await call.message.edit_text(
        f"<b>🗑 حذف {_panel_title(kind)}</b>\n\n"
        f"پنل «<b>{esc(panel['name'])}</b>» (<code>{esc(panel['url'] or '—')}</code>) "
        "حذف شود؟\n"
        "<i>اگر این پنل پیش‌فرض باشد، پنل بعدی پیش‌فرض می‌شود. نودهای ثبت‌شده در "
        "خود پنل حذف نمی‌شوند.</i>",
        reply_markup=make_kb(
            [("✅ بله، حذف کن", f"panels:delyes:{code}:{panel_id}")],
            [("✖️ لغو", f"panels:open:{code}:{panel_id}")],
        ),
    )


@router.callback_query(F.data.startswith("panels:delyes:"))
async def cb_panels_delete_yes(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer("حذف شد")
    if not call.message:
        return
    parts = call.data.split(":")
    if len(parts) != 4:
        return
    kind = _panel_kind_from_code(parts[2])
    if kind is None or not await _owner_guard(call):
        return
    try:
        panel_id = int(parts[3])
    except ValueError:
        return
    if store.remove_panel(kind, panel_id):
        log.info("%s panel %s deleted by %s", kind, panel_id, call.from_user.id)
    await state.clear()
    await call.message.edit_text(
        panels_summary_text(kind), reply_markup=panels_list_kb(kind)
    )


async def _panel_field_step(
    message: Message, state: FSMContext, field: str, default_kind: str
) -> None:
    if not is_owner(message.from_user.id):
        await state.clear()
        return
    data = await state.get_data()
    kind = data.get("panel_kind")
    if kind not in PANEL_KIND_TITLES:
        kind = default_kind
    adding = bool(data.get("panel_add"))
    raw = message.text or ""
    if field == "name":
        value = raw.strip()[:64]
        if adding:
            if value in ("-", "—", "skip"):
                value = ""
        elif not value:
            await message.answer("⚠️ نام پنل نامعتبر است.", reply_markup=cancel_kb())
            return
    elif field == "url":
        try:
            value = normalize_panel_url(raw)
        except ValueError as exc:
            await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
            return
    elif field == "username":
        value = raw.strip()
        if not value or len(value) > 128:
            await message.answer("⚠️ نام کاربری نامعتبر است.", reply_markup=cancel_kb())
            return
    else:  # password
        value = raw
        if not value.strip() or len(value) > 512:
            await message.answer("⚠️ رمز نامعتبر است.", reply_markup=cancel_kb())
            return

    title = _panel_title(kind)
    if adding:
        key = f"new_{field}"
        await state.update_data({key: value})
        if field == "name":
            await state.set_state(_panel_state(kind, "url"))
            await message.answer(
                f"<b>➕ افزودن {title}</b>\n\n"
                "مرحله ۲ از ۴ — <b>آدرس پنل</b>\n"
                "آدرس پنل را بفرستید؛ مثل <code>https://panel.example.com:8000</code> "
                "یا <code>http://1.2.3.4:8000</code>.\n"
                "<i>اگر بدون http/https بفرستید، https در نظر گرفته می‌شود.</i>",
                reply_markup=cancel_kb(),
            )
            return
        if field == "url":
            await state.set_state(_panel_state(kind, "username"))
            await message.answer(
                f"<b>➕ افزودن {title}</b>\n\n"
                "مرحله ۳ از ۴ — <b>نام کاربری پنل</b>\n"
                f"آدرس ذخیره‌شده: <code>{esc(value)}</code>\n"
                "نام کاربری ادمین پنل را بفرستید.",
                reply_markup=cancel_kb(),
            )
            return
        if field == "username":
            await state.set_state(_panel_state(kind, "password"))
            await message.answer(
                f"<b>➕ افزودن {title}</b>\n\n"
                "مرحله ۴ از ۴ — <b>رمز پنل</b>\n"
                f"کاربر ذخیره‌شده: <code>{esc(value)}</code>\n"
                "رمز ادمین پنل را بفرستید؛ پیام حاوی رمز بلافاصله حذف می‌شود و رمز "
                "در <code>data/settings.json</code> (مود 600) ذخیره می‌شود.",
                reply_markup=cancel_kb(),
            )
            return
        # password -> create the panel
        try:
            await message.delete()
        except TelegramBadRequest:
            pass
        fresh = await state.get_data()
        try:
            panel = store.add_panel(
                kind,
                name=str(fresh.get("new_name") or ""),
                url=str(fresh.get("new_url") or ""),
                username=str(fresh.get("new_username") or ""),
                password=value,
                core_id=0,
            )
        except ValueError as exc:
            await state.clear()
            await message.answer(f"⚠️ {esc(str(exc))}")
            return
        await state.clear()
        log.info(
            "%s panel added id=%s by %s", kind, panel["id"], message.from_user.id
        )
        await message.answer(
            f"✅ پنل «<b>{esc(panel['name'])}</b>» اضافه شد.\n\n"
            + panel_detail_text(kind, panel),
            reply_markup=panel_detail_kb(kind, panel["id"]),
        )
        return

    # edit an existing panel; old-style callbacks without panel_id edit the default
    panel_id = data.get("panel_id")
    explicit = panel_id not in (None, "", 0, "0")
    if not explicit:
        default_panel = store.default_panel(kind)
        if default_panel is None:
            default_panel = store.add_panel(kind)
        panel_id = default_panel["id"]
    if field == "password":
        try:
            await message.delete()
        except TelegramBadRequest:
            pass
    try:
        panel = store.update_panel(kind, int(panel_id), **{field: value})
    except (TypeError, ValueError) as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    if panel is None:
        await state.clear()
        await message.answer("⚠️ پنل پیدا نشد؛ از منوی پنل‌ها دوباره تلاش کنید.")
        return
    await state.clear()
    log.info(
        "%s panel %s field %s updated by %s",
        kind, panel["id"], field, message.from_user.id,
    )
    label = _FIELD_PROMPT_LABELS.get(field, field)
    if explicit:
        await message.answer(
            f"✅ {label} پنل «<b>{esc(panel['name'])}</b>» ذخیره شد.\n\n"
            + panel_detail_text(kind, panel),
            reply_markup=panel_detail_kb(kind, panel["id"]),
        )
    else:
        if kind == "pasarguard":
            summary, keyboard = panel_summary_text(), panel_kb()
        else:
            summary, keyboard = rebecca_panel_summary_text(), rebecca_panel_kb()
        await message.answer(
            f"✅ {label} ذخیره شد.\n\n" + summary, reply_markup=keyboard
        )


@router.message(PanelFlow.waiting_name, F.text)
async def step_panel_name(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "name", "pasarguard")


@router.message(PanelFlow.waiting_url, F.text)
async def step_panel_url(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "url", "pasarguard")


@router.message(PanelFlow.waiting_username, F.text)
async def step_panel_username(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "username", "pasarguard")


@router.message(PanelFlow.waiting_password, F.text)
async def step_panel_password(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "password", "pasarguard")


@router.message(RebeccaPanelFlow.waiting_name, F.text)
async def step_rbpanel_name(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "name", "rebecca")


@router.message(RebeccaPanelFlow.waiting_url, F.text)
async def step_rbpanel_url(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "url", "rebecca")


@router.message(RebeccaPanelFlow.waiting_username, F.text)
async def step_rbpanel_username(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "username", "rebecca")


@router.message(RebeccaPanelFlow.waiting_password, F.text)
async def step_rbpanel_password(message: Message, state: FSMContext) -> None:
    await _panel_field_step(message, state, "password", "rebecca")


# --------------------------------------------------------------------------- #
# Legacy single-panel callbacks (kept so older Telegram keyboards keep working)
# --------------------------------------------------------------------------- #


def panel_summary_text() -> str:
    cfg = store.panel_config()
    if not (cfg["url"] or cfg["username"]):
        body = "هنوز پنلی تنظیم نشده است."
    else:
        body = (
            f"آدرس: <code>{esc(cfg['url'] or '—')}</code>\n"
            f"نام کاربری: <code>{esc(cfg['username'] or '—')}</code>\n"
            f"رمز: {'✅ ذخیره شده' if cfg['password'] else '—'}"
        )
    tail = (
        "پس از هر نصب موفق، دکمه «🌐 ثبت نود در پنل» در پیام‌های بعدی ظاهر می‌شود؛ "
        "با تأیید شما، نود در پنل ثبت می‌شود."
        if store.panel_configured()
        else "برای فعال شدن ثبت نود در پنل، هر سه مورد آدرس، نام کاربری و رمز را کامل کنید."
    )
    return f"<b>🌐 پنل PasarGuard</b>\n\n{body}\n\n<i>{tail}</i>"


def panel_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("✏️ آدرس پنل", "panel:set:url"), ("👤 نام کاربری", "panel:set:user")],
        [("🔑 رمز پنل", "panel:set:pass"), ("🔌 تست اتصال", "panel:test")],
        [("🗑 پاک کردن تنظیمات پنل", "panel:clear")],
        [("⬅️ تنظیمات", "menu:settings"), ("🏠 منوی اصلی", "menu:main")],
    )


def rebecca_panel_summary_text() -> str:
    cfg = store.rebecca_panel_config()
    if not (cfg["url"] or cfg["username"]):
        body = "هنوز پنل Rebecca تنظیم نشده است."
    else:
        body = (
            f"آدرس: <code>{esc(cfg['url'] or '—')}</code>\n"
            f"نام کاربری: <code>{esc(cfg['username'] or '—')}</code>\n"
            f"رمز: {'✅ ذخیره شده' if cfg['password'] else '—'}"
        )
    tail = (
        "در مرحله آخر نصب می‌توانید گواهی و کلید نود را از همین پنل دریافت کنید یا "
        "به‌صورت دستی وارد کنید؛ پس از هر نصب موفق، با تأیید شما نود در پنل ثبت می‌شود."
        if store.rebecca_panel_configured()
        else "برای فعال شدن دریافت گواهی از پنل و ثبت نود، هر سه مورد آدرس، نام کاربری و رمز را کامل کنید."
    )
    return f"<b>🌐 پنل Rebecca</b>\n\n{body}\n\n<i>{tail}</i>"


def rebecca_panel_kb() -> InlineKeyboardMarkup:
    return make_kb(
        [("✏️ آدرس پنل", "rbpanel:set:url"), ("👤 نام کاربری", "rbpanel:set:user")],
        [("🔑 رمز پنل", "rbpanel:set:pass"), ("🔌 تست اتصال", "rbpanel:test")],
        [("🗑 پاک کردن تنظیمات پنل", "rbpanel:clear")],
        [("⬅️ تنظیمات", "menu:settings"), ("🏠 منوی اصلی", "menu:main")],
    )


@router.callback_query(F.data == "panel:menu")
async def cb_panel_menu(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _show_panels_list(call, state, "pasarguard")


@router.callback_query(F.data == "rbpanel:menu")
async def cb_rbpanel_menu(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _show_panels_list(call, state, "rebecca")


async def _start_legacy_panel_edit(
    call: CallbackQuery, state: FSMContext, kind: str, field: str
) -> None:
    if not await _owner_guard(call):
        return
    panel = store.default_panel(kind)
    if panel is None:
        panel = store.add_panel(kind)
    await state.clear()
    await state.update_data(panel_kind=kind, panel_id=panel["id"], panel_edit=field)
    await state.set_state(_panel_state(kind, field))
    if call.message:
        await call.message.answer(
            _panel_field_prompt(kind, panel, field), reply_markup=cancel_kb()
        )


@router.callback_query(F.data == "panel:set:url")
async def cb_panel_set_url(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _start_legacy_panel_edit(call, state, "pasarguard", "url")


@router.callback_query(F.data == "panel:set:user")
async def cb_panel_set_user(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _start_legacy_panel_edit(call, state, "pasarguard", "username")


@router.callback_query(F.data == "panel:set:pass")
async def cb_panel_set_pass(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _start_legacy_panel_edit(call, state, "pasarguard", "password")


@router.callback_query(F.data == "rbpanel:set:url")
async def cb_rbpanel_set_url(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _start_legacy_panel_edit(call, state, "rebecca", "url")


@router.callback_query(F.data == "rbpanel:set:user")
async def cb_rbpanel_set_user(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _start_legacy_panel_edit(call, state, "rebecca", "username")


@router.callback_query(F.data == "rbpanel:set:pass")
async def cb_rbpanel_set_pass(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _start_legacy_panel_edit(call, state, "rebecca", "password")


@router.callback_query(F.data == "panel:cores")
async def cb_panel_cores(call: CallbackQuery, state: FSMContext) -> None:
    # Legacy button from older messages: cores are no longer selected manually.
    await call.answer("انتخاب core لازم نیست؛ خودکار انجام می‌شود.")
    if not is_owner(call.from_user.id):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(panel_summary_text(), reply_markup=panel_kb())


@router.callback_query(F.data.startswith("panel:core:"))
async def cb_panel_core_pick(call: CallbackQuery) -> None:
    # Legacy core-pick callback: ignore the choice, cores are auto-resolved.
    await call.answer("انتخاب core لازم نیست؛ خودکار انجام می‌شود.")


@router.callback_query(F.data == "panel:test")
async def cb_panel_test(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    if not store.panel_configured():
        await call.message.answer(
            "⚠️ اول آدرس، نام کاربری و رمز پنل را کامل کنید.", reply_markup=panel_kb()
        )
        return
    status = await call.message.answer("⏳ در حال تست اتصال به پنل…")
    client = _panel_client()
    try:
        await client.login()
    except PanelError as exc:
        await status.edit_text(
            f"❌ <b>اتصال ناموفق</b>\n{esc(str(exc))}", reply_markup=panel_kb()
        )
        return
    await status.edit_text(
        "✅ <b>اتصال موفق</b>\n"
        f"پنل: <code>{esc(client.base_url)}</code>\n"
        f"کاربر: <code>{esc(client.username)}</code>",
        reply_markup=panel_kb(),
    )


@router.callback_query(F.data == "rbpanel:test")
async def cb_rbpanel_test(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    if not store.rebecca_panel_configured():
        await call.message.answer(
            "⚠️ اول آدرس، نام کاربری و رمز پنل Rebecca را کامل کنید.",
            reply_markup=rebecca_panel_kb(),
        )
        return
    status = await call.message.answer("⏳ در حال تست اتصال به پنل Rebecca…")
    client = _rebecca_panel_client()
    try:
        await client.login()
    except PanelError as exc:
        await status.edit_text(
            f"❌ <b>اتصال ناموفق</b>\n{esc(str(exc))}",
            reply_markup=rebecca_panel_kb(),
        )
        return
    await status.edit_text(
        "✅ <b>اتصال موفق به پنل Rebecca</b>\n"
        f"پنل: <code>{esc(client.base_url)}</code>\n"
        f"کاربر: <code>{esc(client.username)}</code>",
        reply_markup=rebecca_panel_kb(),
    )


@router.callback_query(F.data == "panel:clear")
async def cb_panel_clear(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    if call.message:
        await call.message.edit_text(
            "<b>🗑 پاک کردن تنظیمات پنل</b>\n\n"
            "همه پنل‌های PasarGuard ذخیره‌شده حذف می‌شوند. مطمئنید؟",
            reply_markup=make_kb(
                [("✅ بله، پاک کن", "panel:clear:yes")],
                [("✖️ لغو", "panel:menu")],
            ),
        )


@router.callback_query(F.data == "panel:clear:yes")
async def cb_panel_clear_yes(call: CallbackQuery) -> None:
    await call.answer("پاک شد")
    if not is_owner(call.from_user.id):
        return
    store.clear_panel()
    log.info("panel settings cleared by %s", call.from_user.id)
    if call.message:
        await call.message.edit_text(panel_summary_text(), reply_markup=panel_kb())


@router.callback_query(F.data == "rbpanel:clear")
async def cb_rbpanel_clear(call: CallbackQuery) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    if call.message:
        await call.message.edit_text(
            "<b>🗑 پاک کردن تنظیمات پنل Rebecca</b>\n\n"
            "همه پنل‌های Rebecca ذخیره‌شده حذف می‌شوند. مطمئنید؟",
            reply_markup=make_kb(
                [("✅ بله، پاک کن", "rbpanel:clear:yes")],
                [("✖️ لغو", "rbpanel:menu")],
            ),
        )


@router.callback_query(F.data == "rbpanel:clear:yes")
async def cb_rbpanel_clear_yes(call: CallbackQuery) -> None:
    await call.answer("پاک شد")
    if not is_owner(call.from_user.id):
        return
    store.clear_rebecca_panel()
    log.info("Rebecca panel settings cleared by %s", call.from_user.id)
    if call.message:
        await call.message.edit_text(
            rebecca_panel_summary_text(), reply_markup=rebecca_panel_kb()
        )


@router.callback_query(F.data == "panel:cancel")
async def cb_panel_cancel(call: CallbackQuery) -> None:
    await call.answer("لغو شد")
    if call.message:
        await call.message.delete()


@router.callback_query(F.data == "rbpanel:cancel")
async def cb_rbpanel_cancel(call: CallbackQuery) -> None:
    await call.answer("لغو شد")
    if call.message:
        await call.message.delete()


# --------------------------------------------------------------------------- #
# PasarGuard panel: register installed nodes (multi-panel aware)
# --------------------------------------------------------------------------- #


def _panel_preview_text(result: InstallResult, panel: Optional[dict] = None) -> str:
    if panel is None:
        panel = store.default_panel("pasarguard")
    if panel is None:
        cfg = store.panel_config()
        panel = {
            "name": "—",
            "url": cfg["url"],
            "username": cfg["username"],
        }
    lines = [
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Service Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        f"API Key      : {result.api_key}",
        "Protocol     : grpc",
        f"Panel        : {panel['url']}",
        f"Panel Name   : {panel.get('name', '—')}",
        f"Panel User   : {panel['username']}",
        "Certificate  : (از گواهی SSL همین نود)",
    ]
    return (
        "<b>🌐 ثبت نود در پنل PasarGuard</b>\n\n"
        "این مشخصات به پنل فرستاده می‌شود:\n"
        + pre_block("\n".join(lines))
        + "\n\n<i>با «ثبت در پنل» نود ساخته و اتصال آن بررسی می‌شود.</i>"
    )


@router.callback_query(F.data == "pg:panel")
async def cb_pg_panel(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    result = LAST_INSTALL.get(call.message.chat.id)
    if result is None:
        await call.message.answer(
            "نودی برای ثبت در پنل در حافظه نیست. اول یک نود PasarGuard نصب کنید."
        )
        return
    panels = store.configured_panels("pasarguard")
    if not panels:
        if is_owner(call.from_user.id):
            await call.message.answer(
                "⚠️ هنوز پنل PasarGuard تنظیم نشده است.\n\n"
                "از «⚙️ Settings ← 🌐 پنل PasarGuard» آدرس، نام کاربری و رمز پنل را وارد کنید.",
                reply_markup=make_kb(
                    [("⚙️ تنظیم پنل", "panel:menu")],
                    [("✖️ لغو", "panel:cancel")],
                ),
            )
        else:
            await call.message.answer(
                "⚠️ پنل روی ربات تنظیم نشده است؛ به مالک ربات بگویید تنظیمات پنل را وارد کند."
            )
        return
    if len(panels) == 1:
        panel = panels[0]
        await call.message.answer(
            _panel_preview_text(result, panel),
            reply_markup=make_kb(
                [("✅ ثبت در پنل", "pg:panel:go")],
                [("♻️ جایگزینی نود دیگر در پنل", f"pg:replace:panel:{panel['id']}")],
                [("⚙️ تنظیمات پنل", "panel:menu"), ("✖️ لغو", "panel:cancel")],
            ),
        )
        return
    await call.message.answer(
        _pick_panel_text("pasarguard", "🌐 انتخاب پنل PasarGuard مقصد"),
        reply_markup=_pick_panel_kb("pasarguard", "pg:panel:pick"),
    )


@router.callback_query(F.data.startswith("pg:panel:pick:"))
async def cb_pg_panel_pick(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    result = LAST_INSTALL.get(call.message.chat.id)
    if result is None:
        await call.message.answer(
            "نودی برای ثبت در پنل در حافظه نیست. اول یک نود PasarGuard نصب کنید."
        )
        return
    try:
        panel_id = int(call.data.split(":")[3])
    except (IndexError, ValueError):
        return
    panel = _resolve_complete_panel("pasarguard", panel_id=panel_id)
    if panel is None:
        await call.message.answer(
            "⚠️ پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
            reply_markup=_pick_panel_kb("pasarguard", "pg:panel:pick"),
        )
        return
    await call.message.answer(
        _panel_preview_text(result, panel),
        reply_markup=make_kb(
            [("✅ ثبت در پنل", f"pg:panel:go:{panel['id']}")],
            [("♻️ جایگزینی نود دیگر در پنل", f"pg:replace:panel:{panel['id']}")],
            [("🔁 انتخاب پنل دیگر", "pg:panel")],
            [("⚙️ تنظیمات پنل", "panel:menu"), ("✖️ لغو", "panel:cancel")],
        ),
    )


@router.callback_query(F.data == "pg:panel:go")
@router.callback_query(F.data.startswith("pg:panel:go:"))
async def cb_pg_panel_go(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_INSTALL.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای ثبت در پنل در حافظه نیست. اول یک نود PasarGuard نصب کنید."
        )
        return
    panels = store.configured_panels("pasarguard")
    if not panels:
        await call.message.answer("⚠️ تنظیمات پنل کامل نیست.", reply_markup=panel_kb())
        return
    explicit_id: Optional[int] = None
    if call.data.startswith("pg:panel:go:"):
        try:
            explicit_id = int(call.data.split(":")[3])
        except (IndexError, ValueError):
            explicit_id = -1
    default_panel = store.default_panel("pasarguard")
    panel = _resolve_complete_panel(
        "pasarguard",
        panel_id=explicit_id,
        preferred_id=(default_panel or {}).get("id"),
    )
    if panel is None:
        if explicit_id is not None:
            await call.message.answer(
                "⚠️ پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست؛ دوباره پنل را انتخاب کنید.",
                reply_markup=_pick_panel_kb("pasarguard", "pg:panel:pick"),
            )
        else:
            await call.message.answer(
                "⚠️ پنل مقصد مشخص نیست؛ دوباره پنل را انتخاب کنید.",
                reply_markup=_pick_panel_kb("pasarguard", "pg:panel:pick"),
            )
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return

    retry_callback = call.data if call.data.startswith("pg:panel:go:") else "pg:panel:go"
    status = await call.message.answer("⏳ در حال ثبت نود در پنل…")
    client = _panel_client_for(panel)
    entry = {
        "action": "panel-register",
        "node_name": result.node_name,
        "host": result.host,
        "service_port": result.service_port,
        "api_port": result.api_port,
        "admin_id": chat_id,
        "panel_id": panel["id"],
        "panel_name": panel["name"],
        "panel_url": panel["url"],
    }
    async with install_lock:
        try:
            node = await client.create_node(
                name=result.node_name,
                address=result.host,
                port=result.service_port,
                api_port=result.api_port,
                server_ca=result.cert_pem,
                api_key=result.api_key,
                connection_type="grpc",
                core_config_id=int(panel.get("core_id") or 0) or None,
            )
        except PanelError as exc:
            msg = str(exc)
            if exc.status == 409:
                msg = (
                    f'نودی با نام «{result.node_name}» از قبل در پنل وجود دارد '
                    f'({exc.detail or msg}).'
                )
            log.warning("panel register failed for %s: %s", result.node_name, msg)
            store.add_history({**entry, "status": "failed", "error": msg[:300]})
            await status.edit_text(
                f"❌ <b>ثبت در پنل ناموفق</b>\n{esc(msg)}",
                reply_markup=make_kb(
                    [("🔁 تلاش دوباره", retry_callback)],
                    [("🔁 انتخاب پنل دیگر", "pg:panel")],
                    [("⚙️ تنظیمات پنل", "panel:menu")],
                ),
            )
            return

        await status.edit_text(
            f"✅ نود در پنل ساخته شد (ID <code>{node.id}</code>); "
            "در حال بررسی اتصال…"
        )
        final = await client.wait_connected(node.id, timeout=15.0)

    node_status = (final.status if final else node.status) or "unknown"
    node_message = (final.message if final else node.message) or ""
    icon = {
        "connected": "🟢",
        "connecting": "🟡",
        "error": "🔴",
        "disabled": "⚪️",
        "limited": "🟠",
    }.get(node_status, "⚪️")
    store.add_history(
        {**entry, "status": "ok", "panel_node_id": node.id, "node_status": node_status}
    )
    log.info(
        "node %s registered in panel %s: id=%s status=%s",
        result.node_name, panel["id"], node.id, node_status,
    )
    LAST_INSTALL.pop(chat_id, None)
    try:
        store.pop_last_install(chat_id)
    except Exception:  # noqa: BLE001
        log.exception("could not clear persisted pending install")
    detail_lines = [
        f"Node ID      : {node.id}",
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Service Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        f"Protocol     : grpc",
        f"Panel        : {panel['name']}",
        f"Status       : {node_status} {icon}",
    ]
    if node_message:
        detail_lines.append(f"Message      : {node_message[:200]}")
    text = (
        "✅ <b>نود در پنل ثبت شد</b>\n"
        + pre_block("\n".join(detail_lines))
        + "\n\n"
    )
    if node_status == "connected":
        text += "نود به پنل وصل شد و آماده استفاده است."
    elif node_status == "connecting":
        text += (
            "پنل در حال وصل شدن به نود است؛ چند لحظه بعد در پنل وضعیت نود را "
            "بررسی کنید."
        )
    elif node_status == "error":
        text += (
            "پنل نتوانست به نود وصل شود. پورت‌های سرویس/API روی سرور نود باید از "
            "پنل قابل دسترسی باشند (فایروال/ Security Group)."
        )
    await status.edit_text(text, reply_markup=followup_kb(chat_id))


# --------------------------------------------------------------------------- #
# Rebecca panel: register installed nodes (multi-panel aware)
# --------------------------------------------------------------------------- #


def _rebecca_source_label(source: str) -> str:
    return {
        "panel": "🌐 دریافت‌شده از پنل Rebecca",
        "manual": "📋 وارد کردن دستی bundle",
    }.get((source or "").strip(), "—")


def _rebecca_panel_preview_text(
    result: RebeccaResult, panel: Optional[dict] = None
) -> str:
    if panel is None:
        panel = store.default_panel("rebecca")
    if panel is None:
        cfg = store.rebecca_panel_config()
        panel = {"name": "—", "url": cfg["url"], "username": cfg["username"]}
    cert_cn, cert_fp = rebecca_cert_summary(result.cert_pem)
    has_key = bool(result.cert_key_pem.strip())
    has_token = bool(result.cert_token.strip())
    lines = [
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Control Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        "Usage Coeff. : 1.0",
        f"Panel        : {panel['url']}",
        f"Panel Name   : {panel.get('name', '—')}",
        f"Panel User   : {panel['username']}",
        "Certificate  : (گواهی SSL همین نود)",
        f"Cert Source  : {_rebecca_source_label(result.cert_source)}",
    ]
    if result.cert_source == "panel" and result.cert_panel_id:
        lines.append(f"Cert Panel   : #{result.cert_panel_id}")
    if cert_cn:
        lines.append(f"Cert CN      : {cert_cn}")
    if cert_fp:
        lines.append(f"Cert SHA-256 : {cert_fp}")
    if has_key:
        lines.append("Private Key  : ✅ آماده")
    elif has_token:
        lines.append("Private Key  : ⚠️ موجود نیست (ثبت با توکن گواهی پنل)")
    else:
        lines.append("Private Key  : ⚠️ موجود نیست")
    lines.append(
        "Registration : توکن گواهی پنل Rebecca (در صورت انقضا: گواهی/کلید نود)"
        if has_token
        else "Registration : گواهی و کلید نود"
    )
    text = (
        "<b>🌐 ثبت نود در پنل Rebecca</b>\n\n"
        "این مشخصات و گواهی/کلید نود به پنل فرستاده می‌شود:\n"
        + pre_block("\n".join(lines))
        + "\n\n<i>با «ثبت در پنل Rebecca» نود ساخته و اتصال آن بررسی می‌شود.</i>"
    )
    if not has_key and not has_token:
        text += (
            "\n\n⚠️ کلید خصوصی این نود در دسترس نیست؛ ثبت خودکار ممکن نیست. "
            "نود را دوباره با پنل تنظیم‌شده نصب کنید."
        )
    return text


def _rebecca_issuing_panel(result: RebeccaResult) -> Optional[dict]:
    """Complete Rebecca panel that issued this node's certificate (if any)."""
    if result.cert_source != "panel" or not result.cert_panel_id:
        return None
    return _resolve_complete_panel("rebecca", panel_id=result.cert_panel_id)


def _rebecca_issuing_panel_missing(result: RebeccaResult) -> bool:
    """True when a panel-sourced cert names an issuing panel we cannot use."""
    return (
        result.cert_source == "panel"
        and bool(result.cert_panel_id)
        and _rebecca_issuing_panel(result) is None
    )


def _rebecca_issuing_panel_missing_text(result: RebeccaResult) -> str:
    return (
        "⚠️ <b>پنل صادرکننده گواهی در تنظیمات نیست</b>\n\n"
        "گواهی این نود از پنل Rebecca شماره "
        f"<code>#{int(result.cert_panel_id)}</code> گرفته شده است، اما آن پنل "
        "الان در تنظیمات Rebecca وجود ندارد یا آدرس/نام کاربری/رمز آن کامل نیست.\n\n"
        "برای ثبت درست، همان پنل قبلی را با همان آدرس، نام کاربری و رمز در "
        "«⚙️ تنظیمات پنل Rebecca» دوباره کامل کنید. ثبت این نود در پنل دیگر "
        "مجاز نیست."
    )


def _rebecca_panel_fix_kb(user_id: int) -> Optional[InlineKeyboardMarkup]:
    if not is_owner(user_id):
        return None
    return make_kb(
        [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu")],
        [("✖️ لغو", "rbpanel:cancel")],
    )


@router.callback_query(F.data == "rb:panel")
async def cb_rb_panel(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_REBECCA.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای ثبت در پنل Rebecca در حافظه نیست. اول یک نود Rebecca نصب کنید."
        )
        return
    panels = store.configured_panels("rebecca")
    if not panels:
        if is_owner(call.from_user.id):
            await call.message.answer(
                "⚠️ هنوز پنل Rebecca تنظیم نشده است.\n\n"
                "از «⚙️ Settings ← 🌐 پنل Rebecca» آدرس، نام کاربری و رمز پنل را وارد کنید.",
                reply_markup=make_kb(
                    [("⚙️ تنظیم پنل Rebecca", "rbpanel:menu")],
                    [("✖️ لغو", "rbpanel:cancel")],
                ),
            )
        else:
            await call.message.answer(
                "⚠️ پنل Rebecca روی ربات تنظیم نشده است؛ به مالک ربات بگویید تنظیمات پنل را وارد کند."
            )
        return
    if _rebecca_issuing_panel_missing(result):
        await call.message.answer(
            _rebecca_issuing_panel_missing_text(result),
            reply_markup=_rebecca_panel_fix_kb(call.from_user.id),
        )
        return
    if len(panels) == 1:
        panel = panels[0]
        await call.message.answer(
            _rebecca_panel_preview_text(result, panel),
            reply_markup=make_kb(
                [("✅ ثبت در پنل Rebecca", "rb:panel:go")],
                [("♻️ جایگزینی نود دیگر Rebecca", f"rb:replace:panel:{panel['id']}")],
                [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    issuing = _rebecca_issuing_panel(result)
    if issuing is not None:
        await call.message.answer(
            _rebecca_panel_preview_text(result, issuing)
            + "\n\n<i>گواهی این نود از همین پنل صادر شده است؛ ثبت در همان پنل انجام می‌شود.</i>",
            reply_markup=make_kb(
                [("✅ ثبت در پنل Rebecca", f"rb:panel:go:{issuing['id']}")],
                [("♻️ جایگزینی نود دیگر Rebecca", f"rb:replace:panel:{issuing['id']}")],
                [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    await call.message.answer(
        _pick_panel_text("rebecca", "🌐 انتخاب پنل Rebecca مقصد"),
        reply_markup=_pick_panel_kb("rebecca", "rb:panel:pick"),
    )


@router.callback_query(F.data.startswith("rb:panel:pick:"))
async def cb_rb_panel_pick(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    result = LAST_REBECCA.get(call.message.chat.id)
    if result is None:
        await call.message.answer(
            "نودی برای ثبت در پنل Rebecca در حافظه نیست. اول یک نود Rebecca نصب کنید."
        )
        return
    try:
        panel_id = int(call.data.split(":")[3])
    except (IndexError, ValueError):
        return
    if _rebecca_issuing_panel_missing(result):
        await call.message.answer(
            _rebecca_issuing_panel_missing_text(result),
            reply_markup=_rebecca_panel_fix_kb(call.from_user.id),
        )
        return
    panel = _resolve_complete_panel("rebecca", panel_id=panel_id)
    if panel is None:
        await call.message.answer(
            "⚠️ پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
            reply_markup=_pick_panel_kb("rebecca", "rb:panel:pick"),
        )
        return
    issuing = _rebecca_issuing_panel(result)
    if issuing is not None and issuing["id"] != panel["id"]:
        await call.message.answer(
            "⚠️ گواهی این نود از پنل "
            f"«{esc(issuing['name'])}» صادر شده است؛ ثبت باید در همان پنل انجام شود.",
            reply_markup=_pick_panel_kb("rebecca", "rb:panel:pick"),
        )
        return
    await call.message.answer(
        _rebecca_panel_preview_text(result, panel),
        reply_markup=make_kb(
            [("✅ ثبت در پنل Rebecca", f"rb:panel:go:{panel['id']}")],
            [("♻️ جایگزینی نود دیگر Rebecca", f"rb:replace:panel:{panel['id']}")],
            [("🔁 انتخاب پنل دیگر", "rb:panel")],
            [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")],
        ),
    )


@router.callback_query(F.data == "rb:panel:go")
@router.callback_query(F.data.startswith("rb:panel:go:"))
async def cb_rb_panel_go(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_REBECCA.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای ثبت در پنل Rebecca در حافظه نیست. اول یک نود Rebecca نصب کنید."
        )
        return
    panels = store.configured_panels("rebecca")
    if not panels:
        await call.message.answer(
            "⚠️ تنظیمات پنل Rebecca کامل نیست.", reply_markup=rebecca_panel_kb()
        )
        return
    if _rebecca_issuing_panel_missing(result):
        await call.message.answer(
            _rebecca_issuing_panel_missing_text(result),
            reply_markup=_rebecca_panel_fix_kb(call.from_user.id),
        )
        return
    explicit_id: Optional[int] = None
    if call.data.startswith("rb:panel:go:"):
        try:
            explicit_id = int(call.data.split(":")[3])
        except (IndexError, ValueError):
            explicit_id = -1
    preferred_id: Any = None
    if result.cert_source == "panel" and result.cert_panel_id:
        preferred_id = result.cert_panel_id
    default_panel = store.default_panel("rebecca")
    panel = _resolve_complete_panel(
        "rebecca",
        panel_id=explicit_id,
        preferred_id=preferred_id or (default_panel or {}).get("id"),
    )
    if panel is None:
        await call.message.answer(
            "⚠️ پنل مقصد پیدا نشد یا تنظیماتش کامل نیست؛ دوباره پنل را انتخاب کنید.",
            reply_markup=_pick_panel_kb("rebecca", "rb:panel:pick"),
        )
        return
    issuing = _rebecca_issuing_panel(result)
    if issuing is not None and issuing["id"] != panel["id"]:
        await call.message.answer(
            "⚠️ گواهی این نود از پنل "
            f"«{esc(issuing['name'])}» صادر شده است؛ ثبت باید در همان پنل انجام شود.",
            reply_markup=_pick_panel_kb("rebecca", "rb:panel:pick"),
        )
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    token = result.cert_token.strip()
    has_pair = bool(result.cert_pem.strip() and result.cert_key_pem.strip())
    if not token and not has_pair:
        await call.message.answer(
            "⚠️ گواهی یا کلید خصوصی این نود در دسترس نیست؛ ثبت در پنل Rebecca ممکن نیست. "
            "نود را دوباره نصب کنید."
        )
        return

    retry_callback = call.data if call.data.startswith("rb:panel:go:") else "rb:panel:go"
    status = await call.message.answer("⏳ در حال ثبت نود در پنل Rebecca…")
    client = _rebecca_panel_client_for(panel)
    entry = {
        "action": "rebecca-panel-register",
        "node_name": result.node_name,
        "host": result.host,
        "service_port": result.service_port,
        "api_port": result.api_port,
        "admin_id": chat_id,
        "panel_id": panel["id"],
        "panel_name": panel["name"],
        "panel_url": panel["url"],
    }
    registration_mode = "certificate_token" if token else "certificate_key"
    async with install_lock:
        try:
            if token:
                try:
                    node = await client.create_node(
                        name=result.node_name,
                        address=result.host,
                        port=result.service_port,
                        api_port=result.api_port,
                        certificate_token=token,
                        usage_coefficient=1.0,
                    )
                except PanelError as exc:
                    if exc.status not in (400, 404) or not has_pair:
                        raise
                    log.warning(
                        "Rebecca certificate token rejected for %s (HTTP %s); "
                        "retrying with node certificate/key",
                        result.node_name, exc.status,
                    )
                    registration_mode = "certificate_key (token fallback)"
                    node = await client.create_node(
                        name=result.node_name,
                        address=result.host,
                        port=result.service_port,
                        api_port=result.api_port,
                        certificate=result.cert_pem,
                        certificate_key=result.cert_key_pem,
                        usage_coefficient=1.0,
                    )
            else:
                node = await client.create_node(
                    name=result.node_name,
                    address=result.host,
                    port=result.service_port,
                    api_port=result.api_port,
                    certificate=result.cert_pem,
                    certificate_key=result.cert_key_pem,
                    usage_coefficient=1.0,
                )
        except PanelError as exc:
            msg = str(exc)
            if exc.status == 409:
                msg = (
                    f'نودی با نام «{result.node_name}» از قبل در پنل Rebecca وجود دارد '
                    f'({exc.detail or msg}).'
                )
            log.warning(
                "Rebecca panel register failed for %s: %s", result.node_name, msg
            )
            store.add_history({**entry, "status": "failed", "error": msg[:300]})
            await status.edit_text(
                f"❌ <b>ثبت در پنل Rebecca ناموفق</b>\n{esc(msg)}",
                reply_markup=make_kb(
                    [("🔁 تلاش دوباره", retry_callback)],
                    [("🔁 انتخاب پنل دیگر", "rb:panel")],
                    [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu")],
                ),
            )
            return

        await status.edit_text(
            f"✅ نود در پنل Rebecca ساخته شد (ID <code>{node.id}</code>); "
            "در حال بررسی اتصال…"
        )
        final = await client.wait_connected(node.id, timeout=15.0)

    node_status = (final.status if final else node.status) or "unknown"
    node_message = (final.message if final else node.message) or ""
    icon = {
        "connected": "🟢",
        "connecting": "🟡",
        "error": "🔴",
        "disabled": "⚪️",
        "limited": "🟠",
    }.get(node_status, "⚪️")
    store.add_history(
        {**entry, "status": "ok", "panel_node_id": node.id, "node_status": node_status}
    )
    log.info(
        "Rebecca node %s registered in panel %s: id=%s status=%s mode=%s",
        result.node_name, panel["id"], node.id, node_status, registration_mode,
    )
    LAST_REBECCA.pop(chat_id, None)
    try:
        store.pop_last_install(chat_id, kind="rebecca")
    except Exception:  # noqa: BLE001
        log.exception("could not clear persisted pending Rebecca install")
    detail_lines = [
        f"Node ID      : {node.id}",
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Control Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        f"Panel        : {panel['name']}",
        f"Status       : {node_status} {icon}",
    ]
    if node_message:
        detail_lines.append(f"Message      : {node_message[:200]}")
    text = (
        "✅ <b>نود در پنل Rebecca ثبت شد</b>\n"
        + pre_block("\n".join(detail_lines))
        + "\n\n"
    )
    if node_status == "connected":
        text += "نود به پنل Rebecca وصل شد و آماده استفاده است."
    elif node_status == "connecting":
        text += (
            "پنل Rebecca در حال وصل شدن به نود است؛ چند لحظه بعد وضعیت نود را در پنل "
            "بررسی کنید."
        )
    elif node_status == "error":
        text += (
            "پنل Rebecca نتوانست به نود وصل شود. پورت‌های Control/API روی سرور نود باید "
            "از پنل قابل دسترسی باشند (فایروال / Security Group)."
        )
    await status.edit_text(text, reply_markup=followup_kb(chat_id))


# --------------------------------------------------------------------------- #
# Node replacement in panel (PasarGuard / Rebecca)
# --------------------------------------------------------------------------- #


def _node_ssh_password(chat_id: int, host: str, ssh_port: int) -> str:
    session = SESSIONS.get(chat_id)
    if (
        session is not None
        and session.password
        and session.host == host
        and int(session.ssh_port) == int(ssh_port)
    ):
        return session.password
    saved = store.get_server(store.server_key(host, int(ssh_port)))
    if saved and saved.get("password"):
        return str(saved["password"])
    return ""


def _replace_panel_picker_text(kind: str) -> str:
    title = "PasarGuard" if kind == "pasarguard" else "Rebecca"
    lines = [
        f"<b>♻️ انتخاب پنل {title} برای جایگزینی</b>",
        "",
        "پنلی که می‌خواهید نود قدیمی را در آن جایگزین کنید انتخاب کنید:",
        "",
    ]
    for panel in store.configured_panels(kind):
        lines.append(
            f"• <b>{esc(panel['name'])}</b> (#<code>{panel['id']}</code>) — "
            f"<code>{esc(panel['url'])}</code>"
        )
    return "\n".join(lines)


def _replace_panel_unavailable_text(kind: str, owner: bool) -> str:
    title = "PasarGuard" if kind == "pasarguard" else "Rebecca"
    if owner:
        return (
            f"⚠️ <b>پنل {title} تنظیم نشده است</b>\n\n"
            "برای جایگزینی نود، ابتدا آدرس، نام کاربری و رمز پنل را در بخش "
            f"«⚙️ تنظیمات پنل {title}» ذخیره کنید."
        )
    return (
        f"⚠️ پنل {title} روی ربات تنظیم نشده است؛ به مالک ربات بگویید تنظیمات پنل را وارد کند."
    )


def _replace_missing_panel_kb(kind: str) -> InlineKeyboardMarkup:
    if kind == "pasarguard":
        return make_kb(
            [("⚙️ تنظیمات پنل", "panel:menu"), ("✖️ لغو", "panel:cancel")]
        )
    return make_kb(
        [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")]
    )


def _replace_fail_kb(
    kind: str, panel_id: int, retry_callback: str
) -> InlineKeyboardMarkup:
    if kind == "pasarguard":
        return make_kb(
            [("🔁 تلاش دوباره", retry_callback)],
            [("🔁 انتخاب نود دیگر", f"pg:replace:panel:{panel_id}")],
            [("⚙️ تنظیمات پنل", "panel:menu"), ("✖️ لغو", "panel:cancel")],
        )
    return make_kb(
        [("🔁 تلاش دوباره", retry_callback)],
        [("🔁 انتخاب نود دیگر", f"rb:replace:panel:{panel_id}")],
        [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")],
    )


def _replace_node_pick_label(node: Any) -> str:
    address = getattr(node, "address", "") or "—"
    port = getattr(node, "service_port", None)
    if port is None:
        port = getattr(node, "port", 0)
    name = getattr(node, "name", "")
    node_id = getattr(node, "id", "?")
    return f"♻️ {name} · {address}:{port} · #{node_id}"[:60]


def _panel_status_icon(node_status: str) -> str:
    return {
        "connected": "🟢",
        "connecting": "🟡",
        "error": "🔴",
        "disabled": "⚪️",
        "limited": "🟠",
    }.get(node_status, "⚪️")


def _panel_status_advice(node_status: str, kind: str) -> str:
    panel_name = "پنل PasarGuard" if kind == "pasarguard" else "پنل Rebecca"
    if node_status == "connected":
        return "نود به پنل وصل شد و آماده استفاده است."
    if node_status == "connecting":
        return (
            f"{panel_name} در حال وصل شدن به نود است؛ چند لحظه بعد وضعیت نود را "
            "در پنل بررسی کنید."
        )
    if node_status == "error":
        ports = "سرویس/API" if kind == "pasarguard" else "Control/API"
        return (
            f"{panel_name} نتوانست به نود وصل شود. پورت‌های {ports} روی سرور نود باید "
            "از پنل قابل دسترسی باشند (فایروال / Security Group)."
        )
    if node_status in ("disabled", "limited"):
        return (
            "وضعیت این نود در پنل غیرفعال یا محدود است و حفظ شده است؛ برای اتصال، "
            "آن را در پنل فعال کنید."
        )
    return ""


# --- PasarGuard replace (PUT /api/node/{id}) ------------------------------- #


def _pg_replace_nodes_text(result: InstallResult, panel: dict) -> str:
    lines = [
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Service Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        f"Panel        : {panel['name']}",
        f"Panel URL    : {panel['url']}",
    ]
    return (
        "<b>♻️ جایگزینی نود در پنل PasarGuard</b>\n\n"
        "نود جدید آماده جایگزینی است:\n"
        + pre_block("\n".join(lines))
        + "\n\nنودی که باید با این نود جایگزین شود را انتخاب کنید:\n"
        "<i>Node ID و تنظیمات نود قدیمی (از جمله Core) در پنل حفظ می‌شود و فقط "
        "نام، آدرس، پورت‌ها، گواهی و API Key با مقادیر نود جدید عوض می‌شوند.</i>"
    )


def _pg_replace_nodes_kb(panel: dict, nodes: list[Any]) -> InlineKeyboardMarkup:
    rows = [
        [(_replace_node_pick_label(node), f"pg:replace:pick:{panel['id']}:{node.id}")]
        for node in nodes
    ]
    rows.append([("🔄 به‌روزرسانی لیست", f"pg:replace:panel:{panel['id']}")])
    rows.append([("⬅️ بازگشت", "pg:panel"), ("✖️ لغو", "panel:cancel")])
    return make_kb(*rows)


def _pg_replace_confirm_text(
    result: InstallResult, panel: dict, old: Any
) -> str:
    old_lines = [
        f"Node ID      : {old.id}",
        f"Node Name    : {old.name}",
        f"Address      : {old.address}",
        f"Service Port : {old.port}",
        f"API Port     : {old.api_port}",
        f"Status       : {old.status or 'unknown'}",
    ]
    new_lines = [
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Service Port : {result.service_port}",
        f"API Port     : {result.api_port}",
    ]
    return (
        "<b>♻️ تأیید جایگزینی نود در پنل PasarGuard</b>\n\n"
        "<b>نود قدیمی (در پنل به‌روزرسانی می‌شود):</b>\n"
        + pre_block("\n".join(old_lines))
        + "\n\n<b>نود جدید:</b>\n"
        + pre_block("\n".join(new_lines))
        + "\n\n"
        f"پنل: <b>{esc(panel['name'])}</b> (<code>{esc(panel['url'])}</code>)\n"
        "<i>Node ID نود قدیمی حفظ می‌شود؛ نام، آدرس، پورت‌ها، گواهی و API Key با "
        "مقادیر نود جدید جایگزین می‌شوند.</i>"
    )


@router.callback_query(F.data == "pg:replace")
@router.callback_query(F.data.startswith("pg:replace:panel:"))
async def cb_pg_replace(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_INSTALL.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای جایگزینی در پنل در حافظه نیست. اول یک نود PasarGuard نصب کنید."
        )
        return
    panels = store.configured_panels("pasarguard")
    if not panels:
        owner = is_owner(call.from_user.id)
        await call.message.answer(
            _replace_panel_unavailable_text("pasarguard", owner),
            reply_markup=_replace_missing_panel_kb("pasarguard") if owner else None,
        )
        return
    explicit_id: Optional[int] = None
    if call.data.startswith("pg:replace:panel:"):
        try:
            explicit_id = int(call.data.split(":")[3])
        except (IndexError, ValueError):
            explicit_id = -1
    default_panel = store.default_panel("pasarguard")
    panel = _resolve_complete_panel(
        "pasarguard",
        panel_id=explicit_id,
        preferred_id=(default_panel or {}).get("id"),
    )
    if panel is None:
        if explicit_id is not None:
            await call.message.answer(
                "⚠️ پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
                reply_markup=_pick_panel_kb("pasarguard", "pg:replace:panel"),
            )
        else:
            await call.message.answer(
                _replace_panel_picker_text("pasarguard"),
                reply_markup=_pick_panel_kb("pasarguard", "pg:replace:panel"),
            )
        return
    status = await call.message.answer(
        "⏳ در حال دریافت لیست نودهای پنل PasarGuard…"
    )
    client = _panel_client_for(panel)
    try:
        nodes = await client.list_nodes()
    except PanelError as exc:
        await status.edit_text(
            f"❌ <b>دریافت لیست نودها ناموفق بود</b>\n{esc(str(exc))}",
            reply_markup=make_kb(
                [("🔁 تلاش دوباره", f"pg:replace:panel:{panel['id']}")],
                [("⚙️ تنظیمات پنل", "panel:menu"), ("✖️ لغو", "panel:cancel")],
            ),
        )
        return
    nodes = [node for node in nodes if (node.status or "").lower() != "deleted"]
    if not nodes:
        await status.edit_text(
            "⚠️ در این پنل هیچ نودی برای جایگزینی وجود ندارد.",
            reply_markup=make_kb(
                [("🔄 به‌روزرسانی لیست", f"pg:replace:panel:{panel['id']}")],
                [("⬅️ بازگشت", "pg:panel"), ("✖️ لغو", "panel:cancel")],
            ),
        )
        return
    await status.edit_text(
        _pg_replace_nodes_text(result, panel),
        reply_markup=_pg_replace_nodes_kb(panel, nodes),
    )


@router.callback_query(F.data.startswith("pg:replace:pick:"))
async def cb_pg_replace_pick(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_INSTALL.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای جایگزینی در پنل در حافظه نیست. اول یک نود PasarGuard نصب کنید."
        )
        return
    parts = call.data.split(":")
    if len(parts) != 5:
        return
    try:
        panel_id = int(parts[3])
        node_id = int(parts[4])
    except (IndexError, ValueError):
        return
    panel = _resolve_complete_panel("pasarguard", panel_id=panel_id)
    if panel is None:
        await call.message.edit_text(
            "⚠️ پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
            reply_markup=_pick_panel_kb("pasarguard", "pg:replace:panel"),
        )
        return
    client = _panel_client_for(panel)
    try:
        old = await client.get_node(node_id)
    except PanelError as exc:
        if exc.status == 404:
            await call.message.edit_text(
                "⚠️ نود انتخاب‌شده در پنل PasarGuard پیدا نشد؛ لیست را دوباره باز کنید.",
                reply_markup=make_kb(
                    [("🔁 انتخاب نود دیگر", f"pg:replace:panel:{panel['id']}")],
                    [("✖️ لغو", "panel:cancel")],
                ),
            )
            return
        await call.message.edit_text(
            f"❌ <b>دریافت اطلاعات نود ناموفق بود</b>\n{esc(str(exc))}",
            reply_markup=make_kb(
                [("🔁 تلاش دوباره", f"pg:replace:panel:{panel['id']}")],
                [("✖️ لغو", "panel:cancel")],
            ),
        )
        return
    if old is None:
        await call.message.edit_text(
            "⚠️ نود انتخاب‌شده در پنل PasarGuard پیدا نشد؛ لیست را دوباره باز کنید.",
            reply_markup=make_kb(
                [("🔁 انتخاب نود دیگر", f"pg:replace:panel:{panel['id']}")],
                [("✖️ لغو", "panel:cancel")],
            ),
        )
        return
    await call.message.edit_text(
        _pg_replace_confirm_text(result, panel, old),
        reply_markup=make_kb(
            [("✅ بله، جایگزین کن", f"pg:replace:do:{panel['id']}:{old.id}")],
            [
                ("🔁 انتخاب نود دیگر", f"pg:replace:panel:{panel['id']}"),
                ("✖️ لغو", "panel:cancel"),
            ],
        ),
    )


@router.callback_query(F.data.startswith("pg:replace:do:"))
async def cb_pg_replace_do(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_INSTALL.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای جایگزینی در پنل در حافظه نیست. اول یک نود PasarGuard نصب کنید."
        )
        return
    parts = call.data.split(":")
    if len(parts) != 5:
        return
    try:
        panel_id = int(parts[3])
        node_id = int(parts[4])
    except (IndexError, ValueError):
        return
    panel = _resolve_complete_panel("pasarguard", panel_id=panel_id)
    if panel is None:
        await call.message.edit_text(
            "⚠️ پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
            reply_markup=_pick_panel_kb("pasarguard", "pg:replace:panel"),
        )
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    retry_callback = call.data
    status = call.message
    await status.edit_text("⏳ در حال جایگزینی نود در پنل PasarGuard…")
    client = _panel_client_for(panel)
    entry = {
        "action": "panel-replace",
        "node_name": result.node_name,
        "host": result.host,
        "service_port": result.service_port,
        "api_port": result.api_port,
        "admin_id": chat_id,
        "panel_id": panel["id"],
        "panel_name": panel["name"],
        "panel_url": panel["url"],
        "replaced_node_id": node_id,
    }
    if not result.cert_pem.strip() or not result.api_key.strip():
        msg = (
            "گواهی یا API Key نود جدید در دسترس نیست؛ جایگزینی در پنل ممکن "
            "نیست. نود جدید را دوباره نصب کنید."
        )
        store.add_history({**entry, "status": "failed", "error": msg})
        await status.edit_text(
            f"❌ <b>جایگزینی نود در پنل ناموفق بود</b>\n{esc(msg)}",
            reply_markup=_replace_fail_kb("pasarguard", panel["id"], retry_callback),
        )
        return
    async with install_lock:
        old = None
        try:
            try:
                old = await client.get_node(node_id)
            except PanelError as exc:
                if exc.status == 404:
                    raise PanelError(
                        "نود انتخاب‌شده در پنل پیدا نشد.", status=404
                    ) from exc
                raise
            if old is None:
                raise PanelError("نود انتخاب‌شده در پنل پیدا نشد.", status=404)
            node = await client.modify_node(
                node_id,
                name=result.node_name,
                address=result.host,
                port=result.service_port,
                api_port=result.api_port,
                server_ca=result.cert_pem,
                api_key=result.api_key,
                connection_type="grpc",
            )
        except PanelError as exc:
            msg = str(exc)
            if exc.status == 409:
                msg = (
                    f'نودی با نام «{result.node_name}» از قبل در پنل وجود دارد '
                    f'({exc.detail or msg}). برای جایگزینی، نود قدیمی را با نام '
                    "دیگری جایگزین کنید یا نام نود جدید را تغییر دهید."
                )
            log.warning(
                "panel replace failed for %s (node %s): %s",
                result.node_name, node_id, msg,
            )
            store.add_history(
                {
                    **entry,
                    "status": "failed",
                    "replaced_node_name": old.name if old else "",
                    "error": msg[:300],
                }
            )
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("pasarguard", panel["id"], retry_callback),
            )
            return
        await status.edit_text(
            f"♻️ نود <code>{node.id}</code> در پنل به‌روزرسانی شد؛ "
            "در حال بررسی اتصال…"
        )
        if (node.status or "").lower() in ("disabled", "limited"):
            final = node
        else:
            final = await client.wait_connected(node.id, timeout=15.0)

    node_status = (final.status if final else node.status) or "unknown"
    node_message = (final.message if final else node.message) or ""
    icon = _panel_status_icon(node_status)
    store.add_history(
        {
            **entry,
            "status": "ok",
            "panel_node_id": node.id,
            "node_status": node_status,
            "replaced_node_id": old.id if old else node_id,
            "replaced_node_name": old.name if old else "",
            "previous_address": old.address if old else "",
            "previous_port": old.port if old else 0,
            "previous_api_port": old.api_port if old else 0,
        }
    )
    log.info(
        "PasarGuard panel node %s (%s) replaced with %s in panel %s: id=%s status=%s",
        old.id if old else node_id, old.name if old else "?",
        result.node_name, panel["id"], node.id, node_status,
    )
    LAST_INSTALL.pop(chat_id, None)
    try:
        store.pop_last_install(chat_id)
    except Exception:  # noqa: BLE001
        log.exception("could not clear persisted pending install")
    detail_lines = [
        f"Node ID      : {node.id}",
        f"Node Name    : {result.node_name}",
    ]
    if old is not None and old.name and old.name != node.name:
        detail_lines.append(f"Old Name     : {old.name}")
    detail_lines += [
        f"Address      : {result.host}",
        f"Service Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        "Protocol     : grpc",
        f"Panel        : {panel['name']}",
        f"Status       : {node_status} {icon}",
    ]
    if node_message:
        detail_lines.append(f"Message      : {node_message[:200]}")
    text = (
        "♻️ <b>نود در پنل PasarGuard جایگزین شد</b>\n"
        + pre_block("\n".join(detail_lines))
        + "\n\n"
    )
    advice = _panel_status_advice(node_status, "pasarguard")
    if advice:
        text += advice
    await status.edit_text(text, reply_markup=followup_kb(chat_id))


# --- Rebecca replace (PUT /api/node/{id} + old node certificate) ----------- #


def _rb_replace_nodes_text(result: RebeccaResult, panel: dict) -> str:
    lines = [
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Control Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        f"Panel        : {panel['name']}",
        f"Panel URL    : {panel['url']}",
    ]
    return (
        "<b>♻️ جایگزینی نود در پنل Rebecca</b>\n\n"
        "نود جدید آماده جایگزینی است:\n"
        + pre_block("\n".join(lines))
        + "\n\nنودی که باید با این نود جایگزین شود را انتخاب کنید:\n"
        "<i>Node ID نود قدیمی حفظ می‌شود. گواهی و کلید خصوصی نود قدیمی به‌صورت "
        "خودکار از پنل Rebecca خوانده و روی سرور نود جدید نصب می‌شود؛ سپس نام، "
        "آدرس و پورت‌های همان نود در پنل به‌روزرسانی می‌شوند.</i>"
    )


def _rb_replace_nodes_kb(panel: dict, nodes: list[Any]) -> InlineKeyboardMarkup:
    rows = []
    for node in nodes:
        prefix = "" if (node.certificate and node.certificate_key) else "⚠️ "
        rows.append(
            [
                (
                    (prefix + _replace_node_pick_label(node))[:60],
                    f"rb:replace:pick:{panel['id']}:{node.id}",
                )
            ]
        )
    rows.append([("🔄 به‌روزرسانی لیست", f"rb:replace:panel:{panel['id']}")])
    rows.append([("⬅️ بازگشت", "rb:panel"), ("✖️ لغو", "rbpanel:cancel")])
    return make_kb(*rows)


def _rb_replace_confirm_text(
    result: RebeccaResult, panel: dict, old: Any
) -> str:
    old_lines = [
        f"Node ID      : {old.id}",
        f"Node Name    : {old.name}",
        f"Address      : {old.address}",
        f"Control Port : {old.service_port}",
        f"API Port     : {old.api_port}",
        f"Status       : {old.status or 'unknown'}",
    ]
    new_lines = [
        f"Node Name    : {result.node_name}",
        f"Address      : {result.host}",
        f"Control Port : {result.service_port}",
        f"API Port     : {result.api_port}",
    ]
    return (
        "<b>♻️ تأیید جایگزینی نود در پنل Rebecca</b>\n\n"
        "<b>نود قدیمی (در پنل به‌روزرسانی می‌شود):</b>\n"
        + pre_block("\n".join(old_lines))
        + "\n\n<b>نود جدید:</b>\n"
        + pre_block("\n".join(new_lines))
        + "\n\n"
        f"پنل: <b>{esc(panel['name'])}</b> (<code>{esc(panel['url'])}</code>)\n"
        "<i>Node ID نود قدیمی حفظ می‌شود. گواهی و کلید خصوصی نود قدیمی به‌صورت "
        "خودکار از پنل Rebecca خوانده و روی سرور نود جدید نصب می‌شود تا اتصال پنل "
        "حفظ شود؛ سپس نام، آدرس و پورت‌های همان نود در پنل به‌روزرسانی می‌شوند. "
        "در صورت خطای به‌روزرسانی پنل، گواهی قبلی سرور جدید بازگردانده می‌شود.</i>"
    )


@router.callback_query(F.data == "rb:replace")
@router.callback_query(F.data.startswith("rb:replace:panel:"))
async def cb_rb_replace(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_REBECCA.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای جایگزینی در پنل Rebecca در حافظه نیست. اول یک نود Rebecca نصب کنید."
        )
        return
    panels = store.configured_panels("rebecca")
    if not panels:
        owner = is_owner(call.from_user.id)
        await call.message.answer(
            _replace_panel_unavailable_text("rebecca", owner),
            reply_markup=_replace_missing_panel_kb("rebecca") if owner else None,
        )
        return
    explicit_id: Optional[int] = None
    if call.data.startswith("rb:replace:panel:"):
        try:
            explicit_id = int(call.data.split(":")[3])
        except (IndexError, ValueError):
            explicit_id = -1
    default_panel = store.default_panel("rebecca")
    panel = _resolve_complete_panel(
        "rebecca",
        panel_id=explicit_id,
        preferred_id=(default_panel or {}).get("id"),
    )
    if panel is None:
        if explicit_id is not None:
            await call.message.answer(
                "⚠️ پنل Rebecca انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
                reply_markup=_pick_panel_kb("rebecca", "rb:replace:panel"),
            )
        else:
            await call.message.answer(
                _replace_panel_picker_text("rebecca"),
                reply_markup=_pick_panel_kb("rebecca", "rb:replace:panel"),
            )
        return
    status = await call.message.answer(
        "⏳ در حال دریافت لیست نودهای پنل Rebecca…"
    )
    client = _rebecca_panel_client_for(panel)
    try:
        nodes = await client.list_nodes()
    except PanelError as exc:
        await status.edit_text(
            f"❌ <b>دریافت لیست نودها ناموفق بود</b>\n{esc(str(exc))}",
            reply_markup=make_kb(
                [("🔁 تلاش دوباره", f"rb:replace:panel:{panel['id']}")],
                [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    nodes = [node for node in nodes if (node.status or "").lower() != "deleted"]
    if not nodes:
        await status.edit_text(
            "⚠️ در این پنل Rebecca هیچ نودی برای جایگزینی وجود ندارد.",
            reply_markup=make_kb(
                [("🔄 به‌روزرسانی لیست", f"rb:replace:panel:{panel['id']}")],
                [("⬅️ بازگشت", "rb:panel"), ("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    await status.edit_text(
        _rb_replace_nodes_text(result, panel),
        reply_markup=_rb_replace_nodes_kb(panel, nodes),
    )


@router.callback_query(F.data.startswith("rb:replace:pick:"))
async def cb_rb_replace_pick(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_REBECCA.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای جایگزینی در پنل Rebecca در حافظه نیست. اول یک نود Rebecca نصب کنید."
        )
        return
    parts = call.data.split(":")
    if len(parts) != 5:
        return
    try:
        panel_id = int(parts[3])
        node_id = int(parts[4])
    except (IndexError, ValueError):
        return
    panel = _resolve_complete_panel("rebecca", panel_id=panel_id)
    if panel is None:
        await call.message.edit_text(
            "⚠️ پنل Rebecca انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
            reply_markup=_pick_panel_kb("rebecca", "rb:replace:panel"),
        )
        return
    client = _rebecca_panel_client_for(panel)
    try:
        nodes = await client.list_nodes()
    except PanelError as exc:
        await call.message.edit_text(
            f"❌ <b>دریافت اطلاعات نود ناموفق بود</b>\n{esc(str(exc))}",
            reply_markup=make_kb(
                [("🔁 تلاش دوباره", f"rb:replace:panel:{panel['id']}")],
                [("⚙️ تنظیمات پنل Rebecca", "rbpanel:menu"), ("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    old = next(
        (n for n in nodes if n.id == node_id and (n.status or "").lower() != "deleted"),
        None,
    )
    if old is None:
        await call.message.edit_text(
            "⚠️ نود انتخاب‌شده در پنل Rebecca پیدا نشد؛ لیست را دوباره باز کنید.",
            reply_markup=make_kb(
                [("🔁 انتخاب نود دیگر", f"rb:replace:panel:{panel['id']}")],
                [("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    if not old.certificate.strip() or not old.certificate_key.strip():
        await call.message.edit_text(
            "⚠️ پنل Rebecca گواهی یا کلید خصوصی این نود را برنگرداند؛ جایگزینی بدون "
            "این گواهی ممکن نیست. نود دیگری را انتخاب کنید یا پنل Rebecca را به‌روزرسانی کنید.",
            reply_markup=make_kb(
                [("🔁 انتخاب نود دیگر", f"rb:replace:panel:{panel['id']}")],
                [("✖️ لغو", "rbpanel:cancel")],
            ),
        )
        return
    await call.message.edit_text(
        _rb_replace_confirm_text(result, panel, old),
        reply_markup=make_kb(
            [("✅ بله، جایگزین کن", f"rb:replace:do:{panel['id']}:{old.id}")],
            [
                ("🔁 انتخاب نود دیگر", f"rb:replace:panel:{panel['id']}"),
                ("✖️ لغو", "rbpanel:cancel"),
            ],
        ),
    )


@router.callback_query(F.data.startswith("rb:replace:do:"))
async def cb_rb_replace_do(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.clear()
    chat_id = call.message.chat.id
    result = LAST_REBECCA.get(chat_id)
    if result is None:
        await call.message.answer(
            "نودی برای جایگزینی در پنل Rebecca در حافظه نیست. اول یک نود Rebecca نصب کنید."
        )
        return
    parts = call.data.split(":")
    if len(parts) != 5:
        return
    try:
        panel_id = int(parts[3])
        node_id = int(parts[4])
    except (IndexError, ValueError):
        return
    panel = _resolve_complete_panel("rebecca", panel_id=panel_id)
    if panel is None:
        await call.message.edit_text(
            "⚠️ پنل Rebecca انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.",
            reply_markup=_pick_panel_kb("rebecca", "rb:replace:panel"),
        )
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    retry_callback = call.data
    status = call.message
    await status.edit_text("⏳ در حال آماده‌سازی جایگزینی نود در پنل Rebecca…")
    entry = {
        "action": "rebecca-panel-replace",
        "node_name": result.node_name,
        "host": result.host,
        "service_port": result.service_port,
        "api_port": result.api_port,
        "admin_id": chat_id,
        "panel_id": panel["id"],
        "panel_name": panel["name"],
        "panel_url": panel["url"],
        "replaced_node_id": node_id,
    }
    password = _node_ssh_password(chat_id, result.host, result.ssh_port)
    if not password:
        msg = (
            "رمز SSH سرور نود جدید در دسترس نیست؛ برای انتقال گواهی نود قدیمی "
            "به سرور جدید، رمز سرور باید ذخیره شده باشد. سرور را از «🖥 سرورها» "
            "یا با نصب دوباره ثبت کنید."
        )
        store.add_history({**entry, "status": "failed", "error": msg[:300]})
        await status.edit_text(
            f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
            reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
        )
        return
    client = _rebecca_panel_client_for(panel)
    async with install_lock:
        try:
            nodes = await client.list_nodes()
        except PanelError as exc:
            msg = str(exc)
            log.warning(
                "Rebecca panel replace list failed for %s: %s", result.node_name, msg
            )
            store.add_history({**entry, "status": "failed", "error": msg[:300]})
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        old = next(
            (
                n
                for n in nodes
                if n.id == node_id and (n.status or "").lower() != "deleted"
            ),
            None,
        )
        if old is None:
            msg = "نود انتخاب‌شده در پنل Rebecca پیدا نشد."
            store.add_history({**entry, "status": "failed", "error": msg})
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        cert_pem = old.certificate.strip()
        key_pem = old.certificate_key.strip()
        if not cert_pem or not key_pem:
            msg = (
                "پنل Rebecca گواهی یا کلید خصوصی نود قدیمی را برنگرداند؛ "
                "جایگزینی بدون این گواهی ممکن نیست."
            )
            log.warning(
                "Rebecca panel node %s has no stored certificate pair", node_id
            )
            store.add_history(
                {
                    **entry,
                    "status": "failed",
                    "replaced_node_name": old.name,
                    "error": msg,
                }
            )
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        problem = rebecca_bundle_error(cert_pem + "\n" + key_pem + "\n")
        if problem:
            log.warning(
                "Rebecca panel node %s certificate pair rejected: %s", node_id, problem
            )
            store.add_history(
                {
                    **entry,
                    "status": "failed",
                    "replaced_node_name": old.name,
                    "error": "گواهی/کلید نود قدیمی قابل استفاده نیست: " + problem[:200],
                }
            )
            await status.edit_text(
                "❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n"
                "گواهی/کلید نود قدیمی قابل استفاده نیست:\n" + problem,
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        target = RebeccaTarget(
            node_name=result.node_name,
            host=result.host,
            ssh_port=result.ssh_port,
            password=password,
            channel=result.channel,
            service_port=result.service_port,
            api_port=result.api_port,
        )
        try:
            await status.edit_text(
                "⏳ در حال انتقال گواهی و کلید نود قدیمی به سرور جدید…"
            )
            backup = await swap_rebecca_certificate(target, cert_pem, key_pem)
        except RebeccaError as exc:
            msg = str(exc)
            log.warning(
                "Rebecca cert transfer failed for %s: %s", result.node_name, msg
            )
            store.add_history(
                {
                    **entry,
                    "status": "failed",
                    "replaced_node_name": old.name,
                    "error": msg[:300],
                }
            )
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        except Exception as exc:  # noqa: BLE001 - never crash the bot
            msg = repr(exc)
            log.exception("unexpected Rebecca cert transfer failure")
            store.add_history(
                {
                    **entry,
                    "status": "failed",
                    "replaced_node_name": old.name,
                    "error": msg[:300],
                }
            )
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        try:
            await status.edit_text(
                "♻️ گواهی منتقل شد؛ در حال به‌روزرسانی نود در پنل Rebecca…"
            )
            node = await client.update_node(
                node_id,
                name=result.node_name,
                address=result.host,
                port=result.service_port,
                api_port=result.api_port,
            )
        except Exception as exc:  # noqa: BLE001 - roll back the certificate
            msg = str(exc) if isinstance(exc, PanelError) else repr(exc)
            if isinstance(exc, PanelError) and exc.status == 409:
                msg = (
                    f'نودی با نام «{result.node_name}» از قبل در پنل Rebecca وجود دارد '
                    f'({exc.detail or msg}). برای جایگزینی، نود قدیمی را با نام '
                    "دیگری جایگزین کنید یا نام نود جدید را تغییر دهید."
                )
            log.warning(
                "Rebecca panel replace failed for %s (node %s): %s",
                result.node_name, node_id, msg,
            )
            restored: Optional[bool] = None
            if isinstance(exc, PanelError) and exc.status is not None:
                try:
                    await restore_rebecca_certificate(target, backup)
                    restored = True
                except Exception as rollback_exc:  # noqa: BLE001
                    restored = False
                    log.exception(
                        "could not restore new node certificate after Rebecca panel failure"
                    )
                    msg += (
                        "؛ بازگردانی گواهی قبلی سرور جدید ناموفق بود: "
                        + str(rollback_exc)[:200]
                    )
            else:
                # Timeout/network failures leave the panel update outcome unknown.
                # Restoring the new server's own certificate here could break the
                # panel connection if the update actually committed.
                msg += (
                    "؛ نتیجه درخواست به‌روزرسانی پنل نامشخص است، بنابراین گواهی "
                    "فعلی سرور جدید تغییر داده نشد. وضعیت نود را در پنل Rebecca "
                    "بررسی کنید."
                )
            store.add_history(
                {
                    **entry,
                    "status": "failed",
                    "replaced_node_name": old.name,
                    "error": msg[:300],
                    "cert_restored": restored,
                }
            )
            await status.edit_text(
                f"❌ <b>جایگزینی نود در پنل Rebecca ناموفق بود</b>\n{esc(msg)}",
                reply_markup=_replace_fail_kb("rebecca", panel["id"], retry_callback),
            )
            return
        await status.edit_text(
            f"♻️ نود <code>{node.id}</code> در پنل Rebecca به‌روزرسانی شد؛ "
            "در حال بررسی اتصال…"
        )
        if (node.status or "").lower() in ("disabled", "limited"):
            final = node
        else:
            final = await client.wait_connected(node.id, timeout=15.0)

    node_status = (final.status if final else node.status) or "unknown"
    node_message = (final.message if final else node.message) or ""
    icon = _panel_status_icon(node_status)
    store.add_history(
        {
            **entry,
            "status": "ok",
            "panel_node_id": node.id,
            "node_status": node_status,
            "replaced_node_name": old.name,
            "previous_address": old.address,
            "previous_port": old.service_port,
            "previous_api_port": old.api_port,
        }
    )
    log.info(
        "Rebecca panel node %s (%s) replaced with %s in panel %s: id=%s status=%s",
        old.id, old.name, result.node_name, panel["id"], node.id, node_status,
    )
    LAST_REBECCA.pop(chat_id, None)
    try:
        store.pop_last_install(chat_id, kind="rebecca")
    except Exception:  # noqa: BLE001
        log.exception("could not clear persisted pending Rebecca install")
    detail_lines = [
        f"Node ID      : {node.id}",
        f"Node Name    : {result.node_name}",
    ]
    if old.name and old.name != node.name:
        detail_lines.append(f"Old Name     : {old.name}")
    detail_lines += [
        f"Address      : {result.host}",
        f"Control Port : {result.service_port}",
        f"API Port     : {result.api_port}",
        f"Panel        : {panel['name']}",
        f"Status       : {node_status} {icon}",
    ]
    if node_message:
        detail_lines.append(f"Message      : {node_message[:200]}")
    text = (
        "♻️ <b>نود در پنل Rebecca جایگزین شد</b>\n"
        + pre_block("\n".join(detail_lines))
        + "\n\n"
    )
    advice = _panel_status_advice(node_status, "rebecca")
    if advice:
        text += advice
    await status.edit_text(text, reply_markup=followup_kb(chat_id))


# --------------------------------------------------------------------------- #
# Commands
# --------------------------------------------------------------------------- #


@router.message(CommandStart())
@router.message(Command("menu"))
async def cmd_start(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer(
        main_menu_text(), reply_markup=main_menu_kb(is_owner(message.from_user.id))
    )


@router.message(Command("id"))
async def cmd_id(message: Message) -> None:
    await message.answer(f"<code>{message.from_user.id}</code>")


@router.message(Command("cancel"))
async def cmd_cancel(message: Message, state: FSMContext) -> None:
    await state.clear()
    await message.answer(
        main_menu_text(), reply_markup=main_menu_kb(is_owner(message.from_user.id))
    )


@router.message(Command("logs"))
async def cmd_logs(message: Message) -> None:
    if not is_owner(message.from_user.id):
        await message.answer("⛔️ فقط مالک ربات به لاگ‌ها دسترسی دارد.")
        return
    tail = store.log_tail(40).strip()
    if not tail:
        await message.answer("لاگی ثبت نشده است.")
        return
    await message.answer(f"<b>📄 ۴۰ خط آخر لاگ</b>\n{pre_block(tail[-3300:])}")


# --------------------------------------------------------------------------- #
# Install flow
# --------------------------------------------------------------------------- #


@router.callback_query(F.data == "pg:new")
async def cb_new(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if install_lock.locked():
        await call.message.answer("⏳ یک نصب دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    await state.clear()
    await state.set_state(Setup.node_name)
    await call.message.answer(
        "<b>مرحله ۱/۵ — نام نود</b>\n\n"
        "یک نام یکتا برای این نود بفرستید (مثلاً <code>de1</code> یا <code>node-fr</code>).\n"
        "این نام، پوشه نصب، سرویس systemd و نام نود در پنل را مشخص می‌کند.",
        reply_markup=cancel_kb(),
    )


@router.message(Setup.node_name, F.text)
async def step_node_name(message: Message, state: FSMContext) -> None:
    try:
        name = validate_node_name(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    await state.update_data(node_name=name)
    data = await state.get_data()

    if data.get("prefilled"):
        await state.set_state(Setup.service_port)
        await message.answer(
            "<b>مرحله ۲/۳ — پورت سرویس</b>\n\n"
            f"سرور: <code>{esc(data['host'])}:{data['ssh_port']}</code>\n"
            f"نام نود: <code>{esc(name)}</code>\n\n"
            "پورت سرویس نود (<code>SERVICE_PORT</code>) را بفرستید؛ پنل از این پورت "
            "به نود وصل می‌شود.",
            reply_markup=cancel_kb(),
        )
        return

    await state.set_state(Setup.host)
    await message.answer(
        f"<b>مرحله ۲/۵ — آدرس سرور</b>\n\n"
        f"نام نود: <code>{esc(name)}</code>\n\n"
        "IP سرور اوبونتو را بفرستید. اگر پورت SSH غیر از ۲۲ است، به شکل "
        "<code>IP:PORT</code> بفرستید.",
        reply_markup=cancel_kb(),
    )


@router.message(Setup.host, F.text)
async def step_host(message: Message, state: FSMContext) -> None:
    try:
        host, ssh_port = parse_host_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    await state.update_data(host=host, ssh_port=ssh_port)
    await state.set_state(Setup.password)
    await message.answer(
        f"<b>مرحله ۳/۵ — رمز SSH</b>\n\n"
        f"سرور: <code>{esc(host)}:{ssh_port}</code>\n\n"
        "رمز ورود <code>root</code> را بفرستید. پیام حاوی رمز بلافاصله پس از "
        "دریافت از چت حذف می‌شود و رمز فقط در حافظه ربات می‌ماند.",
        reply_markup=cancel_kb(),
    )


@router.message(Setup.password, F.text)
async def step_password(message: Message, state: FSMContext) -> None:
    password = message.text.strip()
    if not password or len(password) > 512:
        await message.answer("⚠️ رمز نامعتبر است.", reply_markup=cancel_kb())
        return
    try:
        await message.delete()  # keep the password out of the chat history
    except TelegramBadRequest:
        pass
    await state.update_data(password=password)
    await state.set_state(Setup.service_port)
    await message.answer(
        "<b>مرحله ۴/۵ — پورت سرویس</b>\n\n"
        "پورت سرویس نود (<code>SERVICE_PORT</code>) را بفرستید؛ پنل از این پورت "
        "به نود وصل می‌شود.",
        reply_markup=cancel_kb(),
    )


@router.message(Setup.service_port, F.text)
async def step_service_port(message: Message, state: FSMContext) -> None:
    try:
        service_port = validate_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    await state.update_data(service_port=service_port)
    await state.set_state(Setup.api_port)
    data = await state.get_data()
    total = int(data.get("total_steps", 5))
    await message.answer(
        f"<b>مرحله {total}/{total} — پورت API</b>\n\n"
        f"پورت سرویس: <code>{service_port}</code>\n"
        "حالا پورت API (<code>API_PORT</code>) را بفرستید؛ باید با پورت سرویس "
        "متفاوت باشد.",
        reply_markup=cancel_kb(),
    )


@router.message(Setup.api_port, F.text)
async def step_api_port(message: Message, state: FSMContext) -> None:
    try:
        api_port = validate_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return

    data = await state.get_data()
    service_port = int(data["service_port"])
    if api_port == service_port:
        await message.answer(
            "⚠️ پورت API نباید با پورت سرویس یکی باشد.", reply_markup=cancel_kb()
        )
        return

    await state.update_data(api_port=api_port)
    await state.set_state(Setup.mirror)
    await message.answer(
        "<b>تنظیمات تکمیلی — میرور</b>\n\n"
        "اگر سرور هدف در ایران است یا اتصالش به منابع رسمی کند/محدود است، "
        "APT و Docker registry قبل از نصب به میرورهای داخلی (ArvanCloud) "
        "تغییر کنند؟\n\n"
        "<i>این گزینه فایل‌های apt و <code>/etc/docker/daemon.json</code> سرور هدف "
        "را با بکاپ تغییر می‌دهد. توجه: بسته خود Docker همچنان از "
        "download.docker.com دانلود می‌شود و باید در دسترس باشد.</i>",
        reply_markup=mirror_kb(),
    )


async def _start_install(anchor: Message, state: FSMContext, use_mirror: bool) -> None:
    data = await state.get_data()
    required = ("node_name", "host", "ssh_port", "password", "service_port", "api_port")
    if not all(key in data for key in required):
        await state.clear()
        await anchor.answer("این مرحله منقضی شده است؛ از /menu دوباره شروع کنید.")
        return

    target = NodeTarget(
        node_name=data["node_name"],
        host=data["host"],
        ssh_port=int(data["ssh_port"]),
        password=data["password"],
        service_port=int(data["service_port"]),
        api_port=int(data["api_port"]),
        use_mirror=use_mirror,
    )
    await state.clear()

    if install_lock.locked():
        await anchor.answer("⏳ یک نصب دیگر در حال اجراست؛ کمی صبر کنید.")
        return

    status = await anchor.answer("⏳ در حال آماده‌سازی…")
    board = StatusBoard(status, label=target.node_name)
    await board.new_step("شروع نصب…")
    log.info(
        "install started: %s -> %s:%s (s=%s a=%s mirror=%s) by %s",
        target.node_name, target.host, target.ssh_port,
        target.service_port, target.api_port, use_mirror, anchor.chat.id,
    )

    base_entry = {
        "node_name": target.node_name,
        "host": target.host,
        "ssh_port": target.ssh_port,
        "service_port": target.service_port,
        "api_port": target.api_port,
        "admin_id": anchor.chat.id,
    }

    heartbeat = asyncio.create_task(board.heartbeat())
    try:
        async with install_lock:
            installer = NodeInstaller(
                target, on_log=board.log_line, on_step=board.new_step
            )
            try:
                result = await installer.run()
            except InstallError as exc:
                tail = (exc.log_tail or installer.log_text())[-2000:]
                log.warning(
                    "install failed for %s: %s\n--- installer output ---\n%s",
                    target.host, exc, tail,
                )
                store.add_history(
                    {**base_entry, "status": "failed", "error": str(exc)[:300], "log": tail}
                )
                await board.fail(str(exc), tail)
                await anchor.answer("برای تلاش دوباره /menu را بزنید.")
                return
            except Exception as exc:  # noqa: BLE001 - never crash the bot
                tail = installer.log_text()[-2000:]
                log.exception("unexpected install error\n%s", tail)
                store.add_history(
                    {**base_entry, "status": "failed", "error": repr(exc)[:300], "log": tail}
                )
                await board.fail(f"خطای غیرمنتظره: {exc!r}", tail)
                await anchor.answer("برای تلاش دوباره /menu را بزنید.")
                return

        store.add_history({**base_entry, "status": "ok", "api_key": result.api_key})
        SESSIONS[anchor.chat.id] = target
        _remember_install(anchor.chat.id, result)
        store.add_server(
            target.host,
            target.ssh_port,
            target.password,
            node_name=target.node_name,
        )
        log.info("install finished: %s -> %s", target.node_name, target.host)

        await board.finish(
            "<b>✅ نصب کامل شد</b>\n"
            f"نود <code>{esc(result.node_name)}</code> روی <code>{esc(result.host)}</code> "
            f"آماده است.\n"
            f"سرویس: <code>{esc(result.service_name)}</code> ({esc(result.service_state)})"
        )
        await send_details(anchor, result)
        panel_hint = (
            "\n\n🌐 نود آماده ثبت در پنل PasarGuard است؛ دکمه «🌐 ثبت نود در پنل» را بزنید."
            if store.panel_configured()
            else "\n\n🌐 برای ثبت خودکار در پنل، ابتدا در «⚙️ Settings ← 🌐 پنل PasarGuard» "
            "آدرس و نام کاربری و رمز پنل را وارد کنید."
        )
        await anchor.answer(
            "<b>کار دیگری لازم است؟</b>\n\n"
            f"اطلاعات اتصال <code>{esc(target.host)}:{target.ssh_port}</code> ذخیره شد."
            + panel_hint,
            reply_markup=followup_kb(anchor.chat.id),
        )
        await anchor.answer(
            "برای نصب نود بعدی:",
            reply_markup=main_menu_kb(is_owner(anchor.chat.id)),
        )
    finally:
        heartbeat.cancel()


@router.callback_query(F.data == "pg:mirror:yes")
async def cb_mirror_yes(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if call.message:
        await call.message.edit_text("🇮🇷 میرور داخلی انتخاب شد؛ شروع نصب…")
        await _start_install(call.message, state, use_mirror=True)


@router.callback_query(F.data == "pg:mirror:no")
async def cb_mirror_no(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if call.message:
        await call.message.edit_text("🌍 اتصال مستقیم انتخاب شد؛ شروع نصب…")
        await _start_install(call.message, state, use_mirror=False)


# --------------------------------------------------------------------------- #
# Result delivery: two copyable messages
# --------------------------------------------------------------------------- #


async def send_details(message: Message, result: InstallResult) -> None:
    details = "\n".join(
        [
            f"Node Name    : {result.node_name}",
            f"Server IP    : {result.host}",
            f"SSH Port     : {result.ssh_port}",
            f"Service Port : {result.service_port}",
            f"API Port     : {result.api_port}",
            f"API Key      : {result.api_key}",
        ]
    )
    await message.answer("<b>1️⃣ مشخصات اتصال نود</b>\n" + pre_block(details))

    blocks = chunk_lines(result.cert_pem.strip(), CERT_CHUNK)
    header = (
        "<b>2️⃣ گواهی SSL نود</b>\n"
        f"مسیر روی سرور: <code>{esc(result.cert_path)}</code>"
    )
    if len(blocks) == 1:
        await message.answer(f"{header}\n{pre_block(blocks[0])}")
    else:
        await message.answer(
            f"{header}\n<b>بخش ۱ از {len(blocks)}</b>\n{pre_block(blocks[0])}"
        )
        for index, block in enumerate(blocks[1:], start=2):
            await message.answer(
                f"<b>گواهی SSL — بخش {index} از {len(blocks)}</b>\n{pre_block(block)}"
            )

    await message.answer_document(
        BufferedInputFile(
            result.cert_pem.encode(), filename=f"{result.node_name}-ssl_cert.pem"
        ),
        caption="گواهی کامل به صورت فایل PEM.",
    )


# --------------------------------------------------------------------------- #
# Saved servers
# --------------------------------------------------------------------------- #


@router.callback_query(F.data == "srv:list")
async def cb_srv_list(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await state.clear()
    if call.message:
        await call.message.edit_text(servers_text(), reply_markup=servers_kb())


@router.callback_query(F.data.startswith("srv:open:"))
async def cb_srv_open(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    await state.clear()
    await call.message.edit_text(
        server_text(key), reply_markup=server_kb(key, call.message.chat.id)
    )


@router.callback_query(F.data.startswith("srv:secret:"))
async def cb_srv_secret(call: CallbackQuery) -> None:
    await call.answer()
    key = call.data.split(":", 2)[2]
    if not store.get_server(key):
        await call.message.answer("سرور پیدا نشد.")
        return
    await call.message.answer(
        "<b>🔑 رمز SSH</b>\n" + pre_block(server_secret_text(key))
    )


@router.callback_query(F.data.startswith("srv:node:"))
async def cb_srv_node(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    data = store.get_server(key)
    if not data:
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    password = data.get("password") or ""
    if not password:
        await call.message.answer(
            "برای این سرور رمزی ذخیره نشده است. با «➕ افزودن سرور» همان IP را "
            "دوباره اضافه کنید تا رمز ثبت شود.",
            reply_markup=server_kb(key, call.message.chat.id),
        )
        return

    await state.clear()
    await state.update_data(
        host=data["host"],
        ssh_port=int(data.get("ssh_port", 22)),
        password=password,
        prefilled=True,
        total_steps=3,
        server_key=key,
    )
    await state.set_state(Setup.node_name)
    await call.message.answer(
        "<b>مرحله ۱/۳ — نام نود</b>\n\n"
        f"سرور: <code>{esc(data['host'])}:{data.get('ssh_port', 22)}</code> "
        f"({esc(data.get('country') or '—')})\n"
        "رمز ذخیره‌شده استفاده می‌شود؛ فقط نام نود و دو پورت را می‌پرسیم.\n\n"
        "یک نام یکتا برای این نود بفرستید (مثلاً <code>de1</code>).",
        reply_markup=cancel_kb(),
    )


@router.callback_query(F.data.startswith("srv:del:"))
async def cb_srv_del(call: CallbackQuery) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    data = store.get_server(key)
    if not data:
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    await call.message.edit_text(
        "<b>🗑 حذف سرور</b>\n\n"
        f"<code>{esc(data.get('host', key))}:{data.get('ssh_port', 22)}</code> "
        f"— {esc(data.get('country') or '—')}\n\n"
        "رمز ذخیره‌شده هم پاک می‌شود. مطمئنید؟",
        reply_markup=make_kb(
            [("✅ بله، حذف کن", f"srv:delok:{key}")],
            [("✖️ لغو", f"srv:open:{key}")],
        ),
    )


@router.callback_query(F.data.startswith("srv:delok:"))
async def cb_srv_delok(call: CallbackQuery) -> None:
    await call.answer("حذف شد")
    key = call.data.split(":", 2)[2]
    removed = store.remove_server(key)
    if removed:
        log.info("saved server %s removed by %s", key, call.from_user.id)
    if call.message:
        prefix = "🗑 سرور حذف شد.\n\n" if removed else "سرور پیدا نشد.\n\n"
        await call.message.edit_text(prefix + servers_text(), reply_markup=servers_kb())


@router.callback_query(F.data == "srv:add")
async def cb_srv_add(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    await state.set_state(ServersFlow.srv_host)
    await call.message.answer(
        "<b>➕ افزودن سرور</b>\n\n"
        "IP سرور را بفرستید (یا <code>IP:PORT</code> اگر پورت SSH غیر از ۲۲ است).",
        reply_markup=cancel_kb(),
    )


@router.message(ServersFlow.srv_host, F.text)
async def step_srv_host(message: Message, state: FSMContext) -> None:
    try:
        host, ssh_port = parse_host_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    existing = store.get_server(store.server_key(host, ssh_port))
    await state.update_data(srv_host=host, srv_port=ssh_port)
    await state.set_state(ServersFlow.srv_password)
    note = (
        f"\nℹ️ این سرور قبلاً ذخیره شده ({esc(existing.get('country') or '—')})؛ "
        "اطلاعاتش به‌روز می‌شود.\n"
        if existing
        else ""
    )
    await message.answer(
        f"<b>🔑 رمز SSH</b>\n\n"
        f"سرور: <code>{esc(host)}:{ssh_port}</code>{note}\n"
        "رمز <code>root</code> را بفرستید؛ پیام حاوی رمز بلافاصله حذف می‌شود.",
        reply_markup=cancel_kb(),
    )


@router.message(ServersFlow.srv_password, F.text)
async def step_srv_password(message: Message, state: FSMContext) -> None:
    password = (message.text or "").strip()
    if not password or len(password) > 512:
        await message.answer("⚠️ رمز نامعتبر است.", reply_markup=cancel_kb())
        return
    try:
        await message.delete()
    except TelegramBadRequest:
        pass
    await state.update_data(srv_password=password)
    await state.set_state(ServersFlow.srv_country)
    await message.answer(
        "<b>🌍 کشور سرور</b>\n\n"
        "کشور را بنویسید (فارسی یا انگلیسی): <code>آلمان</code>، <code>Netherlands</code>…",
        reply_markup=cancel_kb(),
    )


@router.message(ServersFlow.srv_country, F.text)
async def step_srv_country(message: Message, state: FSMContext) -> None:
    country = (message.text or "").strip()[:64]
    if not country:
        await message.answer("⚠️ کشور نمی‌تواند خالی باشد.", reply_markup=cancel_kb())
        return
    data = await state.get_data()
    record = store.add_server(
        data["srv_host"],
        int(data["srv_port"]),
        data["srv_password"],
        country=country,
    )
    await state.clear()
    log.info("saved server %s:%s (%s)", record["host"], record["ssh_port"], record["country"])
    await message.answer(
        f"✅ سرور <code>{esc(record['host'])}:{record['ssh_port']}</code> "
        f"({esc(record['country'])}) ذخیره شد.\n\n" + servers_text(),
        reply_markup=servers_kb(),
    )


@router.callback_query(F.data.startswith("srv:country:"))
async def cb_srv_country(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    data = store.get_server(key)
    if not data:
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    await state.update_data(srv_edit_key=key)
    await state.set_state(ServersFlow.srv_country_edit)
    await call.message.answer(
        "<b>✏️ تغییر کشور</b>\n\n"
        f"سرور: <code>{esc(data.get('host', key))}</code>\n"
        f"کشور فعلی: <b>{esc(data.get('country') or '—')}</b>\n\n"
        "کشور جدید را بفرستید.",
        reply_markup=cancel_kb(),
    )


@router.message(ServersFlow.srv_country_edit, F.text)
async def step_srv_country_edit(message: Message, state: FSMContext) -> None:
    country = (message.text or "").strip()[:64]
    if not country:
        await message.answer("⚠️ کشور نمی‌تواند خالی باشد.", reply_markup=cancel_kb())
        return
    data = await state.get_data()
    key = data.get("srv_edit_key", "")
    updated = store.update_server(key, country=country)
    await state.clear()
    if not updated:
        await message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    await message.answer(
        f"✅ کشور شد <b>{esc(country)}</b>.\n\n" + servers_text(),
        reply_markup=servers_kb(),
    )


# --------------------------------------------------------------------------- #
# Monitoring
# --------------------------------------------------------------------------- #


def _ago(stamp: int | None) -> str:
    if not stamp:
        return "—"
    delta = max(0, int(time.time()) - int(stamp))
    if delta < 60:
        return f"{delta} ثانیه پیش"
    if delta < 3600:
        return f"{delta // 60} دقیقه پیش"
    if delta < 86400:
        return f"{delta // 3600} ساعت پیش"
    return f"{delta // 86400} روز پیش"


def _metric_value(metric: str, value: float) -> str:
    return f"{value:.2f}" if metric == "load" else f"{value:.0f}%"


def _state_hits(state: dict, thresholds: dict[str, float]) -> list[str]:
    metrics = state.get("metrics") or {}
    hits: list[str] = []
    for metric, limit in thresholds.items():
        try:
            if float(metrics.get(metric, 0)) > float(limit):
                hits.append(metric)
        except (TypeError, ValueError):
            continue
    return hits


def _state_line(key: str) -> str:
    if not store.monitor_enabled(key):
        return "⚪️ خاموش"
    state = store.get_monitor_state(key)
    if not state:
        return "⚪️ در انتظار اولین چک"
    fails = int(state.get("fails", 0) or 0)
    if state.get("online", True) and fails:
        return f"🟡 {fails} خطای پیاپی · {esc(state.get('last_error', '')[:50])}"
    if not state.get("online", True):
        return f"🔴 آفلاین · آخرین پاسخ {_ago(state.get('last_ok'))}"
    metrics = state.get("metrics") or {}
    try:
        cpu = float(metrics.get("cpu", 0))
        mem = float(metrics.get("mem", 0))
        disk = float(metrics.get("disk", 0))
    except (TypeError, ValueError):
        cpu = mem = disk = 0.0
    return (
        f"🟢 {_ago(state.get('checked_at'))} · CPU {cpu:.0f}% · "
        f"RAM {mem:.0f}% · دیسک {disk:.0f}%"
    )


def monitor_text() -> str:
    servers = store.servers()
    s = store.settings()
    if not servers:
        return (
            "<b>📊 مانیتورینگ</b>\n\n"
            "هیچ سروری ذخیره نشده است. اول از «🖥 سرورها» یک سرور اضافه کنید."
        )
    lines = [
        "<b>📊 مانیتورینگ سرورها</b>\n",
        f"بازه چک: هر <b>{s['monitor_interval']}</b> ثانیه · "
        f"آفلاین بعد از <b>{s['offline_after']}</b> خطای پیاپی\n",
    ]
    for index, (key, data) in enumerate(sorted(servers.items(), key=server_sort_key), 1):
        country = data.get("country") or "—"
        lines.append(
            f"{index}. 🌍 <b>{esc(country)}</b> — <code>{esc(data.get('host', key))}</code>\n"
            f"    {_state_line(key)}"
        )
    return "\n".join(lines)


def monitor_kb() -> InlineKeyboardMarkup:
    rows: list[list[tuple[str, str]]] = []
    for key, data in sorted(store.servers().items(), key=server_sort_key):
        country = data.get("country") or "?"
        rows.append([(f"📈 {country} — {data.get('host', key)}", f"mon:cfg:{key}")])
    rows.append([("🔄 بررسی همه", "mon:checkall")])
    rows.append([("⬅️ Back", "menu:main")])
    return make_kb(*rows)


def monitor_cfg_text(key: str) -> str:
    data = store.get_server(key) or {}
    if not data:
        return "<b>📈 مانیتورینگ</b>\n\nاین سرور پیدا نشد."
    thresholds = store.thresholds(key)
    state = store.get_monitor_state(key)
    enabled = store.monitor_enabled(key)
    s = store.settings()
    limits = " · ".join(
        f"{METRICS_LABELS[m]} {_metric_value(m, thresholds[m])}" for m in thresholds
    )

    metrics = state.get("metrics") or {}
    if metrics:
        try:
            body = (
                f"CPU <b>{float(metrics.get('cpu', 0)):.0f}%</b> · "
                f"RAM <b>{float(metrics.get('mem', 0)):.0f}%</b> · "
                f"دیسک <b>{float(metrics.get('disk', 0)):.0f}%</b> · "
                f"Load <b>{float(metrics.get('load', 0)):.2f}</b> "
                f"({int(metrics.get('cores', 1))} هسته)"
            )
            uptime = int(metrics.get("uptime", 0))
            if uptime > 0:
                body += f"\nUptime: <b>{uptime // 86400} روز {uptime % 86400 // 3600} ساعت</b>"
        except (TypeError, ValueError):
            body = "—"
    else:
        body = "—"

    hits = _state_hits(state, thresholds) if state else []
    hit_line = ""
    if hits:
        hit_line = "\n🚨 بالاتر از آستانه: " + ", ".join(METRICS_LABELS[m] for m in hits)

    return (
        f"<b>📈 مانیتورینگ — {esc(data.get('host', key))}</b>\n"
        f"کشور: {esc(data.get('country') or '—')}\n\n"
        f"وضعیت: {_state_line(key)}\n"
        f"{body}{hit_line}\n\n"
        f"آستانه‌ها: {limits}\n"
        f"هشدار منابع: <b>{'روشن' if enabled else 'خاموش'}</b> · "
        f"تکرار هر {s['alert_repeat_minutes']} دقیقه\n\n"
        "<i>برای تغییر هر آستانه، دکمه‌اش را بزنید. اگر سرور آفلاین شود، حتی با "
        "هشدار خاموش هم اطلاع داده می‌شود.</i>"
    )


def monitor_cfg_kb(key: str) -> InlineKeyboardMarkup:
    enabled = store.monitor_enabled(key)
    return make_kb(
        [(f"🔔 هشدار منابع: {'روشن' if enabled else 'خاموش'}", f"mon:toggle:{key}")],
        [("✏️ CPU", f"mon:edit:{key}:cpu"), ("✏️ RAM", f"mon:edit:{key}:mem")],
        [("✏️ دیسک", f"mon:edit:{key}:disk"), ("✏️ Load", f"mon:edit:{key}:load")],
        [("📊 چک فوری", f"mon:check:{key}")],
        [("⬅️ بازگشت", "mon:list")],
    )


@router.callback_query(F.data == "mon:list")
async def cb_mon_list(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await state.clear()
    if call.message:
        await call.message.edit_text(monitor_text(), reply_markup=monitor_kb())


@router.callback_query(F.data.startswith("mon:cfg:"))
async def cb_mon_cfg(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    if not store.get_server(key):
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    await state.clear()
    await call.message.edit_text(monitor_cfg_text(key), reply_markup=monitor_cfg_kb(key))


@router.callback_query(F.data.startswith("mon:toggle:"))
async def cb_mon_toggle(call: CallbackQuery) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    if not store.get_server(key):
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    store.set_server_monitor(key, enabled=not store.monitor_enabled(key))
    await call.message.edit_text(monitor_cfg_text(key), reply_markup=monitor_cfg_kb(key))


@router.callback_query(F.data.startswith("mon:edit:"))
async def cb_mon_edit(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    parts = call.data.split(":", 3)
    if len(parts) < 4:
        return
    key, metric = parts[2], parts[3]
    if metric not in METRICS_LABELS or not store.get_server(key):
        await call.message.answer("درخواست نامعتبر است.", reply_markup=monitor_kb())
        return
    current = store.thresholds(key)[metric]
    await state.update_data(mon_key=key, mon_metric=metric)
    await state.set_state(MonitorFlow.mon_value)
    if metric == "load":
        hint = (
            "عدد آستانه Load (میانگین ۱ دقیقه) را بفرستید.\n"
            "مثال: <code>2</code> یعنی بالاتر از ۲ رفت هشدار بده — برای سرور ۱ هسته‌ای "
            "یعنی بار بیشتر از دو برابر."
        )
    else:
        hint = "درصد آستانه را بفرستید (۱ تا ۱۰۰). مثلاً <code>85</code>."
    await call.message.answer(
        f"<b>✏️ آستانه {METRICS_LABELS[metric]}</b>\n\n"
        f"مقدار فعلی: <code>{_metric_value(metric, current)}</code>\n{hint}",
        reply_markup=cancel_kb(),
    )


@router.message(MonitorFlow.mon_value, F.text)
async def step_mon_value(message: Message, state: FSMContext) -> None:
    data = await state.get_data()
    key = data.get("mon_key", "")
    metric = data.get("mon_metric", "")
    if not key or metric not in METRICS_LABELS:
        await state.clear()
        await message.answer("این مرحله منقضی شده است؛ از /menu دوباره شروع کنید.")
        return
    raw = (message.text or "").strip().replace("٪", "").replace("%", "")
    try:
        value = float(raw)
    except ValueError:
        await message.answer("⚠️ یک عدد بفرستید (مثلاً 85).", reply_markup=cancel_kb())
        return
    if metric == "load":
        if not 0.1 <= value <= 1000:
            await message.answer("⚠️ Load باید بین ۰.۱ تا ۱۰۰۰ باشد.", reply_markup=cancel_kb())
            return
    else:
        if not 1 <= value <= 100:
            await message.answer("⚠️ درصد باید بین ۱ تا ۱۰۰ باشد.", reply_markup=cancel_kb())
            return
    if not store.set_server_monitor(key, **{metric: round(value, 2)}):
        await state.clear()
        await message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    await state.clear()
    await message.answer(
        f"✅ آستانه {METRICS_LABELS[metric]} شد <code>{_metric_value(metric, value)}</code>\n\n"
        + monitor_cfg_text(key),
        reply_markup=monitor_cfg_kb(key),
    )


@router.callback_query(F.data.startswith("mon:check:"))
async def cb_mon_check(call: CallbackQuery) -> None:
    await call.answer("در حال بررسی…")
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    record = store.get_server(key)
    if not record:
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    status = await call.message.answer(f"⏳ بررسی {esc(record.get('host', key))}…")
    ok, metrics, error = await _check_one(record)
    await _apply_result(key, record, ok, metrics, error)
    if ok and metrics is not None:
        text = (
            f"✅ <b>آنلاین</b> — {esc(record.get('host', key))}\n"
            f"CPU <b>{metrics.cpu:.0f}%</b> · RAM <b>{metrics.mem:.0f}%</b> · "
            f"دیسک <b>{metrics.disk:.0f}%</b> · Load <b>{metrics.load:.2f}</b> "
            f"({metrics.cores} هسته)"
        )
    else:
        text = f"🔴 <b>آفلاین / خطا</b> — {esc(record.get('host', key))}\n<code>{esc(error[:300])}</code>"
    await status.edit_text(text, reply_markup=monitor_cfg_kb(key))


@router.callback_query(F.data == "mon:checkall")
async def cb_mon_checkall(call: CallbackQuery) -> None:
    await call.answer("در حال بررسی همه…")
    if not call.message:
        return
    if not store.servers():
        await call.message.answer("سروری ذخیره نشده است.", reply_markup=monitor_kb())
        return
    status = await call.message.answer("⏳ بررسی همه سرورها…")
    checked = await run_monitor_cycle()
    await status.edit_text(
        f"✅ بررسی {checked} سرور تمام شد.\n\n" + monitor_text(),
        reply_markup=monitor_kb(),
    )


async def _check_one(record: dict) -> tuple[bool, "Metrics | None", str]:
    try:
        metrics = await collect_metrics(
            record["host"],
            int(record.get("ssh_port", 22)),
            record.get("password", ""),
        )
        return True, metrics, ""
    except MonitorError as exc:
        return False, None, str(exc)
    except Exception as exc:  # noqa: BLE001 - monitoring must never crash
        return False, None, repr(exc)


async def _notify(text: str) -> None:
    if BOT is None or not OWNER_ID:
        return
    try:
        await BOT.send_message(OWNER_ID, text)
    except Exception:  # noqa: BLE001
        log.warning("could not deliver monitor alert", exc_info=True)


async def _apply_result(
    key: str,
    record: dict,
    ok: bool,
    metrics: Optional[Metrics],
    error: str,
) -> None:
    state = store.get_monitor_state(key)
    now = int(time.time())
    settings = store.settings()
    offline_after = int(settings.get("offline_after", 2))
    repeat = int(settings.get("alert_repeat_minutes", 60)) * 60
    host = record.get("host", key)
    country = record.get("country") or ""
    title = f"{host} ({country})" if country else host

    if ok and metrics is not None:
        was_down = bool(state.get("down_alerted"))
        state.update(
            {
                "online": True,
                "fails": 0,
                "last_ok": now,
                "checked_at": now,
                "last_error": "",
                "metrics": metrics.as_dict(),
            }
        )
        if was_down:
            state["down_alerted"] = False
            text = (
                f"🟢 <b>سرور دوباره آنلاین شد</b>\n{esc(title)}\n"
                f"CPU {metrics.cpu:.0f}% · RAM {metrics.mem:.0f}% · "
                f"دیسک {metrics.disk:.0f}% · Load {metrics.load:.2f}"
            )
            log.info("server back online: %s", key)
            await _notify(text)

        thresholds = store.thresholds(key)
        hits = breached(metrics, thresholds)
        alerts = dict(state.get("alerts") or {})
        lines: list[str] = []
        for metric, value in hits.items():
            last = int(alerts.get(metric, 0) or 0)
            if now - last >= repeat:
                alerts[metric] = now
                lines.append(
                    f"{METRICS_LABELS[metric]}: <b>{_metric_value(metric, value)}</b> "
                    f"(آستانه {_metric_value(metric, thresholds[metric])})"
                )
        state["alerts"] = alerts
        if lines:
            text = (
                f"⚠️ <b>هشدار منابع</b>\n{esc(title)}\n" + "\n".join(lines) +
                f"\n\nCPU {metrics.cpu:.0f}% · RAM {metrics.mem:.0f}% · "
                f"دیسک {metrics.disk:.0f}% · Load {metrics.load:.2f} "
                f"({metrics.cores} هسته)"
            )
            log.warning("resource alert for %s: %s", key, hits)
            await _notify(text)
    else:
        fails = int(state.get("fails", 0)) + 1
        state.update(
            {
                "fails": fails,
                "checked_at": now,
                "last_error": error[:300],
            }
        )
        if fails >= offline_after:
            state["online"] = False
        if fails >= offline_after and not state.get("down_alerted"):
            state["down_alerted"] = True
            text = (
                f"🔴 <b>سرور آفلاین شد</b>\n{esc(title)}\n"
                f"آخرین پاسخ: {_ago(state.get('last_ok'))}\n"
                f"خطا: <code>{esc(error[:250])}</code>"
            )
            log.warning("server offline: %s (%s)", key, error)
            await _notify(text)

    store.set_monitor_state(key, state)


async def run_monitor_cycle() -> int:
    """Check every monitored server once; returns how many were checked."""
    servers = store.servers()
    targets = [
        (key, record)
        for key, record in servers.items()
        if store.monitor_enabled(key)
    ]
    if not targets:
        return 0

    semaphore = asyncio.Semaphore(4)

    async def worker(key: str, record: dict) -> None:
        async with semaphore:
            ok, metrics, error = await _check_one(record)
            await _apply_result(key, record, ok, metrics, error)

    await asyncio.gather(*(worker(key, record) for key, record in targets))
    return len(targets)


async def monitor_loop(bot: Bot) -> None:
    """Background task: check all servers every `monitor_interval` seconds."""
    await asyncio.sleep(20)  # let polling settle first
    log.info(
        "monitor loop started (interval=%ss, servers=%s)",
        store.settings()["monitor_interval"], len(store.servers()),
    )
    while True:
        try:
            await run_monitor_cycle()
        except asyncio.CancelledError:
            raise
        except Exception:  # noqa: BLE001 - keep the loop alive
            log.exception("monitor cycle failed")
        interval = max(30, int(store.settings().get("monitor_interval", 60)))
        await asyncio.sleep(interval)


# --------------------------------------------------------------------------- #
# Rebecca Node: install flow
# --------------------------------------------------------------------------- #


async def _start_rebecca_install(anchor: Message, state: FSMContext) -> None:
    data = await state.get_data()
    required = (
        "node_name", "channel", "host", "ssh_port",
        "password", "service_port", "api_port", "bundle",
    )
    if not all(key in data for key in required):
        await state.clear()
        await anchor.answer("این مرحله منقضی شده است؛ از /menu دوباره شروع کنید.")
        return

    target = RebeccaTarget(
        node_name=data["node_name"],
        host=data["host"],
        ssh_port=int(data["ssh_port"]),
        password=data["password"],
        channel=data["channel"],
        service_port=int(data["service_port"]),
        api_port=int(data["api_port"]),
    )
    await state.clear()

    if install_lock.locked():
        await anchor.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return

    status = await anchor.answer("⏳ در حال آماده‌سازی…")
    board = StatusBoard(status, label=f"rb:{target.node_name}")
    await board.new_step("شروع نصب Rebecca Node…")
    log.info(
        "rebecca install started: %s -> %s:%s channel=%s (s=%s a=%s) by %s",
        target.node_name, target.host, target.ssh_port, target.channel,
        target.service_port, target.api_port, anchor.chat.id,
    )

    entry = {
        "action": "rebecca-node",
        "node_name": target.node_name,
        "host": target.host,
        "ssh_port": target.ssh_port,
        "service_port": target.service_port,
        "api_port": target.api_port,
        "channel": target.channel,
        "admin_id": anchor.chat.id,
    }

    heartbeat = asyncio.create_task(board.heartbeat())
    try:
        async with install_lock:
            runner = RebeccaRunner(
                target,
                bundle=data.get("bundle", ""),
                on_log=board.log_line,
                on_step=board.new_step,
                cert_token=str(data.get("cert_token") or ""),
                cert_source=str(data.get("cert_source") or ""),
                cert_panel_id=int(data.get("cert_panel_id") or 0),
            )
            try:
                result = await runner.run()
            except RebeccaError as exc:
                tail = (exc.log_tail or runner.log_text())[-2000:]
                log.warning(
                    "rebecca install failed for %s: %s\n--- installer output ---\n%s",
                    target.host, exc, tail,
                )
                store.add_history(
                    {**entry, "status": "failed", "error": str(exc)[:300], "log": tail}
                )
                await board.fail(str(exc), tail)
                await anchor.answer("برای تلاش دوباره /menu را بزنید.")
                return
            except Exception as exc:  # noqa: BLE001 - never crash the bot
                tail = runner.log_text()[-2000:]
                log.exception("unexpected rebecca install error\n%s", tail)
                store.add_history(
                    {**entry, "status": "failed", "error": repr(exc)[:300], "log": tail}
                )
                await board.fail(f"خطای غیرمنتظره: {exc!r}", tail)
                await anchor.answer("برای تلاش دوباره /menu را بزنید.")
                return

        store.add_history({**entry, "status": "ok"})
        SESSIONS[anchor.chat.id] = NodeTarget(
            node_name=target.node_name,
            host=target.host,
            ssh_port=target.ssh_port,
            password=target.password,
        )
        _remember_rebecca_install(anchor.chat.id, result)
        store.add_server(
            target.host, target.ssh_port, target.password, node_name=target.node_name
        )
        log.info("rebecca install finished: %s -> %s", target.node_name, target.host)

        await board.finish(
            "<b>✅ نصب Rebecca Node کامل شد</b>\n"
            f"نود <code>{esc(result.node_name)}</code> — کانال <b>{esc(result.channel)}</b>\n"
            f"سرویس <code>{esc(result.service_name)}</code>: <b>{esc(result.service_state)}</b>\n"
            f"نسخه نود <code>{esc(result.version or '?')}</code> · "
            f"Xray core روی <b>latest</b> (<code>{esc(result.xray_version or '?')}</code>)\n"
            "گواهی SSL دریافت شد"
        )
        await send_rebecca_details(anchor, result)
        panel_hint = (
            "\n\n🌐 نود آماده ثبت در پنل Rebecca است؛ دکمه "
            "«🌐 ثبت نود در پنل Rebecca» را بزنید."
            if store.rebecca_panel_configured()
            else "\n\n🌐 برای ثبت خودکار در پنل Rebecca، ابتدا در «⚙️ Settings ← 🌐 پنل Rebecca» "
            "آدرس، نام کاربری و رمز پنل را وارد کنید."
        )
        await anchor.answer(
            "<b>کار دیگری لازم است؟</b>\n\n"
            "اطلاعات اتصال سرور ذخیره شد." + panel_hint,
            reply_markup=followup_kb(anchor.chat.id),
        )
        await anchor.answer(
            "برای کار بعدی:",
            reply_markup=main_menu_kb(is_owner(anchor.chat.id)),
        )
    finally:
        heartbeat.cancel()


async def send_rebecca_details(message: Message, result: RebeccaResult) -> None:
    lines = [
        "Rebecca Node",
        f"Node Name    : {result.node_name}",
        f"Server IP    : {result.host}",
        f"SSH Port     : {result.ssh_port}",
        f"Service Port : {result.service_port}",
        f"Xray API Port: {result.api_port}",
        f"Channel      : {result.channel}",
        f"Node Version : {result.version or 'unknown'}",
        f"Xray Core    : {result.xray_version or 'unknown'} (latest)",
        f"Service      : {result.service_name} ({result.service_state})",
    ]
    if result.cert_source:
        lines.append(f"Cert Source  : {_rebecca_source_label(result.cert_source)}")
    if result.cert_source == "panel" and result.cert_panel_id:
        lines.append(f"Cert Panel   : #{result.cert_panel_id}")
    cert_cn, cert_fp = rebecca_cert_summary(result.cert_pem)
    if cert_cn:
        lines.append(f"Cert CN      : {cert_cn}")
    if cert_fp:
        lines.append(f"Cert SHA-256 : {cert_fp}")
    details = "\n".join(lines)
    await message.answer(
        "<b>1️⃣ مشخصات اتصال نود Rebecca</b>\n" + pre_block(details)
    )

    blocks = chunk_lines(result.cert_pem.strip(), CERT_CHUNK)
    header = (
        "<b>2️⃣ گواهی SSL نود Rebecca</b>\n"
        f"مسیر روی سرور: <code>{esc(result.cert_path)}</code>"
    )
    if cert_cn or cert_fp:
        header += (
            "\n<i>CN و اثر انگشت SHA-256 بالا باید با گواهی همین نود در پنل Rebecca "
            "یکی باشد؛ پس از ثبت، Control Port برابر "
            f"<code>{result.service_port}</code> و API Port برابر "
            f"<code>{result.api_port}</code> است.</i>"
        )
    if len(blocks) == 1:
        await message.answer(f"{header}\n{pre_block(blocks[0])}")
    else:
        await message.answer(
            f"{header}\n<b>بخش ۱ از {len(blocks)}</b>\n{pre_block(blocks[0])}"
        )
        for index, block in enumerate(blocks[1:], start=2):
            await message.answer(
                f"<b>گواهی SSL — بخش {index} از {len(blocks)}</b>\n{pre_block(block)}"
            )
    await message.answer_document(
        BufferedInputFile(
            result.cert_pem.encode(), filename=f"{result.node_name}-cert.pem"
        ),
        caption="گواهی کامل به صورت فایل PEM.",
    )


@router.callback_query(F.data == "rb:new")
async def cb_rb_new(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    await state.clear()
    session = SESSIONS.get(call.message.chat.id)
    hint = ""
    if session:
        hint = (
            f"\n\nسرور فعال در حافظه: <code>{esc(session.host)}:{session.ssh_port}</code> "
            "— در این نصب استفاده می‌شود."
        )
    await state.set_state(RebeccaFlow.rb_node_name)
    await call.message.answer(
        "<b>مرحله ۱ — نام نود Rebecca</b>\n\n"
        "یک نام یکتا برای این نود بفرستید (مثلاً <code>rb1</code>).\n"
        "این نام، پوشه نصب <code>/opt/&lt;name&gt;</code> و نام سرویس systemd "
        "(<code>&lt;name&gt;.service</code>) است."
        + hint,
        reply_markup=cancel_kb(),
    )


@router.message(RebeccaFlow.rb_node_name, F.text)
async def step_rb_node_name(message: Message, state: FSMContext) -> None:
    try:
        name = validate_node_name(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    await state.update_data(node_name=name)
    await state.set_state(RebeccaFlow.rb_channel)
    await message.answer(
        "<b>مرحله ۲ — کانال ریلیز</b>\n\n"
        f"نام نود: <code>{esc(name)}</code>\n\n"
        "کانال را با یکی از دکمه‌های زیر انتخاب کنید:\n"
        "• <b>latest</b> — ریلیز پایدار\n"
        "• <b>dev</b> — آخیرین بیلد شاخه dev",
        reply_markup=rebecca_channel_kb(),
    )


@router.callback_query(F.data.startswith("rb:channel:"))
async def cb_rb_channel(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    channel = call.data.split(":", 2)[2]
    if channel not in ("latest", "dev"):
        return
    data = await state.get_data()
    if "node_name" not in data:
        await call.message.answer(
            "این مرحله منقضی شده است؛ از /menu دوباره شروع کنید.",
            reply_markup=main_menu_kb(is_owner(call.from_user.id)),
        )
        return
    await state.update_data(channel=channel)
    await call.message.edit_text(
        f"نام نود: <code>{esc(data['node_name'])}</code> · کانال: <b>{channel}</b>"
    )

    session = SESSIONS.get(call.message.chat.id)
    if session:
        host, ssh_port, password = session.host, int(session.ssh_port), session.password
    elif data.get("prefilled"):
        host = data["host"]
        ssh_port = int(data["ssh_port"])
        password = data["password"]
    else:
        host = ""

    if host:
        await state.update_data(host=host, ssh_port=ssh_port, password=password)
        await state.set_state(RebeccaFlow.rb_service_port)
        await call.message.answer(
            "<b>مرحله ۳ — پورت سرویس</b>\n\n"
            f"سرور (ذخیره‌شده): <code>{esc(host)}:{ssh_port}</code>\n\n"
            "پورت سرویس نود Rebecca (<code>SERVICE_PORT</code>) را بفرستید؛ نود روی "
            "این پورت گوش می‌دهد.",
            reply_markup=cancel_kb(),
        )
        return

    await state.set_state(RebeccaFlow.rb_host)
    await call.message.answer(
        "<b>مرحله ۳ — آدرس سرور</b>\n\n"
        "IP سرور اوبونتو را بفرستید. اگر پورت SSH غیر از ۲۲ است، به شکل "
        "<code>IP:PORT</code> بفرستید.",
        reply_markup=cancel_kb(),
    )


@router.message(RebeccaFlow.rb_host, F.text)
async def step_rb_host(message: Message, state: FSMContext) -> None:
    try:
        host, ssh_port = parse_host_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    await state.update_data(host=host, ssh_port=ssh_port)
    await state.set_state(RebeccaFlow.rb_password)
    await message.answer(
        f"<b>مرحله ۴ — رمز SSH</b>\n\n"
        f"سرور: <code>{esc(host)}:{ssh_port}</code>\n\n"
        "رمز ورود <code>root</code> را بفرستید. پیام حاوی رمز بلافاصله پس از دريافت "
        "از چت حذف می‌شود و رمز فقط در حافظه ربات می‌ماند.",
        reply_markup=cancel_kb(),
    )


@router.message(RebeccaFlow.rb_password, F.text)
async def step_rb_password(message: Message, state: FSMContext) -> None:
    password = (message.text or "").strip()
    if not password or len(password) > 512:
        await message.answer("⚠️ رمز نامعتبر است.", reply_markup=cancel_kb())
        return
    try:
        await message.delete()
    except TelegramBadRequest:
        pass
    await state.update_data(password=password)
    await state.set_state(RebeccaFlow.rb_service_port)
    await message.answer(
        "<b>مرحله ۵ — پورت سرویس</b>\n\n"
        "پورت سرویس نود Rebecca (<code>SERVICE_PORT</code>) را بفرستید؛ نود روی این "
        "پورت گوش می‌دهد.",
        reply_markup=cancel_kb(),
    )


@router.message(RebeccaFlow.rb_service_port, F.text)
async def step_rb_service_port(message: Message, state: FSMContext) -> None:
    try:
        service_port = validate_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    await state.update_data(service_port=service_port)
    await state.set_state(RebeccaFlow.rb_api_port)
    await message.answer(
        "<b>مرحله آخر — پورت Xray API</b>\n\n"
        f"پورت سرویس: <code>{service_port}</code>\n"
        "پورت API نود (<code>XRAY_API_PORT</code>) را بفرستید؛ باید با پورت سرویس "
        "متفاوت باشد.",
        reply_markup=cancel_kb(),
    )


@router.message(RebeccaFlow.rb_api_port, F.text)
async def step_rb_api_port(message: Message, state: FSMContext) -> None:
    try:
        api_port = validate_port(message.text)
    except ValueError as exc:
        await message.answer(f"⚠️ {esc(str(exc))}", reply_markup=cancel_kb())
        return
    data = await state.get_data()
    if api_port == int(data.get("service_port", 0)):
        await message.answer(
            "⚠️ پورت API نباید با پورت سرویس یکی باشد.", reply_markup=cancel_kb()
        )
        return
    await state.update_data(
        api_port=api_port, bundle="", cert_token="", cert_source="", cert_panel_id=0
    )
    await state.set_state(RebeccaFlow.rb_cert)
    complete_panels = store.configured_panels("rebecca")
    if len(complete_panels) > 1:
        panel_hint = (
            f"{len(complete_panels)} پنل Rebecca تنظیم شده است؛ هنگام دریافت گواهی، "
            "پنل صادرکننده را انتخاب می‌کنید و ثبت نود هم در همان پنل انجام می‌شود."
        )
    elif complete_panels:
        panel_hint = (
            "پنل Rebecca تنظیم شده است؛ با انتخاب گزینه پنل، گواهی و کلید نود از خود پنل "
            "گرفته می‌شود و ثبت نود هم در همان پنل انجام می‌شود."
        )
    else:
        panel_hint = (
            "برای فعال شدن گزینه دریافت از پنل، ابتدا پنل Rebecca را از "
            "«⚙️ Settings ← 🌐 پنل Rebecca» تنظیم کنید."
        )
    await message.answer(
        "<b>مرحله آخر — روش گواهی SSL</b>\n\n"
        f"پورت سرویس: <code>{esc(str(data.get('service_port', '?')))}</code> · "
        f"پورت API: <code>{api_port}</code>\n\n"
        "یکی از دو روش زیر را انتخاب کنید:\n"
        "• <b>📋 وارد کردن دستی bundle</b> — گواهی و کلید خصوصی نود را خودتان پیست "
        "کنید یا فایل <code>.pem</code> / <code>.txt</code> بفرستید.\n"
        "• <b>🌐 دریافت گواهی از پنل Rebecca</b> — ربات گواهی و کلید نود را از پنل "
        "می‌گیرد، نود را با همان نصب می‌کند و هنگام ثبت نود در پنل از همان گواهی "
        "استفاده می‌کند.\n\n"
        f"<i>{panel_hint}</i>",
        reply_markup=rebecca_cert_kb(),
    )


_REBECCA_CERT_REQUIRED = (
    "node_name",
    "channel",
    "host",
    "ssh_port",
    "password",
    "service_port",
    "api_port",
)


def _rebecca_cert_ready(data: dict) -> bool:
    return all(key in data for key in _REBECCA_CERT_REQUIRED)


def _rebecca_manual_bundle_prompt() -> str:
    return (
        "<b>مرحله آخر — bundle گواهی نود (روش دستی)</b>\n\n"
        "bundle نصبی که پنل Rebecca برای این نود ساخته را همین‌جا پیست کنید "
        "(شامل بلوک‌های <code>-----BEGIN CERTIFICATE-----</code> و "
        "<code>-----BEGIN PRIVATE KEY-----</code>).\n\n"
        "<i>همین متن را از پنل (بخش نود ← Node install bundle) کپی و همان‌جا بفرستید؛ "
        "عیناً به اسکریپت رسمی داده می‌شود.</i>\n\n"
        "📎 <i>یا فایل <code>.pem</code> / <code>.txt</code> حاوی bundle را به‌صورت "
        "فایل (Document) همین‌جا بفرستید.</i>\n\n"
        "<i>برای اینکه گواهی و کلید را خود پنل Rebecca بسازد، از دکمه زیر استفاده کنید.</i>"
    )


async def _rb_cert_expired(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer("این مرحله منقضی شده است", show_alert=True)
    await call.message.answer(
        "این مرحله منقضی شده است؛ از /menu دوباره شروع کنید.",
        reply_markup=main_menu_kb(is_owner(call.from_user.id)),
    )


async def _rb_cert_panel_failed(
    message: Message, state: FSMContext, detail_html: str
) -> None:
    await state.set_state(RebeccaFlow.rb_cert)
    await state.update_data(bundle="", cert_token="", cert_source="", cert_panel_id=0)
    await message.edit_text(
        "❌ <b>دریافت گواهی از پنل Rebecca ناموفق بود</b>\n\n"
        f"{detail_html}\n\n"
        "می‌توانید دوباره از پنل دریافت کنید یا گواهی را دستی وارد کنید.",
        reply_markup=make_kb(
            [("🔁 دریافت دوباره از پنل", "rb:cert:panel")],
            [("📋 وارد کردن دستی bundle", "rb:cert:manual")],
            [("✖️ Cancel", "flow:cancel")],
        ),
    )


@router.callback_query(F.data == "rb:cert:manual")
async def cb_rb_cert_manual(call: CallbackQuery, state: FSMContext) -> None:
    if not call.message:
        await call.answer()
        return
    data = await state.get_data()
    current_state = await state.get_state()
    if (
        current_state not in (RebeccaFlow.rb_cert, RebeccaFlow.rb_bundle)
        or not _rebecca_cert_ready(data)
    ):
        await _rb_cert_expired(call, state)
        return
    await call.answer()
    await state.update_data(
        bundle="", cert_token="", cert_source="manual", cert_panel_id=0
    )
    await state.set_state(RebeccaFlow.rb_bundle)
    await call.message.edit_text(
        _rebecca_manual_bundle_prompt(), reply_markup=rebecca_manual_bundle_kb()
    )


async def _rb_cert_callback_ready(
    call: CallbackQuery, state: FSMContext
) -> Optional[tuple[dict, int]]:
    """Common stage/lock validation for rb:cert:panel callbacks."""
    data = await state.get_data()
    current_state = await state.get_state()
    if (
        current_state not in (RebeccaFlow.rb_cert, RebeccaFlow.rb_bundle)
        or not _rebecca_cert_ready(data)
    ):
        await _rb_cert_expired(call, state)
        return None
    chat_id = call.message.chat.id
    if chat_id in _RB_CERT_FETCHING or install_lock.locked():
        await call.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return None
    return data, chat_id


def _rb_cert_panel_picker_text() -> str:
    return _pick_panel_text(
        "rebecca",
        "🌐 انتخاب پنل Rebecca برای دریافت گواهی",
        "گواهی و کلید نود از پنلی که انتخاب می‌کنید گرفته می‌شود و ثبت نود هم باید "
        "در همان پنل انجام شود.",
    )


async def _rb_cert_show_picker(call: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(RebeccaFlow.rb_cert)
    await state.update_data(bundle="", cert_token="", cert_source="", cert_panel_id=0)
    await call.message.edit_text(
        _rb_cert_panel_picker_text(),
        reply_markup=_pick_panel_kb("rebecca", "rb:cert:panel"),
    )


async def _rb_cert_no_panel(call: CallbackQuery, state: FSMContext) -> None:
    await state.set_state(RebeccaFlow.rb_cert)
    await state.update_data(bundle="", cert_token="", cert_source="", cert_panel_id=0)
    if is_owner(call.from_user.id):
        await call.message.edit_text(
            "⚠️ <b>پنل Rebecca تنظیم نشده است</b>\n\n"
            "برای دریافت خودکار گواهی، ابتدا آدرس، نام کاربری و رمز پنل Rebecca را "
            "در «⚙️ Settings ← 🌐 پنل Rebecca» ذخیره کنید؛ یا گواهی و کلید نود را "
            "دستی وارد کنید.",
            reply_markup=make_kb(
                [("📋 وارد کردن دستی bundle", "rb:cert:manual")],
                [("⚙️ تنظیم پنل Rebecca", "rbpanel:menu")],
                [("✖️ Cancel", "flow:cancel")],
            ),
        )
    else:
        await call.message.edit_text(
            "⚠️ <b>پنل Rebecca تنظیم نشده است</b>\n\n"
            "برای دریافت گواهی از پنل، به مالک ربات بگویید تنظیمات پنل Rebecca را "
            "وارد کند؛ یا گواهی و کلید نود را دستی وارد کنید.",
            reply_markup=make_kb(
                [("📋 وارد کردن دستی bundle", "rb:cert:manual")],
                [("✖️ Cancel", "flow:cancel")],
            ),
        )


async def _rb_cert_fetch_from_panel(
    call: CallbackQuery, state: FSMContext, panel: dict
) -> None:
    """Fetch a node certificate bundle from the chosen Rebecca panel."""
    chat_id = call.message.chat.id
    await call.answer(f"در حال دریافت گواهی از پنل {panel['name']}…")
    await state.set_state(RebeccaFlow.rb_cert)
    await state.update_data(bundle="", cert_token="", cert_source="", cert_panel_id=0)
    await call.message.edit_text(
        f"⏳ در حال دریافت گواهی و کلید نود از پنل Rebecca «{esc(panel['name'])}»…"
    )
    _RB_CERT_FETCHING.add(chat_id)
    try:
        client = _rebecca_panel_client_for(panel)
        try:
            pending = await client.create_pending_certificate()
        except PanelError as exc:
            await _rb_cert_panel_failed(
                call.message, state, "جزئیات: " + esc(str(exc))[:1000]
            )
            return
        except Exception as exc:  # noqa: BLE001 - never leave the cert stage stuck
            log.exception("unexpected Rebecca pending certificate error")
            await _rb_cert_panel_failed(
                call.message,
                state,
                "خطای غیرمنتظره: " + esc(repr(exc))[:700],
            )
            return
        bundle = (
            pending.certificate.strip() + "\n" + pending.certificate_key.strip() + "\n"
        )
        problem = rebecca_bundle_error(bundle.strip())
        if problem:
            await _rb_cert_panel_failed(
                call.message,
                state,
                "گواهی دریافتی از پنل Rebecca معتبر نیست: " + problem,
            )
            return
        await state.update_data(
            bundle=bundle,
            cert_token=pending.certificate_token.strip(),
            cert_source="panel",
            cert_panel_id=int(panel["id"]),
        )
    finally:
        _RB_CERT_FETCHING.discard(chat_id)
    await call.message.edit_text(
        "✅ گواهی و کلید از پنل Rebecca دریافت شد؛ در حال شروع نصب…"
    )
    await _start_rebecca_install(call.message, state)


@router.callback_query(F.data == "rb:cert:panel")
async def cb_rb_cert_panel(call: CallbackQuery, state: FSMContext) -> None:
    if not call.message:
        await call.answer()
        return
    if await _rb_cert_callback_ready(call, state) is None:
        return
    panels = store.configured_panels("rebecca")
    if not panels:
        await call.answer()
        await _rb_cert_no_panel(call, state)
        return
    if len(panels) == 1:
        await _rb_cert_fetch_from_panel(call, state, panels[0])
        return
    await call.answer()
    await _rb_cert_show_picker(call, state)


@router.callback_query(F.data.startswith("rb:cert:panel:"))
async def cb_rb_cert_panel_pick(call: CallbackQuery, state: FSMContext) -> None:
    if not call.message:
        await call.answer()
        return
    if await _rb_cert_callback_ready(call, state) is None:
        return
    try:
        panel_id = int(call.data.split(":")[3])
    except (IndexError, ValueError):
        panel_id = 0
    panel = _resolve_complete_panel("rebecca", panel_id=panel_id)
    if panel is None:
        await call.answer(
            "پنل انتخاب‌شده پیدا نشد یا تنظیماتش کامل نیست.", show_alert=True
        )
        if not store.configured_panels("rebecca"):
            await _rb_cert_no_panel(call, state)
        else:
            await _rb_cert_show_picker(call, state)
        return
    await _rb_cert_fetch_from_panel(call, state, panel)


_PEM_CERT_RE = re.compile(
    r"-----BEGIN CERTIFICATE-----\s*.*?-----END CERTIFICATE-----", re.DOTALL
)
_PEM_KEY_RE = re.compile(
    r"-----BEGIN (?:[A-Z0-9 ]+ )?PRIVATE KEY-----\s*.*?-----END (?:[A-Z0-9 ]+ )?PRIVATE KEY-----",
    re.DOTALL,
)


def _pem_bundle_problem(bundle: str) -> str:
    """Parse the bundle cert+key and make sure they are complete and match."""
    if _x509 is None or _serialization is None:
        return ""
    cert_match = _PEM_CERT_RE.search(bundle)
    if not cert_match:
        return "بلوک گواهی <code>CERTIFICATE</code> کامل نیست (متن PEM ناقص است)."
    key_match = _PEM_KEY_RE.search(bundle)
    if not key_match:
        return "بلوک کلید خصوصی <code>PRIVATE KEY</code> کامل نیست (متن PEM ناقص است)."
    try:
        cert = _x509.load_pem_x509_certificate((cert_match.group(0) + "\n").encode())
    except Exception:  # noqa: BLE001
        return "گواهی داخل bundle خوانده نشد؛ فایل ناقص یا خراب است."
    try:
        key = _serialization.load_pem_private_key(
            (key_match.group(0) + "\n").encode(), password=None
        )
    except Exception:  # noqa: BLE001
        return "کلید خصوصی داخل bundle خوانده نشد؛ فایل ناقص یا خراب است."
    try:
        cert_pub = cert.public_key().public_bytes(
            _serialization.Encoding.DER, _serialization.PublicFormat.SubjectPublicKeyInfo
        )
        key_pub = key.public_key().public_bytes(
            _serialization.Encoding.DER, _serialization.PublicFormat.SubjectPublicKeyInfo
        )
    except Exception:  # noqa: BLE001
        return "کلید عمومی گواهی/کلید خصوصی قابل استخراج نیست."
    if cert_pub != key_pub:
        return (
            "کلید خصوصی با گواهی هم‌خوانی ندارد؛ این bundle از دو گواهی متفاوت تشکیل شده "
            "یا متعلق به نود دیگری است."
        )
    not_after = getattr(cert, "not_valid_after_utc", None)
    if not_after is None:
        from datetime import timezone

        not_after = cert.not_valid_after.replace(tzinfo=timezone.utc)
    if not_after.timestamp() < time.time():
        return "گواهی داخل bundle منقضی شده است."
    return ""


def rebecca_bundle_error(text: str) -> str:
    if not text.strip():
        return "ورودی خالی است."
    if "-----BEGIN CERTIFICATE-----" not in text or "-----END CERTIFICATE-----" not in text:
        return (
            "بلوک CERTIFICATE پیدا نشد (باید <code>-----BEGIN CERTIFICATE-----</code> "
            "و <code>-----END CERTIFICATE-----</code> داشته باشد)."
        )
    lines = text.splitlines()
    if not any("-----BEGIN" in ln and "PRIVATE KEY-----" in ln for ln in lines):
        return "بلوک کلید خصوصی (<code>PRIVATE KEY</code>) پیدا نشد."
    if not any("-----END" in ln and "PRIVATE KEY-----" in ln for ln in lines):
        return "انتهام بلوک <code>PRIVATE KEY</code> پیدا نشد."
    return _pem_bundle_problem(text)


def rebecca_cert_summary(cert_pem: str) -> tuple[str, str]:
    """Return (CommonName, SHA-256 fingerprint) of the node certificate."""
    if _x509 is None or _serialization is None:
        return "", ""
    try:
        cert = _x509.load_pem_x509_certificate(cert_pem.encode())
        cn = ""
        for attr in cert.subject:
            if attr.oid == _x509.oid.NameOID.COMMON_NAME:
                cn = str(attr.value)
                break
        digest = hashlib.sha256(
            cert.public_bytes(_serialization.Encoding.DER)
        ).hexdigest().upper()
        fingerprint = ":".join(digest[i : i + 2] for i in range(0, len(digest), 2))
        return cn, fingerprint
    except Exception:  # noqa: BLE001
        return "", ""


async def _accept_rb_bundle(message: Message, state: FSMContext, raw: str) -> None:
    bundle = raw.strip()
    problem = rebecca_bundle_error(bundle)
    if problem:
        await message.answer(
            f"⚠️ {problem}\n\nbundle کامل را دوباره پیست کنید یا فایل .pem را بفرستید.",
            reply_markup=cancel_kb(),
        )
        return
    await state.update_data(
        bundle=bundle, cert_token="", cert_source="manual", cert_panel_id=0
    )
    await _start_rebecca_install(message, state)


@router.message(RebeccaFlow.rb_bundle, F.text)
async def step_rb_bundle(message: Message, state: FSMContext) -> None:
    await _accept_rb_bundle(message, state, message.text or "")


@router.message(RebeccaFlow.rb_bundle, F.document)
async def step_rb_bundle_document(message: Message, state: FSMContext) -> None:
    doc = message.document
    if doc is None:
        return
    if doc.file_size and doc.file_size > 256 * 1024:
        await message.answer(
            "⚠️ فایل بیش از ۲۵۶ کیلوبایت است؛ فایل bundle معمولاً چند کیلوبایت است.",
            reply_markup=cancel_kb(),
        )
        return
    if BOT is None:
        await message.answer("⚠️ ربات هنوز آماده نیست؛ کمی بعد دوباره تلاش کنید.")
        return
    buffer = io.BytesIO()
    try:
        await BOT.download(doc, destination=buffer)
    except Exception as exc:  # noqa: BLE001
        await message.answer(
            f"⚠️ دریافت فایل ناموفق بود: {esc(str(exc))}", reply_markup=cancel_kb()
        )
        return
    raw = buffer.getvalue().decode("utf-8", errors="replace")
    await _accept_rb_bundle(message, state, raw)


@router.callback_query(F.data.startswith("srv:rbnode:"))
async def cb_srv_rbnode(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not call.message:
        return
    key = call.data.split(":", 2)[2]
    data = store.get_server(key)
    if not data:
        await call.message.answer("سرور پیدا نشد.", reply_markup=servers_kb())
        return
    if install_lock.locked():
        await call.message.answer("⏳ یک عملیات دیگر در حال اجراست؛ کمی صبر کنید.")
        return
    password = data.get("password") or ""
    if not password:
        await call.message.answer(
            "برای این سرور رمزی ذخیره نشده است. با «➕ افزودن سرور» همان IP را "
            "دوباره اضافه کنید تا رمز ثبت شود.",
            reply_markup=server_kb(key, call.message.chat.id),
        )
        return
    await state.clear()
    await state.update_data(
        host=data["host"],
        ssh_port=int(data.get("ssh_port", 22)),
        password=password,
        prefilled=True,
        server_key=key,
    )
    await state.set_state(RebeccaFlow.rb_node_name)
    await call.message.answer(
        "<b>مرحله ۱ — نام نود Rebecca</b>\n\n"
        f"سرور: <code>{esc(data['host'])}:{data.get('ssh_port', 22)}</code> "
        f"({esc(data.get('country') or '—')})\n"
        "رمز ذخیره‌شده استفاده می‌شود.\n\n"
        "یک نام یکتا برای این نود بفرستید (مثلاً <code>rb1</code>).",
        reply_markup=cancel_kb(),
    )


# --------------------------------------------------------------------------- #
# Backups: daily self-backup to the owner + safe restore
# --------------------------------------------------------------------------- #

# Tests can replace this hook (sync or async callable) to intercept the process
# exit that follows a successful restore. In production the hook is None and
# the process exits after a short delay so systemd (Restart=always) restarts
# the bot with the restored files.
RESTORE_RESTART_HOOK: Optional[Callable[[], Any]] = None
RESTORE_RESTART_DELAY_SECONDS = 1.0


def _backup_dir() -> str:
    return os.path.join(DATA_DIR, "backups")


def _format_backup_size(size: int) -> str:
    value = float(max(0, int(size)))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def _backup_due_at() -> Optional[int]:
    """Epoch seconds when the next automatic backup should be sent (None=off)."""
    settings = store.settings()
    if not settings["backup_enabled"]:
        return None
    state = store.backup_state()
    last_sent = int(state.get("last_sent_at") or 0)
    last_attempt = int(state.get("last_attempt_at") or 0)
    if not last_sent:
        return (last_attempt + BACKUP_RETRY_SECONDS) if last_attempt else 0
    interval = max(1, int(settings["backup_interval_hours"])) * 3600
    due = last_sent + interval
    if last_attempt > last_sent:
        due = max(due, last_attempt + BACKUP_RETRY_SECONDS)
    return due


def _backup_due(now: Optional[float] = None) -> bool:
    due = _backup_due_at()
    if due is None:
        return False
    current = int(time.time() if now is None else now)
    return current >= due


def backup_status_text() -> str:
    s = store.settings()
    state = store.backup_state()
    archives = list_backup_files(_backup_dir())
    now = int(time.time())
    if not s["backup_enabled"]:
        schedule = "⛔️ غیرفعال — با دکمه «روشن کردن» ارسال خودکار را فعال کنید."
    else:
        due = _backup_due_at()
        if due is None:
            schedule = "—"
        elif due <= now:
            schedule = "⏳ در نوبت ارسال (در بررسی بعدی حداکثر تا ۶۰ ثانیه دیگر)"
        else:
            schedule = (
                "⏰ ارسال بعدی: <code>"
                + time.strftime("%Y-%m-%d %H:%M UTC", time.gmtime(due))
                + "</code>"
            )
    sent = state.get("last_sent_at") or 0
    attempted = state.get("last_attempt_at") or 0
    lines = [
        "<b>💾 بکاپ خودکار ربات</b>",
        "",
        f"وضعیت: {'✅ فعال' if s['backup_enabled'] else '⛔️ غیرفعال'}",
        f"بازه ارسال: هر <b>{s['backup_interval_hours']}</b> ساعت · "
        f"نگهداری روی سرور: <b>{s['backup_keep']}</b> فایل آخر",
        schedule,
        f"آخرین ارسال موفق: {_ago(sent) if sent else '—'}",
        f"آخرین تلاش: {_ago(attempted) if attempted else '—'}",
    ]
    last_file = str(state.get("last_file") or "")
    if last_file:
        last_size = int(state.get("last_size") or 0)
        lines.append(
            f"آخرین فایل ارسالی: <code>{esc(last_file)}</code>"
            + (f" ({_format_backup_size(last_size)})" if last_size else "")
        )
    last_error = str(state.get("last_error") or "")
    if last_error:
        lines.append(f"آخرین خطا: <code>{esc(last_error[:300])}</code>")
    if archives:
        latest = archives[0]
        lines.append(
            f"بکاپ‌های روی سرور: <b>{len(archives)}</b> فایل · جدیدترین: "
            f"<code>{esc(latest['filename'])}</code> "
            f"({_format_backup_size(int(latest['size']))})"
        )
    else:
        lines.append("بکاپ‌های روی سرور: —")
    lines += [
        "",
        "⚠️ هر بکاپ شامل سورس پروژه، <code>.env</code> و داده‌های حساس "
        "(توکن ربات، رمز پنل‌ها و سرورها) است؛ فایل‌ها را محرمانه نگه دارید.",
        "♻️ برای بازیابی، از دکمه «بازیابی از فایل بکاپ» استفاده کنید و فایل ZIP را "
        "به‌صورت Document بفرستید.",
        "<i>اولین بکاپ بلافاصله پس از فعال بودن ارسال می‌شود؛ سپس طبق بازه بالا. "
        "در صورت خطا، تلاش بعدی بعد از ۱۵ دقیقه است.</i>",
    ]
    return "\n".join(lines)


def backup_kb() -> InlineKeyboardMarkup:
    s = store.settings()
    return make_kb(
        [("📤 ارسال بکاپ الان", "backup:send")],
        [(f"🔁 بازه ارسال: هر {s['backup_interval_hours']} ساعت", "backup:interval")],
        [(f"🗂 نگهداری: {s['backup_keep']} فایل آخر", "backup:keep")],
        [
            (
                f"⏯ بکاپ خودکار: {'خاموش کن' if s['backup_enabled'] else 'روشن کن'}",
                "backup:toggle",
            )
        ],
        [("♻️ بازیابی از فایل بکاپ", "backup:restore")],
        [("⚙️ تنظیمات", "menu:settings"), ("🏠 منوی اصلی", "menu:main")],
    )


def backup_interval_kb() -> InlineKeyboardMarkup:
    current = int(store.settings()["backup_interval_hours"])
    options = [
        (
            f"{'✅ ' if hours == current else ''}{hours} ساعت",
            f"backup:interval:{hours}",
        )
        for hours in BACKUP_INTERVAL_CHOICES
    ]
    rows = [options[i : i + 3] for i in range(0, len(options), 3)]
    rows.append([("⬅️ بازگشت", "backup:menu")])
    return make_kb(*rows)


def backup_interval_text() -> str:
    current = int(store.settings()["backup_interval_hours"])
    return (
        "<b>🔁 بازه ارسال بکاپ</b>\n\n"
        f"بازه فعلی: هر <b>{current}</b> ساعت\n\n"
        "یکی از گزینه‌های زیر را انتخاب کنید؛ ارسال خودکار بکاپ با همان "
        "فاصله زمانی انجام می‌شود."
    )


def _backup_caption(info: BackupInfo, reason: str) -> str:
    kind = "خودکار" if reason == "auto" else "دستی"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(int(info.created_at)))
    env_note = " و <code>.env</code>" if info.has_env else ""
    return (
        f"💾 <b>بکاپ {kind} ربات مدیریت نود</b>\n\n"
        f"فایل: <code>{esc(info.filename)}</code>\n"
        f"حجم: {_format_backup_size(info.size)} · تعداد فایل: {info.file_count}\n"
        f"ساخته‌شده: {stamp}\n"
        f"SHA-256 آرشیو: <code>{info.sha256}</code>\n\n"
        f"⚠️ این فایل شامل سورس پروژه{env_note} و داده‌های حساس (رمزها و توکن‌ها) "
        "است؛ آن را محرمانه نگه دارید و در جای امن ذخیره کنید.\n"
        "♻️ بازیابی: در ربات از «💾 بکاپ روزانه ← ♻️ بازیابی از فایل بکاپ» "
        "همین فایل ZIP را به‌صورت Document بفرستید."
    )


async def perform_backup_send(
    bot: Optional[Bot],
    *,
    reason: str = "auto",
    respect_due: bool = False,
) -> Optional[BackupInfo]:
    """Create a ZIP backup and send it to the owner.

    Returns the backup info, or None when ``respect_due`` is true and no backup
    is due.  Any failure updates ``last_attempt_at``/``last_error`` and raises
    BackupError so callers can report it.
    """
    async with backup_lock:
        if respect_due and not _backup_due():
            return None
        now = int(time.time())
        try:
            info = create_backup(BASE_DIR, DATA_DIR, backup_dir=_backup_dir())
            prune_backups(_backup_dir(), store.settings()["backup_keep"])
            if bot is None:
                raise BackupError("ربات هنوز آماده ارسال بکاپ نیست.")
            target = int(OWNER_ID or store.owner_id)
            await bot.send_document(
                chat_id=target,
                document=FSInputFile(info.path, filename=info.filename),
                caption=_backup_caption(info, reason),
            )
        except BackupError as exc:
            store.set_backup_state(
                last_attempt_at=now, last_error=str(exc)[:500]
            )
            raise
        except Exception as exc:  # noqa: BLE001 - network / Telegram errors
            message = f"ارسال بکاپ ناموفق بود: {exc}"
            store.set_backup_state(
                last_attempt_at=now, last_error=message[:500]
            )
            log.exception("backup send failed")
            raise BackupError(message) from exc
        store.set_backup_state(
            last_attempt_at=now,
            last_sent_at=now,
            last_error="",
            last_file=info.filename,
            last_size=info.size,
        )
        log.info(
            "backup sent to owner: %s (%s bytes, %s files, reason=%s)",
            info.filename, info.size, info.file_count, reason,
        )
        return info


async def run_backup_cycle(bot: Optional[Bot]) -> Optional[BackupInfo]:
    """Send the automatic backup if it is due; safe to call from tests."""
    if not _backup_due():
        return None
    return await perform_backup_send(bot, reason="auto", respect_due=True)


async def backup_loop(bot: Bot) -> None:
    """Background task: send a daily (configurable) backup to the owner."""
    await asyncio.sleep(10)  # let polling settle first
    log.info(
        "backup loop started (enabled=%s interval=%sh keep=%s)",
        store.settings()["backup_enabled"],
        store.settings()["backup_interval_hours"],
        store.settings()["backup_keep"],
    )
    while True:
        try:
            info = await run_backup_cycle(bot)
            if info is not None:
                log.info("automatic backup cycle finished: %s", info.filename)
        except asyncio.CancelledError:
            raise
        except BackupError as exc:
            log.warning("automatic backup failed: %s", exc)
        except Exception:  # noqa: BLE001 - keep the loop alive
            log.exception("backup cycle failed")
        await asyncio.sleep(BACKUP_CHECK_SECONDS)


async def _show_backup_menu(call: CallbackQuery, state: FSMContext) -> None:
    if not await _owner_guard(call):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(backup_status_text(), reply_markup=backup_kb())


@router.callback_query(F.data == "backup:menu")
async def cb_backup_menu(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    await _show_backup_menu(call, state)


@router.callback_query(F.data == "backup:toggle")
async def cb_backup_toggle(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    current = bool(store.settings()["backup_enabled"])
    store.set_setting("backup_enabled", not current)
    log.info("automatic backup enabled=%s by %s", not current, call.from_user.id)
    await state.clear()
    if call.message:
        note = (
            "\n\n✅ ارسال خودکار بکاپ فعال شد."
            if not current
            else "\n\n⛔️ ارسال خودکار بکاپ غیرفعال شد؛ ارسال دستی همچنان ممکن است."
        )
        await call.message.edit_text(
            backup_status_text() + note, reply_markup=backup_kb()
        )


@router.callback_query(F.data == "backup:interval")
async def cb_backup_interval(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    await state.clear()
    if call.message:
        await call.message.edit_text(
            backup_interval_text(), reply_markup=backup_interval_kb()
        )


@router.callback_query(F.data.startswith("backup:interval:"))
async def cb_backup_interval_pick(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    raw = call.data.split(":", 2)[2]
    try:
        new_value = int(raw)
    except ValueError:
        new_value = None
    await state.clear()
    if new_value not in BACKUP_INTERVAL_CHOICES:
        if call.message:
            await call.message.edit_text(
                backup_interval_text()
                + "\n\n⚠️ بازه انتخاب‌شده معتبر نیست؛ یکی از گزینه‌های زیر را بزنید.",
                reply_markup=backup_interval_kb(),
            )
        return
    store.set_setting("backup_interval_hours", new_value)
    log.info("backup interval set to %sh by %s", new_value, call.from_user.id)
    if call.message:
        await call.message.edit_text(
            backup_status_text()
            + f"\n\n✅ بازه ارسال بکاپ شد <b>{new_value}</b> ساعت.",
            reply_markup=backup_kb(),
        )


@router.callback_query(F.data == "backup:keep")
async def cb_backup_keep(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    current = int(store.settings()["backup_keep"])
    choices = (*BACKUP_KEEP_CHOICES,)
    if current in choices:
        new_value = choices[(choices.index(current) + 1) % len(choices)]
    else:
        new_value = 7
    store.set_setting("backup_keep", new_value)
    async with backup_lock:
        prune_backups(_backup_dir(), new_value)
    log.info("backup keep set to %s by %s", new_value, call.from_user.id)
    await state.clear()
    if call.message:
        await call.message.edit_text(
            backup_status_text()
            + f"\n\n✅ تعداد بکاپ‌های نگهداری‌شده شد <b>{new_value}</b> فایل.",
            reply_markup=backup_kb(),
        )


@router.callback_query(F.data == "backup:send")
async def cb_backup_send(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer("در حال ساخت بکاپ…")
    if not call.message:
        return
    if not await _owner_guard(call):
        return
    await state.clear()
    if backup_lock.locked():
        await call.message.answer(
            "⏳ یک بکاپ یا بازیابی دیگر در حال انجام است؛ چند لحظه بعد دوباره تلاش کنید.",
            reply_markup=backup_kb(),
        )
        return
    status = await call.message.answer("⏳ در حال ساخت و ارسال بکاپ به گفتگوی مالک…")
    try:
        await perform_backup_send(BOT, reason="manual")
    except BackupError as exc:
        await status.edit_text(
            "❌ <b>ارسال بکاپ ناموفق بود</b>\n" + esc(str(exc))[:1200],
            reply_markup=backup_kb(),
        )
        return
    await status.edit_text(
        "✅ <b>بکاپ ساخته و به گفتگوی مالک ارسال شد.</b>\n\n" + backup_status_text(),
        reply_markup=backup_kb(),
    )


RESTORE_PROMPT = (
    "<b>♻️ بازیابی از فایل بکاپ (ری‌استور)</b>\n\n"
    "⚠️ با تأیید فایل، همه فایل‌های پروژه، <code>.env</code> و داده‌های فعلی با "
    "محتوای بکاپ جایگزین می‌شوند. پیش از جایگزینی، یک بکاپ ایمنی خودکار از وضعیت "
    "فعلی ساخته می‌شود و سپس ربات به‌صورت خودکار ری‌استارت می‌شود.\n\n"
    "فایل <b>ZIP</b> بکاپ (ساخته‌شده توسط همین ربات) را به‌صورت "
    "<b>Document / فایل</b> همین‌جا بفرستید.\n\n"
    "<i>فقط مالک ربات می‌تواند بازیابی کند. فایل بکاپ شامل رمزها و توکن‌هاست؛ "
    "آن را فقط در همین گفتگوی خصوصی بفرستید.</i>"
)


async def _start_restore_flow(call: CallbackQuery, state: FSMContext) -> None:
    """Enter the existing backup-file restore flow (asks for the ZIP document)."""
    await state.clear()
    await state.set_state(BackupFlow.waiting_file)
    if call.message:
        await call.message.edit_text(RESTORE_PROMPT, reply_markup=cancel_kb())


@router.callback_query(F.data == "set:restore")
async def cb_settings_restore(call: CallbackQuery, state: FSMContext) -> None:
    """Owner-only Settings shortcut into the same backup restore flow."""
    await call.answer()
    if not await _owner_guard(call):
        return
    await _start_restore_flow(call, state)


@router.callback_query(F.data == "backup:restore")
async def cb_backup_restore(call: CallbackQuery, state: FSMContext) -> None:
    await call.answer()
    if not await _owner_guard(call):
        return
    await _start_restore_flow(call, state)


def _restore_result_text(result: RestoreInfo) -> str:
    restored_data = "، ".join(result.data_files_restored) or "—"
    removed = "، ".join(result.data_files_removed) or "—"
    safety = os.path.basename(result.safety_backup) or result.safety_backup
    lines = [
        f"فایل‌های بازیابی‌شده: {len(result.files_restored)}",
        f"فایل‌های داده: {restored_data}",
        f"فایل‌های داده حذف‌شده (در بکاپ نبودند): {removed}",
        f"بکاپ ایمنی از وضعیت قبلی: {safety}",
    ]
    return pre_block("\n".join(lines))


@router.message(BackupFlow.waiting_file, F.document)
async def step_backup_restore_document(message: Message, state: FSMContext) -> None:
    if not is_owner(message.from_user.id):
        await state.clear()
        await message.answer("⛔️ فقط مالک ربات می‌تواند بکاپ را بازیابی کند.")
        return
    doc = message.document
    if doc is None:
        return
    size = int(doc.file_size or 0)
    if size > BACKUP_MAX_UPLOAD_BYTES:
        await message.answer(
            "⚠️ حجم فایل بکاپ بیش از حد مجاز است (حداکثر "
            f"{_format_backup_size(BACKUP_MAX_UPLOAD_BYTES)}). "
            "یک فایل بکاپ کوچک‌تر بفرستید.",
            reply_markup=cancel_kb(),
        )
        return
    if BOT is None:
        await message.answer("⚠️ ربات هنوز آماده نیست؛ کمی بعد دوباره تلاش کنید.")
        return
    buffer = io.BytesIO()
    try:
        await BOT.download(doc, destination=buffer)
    except Exception as exc:  # noqa: BLE001
        await message.answer(
            f"⚠️ دریافت فایل بکاپ ناموفق بود: {esc(str(exc))}\n"
            "فایل را دوباره به‌صورت Document بفرستید.",
            reply_markup=cancel_kb(),
        )
        return
    raw = buffer.getvalue()
    if not raw:
        await message.answer(
            "⚠️ فایل دریافتی خالی است؛ فایل ZIP بکاپ را دوباره بفرستید.",
            reply_markup=cancel_kb(),
        )
        return
    if len(raw) > BACKUP_MAX_UPLOAD_BYTES:
        await message.answer(
            "⚠️ حجم فایل بکاپ بیش از حد مجاز است.",
            reply_markup=cancel_kb(),
        )
        return
    await state.clear()
    if backup_lock.locked():
        await message.answer(
            "⏳ یک بکاپ یا بازیابی دیگر در حال انجام است؛ چند لحظه بعد دوباره تلاش کنید.",
            reply_markup=make_kb([("♻️ تلاش دوباره", "backup:restore")]),
        )
        return
    status = await message.answer("⏳ در حال بررسی و بازیابی بکاپ…")
    try:
        async with backup_lock:
            result = await asyncio.to_thread(
                restore_backup, raw, BASE_DIR, DATA_DIR, safety_dir=_backup_dir()
            )
    except BackupError as exc:
        log.warning("backup restore failed: %s", exc)
        await status.edit_text(
            "❌ <b>بازیابی بکاپ انجام نشد</b>\n\n"
            + esc(str(exc))[:1500]
            + "\n\n<i>هیچ فایلی از بکاپ جایگزین نشد (یا در صورت خطای میانی، بکاپ "
            "ایمنی در پوشه data/backups موجود است).</i>",
            reply_markup=make_kb(
                [("♻️ تلاش دوباره", "backup:restore")],
                [("💾 منوی بکاپ", "backup:menu")],
            ),
        )
        return
    except Exception as exc:  # noqa: BLE001 - never crash the bot
        log.exception("unexpected backup restore error")
        await status.edit_text(
            "❌ <b>خطای غیرمنتظره در بازیابی بکاپ</b>\n" + esc(repr(exc))[:1200],
            reply_markup=make_kb(
                [("♻️ تلاش دوباره", "backup:restore")],
                [("💾 منوی بکاپ", "backup:menu")],
            ),
        )
        return
    log.info(
        "backup restored by %s: files=%s data=%s removed=%s safety=%s",
        message.from_user.id,
        len(result.files_restored),
        result.data_files_restored,
        result.data_files_removed,
        result.safety_backup,
    )
    await status.edit_text(
        "✅ <b>بازیابی بکاپ کامل شد</b>\n\n"
        + _restore_result_text(result)
        + "\n\n⏳ ربات تا چند لحظه دیگر برای بارگذاری فایل‌های بازیابی‌شده ری‌استارت "
        "می‌شود؛ چند ثانیه صبر کنید و بعد /menu را بزنید.",
        reply_markup=make_kb([("🏠 منوی اصلی", "menu:main")]),
    )
    await _restart_process_after_restore()


@router.message(BackupFlow.waiting_file, F.text)
async def step_backup_restore_text(message: Message, state: FSMContext) -> None:
    if not is_owner(message.from_user.id):
        await state.clear()
        return
    await message.answer(
        "⚠️ برای بازیابی باید فایل <b>ZIP</b> بکاپ را به‌صورت "
        "<b>Document / فایل</b> بفرستید، نه متن.\n"
        "دوباره فایل بکاپ را ضمیمه کنید یا «✖️ لغو» را بزنید.",
        reply_markup=cancel_kb(),
    )


@router.message(BackupFlow.waiting_file)
async def step_backup_restore_other(message: Message, state: FSMContext) -> None:
    if not is_owner(message.from_user.id):
        await state.clear()
        return
    await message.answer(
        "⚠️ ورودی نامعتبر است؛ فایل <b>ZIP</b> بکاپ را به‌صورت "
        "<b>Document / فایل</b> بفرستید.",
        reply_markup=cancel_kb(),
    )


async def _restart_process_after_restore() -> None:
    """Restart via systemd after a restore; tests can replace RESTORE_RESTART_HOOK."""
    hook = RESTORE_RESTART_HOOK
    if hook is not None:
        result = hook()
        if asyncio.iscoroutine(result):
            await result
        return
    await asyncio.sleep(RESTORE_RESTART_DELAY_SECONDS)
    log.info("exiting process so systemd restarts the bot with restored files")
    os._exit(75)


# --------------------------------------------------------------------------- #
# Fallback for anything else an admin sends
# --------------------------------------------------------------------------- #


@router.message()
async def fallback(message: Message, state: FSMContext) -> None:
    if await state.get_state() is not None:
        return  # wrong content type inside a flow: stay silent
    await message.answer(
        "از /menu استفاده کنید.",
        reply_markup=main_menu_kb(is_owner(message.from_user.id)),
    )


# --------------------------------------------------------------------------- #
# Entry point
# --------------------------------------------------------------------------- #


async def main() -> None:
    global OWNER_ID, store, BOT

    if not BOT_TOKEN:
        raise SystemExit("BOT_TOKEN در فایل .env تنظیم نشده است.")
    if not ADMIN_ID_RAW.isdigit() or int(ADMIN_ID_RAW) <= 0:
        raise SystemExit("ADMIN_ID در فایل .env تنظیم نشده یا عددی نیست.")

    OWNER_ID = int(ADMIN_ID_RAW)
    store = Store(DATA_DIR, OWNER_ID)
    setup_logging(store.settings()["log_level"], DATA_DIR)
    _restore_last_installs()

    bot = Bot(token=BOT_TOKEN, default=DefaultBotProperties(parse_mode=ParseMode.HTML))
    BOT = bot
    dp = Dispatcher()

    guard = AccessMiddleware(store)
    dp.message.outer_middleware(guard)
    dp.callback_query.outer_middleware(guard)

    dp.include_router(router)

    me = await bot.get_me()
    log.info(
        "starting as @%s, owner=%s, extra admins=%s, data=%s",
        me.username, OWNER_ID, len(store.admins()), DATA_DIR,
    )

    await bot.delete_webhook(drop_pending_updates=True)
    monitor_task = asyncio.create_task(monitor_loop(bot))
    backup_task = asyncio.create_task(backup_loop(bot))
    try:
        await dp.start_polling(bot, allowed_updates=dp.resolve_used_update_types())
    finally:
        monitor_task.cancel()
        backup_task.cancel()
        await bot.session.close()


if __name__ == "__main__":
    try:
        asyncio.run(main())
    except (KeyboardInterrupt, SystemExit) as exc:
        if isinstance(exc, SystemExit) and exc.code:
            print(f"[fatal] {exc.code}")
        log.info("bot stopped")
