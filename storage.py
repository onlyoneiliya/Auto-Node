"""Tiny JSON-backed storage for admins, settings, servers and install history.

All files live in ``DATA_DIR`` (default: ``<project>/data``):
  - admins.json     { "<user_id>": {"added_by": ..., "added_at": ...} }
  - settings.json   bot settings, including the PasarGuard / Rebecca panel lists
  - servers.json    { "1.2.3.4:22": {"host": ..., "ssh_port": ..., "password": ...,
                                     "country": ..., "node_name": ...} }
  - history.json    [ {"ts": ..., "node_name": ..., "status": ...}, ... ]
  - last_install.json  pending installs waiting to be registered in a panel
  - monitor_state.json monitoring runtime state
  - backup_state.json  daily backup scheduler runtime state
  - bot.log         rotating log written by bot.py

Multiple panels of each kind are stored in ``settings.json`` as
``pasarguard_panels`` / ``rebecca_panels`` (lists of dicts with a numeric
``id``) plus ``<kind>_default_panel_id`` and ``<kind>_next_panel_id``.  The old
single-panel keys (``panel_url``, ``panel_username``, ``panel_password``,
``panel_core_id`` and ``rebecca_panel_*``) are kept mirrored to the default
panel so older code and existing installations keep working.

The owner (``ADMIN_ID`` from .env) is always an admin and cannot be removed.
Writes are atomic (temp file + os.replace) so a crash never truncates state.
Files are created 0600 by mkstemp: settings.json/servers.json hold credentials,
so treat the whole directory as a credential.
"""

from __future__ import annotations

import json
import os
import tempfile
import threading
import time
from typing import Any, Optional

DEFAULT_SETTINGS: dict[str, Any] = {
    "log_level": "INFO",
    # monitoring
    "monitor_interval": 60,
    "alert_cpu": 90.0,
    "alert_mem": 90.0,
    "alert_disk": 85.0,
    "alert_load": 2.0,
    "alert_repeat_minutes": 60,
    "offline_after": 2,
    # daily self-backup sent to the owner
    "backup_enabled": True,
    "backup_interval_hours": 24,
    "backup_keep": 7,
    # PasarGuard panels used to register freshly installed nodes.  Each entry:
    # {"id": 1, "name": "...", "url": "...", "username": "...", "password": "...",
    #  "core_id": 0}
    "pasarguard_panels": [],
    "pasarguard_default_panel_id": 0,
    "pasarguard_next_panel_id": 1,
    # Legacy single-panel keys, mirrored to the default PasarGuard panel.
    "panel_url": "",
    "panel_username": "",
    "panel_password": "",
    "panel_core_id": 0,  # 0 = first core returned by the panel
    # Rebecca panels used to register freshly installed Rebecca nodes.  Each entry:
    # {"id": 1, "name": "...", "url": "...", "username": "...", "password": "..."}
    "rebecca_panels": [],
    "rebecca_default_panel_id": 0,
    "rebecca_next_panel_id": 1,
    # Legacy single-panel keys, mirrored to the default Rebecca panel.
    "rebecca_panel_url": "",
    "rebecca_panel_username": "",
    "rebecca_panel_password": "",
}

PANEL_KEYS = ("panel_url", "panel_username", "panel_password", "panel_core_id")
REBECCA_PANEL_KEYS = (
    "rebecca_panel_url",
    "rebecca_panel_username",
    "rebecca_panel_password",
)

PANEL_KINDS = ("pasarguard", "rebecca")
_PANEL_KIND_ALIASES = {
    "pg": "pasarguard",
    "pasarguard": "pasarguard",
    "rb": "rebecca",
    "rebecca": "rebecca",
}
_PANEL_STORAGE_KEYS = {
    "pasarguard": (
        "pasarguard_panels",
        "pasarguard_default_panel_id",
        "pasarguard_next_panel_id",
    ),
    "rebecca": ("rebecca_panels", "rebecca_default_panel_id", "rebecca_next_panel_id"),
}
_PANEL_FIELDS = {
    "pasarguard": ("name", "url", "username", "password", "core_id"),
    "rebecca": ("name", "url", "username", "password"),
}
_LEGACY_FIELDS = {
    "panel_url": ("pasarguard", "url"),
    "panel_username": ("pasarguard", "username"),
    "panel_password": ("pasarguard", "password"),
    "panel_core_id": ("pasarguard", "core_id"),
    "rebecca_panel_url": ("rebecca", "url"),
    "rebecca_panel_username": ("rebecca", "username"),
    "rebecca_panel_password": ("rebecca", "password"),
}
_PANEL_LIST_KEYS = {
    "pasarguard_panels",
    "pasarguard_default_panel_id",
    "pasarguard_next_panel_id",
    "rebecca_panels",
    "rebecca_default_panel_id",
    "rebecca_next_panel_id",
}

LOG_LEVELS = ("DEBUG", "INFO", "WARNING")
MONITOR_INTERVALS = (30, 60, 120, 300)
METRICS = ("cpu", "mem", "disk", "load")

BACKUP_STATE_DEFAULTS: dict[str, Any] = {
    "last_sent_at": 0,
    "last_attempt_at": 0,
    "last_error": "",
    "last_file": "",
    "last_size": 0,
}


def _canonical_kind(kind: str) -> str:
    canonical = _PANEL_KIND_ALIASES.get(str(kind or "").strip().lower())
    if canonical is None:
        raise ValueError(f"unknown panel kind: {kind!r}")
    return canonical


def _default_panel_name(kind: str, panel_id: int) -> str:
    return f"Rebecca {panel_id}" if kind == "rebecca" else f"پنل {panel_id}"


def _valid_port(value: Any) -> bool:
    return isinstance(value, int) and not isinstance(value, bool) and 1 <= value <= 65535


def _clamp_int(value: Any, low: int, high: int, default: int) -> int:
    try:
        number = int(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _clamp_float(value: Any, low: float, high: float, default: float) -> float:
    try:
        number = float(value)
    except (TypeError, ValueError):
        return default
    return max(low, min(high, number))


def _panel_is_complete(panel: Any) -> bool:
    if not isinstance(panel, dict):
        return False
    for key in ("url", "username", "password"):
        value = panel.get(key)
        if not isinstance(value, str) or not value.strip():
            return False
    return True


def _clean_panel_entry(kind: str, entry: Any, used_ids: set[int]) -> Optional[dict]:
    if not isinstance(entry, dict):
        return None
    raw_id = entry.get("id")
    if isinstance(raw_id, bool):
        return None
    try:
        panel_id = int(raw_id)
    except (TypeError, ValueError):
        return None
    if panel_id <= 0 or panel_id in used_ids:
        return None
    name = entry.get("name")
    name = name.strip()[:64] if isinstance(name, str) else ""
    url = entry.get("url")
    url = url.strip() if isinstance(url, str) else ""
    username = entry.get("username")
    username = username.strip() if isinstance(username, str) else ""
    password = entry.get("password")
    password = password if isinstance(password, str) else ""
    record: dict[str, Any] = {
        "id": panel_id,
        "name": name or _default_panel_name(kind, panel_id),
        "url": url,
        "username": username,
        "password": password,
    }
    if kind == "pasarguard":
        raw_core = entry.get("core_id")
        if isinstance(raw_core, bool):
            core_id = 0
        else:
            try:
                core_id = max(0, int(raw_core or 0))
            except (TypeError, ValueError):
                core_id = 0
        record["core_id"] = core_id
    used_ids.add(panel_id)
    return record


class Store:
    """Small, thread-safe JSON store (single process, no external deps)."""

    def __init__(self, data_dir: str, owner_id: int) -> None:
        self.data_dir = data_dir
        self.owner_id = int(owner_id)
        os.makedirs(data_dir, exist_ok=True)
        self._lock = threading.RLock()
        self._admins_path = os.path.join(data_dir, "admins.json")
        self._settings_path = os.path.join(data_dir, "settings.json")
        self._servers_path = os.path.join(data_dir, "servers.json")
        self._monitor_path = os.path.join(data_dir, "monitor_state.json")
        self._history_path = os.path.join(data_dir, "history.json")
        self._backup_state_path = os.path.join(data_dir, "backup_state.json")
        self.log_path = os.path.join(data_dir, "bot.log")

    # ------------------------------------------------------------------ #
    # low level
    # ------------------------------------------------------------------ #

    @staticmethod
    def _read(path: str, default: Any) -> Any:
        try:
            with open(path, "r", encoding="utf-8") as fh:
                return json.load(fh)
        except (FileNotFoundError, json.JSONDecodeError, OSError, ValueError):
            return default

    @staticmethod
    def _write(path: str, data: Any) -> None:
        directory = os.path.dirname(path) or "."
        fd, tmp = tempfile.mkstemp(dir=directory, prefix=".tmp-", suffix=".json")
        try:
            with os.fdopen(fd, "w", encoding="utf-8") as fh:
                json.dump(data, fh, ensure_ascii=False, indent=2)
            os.replace(tmp, path)
        finally:
            if os.path.exists(tmp):
                os.unlink(tmp)

    # ------------------------------------------------------------------ #
    # admins
    # ------------------------------------------------------------------ #

    def is_owner(self, user_id: int) -> bool:
        return int(user_id) == self.owner_id

    def admins(self) -> dict[str, dict]:
        data = self._read(self._admins_path, {})
        return data if isinstance(data, dict) else {}

    def is_admin(self, user_id: int) -> bool:
        return self.is_owner(user_id) or str(user_id) in self.admins()

    def add_admin(self, user_id: int, added_by: int) -> bool:
        user_id = int(user_id)
        with self._lock:
            admins = self.admins()
            if user_id == self.owner_id or str(user_id) in admins:
                return False
            admins[str(user_id)] = {"added_by": int(added_by), "added_at": int(time.time())}
            self._write(self._admins_path, admins)
            return True

    def remove_admin(self, user_id: int) -> bool:
        with self._lock:
            admins = self.admins()
            if str(int(user_id)) not in admins:
                return False
            del admins[str(int(user_id))]
            self._write(self._admins_path, admins)
            return True

    # ------------------------------------------------------------------ #
    # settings
    # ------------------------------------------------------------------ #

    def settings(self) -> dict[str, Any]:
        raw = self._read(self._settings_path, {})
        merged = dict(DEFAULT_SETTINGS)
        if isinstance(raw, dict):
            for key in DEFAULT_SETTINGS:
                if key in raw:
                    merged[key] = raw[key]
        # sanitise anything that may have been edited by hand
        if merged.get("log_level") not in LOG_LEVELS:
            merged["log_level"] = DEFAULT_SETTINGS["log_level"]
        merged["monitor_interval"] = _clamp_int(
            merged.get("monitor_interval"), 30, 3600, DEFAULT_SETTINGS["monitor_interval"]
        )
        merged["alert_repeat_minutes"] = _clamp_int(
            merged.get("alert_repeat_minutes"), 1, 1440, DEFAULT_SETTINGS["alert_repeat_minutes"]
        )
        merged["offline_after"] = _clamp_int(
            merged.get("offline_after"), 1, 10, DEFAULT_SETTINGS["offline_after"]
        )
        for key in ("alert_cpu", "alert_mem", "alert_disk"):
            merged[key] = _clamp_float(merged.get(key), 1.0, 100.0, DEFAULT_SETTINGS[key])
        merged["alert_load"] = _clamp_float(
            merged.get("alert_load"), 0.1, 1000.0, DEFAULT_SETTINGS["alert_load"]
        )
        if not isinstance(merged.get("backup_enabled"), bool):
            merged["backup_enabled"] = DEFAULT_SETTINGS["backup_enabled"]
        merged["backup_interval_hours"] = _clamp_int(
            merged.get("backup_interval_hours"), 1, 168, DEFAULT_SETTINGS["backup_interval_hours"]
        )
        merged["backup_keep"] = _clamp_int(
            merged.get("backup_keep"), 1, 30, DEFAULT_SETTINGS["backup_keep"]
        )
        # legacy single-panel values (used for migration and read fallback)
        for key in ("panel_url", "panel_username"):
            value = merged.get(key)
            merged[key] = value.strip() if isinstance(value, str) else ""
        password = merged.get("panel_password")
        merged["panel_password"] = password if isinstance(password, str) else ""
        if isinstance(merged.get("panel_core_id"), bool):
            merged["panel_core_id"] = 0
        else:
            try:
                merged["panel_core_id"] = max(0, int(merged.get("panel_core_id") or 0))
            except (TypeError, ValueError):
                merged["panel_core_id"] = 0
        for key in ("rebecca_panel_url", "rebecca_panel_username"):
            value = merged.get(key)
            merged[key] = value.strip() if isinstance(value, str) else ""
        rebecca_password = merged.get("rebecca_panel_password")
        merged["rebecca_panel_password"] = (
            rebecca_password if isinstance(rebecca_password, str) else ""
        )

        # multi-panel lists, legacy migration and default selection
        for kind in PANEL_KINDS:
            list_key, default_key, next_key = _PANEL_STORAGE_KEYS[kind]
            used_ids: set[int] = set()
            panels: list[dict] = []
            raw_panels = merged.get(list_key)
            if isinstance(raw_panels, list):
                for entry in raw_panels:
                    cleaned = _clean_panel_entry(kind, entry, used_ids)
                    if cleaned is not None:
                        panels.append(cleaned)
            legacy = (
                {
                    "url": merged["panel_url"],
                    "username": merged["panel_username"],
                    "password": merged["panel_password"],
                    "core_id": merged["panel_core_id"],
                }
                if kind == "pasarguard"
                else {
                    "url": merged["rebecca_panel_url"],
                    "username": merged["rebecca_panel_username"],
                    "password": merged["rebecca_panel_password"],
                }
            )
            if not panels and any(
                str(legacy.get(field) or "").strip() for field in ("url", "username", "password")
            ):
                migrated = {
                    "id": 1,
                    "name": "پنل اصلی" if kind == "pasarguard" else "Rebecca اصلی",
                    "url": legacy["url"],
                    "username": legacy["username"],
                    "password": legacy["password"],
                }
                if kind == "pasarguard":
                    migrated["core_id"] = legacy["core_id"]
                panels = [migrated]
                used_ids = {1}
            merged[list_key] = panels
            valid_ids = {panel["id"] for panel in panels}
            raw_default = merged.get(default_key)
            if isinstance(raw_default, bool):
                default_id = 0
            else:
                try:
                    default_id = int(raw_default or 0)
                except (TypeError, ValueError):
                    default_id = 0
            if default_id not in valid_ids:
                default_id = panels[0]["id"] if panels else 0
            merged[default_key] = default_id
            raw_next = merged.get(next_key)
            if isinstance(raw_next, bool):
                next_id = 1
            else:
                try:
                    next_id = int(raw_next or 1)
                except (TypeError, ValueError):
                    next_id = 1
            merged[next_key] = max(
                1, next_id, (max(valid_ids) + 1) if valid_ids else 1
            )
            default = next((panel for panel in panels if panel["id"] == default_id), None)
            if kind == "pasarguard":
                merged["panel_url"] = default["url"] if default else ""
                merged["panel_username"] = default["username"] if default else ""
                merged["panel_password"] = default["password"] if default else ""
                merged["panel_core_id"] = int(default["core_id"]) if default else 0
            else:
                merged["rebecca_panel_url"] = default["url"] if default else ""
                merged["rebecca_panel_username"] = default["username"] if default else ""
                merged["rebecca_panel_password"] = default["password"] if default else ""
        return merged

    def set_setting(self, key: str, value: Any) -> dict[str, Any]:
        if key not in DEFAULT_SETTINGS:
            raise KeyError(key)
        if key in _PANEL_LIST_KEYS:
            raise ValueError("use the panel management methods for panel lists")
        if key == "log_level" and value not in LOG_LEVELS:
            raise ValueError("invalid log level")
        if key in ("alert_cpu", "alert_mem", "alert_disk"):
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not 1 <= float(value) <= 100:
                raise ValueError("alert percentage must be 1-100")
        if key == "alert_load":
            if not isinstance(value, (int, float)) or isinstance(value, bool) or not 0.1 <= float(value) <= 1000:
                raise ValueError("alert load must be 0.1-1000")
        if key in ("monitor_interval", "alert_repeat_minutes", "offline_after"):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError("integer setting expected")
        if key == "backup_enabled":
            if not isinstance(value, bool):
                raise ValueError("boolean setting expected")
        if key in ("backup_interval_hours", "backup_keep"):
            if not isinstance(value, int) or isinstance(value, bool):
                raise ValueError("integer setting expected")
            if key == "backup_interval_hours" and not 1 <= value <= 168:
                raise ValueError("backup interval must be 1-168 hours")
            if key == "backup_keep" and not 1 <= value <= 30:
                raise ValueError("backup keep must be 1-30")
        if key in _LEGACY_FIELDS:
            if key in (
                "panel_url",
                "panel_username",
                "panel_password",
                "rebecca_panel_url",
                "rebecca_panel_username",
                "rebecca_panel_password",
            ):
                if not isinstance(value, str):
                    raise ValueError("string setting expected")
                if not key.endswith("password"):
                    value = value.strip()
            elif key == "panel_core_id":
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise ValueError("panel core id must be a non-negative integer")
            kind, field = _LEGACY_FIELDS[key]
            with self._lock:
                current = self.settings()
                list_key, default_key, next_key = _PANEL_STORAGE_KEYS[kind]
                panels: list[dict] = current[list_key]
                default_id = int(current[default_key] or 0)
                if not panels:
                    panel_id = max(1, int(current[next_key] or 1))
                    record: dict[str, Any] = {
                        "id": panel_id,
                        "name": "پنل اصلی" if kind == "pasarguard" else "Rebecca اصلی",
                        "url": "",
                        "username": "",
                        "password": "",
                    }
                    if kind == "pasarguard":
                        record["core_id"] = 0
                    panels = [record]
                    default_id = panel_id
                    current[next_key] = panel_id + 1
                target = next((p for p in panels if p["id"] == default_id), None)
                if target is None:
                    target = panels[0]
                    default_id = target["id"]
                target[field] = value
                self._write_panel_state_locked(current, kind, panels, default_id)
                return self.settings()
        with self._lock:
            current = self.settings()
            current[key] = value
            self._write(self._settings_path, current)
            return current

    # ------------------------------------------------------------------ #
    # multi-panel management
    # ------------------------------------------------------------------ #

    def _write_panel_state_locked(
        self,
        current: dict[str, Any],
        kind: str,
        panels: list[dict],
        default_id: int,
    ) -> None:
        list_key, default_key, next_key = _PANEL_STORAGE_KEYS[kind]
        valid_ids = {int(panel["id"]) for panel in panels}
        if int(default_id or 0) not in valid_ids:
            default_id = panels[0]["id"] if panels else 0
        current[list_key] = panels
        current[default_key] = int(default_id)
        current[next_key] = max(
            int(current.get(next_key) or 1),
            (max(valid_ids) + 1) if valid_ids else 1,
        )
        default = next((panel for panel in panels if panel["id"] == int(default_id)), None)
        if kind == "pasarguard":
            current["panel_url"] = default["url"] if default else ""
            current["panel_username"] = default["username"] if default else ""
            current["panel_password"] = default["password"] if default else ""
            current["panel_core_id"] = int(default["core_id"]) if default else 0
        else:
            current["rebecca_panel_url"] = default["url"] if default else ""
            current["rebecca_panel_username"] = default["username"] if default else ""
            current["rebecca_panel_password"] = default["password"] if default else ""
        self._write(self._settings_path, current)

    def panels(self, kind: str) -> list[dict]:
        canonical = _canonical_kind(kind)
        list_key = _PANEL_STORAGE_KEYS[canonical][0]
        return [dict(panel) for panel in self.settings()[list_key]]

    @staticmethod
    def panel_is_complete(panel: Any) -> bool:
        return _panel_is_complete(panel)

    def configured_panels(self, kind: str) -> list[dict]:
        return [panel for panel in self.panels(kind) if _panel_is_complete(panel)]

    def get_panel(self, kind: str, panel_id: Any) -> Optional[dict]:
        canonical = _canonical_kind(kind)
        if isinstance(panel_id, bool):
            return None
        try:
            wanted = int(panel_id)
        except (TypeError, ValueError):
            return None
        if wanted <= 0:
            return None
        for panel in self.panels(canonical):
            if panel["id"] == wanted:
                return panel
        return None

    def default_panel(self, kind: str) -> Optional[dict]:
        canonical = _canonical_kind(kind)
        default_key = _PANEL_STORAGE_KEYS[canonical][1]
        default_id = self.settings()[default_key]
        return self.get_panel(canonical, default_id)

    def add_panel(
        self,
        kind: str,
        *,
        name: str = "",
        url: str = "",
        username: str = "",
        password: str = "",
        core_id: int = 0,
    ) -> dict:
        canonical = _canonical_kind(kind)
        for field, value in (("name", name), ("url", url), ("username", username), ("password", password)):
            if not isinstance(value, str):
                raise ValueError(f"{field} must be a string")
        if canonical == "pasarguard":
            if not isinstance(core_id, int) or isinstance(core_id, bool) or core_id < 0:
                raise ValueError("core_id must be a non-negative integer")
        with self._lock:
            current = self.settings()
            list_key, default_key, next_key = _PANEL_STORAGE_KEYS[canonical]
            panels: list[dict] = current[list_key]
            used_ids = {int(panel["id"]) for panel in panels}
            panel_id = max(int(current.get(next_key) or 1), (max(used_ids) + 1) if used_ids else 1)
            while panel_id in used_ids:
                panel_id += 1
            cleaned_name = name.strip()[:64] or _default_panel_name(canonical, panel_id)
            record: dict[str, Any] = {
                "id": panel_id,
                "name": cleaned_name,
                "url": url.strip(),
                "username": username.strip(),
                "password": password,
            }
            if canonical == "pasarguard":
                record["core_id"] = int(core_id)
            panels = [*panels, record]
            current[next_key] = panel_id + 1
            default_id = int(current.get(default_key) or 0) or panel_id
            if default_id not in {p["id"] for p in panels}:
                default_id = panels[0]["id"]
            self._write_panel_state_locked(current, canonical, panels, default_id)
            return dict(record)

    def update_panel(self, kind: str, panel_id: Any, **fields: Any) -> Optional[dict]:
        canonical = _canonical_kind(kind)
        allowed = _PANEL_FIELDS[canonical]
        for field, value in fields.items():
            if field not in allowed:
                raise ValueError(f"unknown or unsupported panel field: {field!r}")
            if field == "core_id":
                if not isinstance(value, int) or isinstance(value, bool) or value < 0:
                    raise ValueError("core_id must be a non-negative integer")
            elif not isinstance(value, str):
                raise ValueError(f"{field} must be a string")
        if isinstance(panel_id, bool):
            return None
        try:
            wanted = int(panel_id)
        except (TypeError, ValueError):
            return None
        with self._lock:
            current = self.settings()
            list_key, default_key, _ = _PANEL_STORAGE_KEYS[canonical]
            panels = [dict(panel) for panel in current[list_key]]
            target = next((panel for panel in panels if panel["id"] == wanted), None)
            if target is None:
                return None
            for field, value in fields.items():
                if field == "name":
                    target["name"] = value.strip()[:64] or _default_panel_name(canonical, wanted)
                elif field == "url":
                    target["url"] = value.strip()
                elif field == "username":
                    target["username"] = value.strip()
                elif field == "password":
                    target["password"] = value
                elif field == "core_id":
                    target["core_id"] = int(value)
            default_id = int(current.get(default_key) or 0)
            self._write_panel_state_locked(current, canonical, panels, default_id)
            return dict(target)

    def remove_panel(self, kind: str, panel_id: Any) -> bool:
        canonical = _canonical_kind(kind)
        if isinstance(panel_id, bool):
            return False
        try:
            wanted = int(panel_id)
        except (TypeError, ValueError):
            return False
        with self._lock:
            current = self.settings()
            list_key, default_key, _ = _PANEL_STORAGE_KEYS[canonical]
            panels = [dict(panel) for panel in current[list_key]]
            remaining = [panel for panel in panels if panel["id"] != wanted]
            if len(remaining) == len(panels):
                return False
            default_id = int(current.get(default_key) or 0)
            if default_id == wanted:
                default_id = remaining[0]["id"] if remaining else 0
            self._write_panel_state_locked(current, canonical, remaining, default_id)
            return True

    def set_default_panel(self, kind: str, panel_id: Any) -> bool:
        canonical = _canonical_kind(kind)
        if isinstance(panel_id, bool):
            return False
        try:
            wanted = int(panel_id)
        except (TypeError, ValueError):
            return False
        with self._lock:
            current = self.settings()
            list_key, default_key, _ = _PANEL_STORAGE_KEYS[canonical]
            panels = [dict(panel) for panel in current[list_key]]
            if not any(panel["id"] == wanted for panel in panels):
                return False
            self._write_panel_state_locked(current, canonical, panels, wanted)
            return True

    def clear_panels(self, kind: str) -> None:
        canonical = _canonical_kind(kind)
        with self._lock:
            current = self.settings()
            _, _, next_key = _PANEL_STORAGE_KEYS[canonical]
            current[next_key] = 1
            self._write_panel_state_locked(current, canonical, [], 0)

    def panel_configured(self) -> bool:
        """True when at least one complete PasarGuard panel is configured."""
        return bool(self.configured_panels("pasarguard"))

    def panel_config(self) -> dict[str, Any]:
        """Legacy single-panel view: configuration of the default PasarGuard panel."""
        panel = self.default_panel("pasarguard")
        if panel is None:
            return {"url": "", "username": "", "password": "", "core_id": 0}
        return {
            "url": panel["url"],
            "username": panel["username"],
            "password": panel["password"],
            "core_id": int(panel.get("core_id") or 0),
        }

    def clear_panel(self) -> None:
        """Legacy helper: remove every PasarGuard panel."""
        self.clear_panels("pasarguard")

    def rebecca_panel_configured(self) -> bool:
        """True when at least one complete Rebecca panel is configured."""
        return bool(self.configured_panels("rebecca"))

    def rebecca_panel_config(self) -> dict[str, Any]:
        """Legacy single-panel view: configuration of the default Rebecca panel."""
        panel = self.default_panel("rebecca")
        if panel is None:
            return {"url": "", "username": "", "password": ""}
        return {
            "url": panel["url"],
            "username": panel["username"],
            "password": panel["password"],
        }

    def clear_rebecca_panel(self) -> None:
        """Legacy helper: remove every Rebecca panel."""
        self.clear_panels("rebecca")

    # ------------------------------------------------------------------ #
    # daily backup runtime state
    # ------------------------------------------------------------------ #

    def backup_state(self) -> dict[str, Any]:
        raw = self._read(self._backup_state_path, {})
        state = dict(BACKUP_STATE_DEFAULTS)
        if isinstance(raw, dict):
            for key in state:
                if key in raw:
                    state[key] = raw[key]
        for key in ("last_sent_at", "last_attempt_at", "last_size"):
            value = state.get(key)
            if isinstance(value, bool):
                state[key] = 0
            else:
                try:
                    state[key] = max(0, int(value or 0))
                except (TypeError, ValueError):
                    state[key] = 0
        for key in ("last_error", "last_file"):
            value = state.get(key)
            state[key] = value if isinstance(value, str) else ""
        return state

    def set_backup_state(self, **fields: Any) -> dict[str, Any]:
        with self._lock:
            state = self.backup_state()
            for key, value in fields.items():
                if key not in BACKUP_STATE_DEFAULTS:
                    raise KeyError(key)
                state[key] = value
            self._write(self._backup_state_path, state)
            return self.backup_state()

    # ------------------------------------------------------------------ #
    # pending installs waiting to be registered in a panel
    # ------------------------------------------------------------------ #

    def _last_install_path(self) -> str:
        return os.path.join(self.data_dir, "last_install.json")

    @staticmethod
    def _pending_key(chat_id: int, kind: str) -> str:
        if kind == "pasarguard":
            return str(int(chat_id))
        if kind == "rebecca":
            return f"{int(chat_id)}:rebecca"
        raise ValueError(f"unknown pending install kind: {kind!r}")

    def save_last_install(
        self, chat_id: int, record: dict, kind: str = "pasarguard"
    ) -> None:
        key = self._pending_key(chat_id, kind)
        with self._lock:
            current = self._read(self._last_install_path(), {})
            if not isinstance(current, dict):
                current = {}
            current[key] = record
            if len(current) > 20:
                keep = sorted(
                    current.items(),
                    key=lambda item: item[1].get("saved_at", 0)
                    if isinstance(item[1], dict)
                    else 0,
                )[-20:]
                current = dict(keep)
            self._write(self._last_install_path(), current)

    def pop_last_install(self, chat_id: int, kind: str = "pasarguard") -> None:
        key = self._pending_key(chat_id, kind)
        with self._lock:
            current = self._read(self._last_install_path(), {})
            if isinstance(current, dict) and key in current:
                del current[key]
                self._write(self._last_install_path(), current)

    def last_installs(self, kind: str = "pasarguard") -> dict[int, dict]:
        if kind not in ("pasarguard", "rebecca"):
            raise ValueError(f"unknown pending install kind: {kind!r}")
        raw = self._read(self._last_install_path(), {})
        if not isinstance(raw, dict):
            return {}
        result: dict[int, dict] = {}
        for key, value in raw.items():
            if not isinstance(value, dict):
                continue
            text = str(key)
            if kind == "pasarguard":
                if text.isdigit():
                    result[int(text)] = value
            else:
                suffix = ":rebecca"
                if text.endswith(suffix) and text[: -len(suffix)].isdigit():
                    result[int(text[: -len(suffix)])] = value
        return result

    # ------------------------------------------------------------------ #
    # saved servers
    # ------------------------------------------------------------------ #

    @staticmethod
    def server_key(host: str, port: int) -> str:
        return f"{host}:{int(port)}"

    def servers(self) -> dict[str, dict]:
        data = self._read(self._servers_path, {})
        if not isinstance(data, dict):
            return {}
        return {key: value for key, value in data.items() if isinstance(value, dict)}

    def get_server(self, key: str) -> Optional[dict]:
        return self.servers().get(key)

    def add_server(
        self,
        host: str,
        port: int,
        password: str,
        country: str = "",
        node_name: str = "",
    ) -> dict:
        """Create or refresh a saved server; unknown fields keep their value."""
        key = self.server_key(host, port)
        with self._lock:
            servers = self.servers()
            existing = servers.get(key, {})
            record = {
                **existing,
                "host": host,
                "ssh_port": int(port),
                "password": password or existing.get("password", ""),
                "country": country or existing.get("country", ""),
                "node_name": node_name or existing.get("node_name", ""),
                "added_at": existing.get("added_at") or int(time.time()),
                "updated_at": int(time.time()),
            }
            record.pop("label", None)  # labels were removed from the UI
            servers[key] = record
            self._write(self._servers_path, servers)
            return record

    def update_server(self, key: str, **fields: Any) -> Optional[dict]:
        with self._lock:
            servers = self.servers()
            if key not in servers:
                return None
            for name, value in fields.items():
                if value is not None:
                    servers[key][name] = value
            servers[key]["updated_at"] = int(time.time())
            self._write(self._servers_path, servers)
            return servers[key]

    def remove_server(self, key: str) -> bool:
        with self._lock:
            servers = self.servers()
            if key not in servers:
                return False
            del servers[key]
            self._write(self._servers_path, servers)
        self.clear_monitor_state(key)
        return True

    # ------------------------------------------------------------------ #
    # monitoring: per-server thresholds + runtime state
    # ------------------------------------------------------------------ #

    def monitor_enabled(self, key: str) -> bool:
        record = self.get_server(key) or {}
        monitor = record.get("monitor") or {}
        return bool(monitor.get("enabled", True))

    def thresholds(self, key: str) -> dict[str, float]:
        """Return the effective limits: per-server overrides on top of settings."""
        settings = self.settings()
        record = self.get_server(key) or {}
        overrides = record.get("monitor") or {}
        result: dict[str, float] = {}
        for metric in METRICS:
            raw = overrides.get(metric)
            if isinstance(raw, (int, float)) and not isinstance(raw, bool) and raw > 0:
                result[metric] = float(raw)
            else:
                result[metric] = float(settings[f"alert_{metric}"])
        return result

    def set_server_monitor(self, key: str, **fields: Any) -> Optional[dict]:
        """Update the 'monitor' block of one server (enabled / cpu / mem / disk / load)."""
        with self._lock:
            servers = self.servers()
            if key not in servers:
                return None
            monitor = servers[key].get("monitor")
            monitor = dict(monitor) if isinstance(monitor, dict) else {}
            monitor.update(fields)
            servers[key]["monitor"] = monitor
            servers[key]["updated_at"] = int(time.time())
            self._write(self._servers_path, servers)
            return servers[key]

    def monitor_state(self) -> dict[str, dict]:
        data = self._read(self._monitor_path, {})
        if not isinstance(data, dict):
            return {}
        return {key: value for key, value in data.items() if isinstance(value, dict)}

    def get_monitor_state(self, key: str) -> dict:
        return self.monitor_state().get(key, {})

    def set_monitor_state(self, key: str, state: dict) -> None:
        with self._lock:
            current = self.monitor_state()
            current[key] = state
            self._write(self._monitor_path, current)

    def clear_monitor_state(self, key: str) -> None:
        with self._lock:
            current = self.monitor_state()
            if key in current:
                del current[key]
                self._write(self._monitor_path, current)

    # ------------------------------------------------------------------ #
    # install history
    # ------------------------------------------------------------------ #

    def history(self, limit: int = 10) -> list[dict]:
        data = self._read(self._history_path, [])
        if not isinstance(data, list):
            return []
        return list(reversed(data[-max(1, limit) :]))

    def add_history(self, entry: dict) -> None:
        with self._lock:
            data = self._read(self._history_path, [])
            if not isinstance(data, list):
                data = []
            record = {"ts": int(time.time()), **entry}
            data.append(record)
            self._write(self._history_path, data[-200:])

    # ------------------------------------------------------------------ #
    # log file helpers
    # ------------------------------------------------------------------ #

    def log_tail(self, lines: int = 150) -> str:
        try:
            with open(self.log_path, "r", encoding="utf-8", errors="replace") as fh:
                content = fh.readlines()
        except OSError:
            return ""
        return "".join(content[-lines:])
