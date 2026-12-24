"""Project + data backups for the PasarGuard / Rebecca node installer bot.

A backup is a single ZIP archive containing:
  * the project files at the archive root (``bot.py``, ``storage.py``, docs, ...
    and ``.env`` when present)
  * selected runtime data files under ``data/`` (admins, settings, servers,
    pending installs, monitor state, install history)
  * ``manifest.json`` with the format/version, creation time and SHA-256 +
    size of every other archive entry.

Runtime-only files (``data/backups``, ``data/backup_state.json``, ``bot.log``,
venv, caches) are deliberately excluded.  Archives contain credentials, so
they are created with mode 0600.

Restore validates the archive *before* touching the project: format/version,
safe relative paths, allowed file names, size limits, manifest SHA-256 and
size, JSON data files and Python syntax.  A safety backup of the current
project is then created and every file is written atomically.
"""

from __future__ import annotations

import hashlib
import io
import json
import os
import re
import tempfile
import time
import zipfile
from dataclasses import dataclass, field
from datetime import datetime, timezone
from typing import Any, BinaryIO, Optional, Union

BACKUP_FORMAT = "pg-node-bot-backup"
BACKUP_VERSION = 1
MANIFEST_NAME = "manifest.json"
BACKUP_PREFIX = "pg-node-bot-backup-"
BACKUP_SUFFIX = ".zip"

# Selected data files restored from / saved into an archive (not logs/backups).
DATA_FILES = (
    "admins.json",
    "settings.json",
    "servers.json",
    "last_install.json",
    "monitor_state.json",
    "history.json",
)
# Project files that every restorable backup must contain.
REQUIRED_FILES = (
    "bot.py",
    "storage.py",
    "ssh_runner.py",
    "monitor.py",
    "panel.py",
    "rebecca_panel.py",
    "backup.py",
    "requirements.txt",
)
ROOT_FILE_RE = re.compile(
    r"^(?:[A-Za-z0-9_.-]+\.(?:py|md|txt|sh|service)|\.env|\.env\.example|\.gitignore)$"
)

MAX_FILES = 300
MAX_FILE_BYTES = 8 * 1024 * 1024
MAX_TOTAL_BYTES = 40 * 1024 * 1024
MAX_ARCHIVE_BYTES = 25 * 1024 * 1024

Source = Union[str, bytes, bytearray, BinaryIO]


class BackupError(Exception):
    """Raised for any expected backup / restore failure (message is user safe)."""


@dataclass(slots=True)
class BackupInfo:
    path: str = ""
    filename: str = ""
    size: int = 0
    sha256: str = ""
    created_at: int = 0
    file_count: int = 0
    has_env: bool = False
    manifest: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class RestoreInfo:
    files_restored: list[str] = field(default_factory=list)
    data_files_restored: list[str] = field(default_factory=list)
    data_files_removed: list[str] = field(default_factory=list)
    safety_backup: str = ""
    manifest: dict[str, Any] = field(default_factory=dict)


def _allowed_path(name: str) -> bool:
    if not name or "\x00" in name or "\\" in name:
        return False
    if name.startswith("/") or name.endswith("/"):
        return False
    parts = name.split("/")
    if any(part in ("", ".", "..") for part in parts):
        return False
    if len(parts) == 1:
        return bool(ROOT_FILE_RE.match(name)) and name != MANIFEST_NAME
    if len(parts) == 2 and parts[0] == "data":
        return parts[1] in DATA_FILES
    return False


def _sha256(data: bytes) -> str:
    return hashlib.sha256(data).hexdigest()


def _iso_utc(timestamp: int) -> str:
    return datetime.fromtimestamp(timestamp, timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def _format_size(size: int) -> str:
    value = float(max(0, int(size)))
    for unit in ("B", "KB", "MB", "GB"):
        if value < 1024 or unit == "GB":
            return f"{value:.0f} {unit}" if unit == "B" else f"{value:.1f} {unit}"
        value /= 1024
    return f"{value:.1f} GB"


def create_backup(
    project_dir: str,
    data_dir: str,
    backup_dir: Optional[str] = None,
    now: Optional[float] = None,
    *,
    include_env: bool = True,
) -> BackupInfo:
    """Create a ZIP backup of the project sources plus selected data files."""
    project_dir = os.path.abspath(project_dir)
    data_dir = os.path.abspath(data_dir)
    backup_dir = os.path.abspath(backup_dir or os.path.join(data_dir, "backups"))
    created = int(now if now is not None else time.time())
    try:
        os.makedirs(backup_dir, exist_ok=True)
    except OSError as exc:
        raise BackupError(f"ساخت پوشه بکاپ ممکن نشد: {exc}") from exc

    files: dict[str, bytes] = {}
    try:
        root_names = sorted(os.listdir(project_dir))
    except OSError as exc:
        raise BackupError(f"خواندن پوشه پروژه ممکن نشد: {exc}") from exc
    for name in root_names:
        if name == ".env" and not include_env:
            continue
        if not _allowed_path(name):
            continue
        full = os.path.join(project_dir, name)
        if not os.path.isfile(full) or os.path.islink(full):
            continue
        try:
            with open(full, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise BackupError(f"خواندن فایل {name} ممکن نشد: {exc}") from exc
        if len(data) > MAX_FILE_BYTES:
            raise BackupError(f"فایل {name} برای بکاپ بیش از حد بزرگ است.")
        files[name] = data

    data_names: list[str] = []
    for name in DATA_FILES:
        full = os.path.join(data_dir, name)
        if not os.path.isfile(full) or os.path.islink(full):
            continue
        try:
            with open(full, "rb") as fh:
                data = fh.read(MAX_FILE_BYTES + 1)
        except OSError as exc:
            raise BackupError(f"خواندن فایل داده {name} ممکن نشد: {exc}") from exc
        if len(data) > MAX_FILE_BYTES:
            raise BackupError(f"فایل داده {name} برای بکاپ بیش از حد بزرگ است.")
        files[f"data/{name}"] = data
        data_names.append(name)

    missing = [name for name in REQUIRED_FILES if name not in files]
    if missing:
        raise BackupError(
            "فایل‌های اصلی پروژه برای بکاپ پیدا نشد: " + "، ".join(missing)
        )
    total = sum(len(value) for value in files.values())
    if total > MAX_TOTAL_BYTES or len(files) > MAX_FILES:
        raise BackupError("حجم یا تعداد فایل‌های بکاپ بیش از حد مجاز است.")

    manifest: dict[str, Any] = {
        "format": BACKUP_FORMAT,
        "version": BACKUP_VERSION,
        "created_at": created,
        "created_at_iso": _iso_utc(created),
        "files": {
            name: {"sha256": _sha256(data), "size": len(data)}
            for name, data in sorted(files.items())
        },
        "data_files": data_names,
        "has_env": ".env" in files,
    }
    manifest_bytes = json.dumps(
        manifest, ensure_ascii=False, indent=2, sort_keys=True
    ).encode("utf-8")

    stamp = datetime.fromtimestamp(created, timezone.utc).strftime("%Y%m%d-%H%M%S")
    base_name = f"{BACKUP_PREFIX}{stamp}"
    filename = f"{base_name}{BACKUP_SUFFIX}"
    counter = 1
    while os.path.exists(os.path.join(backup_dir, filename)):
        filename = f"{base_name}-{counter}{BACKUP_SUFFIX}"
        counter += 1
    final_path = os.path.join(backup_dir, filename)

    fd, tmp_path = tempfile.mkstemp(dir=backup_dir, prefix=".backup-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as raw:
            with zipfile.ZipFile(raw, "w", compression=zipfile.ZIP_DEFLATED, compresslevel=9) as zf:
                zf.writestr(MANIFEST_NAME, manifest_bytes)
                for name in sorted(files):
                    zf.writestr(name, files[name])
            raw.flush()
            os.fsync(raw.fileno())
        os.chmod(tmp_path, 0o600)
        os.replace(tmp_path, final_path)
    except OSError as exc:
        raise BackupError(f"نوشتن فایل بکاپ ممکن نشد: {exc}") from exc
    finally:
        if os.path.exists(tmp_path):
            try:
                os.unlink(tmp_path)
            except OSError:
                pass

    try:
        with open(final_path, "rb") as fh:
            archive_bytes = fh.read()
    except OSError as exc:
        raise BackupError(f"خواندن فایل بکاپ ساخته‌شده ممکن نشد: {exc}") from exc
    return BackupInfo(
        path=final_path,
        filename=filename,
        size=len(archive_bytes),
        sha256=_sha256(archive_bytes),
        created_at=created,
        file_count=len(files),
        has_env=bool(manifest["has_env"]),
        manifest=manifest,
    )


def _read_source(source: Source) -> tuple[bytes, str]:
    """Return (archive bytes, source path if it came from a file)."""
    path = ""
    try:
        if isinstance(source, (bytes, bytearray)):
            raw = bytes(source)
        elif isinstance(source, (str, os.PathLike)):
            path = os.fspath(source)
            size = os.path.getsize(path)
            if size > MAX_ARCHIVE_BYTES:
                raise BackupError("حجم فایل بکاپ بیش از حد مجاز است.")
            with open(path, "rb") as fh:
                raw = fh.read(MAX_ARCHIVE_BYTES + 1)
        else:
            raw = source.read(MAX_ARCHIVE_BYTES + 1)
            if not isinstance(raw, (bytes, bytearray)):
                raise BackupError("فایل بکاپ قابل خواندن نیست.")
            raw = bytes(raw)
    except BackupError:
        raise
    except OSError as exc:
        raise BackupError(f"خواندن فایل بکاپ ممکن نشد: {exc}") from exc
    if len(raw) > MAX_ARCHIVE_BYTES:
        raise BackupError("حجم فایل بکاپ بیش از حد مجاز است.")
    if not raw:
        raise BackupError("فایل بکاپ خالی است.")
    return raw, path


def _read_member_limited(zf: zipfile.ZipFile, info: zipfile.ZipInfo, limit: int) -> bytes:
    try:
        with zf.open(info, "r") as fh:
            data = fh.read(limit + 1)
    except (zipfile.BadZipFile, RuntimeError, OSError, NotImplementedError, ValueError) as exc:
        raise BackupError(f"خواندن «{info.filename}» از آرشیو ممکن نشد: {exc}") from exc
    if len(data) > limit:
        raise BackupError(f"محتوای «{info.filename}» از محدودیت حجم بیشتر است.")
    return data


def _validate_archive(source: Source) -> tuple[BackupInfo, dict[str, bytes], dict[str, Any]]:
    raw, path = _read_source(source)
    archive_sha = _sha256(raw)
    try:
        zf = zipfile.ZipFile(io.BytesIO(raw), "r")
    except zipfile.BadZipFile as exc:
        raise BackupError("فایل انتخاب‌شده یک آرشیو ZIP معتبر نیست.") from exc

    with zf:
        infos = zf.infolist()
        if len(infos) > MAX_FILES + 1:
            raise BackupError("تعداد فایل‌های داخل بکاپ بیش از حد مجاز است.")
        seen: set[str] = set()
        by_name: dict[str, zipfile.ZipInfo] = {}
        total_declared = 0
        for info in infos:
            name = info.filename
            if name in seen:
                raise BackupError(f"فایل تکراری در آرشیو بکاپ: {name}")
            seen.add(name)
            if info.flag_bits & 0x1:
                raise BackupError("آرشیو بکاپ رمزگذاری‌شده پشتیبانی نمی‌شود.")
            if name.endswith("/") or info.is_dir():
                raise BackupError(f"پوشه در آرشیو بکاپ مجاز نیست: {name}")
            if name != MANIFEST_NAME and not _allowed_path(name):
                raise BackupError(f"مسیر غیرمجاز در آرشیو بکاپ: {name}")
            if info.file_size > MAX_FILE_BYTES:
                raise BackupError(f"فایل «{name}» در بکاپ بیش از حد بزرگ است.")
            total_declared += int(info.file_size)
            if total_declared > MAX_TOTAL_BYTES:
                raise BackupError("حجم باز‌شده بکاپ بیش از حد مجاز است.")
            by_name[name] = info
        if MANIFEST_NAME not in by_name:
            raise BackupError("فایل manifest.json در بکاپ وجود ندارد.")
        manifest_info = by_name[MANIFEST_NAME]
        manifest_raw = _read_member_limited(zf, manifest_info, MAX_FILE_BYTES)
        if manifest_info.file_size not in (0, len(manifest_raw)):
            raise BackupError("اندازه manifest.json با محتوای آن یکسان نیست.")
        try:
            manifest = json.loads(manifest_raw.decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupError("فایل manifest.json در بکاپ JSON معتبر نیست.") from exc
        if not isinstance(manifest, dict):
            raise BackupError("ساختار manifest.json در بکاپ معتبر نیست.")
        if manifest.get("format") != BACKUP_FORMAT:
            raise BackupError("این فایل، بکاپ ربات مدیریت نود نیست (format نامعتبر).")
        if manifest.get("version") != BACKUP_VERSION:
            raise BackupError(
                f"نسخه بکاپ ({manifest.get('version')!r}) با این نسخه ربات سازگار نیست."
            )
        manifest_files = manifest.get("files")
        if not isinstance(manifest_files, dict) or not manifest_files:
            raise BackupError("لیست فایل‌های manifest.json معتبر نیست.")
        actual_names = set(by_name) - {MANIFEST_NAME}
        expected_names = set(manifest_files)
        if actual_names != expected_names:
            missing = expected_names - actual_names
            extra = actual_names - expected_names
            details = []
            if missing:
                details.append("کمبود: " + "، ".join(sorted(missing)[:5]))
            if extra:
                details.append("اضافه: " + "، ".join(sorted(extra)[:5]))
            raise BackupError(
                "فهرست فایل‌های بکاپ با manifest.json یکسان نیست"
                + (f" ({'؛ '.join(details)})" if details else "")
            )
        missing_required = [name for name in REQUIRED_FILES if name not in expected_names]
        if missing_required:
            raise BackupError(
                "فایل‌های اصلی در بکاپ وجود ندارند: " + "، ".join(missing_required)
            )
        manifest_data = manifest.get("data_files")
        actual_data_files = sorted(
            name[len("data/"):] for name in actual_names if name.startswith("data/")
        )
        if (
            not isinstance(manifest_data, list)
            or any(not isinstance(item, str) for item in manifest_data)
            or sorted(manifest_data) != actual_data_files
        ):
            raise BackupError("فهرست فایل‌های داده در manifest.json معتبر نیست.")
        manifest_has_env = manifest.get("has_env")
        if (
            not isinstance(manifest_has_env, bool)
            or manifest_has_env != (".env" in actual_names)
        ):
            raise BackupError("وضعیت فایل .env در manifest.json معتبر نیست.")

        files: dict[str, bytes] = {}
        actual_total = 0
        for name in sorted(expected_names):
            expected = manifest_files.get(name)
            if not isinstance(expected, dict):
                raise BackupError(f"اطلاعات manifest برای «{name}» معتبر نیست.")
            expected_sha = expected.get("sha256")
            expected_size = expected.get("size")
            if (
                not isinstance(expected_sha, str)
                or len(expected_sha) != 64
                or any(ch not in "0123456789abcdef" for ch in expected_sha.lower())
            ):
                raise BackupError(f"هش SHA-256 در manifest برای «{name}» معتبر نیست.")
            if (
                not isinstance(expected_size, int)
                or isinstance(expected_size, bool)
                or expected_size < 0
            ):
                raise BackupError(f"اندازه فایل «{name}» در manifest معتبر نیست.")
            if not _allowed_path(name):
                raise BackupError(f"مسیر غیرمجاز در manifest بکاپ: {name}")
            info = by_name[name]
            data = _read_member_limited(zf, info, MAX_FILE_BYTES)
            actual_total += len(data)
            if actual_total > MAX_TOTAL_BYTES:
                raise BackupError("حجم باز‌شده بکاپ بیش از حد مجاز است.")
            if len(data) != expected_size:
                raise BackupError(f"اندازه فایل «{name}» با manifest یکسان نیست.")
            if _sha256(data) != expected_sha.lower():
                raise BackupError(f"هش SHA-256 فایل «{name}» با manifest یکسان نیست.")
            files[name] = data

    # Validate data files and Python syntax (still without touching the project).
    for name in ("admins.json", "settings.json", "servers.json", "last_install.json", "monitor_state.json", "history.json"):
        key = f"data/{name}"
        if key not in files:
            continue
        try:
            parsed = json.loads(files[key].decode("utf-8"))
        except (UnicodeDecodeError, json.JSONDecodeError) as exc:
            raise BackupError(f"فایل داده data/{name} در بکاپ JSON معتبر نیست.") from exc
        if name == "history.json":
            if not isinstance(parsed, list):
                raise BackupError("فایل داده data/history.json باید یک لیست JSON باشد.")
        elif not isinstance(parsed, dict):
            raise BackupError(f"فایل داده data/{name} باید یک شیء JSON باشد.")
    for name, data in files.items():
        if not name.endswith(".py"):
            continue
        try:
            source_text = data.decode("utf-8")
        except UnicodeDecodeError as exc:
            raise BackupError(f"فایل پایتون «{name}» کدگذاری UTF-8 معتبر ندارد.") from exc
        try:
            compile(source_text, name, "exec")
        except (SyntaxError, ValueError) as exc:
            raise BackupError(f"خطای سینتکس در فایل «{name}» بکاپ: {exc}") from exc

    created_at = manifest.get("created_at")
    if isinstance(created_at, bool) or not isinstance(created_at, int):
        created_at = 0
    info = BackupInfo(
        path=path,
        filename=os.path.basename(path) if path else "",
        size=len(raw),
        sha256=archive_sha,
        created_at=created_at,
        file_count=len(files),
        has_env=".env" in files,
        manifest=manifest,
    )
    return info, files, manifest


def inspect_backup(source: Source) -> BackupInfo:
    """Validate a backup archive and return its metadata without writing anything."""
    info, _files, _manifest = _validate_archive(source)
    return info


def restore_backup(
    source: Source,
    project_dir: str,
    data_dir: str,
    *,
    safety_dir: Optional[str] = None,
    now: Optional[float] = None,
) -> RestoreInfo:
    """Validate and restore a backup archive into project_dir/data_dir.

    A safety backup of the current state is written first (into safety_dir or
    data/backups) and returned in ``RestoreInfo.safety_backup``.  The caller is
    responsible for restarting the bot process afterwards.
    """
    info, files, manifest = _validate_archive(source)
    del info  # metadata only; files already validated
    project_dir = os.path.abspath(project_dir)
    data_dir = os.path.abspath(data_dir)
    backup_dir = os.path.abspath(safety_dir or os.path.join(data_dir, "backups"))

    # 1) safety backup of the current state (also validates the current project)
    try:
        safety = create_backup(project_dir, data_dir, backup_dir=backup_dir, now=now)
    except BackupError as exc:
        raise BackupError(f"ساخت بکاپ ایمنی از وضعیت فعلی ممکن نشد؛ بازیابی انجام نشد: {exc}") from exc

    # 2) write every restored file to a temp file next to its target first
    staged: list[tuple[str, str, int]] = []
    try:
        for name in sorted(files):
            data = files[name]
            if name.startswith("data/"):
                target = os.path.join(data_dir, name.split("/", 1)[1])
                mode = 0o600
            else:
                target = os.path.join(project_dir, name)
                mode = 0o600 if name == ".env" else (0o755 if name.endswith(".sh") else 0o644)
            parent = os.path.dirname(target) or "."
            os.makedirs(parent, exist_ok=True)
            fd, tmp_path = tempfile.mkstemp(dir=parent, prefix=".restore-", suffix=".tmp")
            try:
                with os.fdopen(fd, "wb") as fh:
                    fh.write(data)
                    fh.flush()
                    os.fsync(fh.fileno())
                os.chmod(tmp_path, mode)
            except Exception:
                try:
                    os.unlink(tmp_path)
                except OSError:
                    pass
                raise
            staged.append((tmp_path, target, mode))

        # 3) atomically swap every staged file into place
        for tmp_path, target, _mode in staged:
            os.replace(tmp_path, target)
        staged.clear()

        # 4) data files that were absent from the snapshot are removed so the
        #    restored state matches the backup exactly (backups/logs/state stay).
        removed: list[str] = []
        for name in DATA_FILES:
            if f"data/{name}" in files:
                continue
            target = os.path.join(data_dir, name)
            if os.path.isfile(target):
                try:
                    os.unlink(target)
                except OSError as exc:
                    raise BackupError(f"حذف فایل داده قدیمی {name} ممکن نشد: {exc}") from exc
                removed.append(name)
    except BackupError:
        raise
    except OSError as exc:
        raise BackupError(f"نوشتن فایل‌های بازیابی‌شده ممکن نشد: {exc}") from exc
    finally:
        for tmp_path, _target, _mode in staged:
            try:
                if os.path.exists(tmp_path):
                    os.unlink(tmp_path)
            except OSError:
                pass

    return RestoreInfo(
        files_restored=sorted(files),
        data_files_restored=[name for name in DATA_FILES if f"data/{name}" in files],
        data_files_removed=removed,
        safety_backup=safety.path,
        manifest=manifest,
    )


def prune_backups(backup_dir: str, keep: int) -> list[str]:
    """Delete old backups beyond the newest ``keep`` archives; return removed paths."""
    keep = max(1, int(keep))
    try:
        names = [
            name
            for name in os.listdir(backup_dir)
            if name.startswith(BACKUP_PREFIX) and name.endswith(BACKUP_SUFFIX)
        ]
    except FileNotFoundError:
        return []
    except OSError:
        return []
    entries: list[tuple[float, str]] = []
    for name in names:
        full = os.path.join(backup_dir, name)
        try:
            entries.append((os.stat(full).st_mtime, full))
        except OSError:
            continue
    entries.sort(key=lambda item: (item[0], os.path.basename(item[1])))
    removed: list[str] = []
    for _mtime, full in entries[:-keep]:
        try:
            os.unlink(full)
            removed.append(full)
        except OSError:
            continue
    return removed


def list_backup_files(backup_dir: str) -> list[dict[str, Any]]:
    """Return local backup archives (newest first) with basic stat info."""
    try:
        names = [
            name
            for name in os.listdir(backup_dir)
            if name.startswith(BACKUP_PREFIX) and name.endswith(BACKUP_SUFFIX)
        ]
    except OSError:
        return []
    result: list[dict[str, Any]] = []
    for name in names:
        full = os.path.join(backup_dir, name)
        try:
            stat = os.stat(full)
        except OSError:
            continue
        result.append(
            {
                "filename": name,
                "path": full,
                "size": int(stat.st_size),
                "mtime": int(stat.st_mtime),
            }
        )
    result.sort(key=lambda item: (item["mtime"], item["filename"]), reverse=True)
    return result
