"""Client for the PasarGuard panel REST API (v5).

Only the handful of calls the bot needs are implemented:

* ``login``        POST /api/admin/token          (username + password -> bearer token)
* ``create_node``  POST /api/node                 (register an installed node)
* ``modify_node``  PUT  /api/node/{id}            (replace an existing node in place)
* ``get_node``     GET  /api/node/{id}            (poll connection status)
* ``list_nodes``   GET  /api/nodes                (pick an existing node)

The panel requires a ``core_config_id`` when creating a node, but the bot
resolves it silently: it tries the core list endpoints, then the core ids used
by existing nodes, and finally falls back to core #1. Users never pick cores.

The panel commonly runs behind a self-signed TLS certificate on an IP address,
so certificate verification is disabled by default (same trust model as the
node's own self-signed gRPC certificate that the panel accepts).
"""

from __future__ import annotations

import asyncio
import json
import logging
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Optional
from urllib.parse import urlsplit, urlunsplit

import aiohttp

DEFAULT_TIMEOUT = 20
log = logging.getLogger(__name__)


class PanelError(Exception):
    """Any user-presentable failure while talking to the panel."""

    def __init__(self, message: str, status: Optional[int] = None, detail: str = "") -> None:
        super().__init__(message)
        self.status = status
        self.detail = detail


def normalize_panel_url(raw: str) -> str:
    """Return a clean base URL, keeping path prefixes such as ``/dashboard``.

    A pasted UI address like ``https://panel.example.com:8000/dashboard/`` is kept
    as-is (without the trailing slash), because some deployments expose the panel
    under a path prefix. A trailing ``/api`` is dropped since API paths are
    appended by the client.
    """
    url = (raw or "").strip()
    if not url:
        raise ValueError("آدرس پنل خالی است.")
    if "://" not in url:
        url = "https://" + url
    parts = urlsplit(url)
    scheme = parts.scheme.lower()
    if scheme not in ("http", "https"):
        raise ValueError("آدرس پنل باید با http:// یا https:// شروع شود.")
    if not parts.netloc or " " in parts.netloc:
        raise ValueError("آدرس پنل معتبر نیست.")
    path = parts.path.rstrip("/")
    if path.lower().endswith("/api"):
        path = path[: -len("/api")].rstrip("/")
    return urlunsplit((scheme, parts.netloc, path, "", ""))


def _api_candidate_bases(base_url: str) -> list[str]:
    """API roots to try for a configured panel URL.

    PasarGuard normally serves the API at the site root while the dashboard lives
    at ``/dashboard``. Some reverse proxies expose the whole panel under a path
    prefix instead (``/dashboard/api/...``). Try the configured address first and
    fall back to the site root, so either setup connects.
    """
    parts = urlsplit(base_url)
    origin = f"{parts.scheme}://{parts.netloc}"
    path = parts.path.rstrip("/")
    bases: list[str] = []
    if path:
        bases.append(base_url)
        if origin != base_url:
            bases.append(origin)
    else:
        bases.append(origin)
        dashboard_base = origin + "/dashboard"
        if dashboard_base not in bases:
            bases.append(dashboard_base)
    return bases


def _detail_from_body(text: str) -> str:
    """Pull FastAPI's ``detail`` out of an error body; fall back to raw text."""
    try:
        data = json.loads(text)
    except Exception:  # noqa: BLE001
        return text.strip()[:300]
    if isinstance(data, dict):
        detail = data.get("detail", data)
        if isinstance(detail, str):
            return detail[:300]
        if isinstance(detail, list):
            parts = []
            for item in detail[:4]:
                if isinstance(item, dict):
                    loc = ".".join(str(x) for x in (item.get("loc") or []))
                    msg = item.get("msg") or ""
                    parts.append(f"{loc}: {msg}" if loc else str(msg))
                else:
                    parts.append(str(item))
            return "; ".join(parts)[:300] or text[:300]
        if isinstance(detail, dict):
            parts = [f"{key}: {value}" for key, value in list(detail.items())[:6]]
            return "; ".join(parts)[:300] or text[:300]
        return str(detail)[:300]
    return text[:300]


@dataclass(slots=True)
class PanelNode:
    id: int
    name: str
    address: str
    port: int
    api_port: int
    status: str
    message: str = ""
    core_config_id: int = 0
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class PanelCore:
    id: int
    name: str
    type: str = ""


class PasarGuardPanel:
    def __init__(
        self,
        base_url: str,
        username: str,
        password: str,
        *,
        verify_ssl: bool = False,
        timeout: float = DEFAULT_TIMEOUT,
    ) -> None:
        self.base_url = normalize_panel_url(base_url)
        self.username = (username or "").strip()
        self.password = password or ""
        self.verify_ssl = verify_ssl
        self.timeout = timeout
        self._token: str = ""
        self._api_bases = _api_candidate_bases(self.base_url)
        self._api_base: str = ""
        self._core_config_id: int = 0

    # ------------------------------------------------------------------ #
    # HTTP plumbing
    # ------------------------------------------------------------------ #

    def _session(self) -> aiohttp.ClientSession:
        connector = aiohttp.TCPConnector(ssl=None if self.verify_ssl else False)
        return aiohttp.ClientSession(
            connector=connector,
            timeout=aiohttp.ClientTimeout(total=self.timeout),
        )

    async def _request(
        self,
        method: str,
        path: str,
        *,
        json_body: Any = None,
        form_body: Optional[dict[str, str]] = None,
        auth: bool = True,
        api_base: Optional[str] = None,
    ) -> Any:
        base = api_base or self._api_base or self._api_bases[0]
        headers: dict[str, str] = {"Accept": "application/json"}
        if auth and self._token:
            headers["Authorization"] = f"Bearer {self._token}"
        try:
            async with self._session() as session:
                async with session.request(
                    method,
                    base + path,
                    json=json_body,
                    data=form_body,
                    headers=headers,
                    ssl=None if self.verify_ssl else False,
                ) as resp:
                    text = await resp.text()
                    if resp.status >= 400:
                        detail = _detail_from_body(text)
                        raise PanelError(
                            f"پنل خطای HTTP {resp.status} برگرداند: {detail or resp.reason}",
                            status=resp.status,
                            detail=detail,
                        )
                    if not text:
                        return {}
                    try:
                        return json.loads(text)
                    except Exception:  # noqa: BLE001
                        return text
        except PanelError:
            raise
        except aiohttp.ClientConnectorCertificateError as exc:
            raise PanelError(
                "گواهی TLS پنل پذیرفته نشد "
                f"({exc}). اگر پنل روی IP با گواهی self-signed است از https استفاده کنید."
            ) from exc
        except aiohttp.ClientConnectorError as exc:
            raise PanelError(
                f"اتصال به پنل برقرار نشد ({base}): {exc}"
            ) from exc
        except asyncio.TimeoutError as exc:
            raise PanelError(f"پنل در {int(self.timeout)} ثانیه پاسخ نداد ({base}).") from exc
        except aiohttp.ClientError as exc:
            raise PanelError(f"خطای شبکه هنگام ارتباط با پنل: {exc}") from exc

    # ------------------------------------------------------------------ #
    # API calls
    # ------------------------------------------------------------------ #

    async def login(self) -> str:
        """Authenticate with username/password and cache the bearer token.

        Tries the configured URL (including any path prefix such as ``/dashboard``)
        first, then the site root, so both root-mounted and path-prefixed panels work.
        """
        if not self.username or not self.password:
            raise PanelError("نام کاربری یا رمز پنل تنظیم نشده است.")
        self._token = ""
        candidates = list(self._api_bases)
        if self._api_base in candidates:
            candidates.remove(self._api_base)
            candidates.insert(0, self._api_base)
        last_error: Optional[PanelError] = None
        auth_error: Optional[PanelError] = None
        not_token_error: Optional[PanelError] = None
        for base in candidates:
            url = base + "/api/admin/token"
            try:
                data = await self._request(
                    "POST",
                    "/api/admin/token",
                    form_body={"username": self.username, "password": self.password},
                    auth=False,
                    api_base=base,
                )
            except PanelError as exc:
                last_error = exc
                if exc.status == 401 and auth_error is None:
                    auth_error = exc
                # Network/TLS failures affect the whole host; stop early.
                if exc.status is None:
                    raise
                # 404/405/401 and similar: this prefix did not work, try the next.
                log.debug("panel API probe failed at %s: HTTP %s", url, exc.status)
                continue
            token = ""
            if isinstance(data, dict):
                token = str(data.get("access_token") or "")
            if token:
                self._token = token
                self._api_base = base
                log.info("panel API base detected: %s", base)
                return token
            not_token_error = PanelError(
                f"پاسخی از API پنل دریافت نشد ({url})؛ آدرس پنل، نام کاربری و رمز را بررسی کنید."
            )
        if auth_error is not None:
            raise PanelError(
                f"نام کاربری یا رمز پنل اشتباه است ({auth_error.detail or auth_error}).",
                status=401,
                detail=auth_error.detail,
            ) from auth_error
        if not_token_error is not None and last_error is None:
            raise not_token_error
        if last_error is not None:
            raise PanelError(
                f"اتصال به API پنل ناموفق بود ({self.base_url}): {last_error}",
                status=last_error.status,
                detail=last_error.detail,
            ) from last_error
        if not_token_error is not None:
            raise not_token_error
        raise PanelError("اتصال به API پنل ناموفق بود؛ آدرس پنل را بررسی کنید.")

    async def _authed(self, method: str, path: str, **kwargs: Any) -> Any:
        if not self._token:
            await self.login()
        try:
            return await self._request(method, path, **kwargs)
        except PanelError as exc:
            if exc.status == 401:
                # Token expired (or panel restarted with a new secret): log in again once.
                await self.login()
                return await self._request(method, path, **kwargs)
            raise

    async def list_cores(self) -> list[PanelCore]:
        """List core configs, supporting both old and new panel API paths.

        PasarGuard >= 5.6 / newer builds expose ``GET /api/cores/simple``; older
        builds use ``GET /api/core/s/simple``.
        """
        data: Any = None
        errors: list[PanelError] = []
        for path in ("/api/cores/simple", "/api/core/s/simple"):
            try:
                data = await self._authed("GET", path)
                break
            except PanelError as exc:
                errors.append(exc)
                if exc.status is None:
                    raise
                log.debug("core list endpoint %s failed: HTTP %s", path, exc.status)
        if data is None and errors:
            # Prefer a real permission error over a 404 from the other endpoint.
            picked = next((e for e in errors if e.status == 403), errors[0])
            raise picked
        cores: list[PanelCore] = []
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("cores") or data.get("items") or []
        else:
            items = []
        for item in items:
            if not isinstance(item, dict):
                continue
            try:
                cores.append(
                    PanelCore(
                        id=int(item.get("id")),
                        name=str(item.get("name") or f"core-{item.get('id')}"),
                        type=str(item.get("type") or ""),
                    )
                )
            except (TypeError, ValueError):
                continue
        return cores

    async def infer_core_ids(self) -> list[int]:
        """Return core_config_id values used by existing nodes, most common first.

        Useful when the panel admin is not allowed to read core configs but can
        read nodes (newer panels have separate ``cores.read_simple`` permission).
        """
        nodes = await self.list_nodes()
        counts = Counter(node.core_config_id for node in nodes if node.core_config_id > 0)
        return [cid for cid, _ in counts.most_common()]

    async def list_nodes(self) -> list[PanelNode]:
        data = await self._authed("GET", "/api/nodes")
        nodes: list[PanelNode] = []
        if isinstance(data, dict):
            for item in data.get("nodes") or []:
                node = _node_from_dict(item)
                if node:
                    nodes.append(node)
        return nodes

    async def core_id_candidates(self) -> list[int]:
        """Core ids to try, without ever asking the user.

        Order: cores from the core-list endpoints (if readable), then core ids
        used by existing nodes (newer panels may deny ``cores.read_simple``),
        then a final fallback of ``1``.
        """
        ids: list[int] = []
        try:
            cores = await self.list_cores()
        except PanelError:
            cores = []
        for core in cores:
            if core.id > 0 and core.id not in ids:
                ids.append(core.id)
        if not ids:
            try:
                for cid in await self.infer_core_ids():
                    if cid > 0 and cid not in ids:
                        ids.append(cid)
            except PanelError:
                pass
        if not ids:
            ids.append(1)
        return ids

    async def resolve_core_config_id(self) -> int:
        """Pick a usable ``core_config_id`` automatically."""
        if self._core_config_id > 0:
            return self._core_config_id
        return (await self.core_id_candidates())[0]

    async def _post_node(self, payload: dict[str, Any]) -> PanelNode:
        # PasarGuard's node router has prefix /api/node with POST "" -> /api/node.
        # Fall back to the plural path only if a deployment rejects it.
        try:
            data = await self._authed("POST", "/api/node", json_body=payload)
        except PanelError as exc:
            if exc.status not in (404, 405):
                raise
            log.debug("POST /api/node not allowed (HTTP %s); trying /api/nodes", exc.status)
            data = await self._authed("POST", "/api/nodes", json_body=payload)
        node = _node_from_dict(data) if isinstance(data, dict) else None
        if node is None:
            raise PanelError("پنل پاسخی غیرمنتظره داد؛ نود ثبت شد ولی شناسه‌اش خوانده نشد.")
        return node

    async def create_node(
        self,
        *,
        name: str,
        address: str,
        port: int,
        api_port: int,
        server_ca: str,
        api_key: str,
        core_config_id: Optional[int] = None,
        connection_type: str = "grpc",
        keep_alive: int = 60,
        usage_coefficient: float = 1.0,
    ) -> PanelNode:
        payload: dict[str, Any] = {
            "name": name,
            "address": address,
            "port": int(port),
            "api_port": int(api_port),
            "usage_coefficient": float(usage_coefficient),
            "connection_type": connection_type,
            "server_ca": server_ca.strip(),
            "keep_alive": int(keep_alive),
            "api_key": api_key,
        }
        if core_config_id is not None and int(core_config_id) > 0:
            payload["core_config_id"] = int(core_config_id)
            node = await self._post_node(payload)
            self._core_config_id = int(core_config_id)
            return node

        # No core chosen (the normal path): resolve silently and retry only if
        # the panel rejects the chosen core id.
        candidates = list(self._core_config_id > 0 and [self._core_config_id] or [])
        for cid in await self.core_id_candidates():
            if cid not in candidates:
                candidates.append(cid)
        last_error: Optional[PanelError] = None
        for cid in candidates:
            payload["core_config_id"] = cid
            try:
                node = await self._post_node(payload)
                self._core_config_id = cid
                log.info("panel node created; auto-resolved core_config_id=%s", cid)
                return node
            except PanelError as exc:
                detail = f"{exc.detail or ''} {exc}".lower()
                if exc.status in (400, 422) and "core" in detail:
                    last_error = exc
                    log.debug("core_config_id %s rejected by panel: %s", cid, exc)
                    continue
                raise
        if last_error is not None:
            raise last_error
        raise PanelError("پنل core مناسبی برای ثبت نود نپذیرفت.")

    async def modify_node(
        self,
        node_id: int,
        *,
        name: Optional[str] = None,
        address: Optional[str] = None,
        port: Optional[int] = None,
        api_port: Optional[int] = None,
        server_ca: Optional[str] = None,
        api_key: Optional[str] = None,
        connection_type: Optional[str] = None,
        keep_alive: Optional[int] = None,
        core_config_id: Optional[int] = None,
        usage_coefficient: Optional[float] = None,
        status: Optional[str] = None,
    ) -> PanelNode:
        """Update an existing node in place; omitted fields are preserved."""
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if address is not None:
            payload["address"] = address
        if port is not None:
            payload["port"] = int(port)
        if api_port is not None:
            payload["api_port"] = int(api_port)
        if server_ca is not None:
            payload["server_ca"] = server_ca.strip()
        if api_key is not None:
            payload["api_key"] = api_key
        if connection_type is not None:
            payload["connection_type"] = connection_type
        if keep_alive is not None:
            payload["keep_alive"] = int(keep_alive)
        if core_config_id is not None:
            payload["core_config_id"] = int(core_config_id)
        if usage_coefficient is not None:
            payload["usage_coefficient"] = float(usage_coefficient)
        if status is not None:
            payload["status"] = status
        if not payload:
            raise PanelError("هیچ تغییری برای ارسال به پنل مشخص نشده است.")
        data = await self._authed(
            "PUT", f"/api/node/{int(node_id)}", json_body=payload
        )
        node = _node_from_dict(data) if isinstance(data, dict) else None
        if node is None:
            raise PanelError(
                "پنل پاسخی غیرمنتظره داد؛ نود تغییر کرد ولی مشخصاتش خوانده نشد."
            )
        return node

    async def get_node(self, node_id: int) -> Optional[PanelNode]:
        data = await self._authed("GET", f"/api/node/{int(node_id)}")
        return _node_from_dict(data) if isinstance(data, dict) else None

    async def wait_connected(self, node_id: int, timeout: float = 15.0) -> Optional[PanelNode]:
        """Poll the node briefly until the panel reports it connected (or timeout)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        last: Optional[PanelNode] = None
        while True:
            try:
                node = await self.get_node(node_id)
                if node is not None:
                    last = node
                    if node.status == "connected":
                        return node
            except PanelError:
                pass
            if loop.time() >= deadline:
                return last
            await asyncio.sleep(2.0)


def _node_from_dict(data: dict[str, Any]) -> Optional[PanelNode]:
    try:
        node_id = int(data.get("id"))
    except (TypeError, ValueError):
        return None
    return PanelNode(
        id=node_id,
        name=str(data.get("name") or ""),
        address=str(data.get("address") or ""),
        port=int(data.get("port") or 0),
        api_port=int(data.get("api_port") or 0),
        status=str(data.get("status") or ""),
        message=str(data.get("message") or ""),
        core_config_id=int(data.get("core_config_id") or 0),
        raw=data,
    )
