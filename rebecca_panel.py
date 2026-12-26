"""Client for the Rebecca panel REST API.

Only the handful of calls the bot needs are implemented:

* ``login``        POST /api/admin/token          (username + password -> bearer token)
* ``create_pending_certificate`` POST /api/node/certificate/new
                                                  (panel-generated node cert/key + one-time token)
* ``create_node``  POST /api/node                 (register an installed node)
* ``update_node``  PUT  /api/node/{id}            (replace an existing node in place)
* ``get_node``     GET  /api/node/{id}            (poll connection status)
* ``list_nodes``   GET  /api/nodes                (inspect registered nodes + node cert)

Rebecca stores a node's certificate and private key as a matching pair and uses
that same pair both as the pinned server certificate and as the client
certificate when it connects directly to the node. The bot can either send the
certificate + private key generated on the node itself or let the panel generate
a pending pair and register the node with its one-time ``certificate_token``.

Rebecca panels often run behind a self-signed TLS certificate on an IP address,
so certificate verification is disabled by default, matching the PasarGuard
client and the panel's own certificate pinning model.
"""

from __future__ import annotations

import asyncio
import json
import logging
from dataclasses import dataclass, field
from typing import Any, Optional

import aiohttp

from panel import (
    DEFAULT_TIMEOUT,
    PanelError,
    _api_candidate_bases,
    _detail_from_body,
    normalize_panel_url,
)

log = logging.getLogger(__name__)


@dataclass(slots=True)
class RebeccaPanelNode:
    id: int
    name: str
    address: str
    service_port: int
    api_port: int
    status: str
    message: str = ""
    certificate: str = ""
    certificate_key: str = ""
    raw: dict[str, Any] = field(default_factory=dict)


@dataclass(slots=True)
class RebeccaPendingCertificate:
    certificate: str
    certificate_key: str
    certificate_token: str


class RebeccaPanel:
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
                    headers=headers,
                    ssl=None if self.verify_ssl else False,
                ) as resp:
                    text = await resp.text()
                    if resp.status >= 400:
                        detail = _detail_from_body(text)
                        raise PanelError(
                            f"پنل Rebecca خطای HTTP {resp.status} برگرداند: "
                            f"{detail or resp.reason}",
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
                "گواهی TLS پنل Rebecca پذیرفته نشد "
                f"({exc}). اگر پنل روی IP با گواهی self-signed است از https استفاده کنید."
            ) from exc
        except aiohttp.ClientConnectorError as exc:
            raise PanelError(
                f"اتصال به پنل Rebecca برقرار نشد ({base}): {exc}"
            ) from exc
        except asyncio.TimeoutError as exc:
            raise PanelError(
                f"پنل Rebecca در {int(self.timeout)} ثانیه پاسخ نداد ({base})."
            ) from exc
        except aiohttp.ClientError as exc:
            raise PanelError(f"خطای شبکه هنگام ارتباط با پنل Rebecca: {exc}") from exc

    # ------------------------------------------------------------------ #
    # API calls
    # ------------------------------------------------------------------ #

    async def login(self) -> str:
        """Authenticate with username/password and cache the bearer token.

        Tries the configured URL (including any path prefix such as ``/dashboard``)
        first, then the site root, so both root-mounted and path-prefixed panels work.
        """
        if not self.username or not self.password:
            raise PanelError("نام کاربری یا رمز پنل Rebecca تنظیم نشده است.")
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
                    json_body={"username": self.username, "password": self.password},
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
                log.debug("Rebecca panel API probe failed at %s: HTTP %s", url, exc.status)
                continue
            token = ""
            if isinstance(data, dict):
                token = str(data.get("access_token") or "")
            if token:
                self._token = token
                self._api_base = base
                log.info("Rebecca panel API base detected: %s", base)
                return token
            not_token_error = PanelError(
                f"پاسخی از API پنل Rebecca دریافت نشد ({url})؛ "
                "آدرس پنل، نام کاربری و رمز را بررسی کنید."
            )
        if auth_error is not None:
            raise PanelError(
                f"نام کاربری یا رمز پنل Rebecca اشتباه است "
                f"({auth_error.detail or auth_error}).",
                status=401,
                detail=auth_error.detail,
            ) from auth_error
        if not_token_error is not None and last_error is None:
            raise not_token_error
        if last_error is not None:
            raise PanelError(
                f"اتصال به API پنل Rebecca ناموفق بود ({self.base_url}): {last_error}",
                status=last_error.status,
                detail=last_error.detail,
            ) from last_error
        if not_token_error is not None:
            raise not_token_error
        raise PanelError("اتصال به API پنل Rebecca ناموفق بود؛ آدرس پنل را بررسی کنید.")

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

    async def list_nodes(self) -> list[RebeccaPanelNode]:
        data = await self._authed("GET", "/api/nodes")
        if isinstance(data, list):
            items = data
        elif isinstance(data, dict):
            items = data.get("nodes") or data.get("items") or []
        else:
            items = []
        nodes: list[RebeccaPanelNode] = []
        for item in items:
            if not isinstance(item, dict):
                continue
            node = _node_from_dict(item)
            if node is not None:
                nodes.append(node)
        return nodes

    async def create_pending_certificate(self) -> RebeccaPendingCertificate:
        """Ask the panel to generate a node certificate pair (30 min TTL).

        The returned ``certificate_token`` can be sent to ``POST /api/node``
        instead of the certificate and key; the panel stores the same pair on
        the new node and consumes the token.
        """
        data = await self._authed("POST", "/api/node/certificate/new", json_body={})
        if not isinstance(data, dict):
            raise PanelError(
                "پنل Rebecca برای دریافت گواهی موقت پاسخ معتبری برنگرداند."
            )
        certificate = str(data.get("certificate") or "").strip()
        certificate_key = str(data.get("certificate_key") or "").strip()
        certificate_token = str(data.get("certificate_token") or "").strip()
        if not certificate or not certificate_key or not certificate_token:
            raise PanelError(
                "پنل Rebecca گواهی موقت، کلید خصوصی یا توکن گواهی را برنگرداند؛ "
                "نسخه پنل باید از «دریافت گواهی از پنل» پشتیبانی کند."
            )
        return RebeccaPendingCertificate(
            certificate=certificate,
            certificate_key=certificate_key,
            certificate_token=certificate_token,
        )

    async def create_node(
        self,
        *,
        name: str,
        address: str,
        port: int,
        api_port: int,
        certificate: str = "",
        certificate_key: str = "",
        certificate_token: str = "",
        usage_coefficient: float = 1.0,
    ) -> RebeccaPanelNode:
        certificate = (certificate or "").strip()
        certificate_key = (certificate_key or "").strip()
        certificate_token = (certificate_token or "").strip()
        if certificate_token:
            certificate = ""
            certificate_key = ""
        elif not certificate or not certificate_key:
            raise PanelError(
                "گواهی یا کلید خصوصی نود برای ثبت در پنل Rebecca در دسترس نیست."
            )
        payload: dict[str, Any] = {
            "name": name,
            "address": address,
            "port": int(port),
            "control_port": int(port),
            "api_port": int(api_port),
            "usage_coefficient": float(usage_coefficient),
            "proxy_enabled": False,
        }
        if certificate_token:
            payload["certificate_token"] = certificate_token
        else:
            payload["certificate"] = certificate
            payload["certificate_key"] = certificate_key
        data = await self._authed("POST", "/api/node", json_body=payload)
        node = _node_from_dict(data) if isinstance(data, dict) else None
        if node is None:
            raise PanelError(
                "پنل Rebecca پاسخی غیرمنتظره داد؛ نود ثبت شد ولی شناسه‌اش خوانده نشد."
            )
        return node

    async def update_node(
        self,
        node_id: int,
        *,
        name: Optional[str] = None,
        address: Optional[str] = None,
        port: Optional[int] = None,
        api_port: Optional[int] = None,
    ) -> RebeccaPanelNode:
        """Update an existing node in place; omitted fields are preserved.

        Rebecca's ``PUT /api/node/{id}`` does not accept a certificate or key,
        so the certificate pair stored on the node is intentionally untouched.
        """
        payload: dict[str, Any] = {}
        if name is not None:
            payload["name"] = name
        if address is not None:
            payload["address"] = address
        if port is not None:
            payload["port"] = int(port)
            payload["control_port"] = int(port)
        if api_port is not None:
            payload["api_port"] = int(api_port)
        if not payload:
            raise PanelError("هیچ تغییری برای ارسال به پنل Rebecca مشخص نشده است.")
        data = await self._authed(
            "PUT", f"/api/node/{int(node_id)}", json_body=payload
        )
        node = _node_from_dict(data) if isinstance(data, dict) else None
        if node is None:
            raise PanelError(
                "پنل Rebecca پاسخی غیرمنتظره داد؛ نود تغییر کرد ولی مشخصاتش خوانده نشد."
            )
        return node

    async def get_node(self, node_id: int) -> Optional[RebeccaPanelNode]:
        data = await self._authed("GET", f"/api/node/{int(node_id)}")
        return _node_from_dict(data) if isinstance(data, dict) else None

    async def wait_connected(self, node_id: int, timeout: float = 15.0) -> Optional[RebeccaPanelNode]:
        """Poll the node briefly until the panel reports it connected (or timeout)."""
        loop = asyncio.get_running_loop()
        deadline = loop.time() + timeout
        last: Optional[RebeccaPanelNode] = None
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


def _node_from_dict(data: dict[str, Any]) -> Optional[RebeccaPanelNode]:
    try:
        node_id = int(data.get("id"))
    except (TypeError, ValueError):
        return None
    service_port = data.get("control_port")
    if service_port in (None, 0, ""):
        service_port = data.get("port")
    try:
        port = int(service_port or 0)
    except (TypeError, ValueError):
        port = 0
    try:
        api_port = int(data.get("api_port") or 0)
    except (TypeError, ValueError):
        api_port = 0
    certificate = str(
        data.get("node_certificate") or data.get("certificate") or ""
    ).strip()
    certificate_key = str(
        data.get("node_certificate_key") or data.get("certificate_key") or ""
    ).strip()
    return RebeccaPanelNode(
        id=node_id,
        name=str(data.get("name") or ""),
        address=str(data.get("address") or ""),
        service_port=port,
        api_port=api_port,
        status=str(data.get("status") or ""),
        message=str(data.get("message") or ""),
        certificate=certificate,
        certificate_key=certificate_key,
        raw=data,
    )
