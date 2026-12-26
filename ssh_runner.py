"""SSH automation for the bot: PasarGuard and Rebecca nodes.

This module contains *no* Telegram code. It exposes:

* :class:`NodeInstaller` — installs a PasarGuard worker node on a remote
  Ubuntu host (preflight, ufw, official installer, verification, cert).
* :class:`RebeccaRunner` — installs a Rebecca node and reads/updates its
  certificate and Xray core on a remote Ubuntu host.

Both speak SSH with password authentication and stream their output through an
optional ``on_log`` callback so the caller can show live progress.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import shlex
import time
from collections import deque
from dataclasses import dataclass
from typing import Awaitable, Callable, Optional

import asyncssh

# --------------------------------------------------------------------------- #
# Constants
# --------------------------------------------------------------------------- #

INSTALLER_URL = (
    "https://raw.githubusercontent.com/PasarGuard/scripts/main/pg-node.sh"
)
INSTALLER_PATH = "/root/pg-node.sh"

CONNECT_TIMEOUT = 25.0
LOGIN_TIMEOUT = 25.0
QUICK_CMD_TIMEOUT = 90.0
DOWNLOAD_TIMEOUT = 180.0
INSTALL_TIMEOUT = 1800.0  # 30 min ceiling for docker pulls + install
IDLE_TIMEOUT = 600.0  # no output for 10 min => the remote curl is stuck

MIN_FREE_KB = 2 * 1024 * 1024  # refuse to install with < 2 GB free on /

DOCKER_GPG_URL = "https://download.docker.com/linux/ubuntu/gpg"
DOCKER_REGISTRY_URL = "https://registry-1.docker.io/v2/"
IRAN_APT_MIRROR = "https://mirror.arvancloud.ir/ubuntu"
IRAN_DOCKER_REGISTRY = "https://docker.arvancloud.ir"

# --- Rebecca Node ----------------------------------------------------------- #
REBECCA_SCRIPT_URL = (
    "https://raw.githubusercontent.com/rebeccapanel/Rebecca/{ref}/"
    "scripts/rebecca/rebecca-node-binary.sh"
)
REBECCA_SCRIPT_PATH = "/root/rebecca-node-binary.sh"
REBECCA_CHANELS = ("latest", "dev")
REBECCA_INSTALL_TIMEOUT = 1200.0
REBECCA_CORE_TIMEOUT = 600.0
REBECCA_IDLE_TIMEOUT = 420.0

# Applied on the target when the admin asks for domestic mirrors.
# {apt} / {registry} are substituted with the two constants above.
_MIRROR_SCRIPT = r"""
set -e
cp -n /etc/apt/sources.list /etc/apt/sources.list.bak.autonode 2>/dev/null || true
sed -i -E -e 's|https?://[A-Za-z.]*archive\.ubuntu\.com/ubuntu|{apt}|g' \
          -e 's|https?://security\.ubuntu\.com/ubuntu|{apt}|g' \
    /etc/apt/sources.list 2>/dev/null || true
for f in /etc/apt/sources.list.d/*.sources; do
    [ -e "$f" ] || continue
    cp -n "$f" "$f.bak.autonode" 2>/dev/null || true
    sed -i -E -e 's|https?://[A-Za-z.]*archive\.ubuntu\.com/ubuntu|{apt}|g' \
              -e 's|https?://security\.ubuntu\.com/ubuntu|{apt}|g' \
        "$f"
done
mkdir -p /etc/docker
python3 - <<'PYEOF'
import json, os
path = "/etc/docker/daemon.json"
data = {}
if os.path.exists(path):
    try:
        with open(path, encoding="utf-8") as fh:
            data = json.load(fh) or {}
    except Exception:
        data = {}
mirrors = data.get("registry-mirrors") or []
if "{registry}" not in mirrors:
    mirrors.append("{registry}")
data["registry-mirrors"] = mirrors
with open(path, "w", encoding="utf-8") as fh:
    json.dump(data, fh, indent=2)
PYEOF
apt-get update -qq >/dev/null 2>&1 || true
systemctl restart docker >/dev/null 2>&1 || true
echo MIRROR_OK
"""

NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,62}$")
HOST_RE = re.compile(r"^[A-Za-z0-9._:-]+$")
ANSI_RE = re.compile(r"\x1b\[[0-9;?]*[ -/]*[@-~]")

# Merge stderr into stdout, disable interactive prompts, keep output readable.
SHELL_ENV = "export TERM=xterm-256color DEBIAN_FRONTEND=noninteractive LANG=C; "


# --------------------------------------------------------------------------- #
# Input helpers
# --------------------------------------------------------------------------- #


def validate_node_name(raw: str) -> str:
    """Return a sanitised node name or raise ``ValueError``."""
    name = raw.strip()
    if not NAME_RE.match(name):
        raise ValueError(
            "نام نود نامعتبر است. فقط حروف لاتین، عدد، «_» و «-» (۱ تا ۶۳ کاراکتر، "
            "با حرف یا عدد شروع شود)."
        )
    if name in {"pasarguard", "install", "update", "status", "uninstall", "restart"}:
        raise ValueError(f"نام «{name}» با دستورات سیستمی تعارض دارد. نام دیگری بدهید.")
    return name


def validate_port(raw: str) -> int:
    """Return a TCP port from user input or raise ``ValueError``."""
    value = raw.strip()
    if not value.isdigit():
        raise ValueError("پورت باید یک عدد بین ۱ تا ۶۵۵۳۵ باشد.")
    port = int(value)
    if not 1 <= port <= 65535:
        raise ValueError("پورت باید بین ۱ تا ۶۵۵۳۵ باشد.")
    return port


def parse_host_port(raw: str) -> tuple[str, int]:
    """Parse ``IP`` / ``host`` / ``IP:PORT`` / ``[v6]:PORT`` into (host, port)."""
    value = raw.strip()
    if not value:
        raise ValueError("آدرس سرور خالی است.")

    host, port = value, "22"
    if value.startswith("["):  # [2001:db8::1]:2222
        closing = value.find("]")
        if closing == -1:
            raise ValueError("فرمت آدرس IPv6 نامعتبر است.")
        host = value[1:closing]
        tail = value[closing + 1 :]
        if tail:
            if not tail.startswith(":"):
                raise ValueError("فرمت آدرس سرور نامعتبر است.")
            port = tail[1:]
    elif value.count(":") == 1:  # 1.2.3.4:2222
        host, _, port = value.partition(":")

    host = host.strip()
    if not host or not HOST_RE.match(host):
        raise ValueError("آدرس سرور نامعتبر است. مثال درست: `1.2.3.4` یا `1.2.3.4:2222`.")

    ssh_port = validate_port(port) if port.strip() else 22
    return host, ssh_port


def strip_ansi(text: str) -> str:
    """Remove ANSI colour sequences from installer output."""
    return ANSI_RE.sub("", text)


# --------------------------------------------------------------------------- #
# Data model
# --------------------------------------------------------------------------- #


@dataclass(slots=True)
class NodeTarget:
    """Everything needed to install one node."""

    node_name: str
    host: str
    ssh_port: int = 22
    password: str = ""
    service_port: int = 62050
    api_port: int = 62051
    use_mirror: bool = False

    @property
    def app_dir(self) -> str:
        return f"/opt/{self.node_name}"

    @property
    def data_dir(self) -> str:
        return f"/var/lib/{self.node_name}"

    @property
    def env_file(self) -> str:
        return f"{self.app_dir}/.env"

    @property
    def cert_path(self) -> str:
        return f"{self.data_dir}/certs/ssl_cert.pem"

    @property
    def service_name(self) -> str:
        return f"{self.node_name}-service"


@dataclass(slots=True)
class InstallResult:
    node_name: str
    host: str
    ssh_port: int
    service_port: int
    api_port: int
    api_key: str
    cert_pem: str
    cert_path: str
    service_name: str
    service_state: str
    container: str


class InstallError(Exception):
    """Raised for any user-facing installation failure."""

    def __init__(self, message: str, log_tail: str = "") -> None:
        super().__init__(message)
        self.log_tail = log_tail


LogSink = Callable[[str], Awaitable[None]]
StepSink = Callable[[str], Awaitable[None]]


# --------------------------------------------------------------------------- #
# Installer
# --------------------------------------------------------------------------- #


class NodeInstaller:
    """Drive the full install on one remote Ubuntu server."""

    def __init__(
        self,
        target: NodeTarget,
        on_log: Optional[LogSink] = None,
        on_step: Optional[StepSink] = None,
    ) -> None:
        self.target = target
        self._on_log = on_log
        self._on_step = on_step
        self._conn: Optional[asyncssh.SSHClientConnection] = None
        self.tail: deque[str] = deque(maxlen=40)

    # -- public API -------------------------------------------------------- #

    async def run(self) -> InstallResult:
        t = self.target
        await self._step("اتصال SSH به سرور…")
        try:
            self._conn = await asyncssh.connect(
                t.host,
                port=t.ssh_port,
                username="root",
                password=t.password,
                known_hosts=None,
                connect_timeout=CONNECT_TIMEOUT,
                login_timeout=LOGIN_TIMEOUT,
                keepalive_interval=15,
                keepalive_count_max=6,
                preferred_auth=["password", "keyboard-interactive"],
            )
        except (asyncssh.Error, OSError) as exc:
            raise InstallError(f"اتصال SSH برقرار نشد: {exc}") from exc

        async with self._conn:
            await self._preflight()
            if t.use_mirror:
                await self._apply_mirror()
            await self._open_firewall()
            await self._download_installer()
            await self._install()
            await self._verify()

            service_port = await self._env_int("SERVICE_PORT", t.service_port)
            api_port = await self._env_int("API_PORT", t.api_port)
            api_key = await self._env_value("API_KEY")
            if not api_key:
                raise InstallError(
                    "نصب انجام شد ولی API_KEY در فایل .env پیدا نشد.", self.log_text()
                )

            await self._step("دریافت گواهی SSL…")
            cert_pem = await self._read_cert()

            container = await self._container_status()
            service_state = await self._service_state()

        return InstallResult(
            node_name=t.node_name,
            host=t.host,
            ssh_port=t.ssh_port,
            service_port=service_port,
            api_port=api_port,
            api_key=api_key,
            cert_pem=cert_pem,
            cert_path=t.cert_path,
            service_name=t.service_name,
            service_state=service_state,
            container=container,
        )

    def log_text(self) -> str:
        return "\n".join(self.tail)

    # -- low level helpers ------------------------------------------------- #

    async def _step(self, text: str) -> None:
        if self._on_step:
            await self._on_step(text)

    async def _log(self, line: str) -> None:
        line = strip_ansi(line).rstrip()
        if not line:
            return
        self.tail.append(line)
        if self._on_log:
            await self._on_log(line)

    async def _exec(self, command: str, timeout: float = QUICK_CMD_TIMEOUT):
        """Run a short command and return (stdout, stderr, exit_status)."""
        assert self._conn is not None
        result = await self._conn.run(
            f"{SHELL_ENV}{command}",
            check=False,
            timeout=timeout,
            stdin=asyncssh.DEVNULL,
            encoding="utf-8",
        )
        return (
            result.stdout or "",
            result.stderr or "",
            result.exit_status if result.exit_status is not None else 0,
        )

    async def _stream(self, command: str, timeout: float) -> int:
        """Run a long command, forwarding output live. Returns exit status."""
        assert self._conn is not None
        proc = await self._conn.create_process(
            f"{SHELL_ENV}{command}",
            stdin=asyncssh.DEVNULL,
            stderr=asyncssh.STDOUT,
            encoding="utf-8",
            term_type=None,
        )
        buffer = ""
        deadline = time.monotonic() + timeout
        last_output = time.monotonic()
        while True:
            now = time.monotonic()
            if now >= deadline:
                proc.close()
                raise InstallError(
                    f"اجرای نصب بیش از {int(timeout)} ثانیه طول کشید و متوقف شد.",
                    self.log_text(),
                )
            if now - last_output > IDLE_TIMEOUT:
                proc.close()
                raise InstallError(
                    "بیش از ۱۰ دقیقه هیچ خروجی جدیدی از اسکریپت نصب نرسید "
                    "(چیزی روی سرور هدف معلق شده است — معمولاً دانلود از "
                    "download.docker.com یا apt).",
                    self.log_text(),
                )
            try:
                chunk = await asyncio.wait_for(
                    proc.stdout.read(4096), timeout=min(deadline - now, 60)
                )
            except asyncio.TimeoutError:
                continue  # silent command: keep waiting until idle/deadline
            if not chunk:
                break
            last_output = time.monotonic()
            buffer += chunk
            *lines, buffer = buffer.split("\n")
            for line in lines:
                await self._log(line)
        if buffer.strip():
            await self._log(buffer)
        status = await proc.wait()
        return status.exit_status if status.exit_status is not None else 0

    async def _env_value(self, key: str) -> str:
        out, _, _ = await self._exec(
            f"grep -m1 -E '^{key}[[:space:]]*=' {shlex.quote(self.target.env_file)}"
        )
        if not out.strip():
            return ""
        _, _, value = out.partition("=")
        return value.strip().strip("\"'")

    async def _env_int(self, key: str, default: int) -> int:
        raw = await self._env_value(key)
        return int(raw) if raw.isdigit() else default

    async def _service_state(self) -> str:
        out, _, _ = await self._exec(f"systemctl is-active {shlex.quote(self.target.service_name)}")
        return out.strip() or "unknown"

    async def _container_status(self) -> str:
        out, _, _ = await self._exec(
            "docker ps --format '{{.Names}}|{{.Image}}|{{.Status}}' "
            "| grep -i 'pasarguard/node' | head -n 3"
        )
        return out.strip().replace("|", "  ·  ") or "no running pasarguard/node container"

    # -- install phases ---------------------------------------------------- #

    async def _preflight(self) -> None:
        await self._step("بررسی سیستم‌عامل و منابع سرور…")
        out, _, _ = await self._exec(". /etc/os-release; echo $ID; echo $PRETTY_NAME")
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        os_id = lines[0] if lines else ""
        pretty = lines[1] if len(lines) > 1 else os_id
        if os_id != "ubuntu":
            raise InstallError(
                f"سیستم‌عامل هدف باید Ubuntu باشد (تشخیص: {pretty or 'ناشناس'})."
            )

        arch, _, _ = await self._exec("uname -m")
        arch = arch.strip()
        if arch not in {"x86_64", "aarch64", "arm64"}:
            raise InstallError(f"معماری {arch} پشتیبانی نمی‌شود.")

        free_kb_raw, _, _ = await self._exec("df -Pk / | awk 'NR==2{print $4}'")
        free_kb = int(free_kb_raw.strip() or 0)
        if free_kb < MIN_FREE_KB:
            raise InstallError(
                f"فضای دیسک کافی نیست: {free_kb // 1024} MB آزاد (حداقل ۲ گیگابایت لازم است)."
            )

        exists, _, _ = await self._exec(
            f"test -d {shlex.quote(self.target.app_dir)} && echo yes || echo no"
        )
        if exists.strip() == "yes":
            await self._log(
                f"⚠️  نصب قبلی در {self.target.app_dir} پیدا شد؛ دوباره نصب می‌شود."
            )
        await self._log(f"✔ {pretty} / {arch} / {free_kb // 1024} MB free")
        await self._probe_network()

    async def _probe_network(self) -> None:
        """Fail fast when the host cannot reach Docker's repositories."""
        await self._step("بررسی دسترسی شبکه سرور (Docker / GitHub)…")
        probes = (
            ("download.docker.com", DOCKER_GPG_URL),
            ("registry-1.docker.io", DOCKER_REGISTRY_URL),
            ("raw.githubusercontent.com", INSTALLER_URL),
        )
        results: dict[str, str] = {}
        for name, url in probes:
            out, _, _ = await self._exec(
                "curl -sS -o /dev/null -w '%{http_code} %{time_total}' "
                f"--connect-timeout 6 --max-time 12 {shlex.quote(url)} || echo '000 -'",
                timeout=30,
            )
            code = (out.split()[0] if out.strip() else "000") or "000"
            results[name] = code
            icon = "✔" if code in {"200", "301", "302", "401", "403"} else "⚠️"
            await self._log(f"{icon} {name}: HTTP {code}")

        docker_installed, _, _ = await self._exec(
            "command -v docker >/dev/null 2>&1 && echo yes || echo no"
        )
        if docker_installed.strip() == "no" and results.get("download.docker.com") == "000":
            raise InstallError(
                "سرور هدف به download.docker.com دسترسی ندارد و Docker هم نصب نیست؛ "
                "اسکریپت رسمی Docker دقیقاً روی همین مرحله معلق می‌شود.\n\n"
                "راه‌حل‌ها:\n"
                "  • یک‌بار Docker را با پروکسی/VPN روی سرور هدف نصب کنید، بعد دوباره از ربات نصب را بزنید\n"
                "  • یا سرور را روی شبکه‌ای با دسترسی به download.docker.com قرار دهید\n"
                "  • اگر Docker از قبل نصب باشد، نصب بدون این مشکل ادامه پیدا می‌کند",
                self.log_text(),
            )

    async def _apply_mirror(self) -> None:
        """Point APT + Docker registry at domestic (Iranian) mirrors."""
        await self._step("اعمال میرورهای داخلی (APT + Docker registry)…")
        script = _MIRROR_SCRIPT.replace("{apt}", IRAN_APT_MIRROR).replace(
            "{registry}", IRAN_DOCKER_REGISTRY
        )
        out, err, rc = await self._exec(script, timeout=300)
        if "MIRROR_OK" not in out:
            raise InstallError(
                "اعمال میرورهای داخلی ناموفق بود:\n" + (out + err).strip()[-1200:],
                self.log_text(),
            )
        await self._log(f"✔ APT → {IRAN_APT_MIRROR}")
        await self._log(f"✔ Docker registry-mirrors → {IRAN_DOCKER_REGISTRY}")

    async def _open_firewall(self) -> None:
        await self._step("بررسی فایروال (ufw)…")
        out, _, _ = await self._exec("command -v ufw >/dev/null 2>&1 && ufw status || echo 'ufw: not installed'")
        if "Status: active" not in out:
            await self._log("✔ ufw فعال نیست؛ نیازی به باز کردن پورت نبود.")
            return

        for port in (self.target.service_port, self.target.api_port):
            stdout, stderr, rc = await self._exec(
                f"ufw allow {port}/tcp", timeout=QUICK_CMD_TIMEOUT
            )
            message = (stdout or stderr).strip().splitlines()
            await self._log(f"✔ ufw {port}/tcp → {message[-1] if message else 'ok'}")
            if rc != 0:
                raise InstallError(
                    f"باز کردن پورت {port}/tcp در ufw ناموفق بود:\n{(stdout + stderr).strip()}"
                )

    async def _download_installer(self) -> None:
        await self._step("دانلود اسکریپت رسمی PasarGuard…")
        stdout, stderr, rc = await self._exec(
            f"curl -fsSL --retry 2 --max-time 120 {INSTALLER_URL} "
            f"-o {INSTALLER_PATH} && chmod +x {INSTALLER_PATH} && wc -c < {INSTALLER_PATH}",
            timeout=DOWNLOAD_TIMEOUT,
        )
        if rc != 0:
            raise InstallError(
                "دانلود اسکریپت نصب از GitHub ناموفق بود:\n"
                f"{(stdout + stderr).strip()}"
            )
        await self._log(f"✔ pg-node.sh دانلود شد ({stdout.strip()} بایت)")

    async def _install(self) -> None:
        t = self.target
        await self._step("اجرای نصب pg-node (چند دقیقه طول می‌کشد)…")
        command = (
            f"bash {INSTALLER_PATH} install -y "
            f"--name {shlex.quote(t.node_name)} "
            f"--service-port {t.service_port} "
            f"--api-port {t.api_port} "
            "--self-signed"
        )
        await self._log(f"$ {command}")
        status = await self._stream(command, timeout=INSTALL_TIMEOUT)
        if status != 0:
            raise InstallError(
                f"اسکریپت نصب با کد خطای {status} تمام شد.", self.log_text()
            )

    async def _verify(self) -> None:
        await self._step("بررسی سرویس و کانتینر نود…")
        service = self.target.service_name
        state = await self._service_state()
        if state != "active":
            await self._exec(f"systemctl restart {shlex.quote(service)}", timeout=120)
            await asyncio.sleep(3)
            state = await self._service_state()
        if state != "active":
            logs, _, _ = await self._exec(
                f"journalctl -u {shlex.quote(service)} -n 25 --no-pager"
            )
            raise InstallError(
                f"سرویس {service} فعال نشد (وضعیت: {state}).", logs.strip()
            )
        await self._log(f"✔ systemctl: {service} = active")

        container = await self._container_status()
        if "no running" in container:
            raise InstallError(
                "کانتینر PasarGuard Node در حال اجرا نیست.", self.log_text()
            )
        await self._log(f"✔ docker: {container}")

        for port in (self.target.service_port, self.target.api_port):
            out, _, _ = await self._exec(
                f"ss -ltn | awk '{{print $4}}' | grep -E ':{port}$' || true"
            )
            marker = "✔" if out.strip() else "⚠️"
            await self._log(f"{marker} پورت {port} {'در حال گوش دادن است' if out.strip() else 'گوش نمی‌دهد'}")

    async def _read_cert(self) -> str:
        out, stderr, rc = await self._exec(
            f"cat {shlex.quote(self.target.cert_path)}", timeout=QUICK_CMD_TIMEOUT
        )
        if rc != 0 or "BEGIN CERTIFICATE" not in out:
            raise InstallError(
                f"گواهی SSL در {self.target.cert_path} پیدا نشد.\n{stderr.strip()}"
            )
        return out if out.endswith("\n") else out + "\n"


# --------------------------------------------------------------------------- #
# Rebecca Node (binary install on Ubuntu)
# --------------------------------------------------------------------------- #


class RebeccaError(Exception):
    """User-facing failure while installing Rebecca Node."""

    def __init__(self, message: str, log_tail: str = "") -> None:
        super().__init__(message)
        self.log_tail = log_tail


@dataclass(slots=True)
class RebeccaTarget:
    node_name: str
    host: str
    ssh_port: int = 22
    password: str = ""
    channel: str = "latest"  # "latest" | "dev"
    service_port: int = 62050
    api_port: int = 62051

    @property
    def app_dir(self) -> str:
        return f"/opt/{self.node_name}"

    @property
    def data_dir(self) -> str:
        return f"/var/lib/{self.node_name}"

    @property
    def cert_path(self) -> str:
        return f"{self.data_dir}/cert.pem"

    @property
    def key_path(self) -> str:
        return f"{self.data_dir}/cert.key"

    @property
    def service_name(self) -> str:
        return f"{self.node_name}.service"


@dataclass(slots=True)
class RebeccaResult:
    node_name: str
    host: str
    ssh_port: int
    service_port: int
    api_port: int
    channel: str
    version: str
    xray_version: str
    cert_pem: str
    cert_path: str
    service_name: str
    service_state: str
    reinstalled: bool
    cert_key_pem: str = ""
    cert_token: str = ""
    cert_source: str = ""
    cert_panel_id: int = 0


@dataclass(slots=True)
class RebeccaCertificateBackup:
    """The certificate pair a node used before it was replaced."""

    node_name: str
    host: str
    ssh_port: int
    cert_pem: str
    key_pem: str


async def _open_rebecca_ssh(target: RebeccaTarget) -> asyncssh.SSHClientConnection:
    try:
        return await asyncssh.connect(
            target.host,
            port=target.ssh_port,
            username="root",
            password=target.password,
            known_hosts=None,
            connect_timeout=CONNECT_TIMEOUT,
            login_timeout=LOGIN_TIMEOUT,
            keepalive_interval=15,
            keepalive_count_max=6,
            preferred_auth=["password", "keyboard-interactive"],
        )
    except (asyncssh.Error, OSError) as exc:
        raise RebeccaError(f"اتصال SSH برقرار نشد: {exc}") from exc


async def _rebecca_ssh_run(
    conn: asyncssh.SSHClientConnection, command: str, timeout: float = QUICK_CMD_TIMEOUT
) -> tuple[str, str, int]:
    result = await conn.run(
        f"{SHELL_ENV}{command}",
        check=False,
        timeout=timeout,
        stdin=asyncssh.DEVNULL,
        encoding="utf-8",
    )
    return (
        result.stdout or "",
        result.stderr or "",
        result.exit_status if result.exit_status is not None else 0,
    )


def _normalize_rebecca_pem(value: str, marker: str) -> str:
    text = (value or "").strip()
    if not text or marker not in text:
        raise RebeccaError(
            "گواهی یا کلید خصوصی نود برای انتقال به سرور جدید معتبر نیست."
        )
    return text + "\n"


async def _rebecca_install_cert_pair(
    conn: asyncssh.SSHClientConnection,
    target: RebeccaTarget,
    cert_pem: str,
    key_pem: str,
) -> None:
    cert_b64 = base64.b64encode(cert_pem.encode()).decode()
    key_b64 = base64.b64encode(key_pem.encode()).decode()
    tmp_cert = f"/tmp/rebecca-cert-{target.node_name}.new"
    tmp_key = f"/tmp/rebecca-key-{target.node_name}.new"
    command = (
        f"mkdir -p {shlex.quote(target.data_dir)} && "
        f"echo {cert_b64} | base64 -d > {shlex.quote(tmp_cert)} && "
        f"echo {key_b64} | base64 -d > {shlex.quote(tmp_key)} && "
        f"chmod 600 {shlex.quote(tmp_cert)} {shlex.quote(tmp_key)} && "
        f"install -m 0644 {shlex.quote(tmp_cert)} {shlex.quote(target.cert_path)} && "
        f"install -m 0600 {shlex.quote(tmp_key)} {shlex.quote(target.key_path)}; "
        f"rc=$?; rm -f {shlex.quote(tmp_cert)} {shlex.quote(tmp_key)}; exit $rc"
    )
    _, stderr, rc = await _rebecca_ssh_run(conn, command)
    if rc != 0:
        raise RebeccaError(
            "نوشتن گواهی و کلید خصوصی روی سرور نود جدید ناموفق بود: "
            + (stderr.strip()[-400:] or f"کد خطای {rc}")
        )


async def _rebecca_restart_service(
    conn: asyncssh.SSHClientConnection, target: RebeccaTarget
) -> None:
    service = shlex.quote(target.service_name)
    _, stderr, rc = await _rebecca_ssh_run(
        conn, f"systemctl restart {service}", timeout=120.0
    )
    if rc != 0:
        raise RebeccaError(
            f"ری‌استارت سرویس {target.service_name} ناموفق بود: "
            + (stderr.strip()[-400:] or f"کد خطای {rc}")
        )
    state = "unknown"
    for attempt in range(6):
        await asyncio.sleep(1.0 if attempt else 0.5)
        out, _, _ = await _rebecca_ssh_run(
            conn, f"systemctl is-active {service}"
        )
        state = out.strip() or "unknown"
        if state == "active":
            return
    logs, _, _ = await _rebecca_ssh_run(
        conn, f"journalctl -u {service} -n 25 --no-pager"
    )
    raise RebeccaError(
        f"سرویس {target.service_name} پس از جایگزینی گواهی فعال نشد (وضعیت: {state}).",
        (logs or "").strip()[-1200:],
    )


async def swap_rebecca_certificate(
    target: RebeccaTarget, cert_pem: str, key_pem: str
) -> RebeccaCertificateBackup:
    """Install an existing certificate pair on a freshly installed node.

    The previous pair is kept in memory so the caller can restore it if the
    panel update fails. Both pairs exist only in the SSH connection and memory.
    """
    cert = _normalize_rebecca_pem(cert_pem, "BEGIN CERTIFICATE")
    key = _normalize_rebecca_pem(key_pem, "PRIVATE KEY")
    conn = await _open_rebecca_ssh(target)
    try:
        old_cert, _, rc = await _rebecca_ssh_run(
            conn, f"cat {shlex.quote(target.cert_path)}"
        )
        if rc != 0 or "BEGIN CERTIFICATE" not in old_cert:
            raise RebeccaError(
                "گواهی فعلی نود جدید روی سرور پیدا نشد؛ جایگزینی انجام نشد."
            )
        old_key, _, rc = await _rebecca_ssh_run(
            conn, f"cat {shlex.quote(target.key_path)}"
        )
        if rc != 0 or "PRIVATE KEY" not in old_key:
            raise RebeccaError(
                "کلید خصوصی فعلی نود جدید روی سرور پیدا نشد؛ جایگزینی انجام نشد."
            )

        started = False
        try:
            started = True
            await _rebecca_install_cert_pair(conn, target, cert, key)
            await _rebecca_restart_service(conn, target)
        except Exception as exc:  # noqa: BLE001 - always try to restore the live node
            restore_note = ""
            if started:
                try:
                    await _rebecca_install_cert_pair(
                        conn, target, old_cert, old_key
                    )
                    await _rebecca_restart_service(conn, target)
                except Exception as rollback_exc:  # noqa: BLE001
                    log_msg = str(rollback_exc)
                    restore_note = (
                        "؛ بازگردانی گواهی قبلی سرور جدید هم ناموفق بود: "
                        + log_msg[-300:]
                    )
            if isinstance(exc, RebeccaError):
                raise RebeccaError(f"{exc}{restore_note}") from exc
            raise RebeccaError(f"انتقال گواهی ناموفق بود: {exc}{restore_note}") from exc

        return RebeccaCertificateBackup(
            node_name=target.node_name,
            host=target.host,
            ssh_port=target.ssh_port,
            cert_pem=old_cert if old_cert.endswith("\n") else old_cert + "\n",
            key_pem=old_key if old_key.endswith("\n") else old_key + "\n",
        )
    finally:
        conn.close()
        try:
            await conn.wait_closed()
        except Exception:  # noqa: BLE001
            pass


async def restore_rebecca_certificate(
    target: RebeccaTarget, backup: RebeccaCertificateBackup
) -> None:
    """Put the backup certificate pair back on the node and restart it."""
    cert = backup.cert_pem if backup.cert_pem.endswith("\n") else backup.cert_pem + "\n"
    key = backup.key_pem if backup.key_pem.endswith("\n") else backup.key_pem + "\n"
    conn = await _open_rebecca_ssh(target)
    try:
        await _rebecca_install_cert_pair(conn, target, cert, key)
        await _rebecca_restart_service(conn, target)
    finally:
        conn.close()
        try:
            await conn.wait_closed()
        except Exception:  # noqa: BLE001
            pass


class RebeccaRunner:
    """Install Rebecca Node (binary) on one remote Ubuntu server.

    The official installer asks on stdin for a certificate bundle (a PEM cert
    plus its private key), then SERVICE_PORT and XRAY_API_PORT. The bundle comes
    either from the admin (manual paste/upload) or from the panel's
    ``/api/node/certificate/new`` endpoint; we feed bundle + ports
    non-interactively, then verify the service, bring Xray-core to ``latest``
    and read the cert back.
    """

    def __init__(
        self,
        target: RebeccaTarget,
        bundle: str = "",
        on_log: Optional[LogSink] = None,
        on_step: Optional[StepSink] = None,
        *,
        cert_token: str = "",
        cert_source: str = "",
        cert_panel_id: int = 0,
    ) -> None:
        self.target = target
        self._bundle = bundle.strip()
        self._cert_token = (cert_token or "").strip()
        self._cert_source = (cert_source or "").strip()
        self._cert_panel_id = int(cert_panel_id or 0)
        self._on_log = on_log
        self._on_step = on_step
        self._conn: Optional[asyncssh.SSHClientConnection] = None
        self.tail: deque[str] = deque(maxlen=40)
        self._reinstalled = False

    # -- lifecycle --------------------------------------------------------- #

    async def __aenter__(self) -> "RebeccaRunner":
        t = self.target
        try:
            self._conn = await asyncssh.connect(
                t.host,
                port=t.ssh_port,
                username="root",
                password=t.password,
                known_hosts=None,
                connect_timeout=CONNECT_TIMEOUT,
                login_timeout=LOGIN_TIMEOUT,
                keepalive_interval=15,
                keepalive_count_max=6,
                preferred_auth=["password", "keyboard-interactive"],
            )
        except (asyncssh.Error, OSError) as exc:
            raise RebeccaError(f"اتصال SSH برقرار نشد: {exc}") from exc
        return self

    async def __aexit__(self, *exc_info) -> None:
        if self._conn is not None:
            self._conn.close()
            await self._conn.wait_closed()

    # -- plumbing ---------------------------------------------------------- #

    def log_text(self) -> str:
        return "\n".join(self.tail)

    async def _step(self, text: str) -> None:
        if self._on_step:
            await self._on_step(text)

    async def _log(self, line: str) -> None:
        line = strip_ansi(line).rstrip()
        if not line:
            return
        self.tail.append(line)
        if self._on_log:
            await self._on_log(line)

    async def _exec(self, command: str, timeout: float = QUICK_CMD_TIMEOUT):
        assert self._conn is not None
        result = await self._conn.run(
            f"{SHELL_ENV}{command}",
            check=False,
            timeout=timeout,
            stdin=asyncssh.DEVNULL,
            encoding="utf-8",
        )
        return (
            result.stdout or "",
            result.stderr or "",
            result.exit_status if result.exit_status is not None else 0,
        )

    async def _stream(self, command: str, timeout: float) -> int:
        assert self._conn is not None
        proc = await self._conn.create_process(
            f"{SHELL_ENV}{command}",
            stdin=asyncssh.DEVNULL,
            stderr=asyncssh.STDOUT,
            encoding="utf-8",
            term_type=None,
        )
        buffer = ""
        deadline = time.monotonic() + timeout
        last_output = time.monotonic()
        while True:
            now = time.monotonic()
            if now >= deadline:
                proc.close()
                raise RebeccaError(
                    f"اجرا بیش از {int(timeout)} ثانیه طول کشید و متوقف شد.",
                    self.log_text(),
                )
            if now - last_output > REBECCA_IDLE_TIMEOUT:
                proc.close()
                raise RebeccaError(
                    "بیش از ۷ دقیقه هیچ خروجی جدیدی دریافت نشد.", self.log_text()
                )
            try:
                chunk = await asyncio.wait_for(
                    proc.stdout.read(4096), timeout=min(deadline - now, 60)
                )
            except asyncio.TimeoutError:
                continue
            if not chunk:
                break
            last_output = time.monotonic()
            buffer += chunk
            *lines, buffer = buffer.split("\n")
            for line in lines:
                await self._log(line)
        if buffer.strip():
            await self._log(buffer)
        status = await proc.wait()
        return status.exit_status if status.exit_status is not None else 0

    # -- phases ------------------------------------------------------------ #

    async def run(self) -> RebeccaResult:
        t = self.target
        if not self._bundle:
            raise RebeccaError(
                "bundle گواهی نود خالی است؛ نصب متوقف شد. یک بار دیگر از منو شروع کنید."
            )
        await self._step("اتصال SSH به سرور…")
        async with self:
            await self._preflight()
            bundle = self._bundle
            if self._cert_source == "panel":
                await self._log("✔ گواهی و کلید داده‌شده از پنل Rebecca استفاده می‌شود")
            else:
                await self._log("✔ bundle گواهی داده‌شده توسط ادمین استفاده می‌شود")
            await self._download_script()
            await self._install(bundle)
            version, xray_version = await self._verify()
            await self._xray_latest()
            xray_version = await self._xray_version() or xray_version
            await self._step("دریافت گواهی SSL…")
            cert_pem = await self._read_cert()
            cert_key_pem = await self._read_key()
            state = await self._service_state()

        return RebeccaResult(
            node_name=t.node_name,
            host=t.host,
            ssh_port=t.ssh_port,
            service_port=t.service_port,
            api_port=t.api_port,
            channel=t.channel,
            version=version,
            xray_version=xray_version,
            cert_pem=cert_pem,
            cert_path=t.cert_path,
            service_name=t.service_name,
            service_state=state,
            reinstalled=self._reinstalled,
            cert_key_pem=cert_key_pem,
            cert_token=self._cert_token,
            cert_source=self._cert_source,
            cert_panel_id=self._cert_panel_id,
        )

    async def _preflight(self) -> None:
        t = self.target
        await self._step("بررسی سیستمعامل و منابع سرور…")
        out, _, _ = await self._exec('. /etc/os-release 2>/dev/null; echo "$ID"; echo "$PRETTY_NAME"')
        lines = [ln.strip() for ln in out.splitlines() if ln.strip()]
        os_id = lines[0] if lines else ""
        pretty = lines[1] if len(lines) > 1 else os_id
        if os_id != "ubuntu":
            raise RebeccaError(
                f"سیستم‌عامل هدف باید Ubuntu باشد (تشخیص: {pretty or 'ناشناس'})."
            )

        arch, _, _ = await self._exec("uname -m")
        arch = arch.strip()
        if arch not in {"x86_64", "aarch64", "armv7", "armv7l", "armv6l", "armv6", "i386", "i686"}:
            raise RebeccaError(f"معماری {arch} پشتیبانی نمی‌شود.")

        free_kb_raw, _, _ = await self._exec("df -Pk / | awk 'NR==2{print $4}'")
        free_kb = int(free_kb_raw.strip() or 0)
        if free_kb < 1024 * 1024:
            raise RebeccaError(
                f"فضای دیسک کافی نیست: {free_kb // 1024} MB آزاد (حداقل ۱ گیگابایت لازم است)."
            )

        exists, _, _ = await self._exec(
            f"test -d {shlex.quote(t.app_dir)} && echo yes || echo no"
        )
        self._reinstalled = exists.strip() == "yes"
        if self._reinstalled:
            await self._log("⚠️ نصب قبلی پیدا شد؛ دوباره نصب می‌شود.")

        # ports must be free: the installer refuses occupied ports and would
        # keep re-reading EOF forever, so we check before touching anything
        for port, label in ((t.service_port, "سرویس"), (t.api_port, "API")):
            busy, _, _ = await self._exec(
                f"ss -ltn | awk '{{print $4}}' | grep -qE ':{port}$' && echo PORT_IN_USE || echo PORT_FREE"
            )
            if busy.strip() == "PORT_IN_USE":
                raise RebeccaError(
                    f"پورت {label} (<code>{port}</code>) روی سرور هدف اشغال است؛ پورت دیگری بدهید."
                )

        await self._log(f"✔ {pretty} / {arch} / {free_kb // 1024} MB free")
        await self._probe_network()

    async def _probe_network(self) -> None:
        await self._step("بررسی دسترسی شبکه سرور (GitHub)…")
        probes = (
            ("raw.githubusercontent.com", REBECCA_SCRIPT_URL.format(ref="master")),
            ("github.com", "https://github.com/rebeccapanel/Rebecca-node/releases/latest"),
            ("api.github.com", "https://api.github.com/repos/rebeccapanel/Rebecca-node/releases/latest"),
        )
        failed = 0
        for name, url in probes:
            out, _, _ = await self._exec(
                "curl -sS -o /dev/null -w '%{http_code}' --connect-timeout 6 --max-time 12 "
                f"{shlex.quote(url)} || echo 000",
                timeout=30,
            )
            code = (out.strip() or "000")[-3:]
            ok = code not in ("000", "404")
            if not ok:
                failed += 1
            await self._log(f"{'✔' if ok else '⚠️'} {name}: HTTP {code}")
        if failed == len(probes):
            raise RebeccaError(
                "سرور هدف به سرورسهای GitHub دسترسی ندارد؛ نصب Rebecca Node ناممکن است."
            )

    async def _download_script(self) -> None:
        t = self.target
        ref = "dev" if t.channel == "dev" else "master"
        url = REBECCA_SCRIPT_URL.format(ref=ref)
        await self._step(f"دانلود اسکریپت رسمی Rebecca (شاخه {ref})…")
        out, err, rc = await self._exec(
            f"curl -fsSL --retry 2 --max-time 120 {shlex.quote(url)} "
            f"-o {REBECCA_SCRIPT_PATH} && wc -c < {REBECCA_SCRIPT_PATH}",
            timeout=DOWNLOAD_TIMEOUT,
        )
        try:
            size = int(out.strip().splitlines()[-1])
        except (ValueError, IndexError):
            size = 0
        if rc != 0 or size < 20000:
            raise RebeccaError(
                "دانلود اسکریپت Rebecca از GitHub ناموفق بود:\n" + (out + err).strip()[-600:]
            )
        await self._log(f"✔ rebecca-node-binary.sh دانلود شد ({size} بایت، {ref})")

    async def _install(self, bundle: str) -> None:
        t = self.target
        await self._step("اجرای نصب Rebecca Node (چند دقیقه)…")
        channel_flag = "--dev" if t.channel == "dev" else "--version latest"
        # remove any pre-existing cert so the installer always reads our bundle
        await self._exec(
            f"rm -f {shlex.quote(t.cert_path)} {shlex.quote(t.key_path)} 2>/dev/null || true"
        )
        stdin_file = f"/tmp/rs-{t.node_name}-stdin.txt"
        prefix = "y\n" if self._reinstalled else ""
        stdin_text = f"{prefix}{bundle}\n{t.service_port}\n{t.api_port}\n"
        payload = base64.b64encode(stdin_text.encode()).decode()
        out, err, rc = await self._exec(
            f"echo {payload} | base64 -d > {shlex.quote(stdin_file)} "
            f"&& chmod 600 {shlex.quote(stdin_file)}"
        )
        if rc != 0:
            raise RebeccaError("نوشتن فایل ورودی نصب ناموفق بود.", self.log_text())

        command = (
            "XRAY_CORE_VERSION=latest DEBIAN_FRONTEND=noninteractive "
            f"bash {REBECCA_SCRIPT_PATH} install --mode binary "
            f"--name {shlex.quote(t.node_name)} {channel_flag} "
            f"< {shlex.quote(stdin_file)}"
        )
        await self._log(f"$ {command.replace(payload, '<bundle>')}")
        status = await self._stream(command, timeout=REBECCA_INSTALL_TIMEOUT)
        await self._exec(f"rm -f {shlex.quote(stdin_file)}")
        if status != 0:
            raise RebeccaError(
                f"اسکریپت نصب Rebecca با کد خطای {status} تمام شد.", self.log_text()
            )

    async def _service_state(self) -> str:
        out, _, _ = await self._exec(
            f"systemctl is-active {shlex.quote(self.target.service_name)}"
        )
        return out.strip() or "unknown"

    async def _xray_version(self) -> str:
        out, _, _ = await self._exec(
            f"{shlex.quote(self.target.data_dir + '/xray-core/xray')} -version 2>/dev/null | head -n1"
        )
        line = out.strip()
        parts = line.split()
        if len(parts) > 1 and parts[0] == "Xray":
            return parts[1]
        return line

    async def _verify(self) -> tuple[str, str]:
        t = self.target
        await self._step("تأیید سرویس و پورت‌ها…")
        service = t.service_name
        state = await self._service_state()
        if state != "active":
            await self._exec(f"systemctl restart {shlex.quote(service)}", timeout=120)
            await asyncio.sleep(3)
            state = await self._service_state()
        if state != "active":
            logs, _, _ = await self._exec(
                f"journalctl -u {shlex.quote(service)} -n 30 --no-pager"
            )
            raise RebeccaError(
                f"سرویس {service} فعال نشد (وضعیت: {state}).",
                (logs or self.log_text()).strip()[-1500:],
            )
        await self._log(f"✔ systemctl: {service} = active")

        binary, _, _ = await self._exec(
            f"test -x {shlex.quote(t.app_dir + '/bin/rebecca-node')} && echo ok || echo no"
        )
        if "no" in binary:
            raise RebeccaError("باینری rebecca-node پیدا نشد.", self.log_text())
        await self._log(f"✔ {t.app_dir}/bin/rebecca-node")

        listening = ""
        for _ in range(6):
            listening, _, _ = await self._exec(
                f"ss -ltn | awk '{{print $4}}' | grep -E ':{t.service_port}$' || true"
            )
            if listening.strip():
                break
            await asyncio.sleep(1)
        if listening.strip():
            await self._log(f"✔ پورت {t.service_port} در حال گوش دادن است")
        else:
            await self._log(f"⚠️ پورت {t.service_port} گوش نمی‌دهد")

        raw, _, _ = await self._exec(
            f"cat {shlex.quote(t.app_dir + '/.binary-release.json')} 2>/dev/null"
        )
        version = ""
        try:
            version = str(json.loads(raw).get("tag") or "")
        except (json.JSONDecodeError, TypeError, ValueError):
            version = ""
        xray_version = await self._xray_version()
        await self._log(f"✔ نسخه نود: {version or '?'} · Xray: {xray_version or '?'}")
        return version, xray_version

    async def _xray_latest(self) -> None:
        t = self.target
        await self._step("به‌روزرسانی Xray core به latest…")
        script = f"/usr/local/bin/{t.node_name}"
        command = (
            "XRAY_CORE_VERSION=latest DEBIAN_FRONTEND=noninteractive "
            f"REBECCA_NODE_APP_NAME={shlex.quote(t.node_name)} "
            f"bash {shlex.quote(script)} core-update"
        )
        status = await self._stream(command, timeout=REBECCA_CORE_TIMEOUT)
        if status != 0:
            raise RebeccaError(
                f"core-update با کد خطای {status} تمام شد.", self.log_text()
            )
        await self._log("✔ Xray core روی latest تنظیم/تأیید شد")

    async def _read_cert(self) -> str:
        out, stderr, rc = await self._exec(f"cat {shlex.quote(self.target.cert_path)}")
        if rc != 0 or "BEGIN CERTIFICATE" not in out:
            raise RebeccaError(
                f"گواهی SSL در {self.target.cert_path} پیدا نشد.\n{stderr.strip()}"
            )
        return out if out.endswith("\n") else out + "\n"

    async def _read_key(self) -> str:
        out, stderr, rc = await self._exec(f"cat {shlex.quote(self.target.key_path)}")
        if rc != 0 or "PRIVATE KEY" not in out:
            await self._log(
                f"⚠️ کلید خصوصی SSL در {self.target.key_path} خوانده نشد"
            )
            return ""
        return out if out.endswith("\n") else out + "\n"
