"""Lightweight server monitoring over SSH: load, CPU, RAM, disk + reachability.

One short-lived SSH connection per check. Everything runs with plain shell
builtins plus awk/df, so it works on any minimal Ubuntu server.
"""

from __future__ import annotations

import asyncio
import time
from dataclasses import dataclass, field
from typing import Optional

import asyncssh

CONNECT_TIMEOUT = 8.0
LOGIN_TIMEOUT = 10.0
COMMAND_TIMEOUT = 20.0

METRICS_LABELS = {"cpu": "CPU", "mem": "RAM", "disk": "دیسک", "load": "Load"}

# One round-trip: sample /proc/stat twice for a real CPU percentage.
METRICS_SCRIPT = r"""
set -u
cpu_line() { awk '/^cpu /{print $2+$3+$4+$5+$6+$7+$8, $5+$6}' /proc/stat; }
set -- $(cpu_line); t1=${1:-0}; i1=${2:-0}
sleep 0.5
set -- $(cpu_line); t2=${1:-0}; i2=${2:-0}
dt=$((t2 - t1)); di=$((i2 - i1))
awk -v dt="$dt" -v di="$di" 'BEGIN{ if (dt <= 0) print "cpu=0.0"; else printf "cpu=%.1f\n", 100*(dt-di)/dt }'
awk -v t="$(awk '/^MemTotal:/{print $2}' /proc/meminfo)" \
    -v a="$(awk '/^MemAvailable:/{print $2}' /proc/meminfo)" \
    'BEGIN{ if (t > 0) printf "mem=%.1f\n", 100*(t-a)/t; else print "mem=0.0" }'
df -P / | awk 'NR==2{gsub(/%/,"",$5); print "disk="$5}'
awk '{printf "load=%.2f\n", $1}' /proc/loadavg
awk '{printf "uptime=%d\n", $1}' /proc/uptime
echo "cores=$(nproc)"
awk '/^MemTotal:/{printf "mem_total_kb=%d\n", $2}' /proc/meminfo
echo "hostname=$(hostname 2>/dev/null || echo unknown)"
"""


class MonitorError(Exception):
    """The server could not be measured (unreachable, auth error, bad output)."""


@dataclass(slots=True)
class Metrics:
    cpu: float
    mem: float
    disk: float
    load: float
    uptime: int = 0
    cores: int = 1
    mem_total_kb: int = 0
    hostname: str = ""
    checked_at: int = field(default_factory=lambda: int(time.time()))

    def as_dict(self) -> dict:
        return {
            "cpu": round(self.cpu, 1),
            "mem": round(self.mem, 1),
            "disk": round(self.disk, 1),
            "load": round(self.load, 2),
            "uptime": self.uptime,
            "cores": self.cores,
            "mem_total_kb": self.mem_total_kb,
            "hostname": self.hostname,
            "checked_at": self.checked_at,
        }

    @classmethod
    def from_output(cls, text: str) -> "Metrics":
        raw: dict[str, str] = {}
        for line in text.splitlines():
            if "=" in line:
                key, _, value = line.partition("=")
                raw[key.strip()] = value.strip()

        def number(name: str, cast, default: float):
            try:
                return cast(raw.get(name, default))
            except (TypeError, ValueError):
                return cast(default)

        return cls(
            cpu=number("cpu", float, 0.0),
            mem=number("mem", float, 0.0),
            disk=number("disk", float, 0.0),
            load=number("load", float, 0.0),
            uptime=max(0, number("uptime", int, 0)),
            cores=max(1, number("cores", int, 1)),
            mem_total_kb=max(0, number("mem_total_kb", int, 0)),
            hostname=raw.get("hostname", ""),
        )


async def collect(host: str, port: int, password: str) -> Metrics:
    """Open one short SSH session and return the current metrics."""
    try:
        conn = await asyncssh.connect(
            host,
            port=port,
            username="root",
            password=password,
            known_hosts=None,
            connect_timeout=CONNECT_TIMEOUT,
            login_timeout=LOGIN_TIMEOUT,
            preferred_auth=["password", "keyboard-interactive"],
        )
    except (asyncssh.Error, OSError, asyncio.TimeoutError) as exc:
        raise MonitorError(_short(exc)) from exc

    try:
        result = await conn.run(
            METRICS_SCRIPT,
            check=False,
            timeout=COMMAND_TIMEOUT,
            stdin=asyncssh.DEVNULL,
            encoding="utf-8",
        )
        if result.exit_status not in (0, None):
            raise MonitorError(
                f"collect exited {result.exit_status}: "
                f"{(result.stderr or '').strip()[:200]}"
            )
        metrics = Metrics.from_output(result.stdout or "")
        if metrics.cores <= 0:
            raise MonitorError("unexpected empty output")
        return metrics
    except (asyncssh.Error, OSError, asyncio.TimeoutError) as exc:
        raise MonitorError(_short(exc)) from exc
    finally:
        conn.close()


def _short(exc: BaseException) -> str:
    text = str(exc).strip() or exc.__class__.__name__
    return text[:300]


def breached(metrics: Metrics, thresholds: dict[str, float]) -> dict[str, float]:
    """Return {metric: value} for every metric above its limit."""
    hits: dict[str, float] = {}
    for metric, limit in thresholds.items():
        value = getattr(metrics, metric, None)
        if value is not None and float(value) > float(limit):
            hits[metric] = float(value)
    return hits
