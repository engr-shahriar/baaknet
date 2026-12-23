"""Session log files: <host>-<YYYYmmdd-HHMMSS>.log (time in the portal time zone, e.g. UTC+6),
one per SSH / Telnet session; old ones are deleted by retention.py (age, count, total size)."""
from __future__ import annotations

import datetime as dt
import os
import re

from ...config import config
from ...core import to_local

SAFE = re.compile(r"[^A-Za-z0-9._-]+")
ANSI = re.compile(rb"\x1b\[[0-?]*[ -/]*[@-~]|\x1b\][^\x07\x1b]*(?:\x07|\x1b\\)|\x1b[()][A-Za-z0-9]|\x1b[=>78DEHMc]|\r(?!\n)")
NAME_RE = re.compile(r"^[A-Za-z0-9._-]+\.log$")


def log_dir() -> str:
    os.makedirs(config.sutra_log_dir, exist_ok=True)
    return config.sutra_log_dir


def new_log_name(host_name: str) -> str:
    local, _ = to_local(dt.datetime.now(dt.timezone.utc).replace(tzinfo=None))
    base = f"{SAFE.sub('_', host_name).strip('_') or 'host'}-{local:%Y%m%d-%H%M%S}"
    name, n = f"{base}.log", 1
    while os.path.exists(os.path.join(log_dir(), name)):
        n += 1
        name = f"{base}-{n}.log"
    return name


def path_of(name: str) -> str | None:
    if not NAME_RE.match(name or ""):
        return None
    p = os.path.join(log_dir(), name)
    return p if os.path.isfile(p) else None


def plain_text(raw: bytes) -> bytes:
    """Strip colours / cursor movement so the log reads well in a text editor."""
    out = ANSI.sub(b"", raw)
    # apply backspaces (typed corrections)
    while b"\x08" in out:
        new = re.sub(rb"[^\x08\n]\x08", b"", out, count=0)
        if new == out:
            out = out.replace(b"\x08", b"")
            break
        out = new
    return out.replace(b"\x07", b"")
