"""Client of the WinBox gateway container (winbox-gw/gateway.py): start / stop one WinBox desktop.

The gateway runs MikroTik WinBox on a private virtual screen and shares it over VNC; guac_ws.py then connects
guacd to that VNC port, so a WinBox session is shown like any VNC session.
"""
from __future__ import annotations

import asyncio
import json
import urllib.error
import urllib.request

from ...config import config


class WinboxError(Exception):
    pass


def _call(path: str, body: dict | None = None, timeout: float = 30) -> dict:
    if not config.winbox_gateway:
        raise WinboxError("the WinBox gateway is not enabled on this server (re-run install.sh and enable it)")
    req = urllib.request.Request(config.winbox_gateway + path, method="POST" if body is not None else "GET",
                                 data=json.dumps(body).encode() if body is not None else None,
                                 headers={"X-Token": config.winbox_token, "Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=timeout) as r:
            return json.loads(r.read() or b"{}")
    except urllib.error.HTTPError as exc:
        try:
            msg = json.loads(exc.read()).get("error", "")
        except Exception:  # noqa: BLE001
            msg = ""
        raise WinboxError(msg or f"WinBox gateway answered HTTP {exc.code}") from None
    except OSError as exc:
        raise WinboxError(f"the WinBox gateway is not reachable ({exc})") from None


async def start(address: str, port: int, username: str, password: str, width: int, height: int) -> dict:
    """-> {"id", "port", "password"}: the VNC port and one-time VNC password of the new WinBox desktop."""
    return await asyncio.to_thread(_call, "/start", {"address": address, "port": port, "username": username,
                                                     "password": password, "width": width, "height": height})


async def stop(gw_id: str) -> None:
    try:
        await asyncio.to_thread(_call, "/stop", {"id": gw_id}, 10)
    except WinboxError:
        pass  # the gateway also ends desktops on its own when guacd leaves


_STATS: dict = {"at": 0.0, "memory": {}}


def memory_of(gw_id: str) -> int:
    """Resident memory of one WinBox desktop on the gateway (asked at most every 10 s)."""
    import time
    if time.time() - _STATS["at"] > 10:
        _STATS["at"] = time.time()
        try:
            _STATS["memory"] = _call("/stats", None, 3).get("memory", {})
        except WinboxError:
            _STATS["memory"] = {}
    return int(_STATS["memory"].get(gw_id, 0))


def health() -> dict:
    try:
        return _call("/health", None, 5)
    except WinboxError as exc:
        return {"ok": False, "error": str(exc), "winbox": "", "sessions": 0}
