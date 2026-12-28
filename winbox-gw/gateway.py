"""IlmAIS AccessHub WinBox gateway.

MikroTik WinBox is a desktop program with its own protocol (TCP 8291), so a browser cannot run it. This small
service runs WinBox for Linux on a private virtual screen per session (Xvfb + matchbox window manager, which
keeps WinBox full-screen) and shares that screen over VNC (x11vnc). guacd connects to that VNC port, so the
portal shows WinBox in a browser tab exactly like a VNC session.

API (HTTP on the compose backend network only; every call needs the header X-Token = BAAKNET_WINBOX_TOKEN):
  GET  /health                -> {"ok", "winbox": version or "", "error", "sessions"}
  GET  /stats                 -> {"memory": {id: bytes}}       (resident memory of each desktop)
  POST /start {address, port, username, password, width, height}
                              -> {"id", "port", "password"}   (VNC port and one-time VNC password)
  POST /stop  {id}            -> {"ok"}
A desktop also ends by itself when WinBox exits, when guacd disconnects (x11vnc -once) or when nobody connects
within 60 s. WinBox itself is downloaded from mikrotik.com at start (newest WinBox_Linux.zip) into /opt/winbox;
or put WinBox_Linux.zip there by hand: docker compose cp WinBox_Linux.zip winbox:/opt/winbox/
Standard library only.
"""
from __future__ import annotations

import hmac
import io
import json
import logging
import os
import re
import secrets
import shutil
import signal
import socket
import stat
import subprocess
import tempfile
import threading
import time
import urllib.request
import zipfile
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

log = logging.getLogger("winbox-gw")
TOKEN = os.environ.get("BAAKNET_WINBOX_TOKEN", "")
APP_DIR = os.environ.get("WINBOX_DIR", "/opt/winbox")
WINBOX_URL = os.environ.get("WINBOX_URL", "").strip()          # fixed download URL (else: newest from the page)
WINBOX_PAGE = os.environ.get("WINBOX_PAGE", "https://mikrotik.com/download/winbox")
WINBOX_CMD = os.environ.get("WINBOX_CMD", "").strip()          # test / override: program to run instead of WinBox
MAX_SESSIONS = int(os.environ.get("WINBOX_MAX_SESSIONS", "30") or 30)
FIRST_DISPLAY = 20
HOST_RE = re.compile(r"^[A-Za-z0-9.:\-\[\]%_]{1,255}$")       # IPv4 / IPv6 / DNS name

SESSIONS: dict[str, dict] = {}
LOCK = threading.Lock()
STATE = {"version": "", "exe": "", "error": ""}


# ------------------------------------------------------------------ WinBox download
def _find_exe(root: str) -> str:
    for dirpath, _dirs, files in os.walk(root):
        for f in files:
            if f.lower() in ("winbox", "winbox64", "winbox.bin"):
                p = os.path.join(dirpath, f)
                os.chmod(p, os.stat(p).st_mode | stat.S_IXUSR | stat.S_IXGRP | stat.S_IXOTH)
                return p
    return ""


def _unpack(data: bytes, version: str) -> None:
    dest = os.path.join(APP_DIR, version)
    tmp = tempfile.mkdtemp(dir=APP_DIR, prefix=".unpack-")
    with zipfile.ZipFile(io.BytesIO(data)) as z:
        for m in z.infolist():
            target = os.path.realpath(os.path.join(tmp, m.filename))
            if not target.startswith(os.path.realpath(tmp) + os.sep):
                raise ValueError(f"unsafe path in zip: {m.filename}")
        z.extractall(tmp)
    if not _find_exe(tmp):
        raise ValueError("no WinBox program found in the zip")
    shutil.rmtree(dest, ignore_errors=True)
    os.rename(tmp, dest)
    with open(os.path.join(APP_DIR, "current"), "w") as f:
        f.write(version)


def _fetch(url: str, limit: int = 300 * 1024 * 1024) -> bytes:
    req = urllib.request.Request(url, headers={"User-Agent": "Baak-SAL-WinBox-gateway"})
    with urllib.request.urlopen(req, timeout=60) as r:
        data = r.read(limit + 1)
    if len(data) > limit:
        raise ValueError("download too big")
    return data


def _newest_url() -> tuple[str, str]:
    if WINBOX_URL:
        m = re.search(r"/winbox/([^/]+)/", WINBOX_URL)
        return WINBOX_URL, (m.group(1) if m else "custom")
    page = _fetch(WINBOX_PAGE, 5 * 1024 * 1024).decode("utf-8", "replace")
    found = re.findall(r"https://download\.mikrotik\.com/routeros/winbox/([0-9][0-9A-Za-z.]*)/WinBox_Linux\.zip", page)
    if not found:
        raise ValueError(f"no WinBox_Linux.zip link on {WINBOX_PAGE}")

    def key(v: str):
        return [(0, int(p)) if p.isdigit() else (1, p) for p in re.split(r"[.]|(?<=\d)(?=\D)", v)]
    v = max(set(found), key=key)
    return f"https://download.mikrotik.com/routeros/winbox/{v}/WinBox_Linux.zip", v


def ensure_winbox() -> None:
    """Use what is in /opt/winbox; a hand-copied WinBox_Linux.zip wins; else download the newest."""
    if WINBOX_CMD:
        STATE.update(version="test", exe=WINBOX_CMD, error="")
        return
    try:
        os.makedirs(APP_DIR, exist_ok=True)
        manual = os.path.join(APP_DIR, "WinBox_Linux.zip")
        if os.path.exists(manual):
            with open(manual, "rb") as f:
                _unpack(f.read(), "manual-" + time.strftime("%Y%m%d%H%M%S"))
            os.rename(manual, manual + ".installed")
            log.info("installed WinBox from the copied WinBox_Linux.zip")
        cur = ""
        if os.path.exists(os.path.join(APP_DIR, "current")):
            cur = open(os.path.join(APP_DIR, "current")).read().strip()
        try:
            url, version = _newest_url()
            if version != cur or not _find_exe(os.path.join(APP_DIR, cur)):
                log.info("downloading WinBox %s from %s", version, url)
                _unpack(_fetch(url), version)
                cur = version
        except Exception as exc:  # noqa: BLE001 - offline: keep what we have
            if not cur:
                raise
            log.warning("WinBox update check failed (%s); using %s", exc, cur)
        exe = _find_exe(os.path.join(APP_DIR, cur))
        if not exe:
            raise ValueError("WinBox program missing in " + os.path.join(APP_DIR, cur))
        STATE.update(version=cur, exe=exe, error="")
        log.info("WinBox %s ready: %s", cur, exe)
    except Exception as exc:  # noqa: BLE001
        STATE["error"] = (f"WinBox is not available yet: {exc}. The gateway retries every 10 minutes; or copy "
                          "WinBox_Linux.zip from mikrotik.com into it: docker compose cp WinBox_Linux.zip "
                          "winbox:/opt/winbox/ && docker compose restart winbox")
        log.error(STATE["error"])


def updater() -> None:
    while True:
        ensure_winbox()
        time.sleep(600 if STATE["error"] else 86400)


# ------------------------------------------------------------------ desktops
def _free_display() -> int:
    used = {s["display"] for s in SESSIONS.values()}
    for n in range(FIRST_DISPLAY, FIRST_DISPLAY + 400):
        if n not in used and not os.path.exists(f"/tmp/.X{n}-lock") and not os.path.exists(f"/tmp/.X11-unix/X{n}"):
            return n
    raise RuntimeError("no free display")


def _wait_port(port: int, proc: subprocess.Popen, timeout: float = 10) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError("x11vnc did not start")
        try:
            socket.create_connection(("127.0.0.1", port), 0.3).close()
            return
        except OSError:
            time.sleep(0.1)
    raise RuntimeError("x11vnc did not open its port")


def _wait_x(n: int, proc: subprocess.Popen, timeout: float = 10) -> None:
    end = time.time() + timeout
    while time.time() < end:
        if proc.poll() is not None:
            raise RuntimeError("Xvfb did not start")
        if os.path.exists(f"/tmp/.X11-unix/X{n}"):
            return
        time.sleep(0.05)
    raise RuntimeError("Xvfb did not start in time")


def start(req: dict) -> dict:
    address, port = str(req.get("address", "")).strip(), int(req.get("port") or 8291)
    user, password = str(req.get("username", "")), str(req.get("password", ""))
    w = min(max(int(req.get("width") or 1280), 640), 3840)
    h = min(max(int(req.get("height") or 720), 400), 2160)
    if not HOST_RE.match(address) or not 0 < port < 65536:
        raise ValueError("bad address or port")
    if STATE["error"] or not STATE["exe"]:
        raise RuntimeError(STATE["error"] or "WinBox is still being downloaded, try again in a minute")
    with LOCK:
        if len(SESSIONS) >= MAX_SESSIONS:
            raise RuntimeError(f"too many WinBox sessions on the gateway (max {MAX_SESSIONS})")
        n = _free_display()
        sid = secrets.token_hex(8)
        SESSIONS[sid] = {"display": n, "procs": [], "home": "", "started": time.time()}
    s = SESSIONS[sid]
    try:
        home = tempfile.mkdtemp(prefix=f"wb-{sid}-")
        s["home"] = home
        env = {"HOME": home, "DISPLAY": f":{n}", "PATH": os.environ.get("PATH", "/usr/bin:/bin"),
               "LANG": "C.UTF-8", "XDG_RUNTIME_DIR": home, "QT_X11_NO_MITSHM": "1"}
        xvfb = subprocess.Popen(["Xvfb", f":{n}", "-screen", "0", f"{w}x{h}x24", "-nolisten", "tcp", "-dpi", "96"], env=env, stdout=subprocess.DEVNULL,
                                stderr=subprocess.DEVNULL, start_new_session=True)
        s["procs"].append(xvfb)
        _wait_x(n, xvfb)
        s["procs"].append(subprocess.Popen(["matchbox-window-manager", "-use_titlebar", "no", "-use_cursor", "yes"],
                                           env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                                           start_new_session=True))
        target = address if port == 8291 else (f"[{address}]:{port}" if ":" in address else f"{address}:{port}")
        args = [STATE["exe"], target] + ([user] if user else []) + ([password] if user and password else [])
        wb = subprocess.Popen(args, env=env, cwd=home, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
                              start_new_session=True)
        s["procs"].append(wb)
        s["winbox"] = wb
        vpw = secrets.token_urlsafe(6)[:8]  # classic VNC passwords use 8 characters
        pwfile = os.path.join(home, "vncpw")
        with open(pwfile, "w") as f:
            f.write(vpw + "\n")
        vport = 5900 + n
        vnc = subprocess.Popen(["x11vnc", "-display", f":{n}", "-rfbport", str(vport), "-passwdfile", f"rm:{pwfile}",
                                "-once", "-timeout", "60", "-noxdamage", "-nobell", "-quiet", "-noipv6",
                                "-norc", "-nossl", "-cursor", "arrow"],
                               env=env, stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL, start_new_session=True)
        s["procs"].append(vnc)
        s["vnc"] = vnc
        _wait_port(vport, vnc)
        log.info("session %s: display :%d, VNC %d, WinBox -> %s", sid, n, vport, target)
        return {"id": sid, "port": vport, "password": vpw}
    except Exception:
        stop(sid)
        raise


def stop(sid: str) -> None:
    with LOCK:
        s = SESSIONS.pop(sid, None)
    if s is None:
        return
    for p in reversed(s["procs"]):
        try:
            os.killpg(p.pid, signal.SIGTERM)
        except OSError:
            pass
    time.sleep(0.3)
    for p in s["procs"]:
        try:
            os.killpg(p.pid, signal.SIGKILL)
        except OSError:
            pass
        try:
            p.wait(1)
        except Exception:  # noqa: BLE001
            pass
    if s.get("home"):
        shutil.rmtree(s["home"], ignore_errors=True)
    log.info("session %s ended", sid)


def reaper() -> None:
    """End a desktop when WinBox exits or x11vnc ends (guacd left, or nobody came within 60 s)."""
    while True:
        time.sleep(2)
        for sid, s in list(SESSIONS.items()):
            if any(k in s and s[k].poll() is not None for k in ("winbox", "vnc")):
                stop(sid)


def memory() -> dict[str, int]:
    """Resident memory (bytes) per session: every process in the session's process groups."""
    groups: dict[int, str] = {}
    for sid, s in list(SESSIONS.items()):
        for p in s["procs"]:
            groups[p.pid] = sid  # start_new_session: pgid = pid of each started program
    out = {sid: 0 for sid in SESSIONS}
    for d in os.listdir("/proc"):
        if not d.isdigit():
            continue
        try:
            with open(f"/proc/{d}/stat") as f:
                data = f.read()
            pgrp = int(data[data.rindex(")") + 2:].split()[2])
            if pgrp in groups:
                with open(f"/proc/{d}/status") as f:
                    kb = next((int(l.split()[1]) for l in f if l.startswith("VmRSS:")), 0)
                out[groups[pgrp]] = out.get(groups[pgrp], 0) + kb * 1024
        except (OSError, ValueError):
            continue
    return out


# ------------------------------------------------------------------ HTTP
class Handler(BaseHTTPRequestHandler):
    server_version = "BaakWinBoxGateway/1"

    def log_message(self, fmt, *args):  # no access log (requests carry passwords in the body, never in URLs)
        pass

    def _reply(self, code: int, body: dict) -> None:
        data = json.dumps(body).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(data)))
        self.end_headers()
        self.wfile.write(data)

    def _auth(self) -> bool:
        if not TOKEN or not hmac.compare_digest(self.headers.get("X-Token", ""), TOKEN):
            self._reply(403, {"error": "bad token"})
            return False
        return True

    def do_GET(self):
        if self.path == "/stats":
            if self._auth():
                self._reply(200, {"memory": memory()})
            return
        if self.path == "/health":
            ok = bool(STATE["exe"]) and not STATE["error"]
            return self._reply(200, {"ok": ok, "winbox": STATE["version"], "error": STATE["error"],
                                     "sessions": len(SESSIONS)})
        self._reply(404, {"error": "not found"})

    def do_POST(self):
        if not self._auth():
            return
        try:
            n = int(self.headers.get("Content-Length") or 0)
            req = json.loads(self.rfile.read(min(n, 65536)) or b"{}")
            if self.path == "/start":
                return self._reply(200, start(req))
            if self.path == "/stop":
                stop(str(req.get("id", "")))
                return self._reply(200, {"ok": True})
            self._reply(404, {"error": "not found"})
        except (ValueError, RuntimeError) as exc:
            self._reply(400, {"error": str(exc)})
        except Exception as exc:  # noqa: BLE001
            log.exception("request failed")
            self._reply(500, {"error": f"gateway error: {exc}"})


def main() -> None:
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
    if not TOKEN:
        log.error("BAAKNET_WINBOX_TOKEN is not set: every request will be refused")
    threading.Thread(target=updater, daemon=True).start()
    threading.Thread(target=reaper, daemon=True).start()
    port = int(os.environ.get("WINBOX_GW_PORT", "8080"))
    log.info("WinBox gateway listening on :%d", port)
    ThreadingHTTPServer(("0.0.0.0", port), Handler).serve_forever()


if __name__ == "__main__":
    main()
