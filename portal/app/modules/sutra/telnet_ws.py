"""Telnet in the browser (3.35.0): xterm.js <-> WebSocket (/sutra/ws/ssh?proto=telnet) <-> TCP telnet client.

Same console tab, session log, idle timeout, replay and admin terminate as SSH: the telnet connection is wrapped
so that ssh_ws.SshSession can run it (proc.stdout.read / proc.stdin.write / change_terminal_size / conn.close).
No SFTP. Telnet is unencrypted: user names, passwords and everything typed cross the network in clear text.

Login: telnet logs in inside the terminal. With a saved credential or a typed user name / password the portal
answers the host's "login:" / "Username:" and "Password:" prompts once each (first 60 s); otherwise the user
types them in the terminal like in PuTTY.
"""
from __future__ import annotations

import asyncio
import json
import logging
import os
import re
import time

from fastapi import WebSocket

from ...core import get_bool, to_local
from ...db import SessionLocal
from ...models import SutraHost, User, utcnow
from . import logs
from .live import Live
from .ssh_ws import SshSession, _creds, _send, connect_hint

log = logging.getLogger("baaknet.sutra.telnet")

IAC, DONT, DO, WONT, WILL, SB, SE = 255, 254, 253, 252, 251, 250, 240
ECHO, SGA, TTYPE, NAWS, BINARY = 1, 3, 24, 31, 0
WE_DO = {TTYPE, NAWS, SGA, BINARY}      # options we offer (WILL) when the host asks with DO
THEY_DO = {ECHO, SGA, BINARY}           # options we accept (DO) when the host offers with WILL
USER_RE = re.compile(r"(login|user ?name|user)\s*:\s*$", re.I)
PASS_RE = re.compile(r"pass ?word\s*:\s*$", re.I)


class TelnetProc:
    """A telnet connection that looks like an asyncssh process + connection to SshSession."""

    def __init__(self, reader, writer, cols: int, rows: int, username: str = "", password: str = ""):
        self.reader, self.writer = reader, writer
        self.cols, self.rows = cols, rows
        self.stdout = self.stdin = self
        self.state, self.cmd, self.sb = "data", 0, bytearray()
        self.naws = False
        self.answered: set[tuple[int, int]] = set()
        self.user, self.password = username, password
        self.auto_until = time.monotonic() + 60 if (username or password) else 0
        self.tail = ""

    # ---- asyncssh-like surface used by SshSession
    async def read(self, n: int = 65536) -> bytes:
        while True:
            data = await self.reader.read(n)
            if not data:
                return b""
            out = self._parse(data)
            if out:
                self._auto_login(out)
                return out

    def write(self, data: bytes) -> None:
        data = data.replace(b"\xff", b"\xff\xff")
        data = re.sub(rb"\r(?!\n)", b"\r\n", data)   # Enter = telnet new line (CR LF), as PuTTY sends it
        self.writer.write(data)

    def change_terminal_size(self, cols: int, rows: int) -> None:
        self.cols, self.rows = cols, rows
        if self.naws:
            self._send_naws()

    def close(self) -> None:
        try:
            self.writer.close()
        except Exception:  # noqa: BLE001
            pass

    async def start_sftp_client(self):  # pragma: no cover - the console never asks (sftp off)
        raise OSError("SFTP is not available over telnet")

    # ---- telnet protocol
    def _raw(self, *b: int) -> None:
        self.writer.write(bytes(b))

    def _send_naws(self) -> None:
        payload = bytes([self.cols >> 8 & 255, self.cols & 255, self.rows >> 8 & 255, self.rows & 255])
        self.writer.write(bytes([IAC, SB, NAWS]) + payload.replace(b"\xff", b"\xff\xff") + bytes([IAC, SE]))

    def _negotiate(self, cmd: int, opt: int) -> None:
        if (cmd, opt) in self.answered:   # answer each request once: no negotiation loops
            return
        self.answered.add((cmd, opt))
        if cmd == DO:
            if opt in WE_DO:
                self._raw(IAC, WILL, opt)
                if opt == NAWS:
                    self.naws = True
                    self._send_naws()
            else:
                self._raw(IAC, WONT, opt)
        elif cmd == WILL:
            self._raw(IAC, DO if opt in THEY_DO else DONT, opt)
        elif cmd == DONT:
            if opt == NAWS:
                self.naws = False
            self._raw(IAC, WONT, opt)
        elif cmd == WONT:
            self._raw(IAC, DONT, opt)

    def _sub(self, sb: bytes) -> None:
        if len(sb) >= 2 and sb[0] == TTYPE and sb[1] == 1:   # TERMINAL-TYPE SEND
            self.writer.write(bytes([IAC, SB, TTYPE, 0]) + b"XTERM-256COLOR" + bytes([IAC, SE]))

    def _parse(self, data: bytes) -> bytes:
        out = bytearray()
        for b in data:
            st = self.state
            if st == "data":
                if b == IAC:
                    self.state = "iac"
                else:
                    out.append(b)
            elif st == "iac":
                if b == IAC:
                    out.append(IAC)
                    self.state = "data"
                elif b in (DO, DONT, WILL, WONT):
                    self.cmd, self.state = b, "opt"
                elif b == SB:
                    self.sb, self.state = bytearray(), "sb"
                else:   # NOP, GA, AYT ...: nothing to do
                    self.state = "data"
            elif st == "opt":
                self._negotiate(self.cmd, b)
                self.state = "data"
            elif st == "sb":
                if b == IAC:
                    self.state = "sb_iac"
                else:
                    self.sb.append(b)
            elif st == "sb_iac":
                if b == SE:
                    self._sub(bytes(self.sb))
                    self.state = "data"
                else:
                    self.sb.append(b)
                    self.state = "sb"
        return bytes(out)

    def _auto_login(self, out: bytes) -> None:
        if not self.auto_until or time.monotonic() > self.auto_until:
            self.auto_until = 0
            return
        self.tail = (self.tail + out.decode("utf-8", "replace"))[-200:].rstrip(" ")
        if self.user and USER_RE.search(self.tail) and not PASS_RE.search(self.tail):
            self.writer.write(self.user.encode() + b"\r\n")
            self.user, self.tail = "", ""
        elif self.password and PASS_RE.search(self.tail):
            self.writer.write(self.password.encode() + b"\r\n")
            self.password, self.tail, self.auto_until = "", "", 0
        if not self.user and not self.password:
            self.auto_until = 0


async def run_telnet(ws: WebSocket, user: User, host: SutraHost, client_ip: str) -> None:
    try:
        auth = json.loads(await asyncio.wait_for(ws.receive_text(), 60))
    except Exception:  # noqa: BLE001
        await ws.close(4400)
        return
    with SessionLocal() as db:
        try:
            cred = _creds(db, user, auth)
        except (PermissionError, ValueError) as exc:
            await _send(ws, t="error", msg=str(exc))
            await ws.close(4403)
            return
        force_log = get_bool(db, "sutra_log_force")
    want_log = bool(auth.get("log", True)) or force_log
    cols, rows = max(20, int(auth.get("cols") or 120)), max(5, int(auth.get("rows") or 32))
    port = host.port_for("telnet")
    try:
        if auth.get("port"):
            port = int(auth["port"])
            if not 1 <= port <= 65535:
                raise ValueError
    except (TypeError, ValueError):
        await _send(ws, t="error", msg="Port must be 1-65535.")
        await ws.close(4400)
        return
    await _send(ws, t="status", msg=f"Connecting to {host.address}:{port} (telnet, not encrypted) …")
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(host.address, port), 15)
    except (OSError, asyncio.TimeoutError) as exc:
        await _send(ws, t="error", msg=f"Cannot connect: {exc or type(exc).__name__}. {connect_hint(host.address, exc)}")
        await ws.close(4502)
        return
    proc = TelnetProc(reader, writer, cols, rows, cred["username"], cred["password"])

    live = Live(user.email, host, "telnet", cred["username"], client_ip)
    live.closing = asyncio.get_running_loop().create_future()
    logf = None
    if want_log:
        try:
            log_name = logs.new_log_name(host.name)
            logf = open(os.path.join(logs.log_dir(), log_name), "ab")  # noqa: SIM115 - closed by SshSession.run
        except OSError as exc:
            log.error("cannot write session log in %s: %s", logs.config.sutra_log_dir, exc)
            if force_log:
                live.finish("failed", "session log not writable")
                proc.close()
                await _send(ws, t="error", msg=f"Session log folder is not writable ({exc.strerror}); "
                                               "logging is mandatory, so the session was not opened. Admin: "
                                               "sudo chown -R 10001:10001 /opt/baaknet/sutra-logs")
                await ws.close(4500)
                return
            await _send(ws, t="status", msg=f"Warning: no session log, the log folder is not writable ({exc.strerror})")
        if logf:
            local, label = to_local(utcnow())
            logf.write(f"# IlmAIS AccessHub session log (telnet)\n# host: {host.name} ({host.address}:{port})\n"
                       f"# user: {user.email} as {cred['username'] or '(typed in the terminal)'}  from {client_ip}\n"
                       f"# started: {local:%Y-%m-%d %H:%M:%S} ({label})\n\n".encode())
            live.set_log(log_name)
    live.sftp = False
    sess = SshSession(live, proc, proc, logf, False, 0, user, host)
    live.handler = sess
    asyncio.create_task(sess.run())
    await sess.attach(ws)
