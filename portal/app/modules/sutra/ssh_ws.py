"""SSH in the browser: xterm.js <-> WebSocket <-> asyncssh (PTY xterm-256color), with SFTP and a session log.

Messages from the browser (text, JSON):
  {"t": "auth", "cred": id | 0, "username", "password", "key", "passphrase", "port", "log": bool, "sftp": bool, "cols", "rows"}
  (empty user name / password: the terminal asks for them, like PuTTY: "login as:" and "password:")
  {"t": "i", "d": "<keys>"}                 keyboard input
  {"t": "r", "cols": 120, "rows": 40}       terminal resized
  {"t": "close"}                            end the session (tab closed on purpose)
  {"t": "sftp", "id": n, "op": "ls" | "get" | "put" | "mkdir" | "rm" | "rmdir" | "rename" | "home", ...}
To the browser: binary frames = terminal output; text JSON {"t": "status" | "error" | "closed" | "sftp" | "prompt", ...}
("prompt": {"on": true} while the terminal asks for the login, so the browser sends keys before the session is live).
"""
from __future__ import annotations

import asyncio
import base64
import json
import logging
import os
import posixpath
import stat as statmod

import asyncssh
from fastapi import WebSocket

from ...core import get_bool, get_int, to_local
from ...db import SessionLocal
from ...models import SutraCredential, SutraHost, User, utcnow
from . import logs, vault
from .live import Live, idle_watch

log = logging.getLogger("baaknet.sutra.ssh")
CHUNK = 256 * 1024


async def _send(ws: WebSocket, **msg) -> None:
    try:
        await ws.send_text(json.dumps(msg))
    except Exception:  # noqa: BLE001 - browser already gone
        pass


def _creds(db, user: User, auth: dict) -> dict:
    """The login to use: one of the user's OWN saved credentials, or what they typed for this session."""
    out = {"username": str(auth.get("username") or "").strip(), "password": str(auth.get("password") or ""),
           "key": str(auth.get("key") or ""), "passphrase": str(auth.get("passphrase") or "")}
    cid = int(auth.get("cred") or 0)
    if cid:
        c = db.get(SutraCredential, cid)
        if c is None or c.owner_id != user.id:  # strictly private: never another user's credential
            raise PermissionError("credential not found")
        secret = vault.open_(user.id, user.email, c.secret_enc)
        out["username"] = out["username"] or c.username
        if c.kind == "key":
            out["key"], out["passphrase"] = secret, vault.open_(user.id, user.email, c.passphrase_enc)
        else:
            out["password"] = secret
    return out


class _Abort(Exception):
    """The user pressed Ctrl+C / Ctrl+D at a login prompt, or closed the tab."""


async def _ask(ws: WebSocket, prompt: str, echo: bool, timeout: float = 120) -> str:
    """Ask in the terminal (like PuTTY's "login as:"); returns the typed line. Ctrl+C / Ctrl+D abort."""
    await ws.send_bytes(prompt.encode())
    buf = ""
    loop = asyncio.get_running_loop()
    end = loop.time() + timeout
    while True:
        left = end - loop.time()
        if left <= 0:
            raise _Abort("no answer at the login prompt")
        msg = await asyncio.wait_for(ws.receive(), left)
        if msg.get("type") == "websocket.disconnect":
            raise _Abort("tab closed")
        try:
            m = json.loads(msg.get("text") or "{}")
        except ValueError:
            continue
        if m.get("t") == "close":
            raise _Abort("tab closed")
        if m.get("t") != "i":
            continue
        for ch in str(m.get("d", "")):
            if ch in "\r\n":
                await ws.send_bytes(b"\r\n")
                return buf
            if ch in "\x03\x04":
                await ws.send_bytes(b"^C\r\n")
                raise _Abort("login cancelled")
            if ch in "\x7f\x08":
                if buf:
                    buf = buf[:-1]
                    if echo:
                        await ws.send_bytes(b"\x08 \x08")
                continue
            if ch == "\x1b" or ord(ch) < 32:
                continue
            if len(buf) < 512:
                buf += ch
                if echo:
                    await ws.send_bytes(ch.encode())


class _PromptClient(asyncssh.SSHClient):
    """Asks for the password (or keyboard-interactive answers) in the terminal when none was given."""

    def __init__(self, ws: WebSocket, label: str):
        self.ws, self.label, self.tries = ws, label, 0

    def password_auth_requested(self):
        self.tries += 1
        if self.tries > 3:
            return None
        return _ask(self.ws, f"{self.label}'s password: ", echo=False)

    def kbdint_auth_requested(self):
        return ""   # use the server's own prompts

    def kbdint_challenge_received(self, name, instructions, lang, prompts):
        self.tries += 1
        if self.tries > 4:
            return None

        async def answers():
            if instructions:
                await self.ws.send_bytes(instructions.replace("\n", "\r\n").encode() + b"\r\n")
            return [await _ask(self.ws, p or "Password: ", echo=bool(e)) for p, e in prompts]
        return answers() if prompts else []


async def run_ssh(ws: WebSocket, user: User, host: SutraHost, client_ip: str) -> None:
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
        sftp_max = get_int(db, "sutra_sftp_max_mb", 200) * 1024 * 1024
        known_key = host.ssh_host_key
    want_log = bool(auth.get("log", True)) or force_log
    want_sftp = bool(auth.get("sftp", True))
    cols, rows = max(20, int(auth.get("cols") or 120)), max(5, int(auth.get("rows") or 32))

    port = host.ssh_port
    try:
        if auth.get("port"):
            port = int(auth["port"])
            if not 1 <= port <= 65535:
                raise ValueError
    except (TypeError, ValueError):
        await _send(ws, t="error", msg="Port must be 1-65535.")
        await ws.close(4400)
        return
    ask_login = not cred["password"] and not cred["key"]
    if not cred["username"] or ask_login:
        await _send(ws, t="prompt", on=True)
    if not cred["username"]:
        await _send(ws, t="status", msg=f"Connecting to {host.address}:{port} …")
        try:
            while not cred["username"]:
                cred["username"] = (await _ask(ws, "login as: ", echo=True)).strip()
        except (_Abort, asyncio.TimeoutError) as exc:
            await _send(ws, t="error", msg=f"Not connected: {exc or 'no answer at the login prompt'}")
            await ws.close(4400)
            return
    opts = dict(username=cred["username"], port=port, connect_timeout=15, keepalive_interval=30,
                agent_path=None, known_hosts=None, preferred_auth="publickey,keyboard-interactive,password")
    if known_key:
        try:
            opts["known_hosts"] = ([asyncssh.import_public_key(known_key)], [], [])
        except (asyncssh.KeyImportError, ValueError):
            pass
    if cred["key"]:
        try:
            opts["client_keys"] = [asyncssh.import_private_key(cred["key"], cred["passphrase"] or None)]
        except (asyncssh.KeyImportError, ValueError) as exc:
            await _send(ws, t="error", msg=f"private key: {exc}")
            await ws.close(4400)
            return
    else:
        opts["client_keys"] = None
    if cred["password"]:
        opts["password"] = cred["password"]
    if ask_login:   # nothing saved or typed: the terminal asks, like PuTTY
        opts["client_factory"] = lambda: _PromptClient(ws, f"{cred['username']}@{host.address}")

    await _send(ws, t="status", msg=f"Connecting to {cred['username']}@{host.address}:{port} …")
    try:
        conn = await asyncssh.connect(host.address, **opts)
    except _Abort as exc:
        await _send(ws, t="error", msg=f"Not connected: {exc}")
        await ws.close(4400)
        return
    except asyncssh.HostKeyNotVerifiable:
        await _send(ws, t="error", msg="The host key of this server CHANGED since the first connection. "
                                       "Possible man-in-the-middle. An admin can reset the key on the host page.")
        await ws.close(4403)
        return
    except asyncssh.PermissionDenied:
        await _send(ws, t="prompt", on=False)
        await _send(ws, t="error", msg="Login failed: wrong user name, password or key.")
        await ws.close(4401)
        return
    except (OSError, asyncssh.Error, asyncio.TimeoutError) as exc:
        await _send(ws, t="error", msg=f"Cannot connect: {exc or type(exc).__name__}. {connect_hint(host.address, exc)}")
        await ws.close(4502)
        return

    if not known_key:  # trust on first use
        key = conn.get_server_host_key()
        if key is not None:
            with SessionLocal() as db:
                h = db.get(SutraHost, host.id)
                if h is not None and not h.ssh_host_key:
                    h.ssh_host_key = key.export_public_key().decode().strip()
                    db.commit()

    live = Live(user.email, host, "ssh", cred["username"], client_ip)
    live.closing = asyncio.get_running_loop().create_future()
    logf, log_name = None, ""
    if want_log:
        try:
            log_name = logs.new_log_name(host.name)
            logf = open(os.path.join(logs.log_dir(), log_name), "ab")  # noqa: SIM115 - closed in finally
        except OSError as exc:
            log.error("cannot write session log in %s: %s", logs.config.sutra_log_dir, exc)
            logf, log_name = None, ""
            if force_log:  # logging is mandatory: no session without its log
                live.finish("failed", "session log not writable")
                conn.close()
                await _send(ws, t="error", msg=f"Session log folder is not writable ({exc.strerror}); "
                                               "logging is mandatory, so the session was not opened. Admin: "
                                               "sudo chown -R 10001:10001 /opt/baaknet/sutra-logs")
                await ws.close(4500)
                return
            await _send(ws, t="status", msg=f"Warning: no session log, the log folder is not writable ({exc.strerror})")
        if logf:
            local, label = to_local(utcnow())
            logf.write(f"# Baakkalap session log\n# host: {host.name} ({host.address}:{port})\n"
                       f"# user: {user.email} as {cred['username']}  from {client_ip}\n"
                       f"# started: {local:%Y-%m-%d %H:%M:%S} ({label})\n\n".encode())
            live.set_log(log_name)
    try:
        proc = await conn.create_process(term_type="xterm-256color", term_size=(cols, rows), encoding=None)
    except Exception as exc:  # noqa: BLE001
        log.exception("ssh shell failed")
        conn.close()
        if logf:
            logf.close()
        live.finish("failed", str(exc)[:200])
        await _send(ws, t="error", msg=f"Cannot start a shell: {exc}")
        await ws.close(4502)
        return
    live.sftp = want_sftp
    sess = SshSession(live, conn, proc, logf, want_sftp, sftp_max, user, host)
    live.handler = sess
    asyncio.create_task(sess.run())
    await sess.attach(ws)


RING = 256 * 1024  # terminal output kept for a browser tab that comes back (scrollback replay)


class SshSession:
    """One SSH shell. It lives on when the browser tab goes away (other page, reload) and a tab can attach again;
    it ends when the shell exits, an admin terminates it, or after the idle timeout."""

    def __init__(self, live: Live, conn, proc, logf, want_sftp: bool, sftp_max: int, user: User, host: SutraHost):
        self.live, self.conn, self.proc, self.logf = live, conn, proc, logf
        self.want_sftp, self.sftp_max, self.user, self.host = want_sftp, sftp_max, user, host
        self.ws: WebSocket | None = None
        self.ring = bytearray()
        self.sftp = None
        self.log_bytes = 0
        self.ended: dict | None = None

    async def _out(self) -> str:
        while True:
            data = await self.proc.stdout.read(65536)
            if not data:
                return "remote shell exited"
            await self._emit(data)

    async def _emit(self, data: bytes) -> None:
        """Shell output (or a portal notice) to the replay buffer, the log and the attached tab."""
        self.ring += data
        if len(self.ring) > RING:
            del self.ring[:len(self.ring) - RING]
        if self.logf:
            self.logf.write(data)
            self.log_bytes += len(data)
        ws = self.ws
        if ws is not None:
            try:
                await ws.send_bytes(data)
            except Exception:  # noqa: BLE001 - tab gone: keep running detached
                if self.ws is ws:
                    self.ws = None
                    self.live.attached = False

    async def _logout(self, out_task: asyncio.Task, why: str) -> None:
        """Before the portal closes the connection (idle timeout, terminate, tab closed): log out of the shell
        properly with "exit", so the host records a normal logout; give it a few seconds, then cut."""
        await self._emit(f"\r\n\x1b[1;33m[Baak SHOILI: {why}. Logging out with \"exit\".]\x1b[0m\r\n".encode())
        try:
            self.proc.stdin.write(b"\x03\x15exit\r")  # Ctrl+C (stop a running command), clear the line, exit
            await asyncio.wait_for(asyncio.shield(out_task), 4)
        except Exception:  # noqa: BLE001 - timeout or already gone: the connection is closed below
            pass

    async def run(self) -> None:
        live = self.live
        status, reason = "ended", "closed by the user"
        try:
            tasks = [asyncio.create_task(self._out()), asyncio.create_task(idle_watch(live)), live.closing]
            done, pending = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            first = next(iter(done))
            if first is live.closing:
                status, reason = live.status, live.reason
                if not tasks[0].done():
                    await self._logout(tasks[0], reason)
            elif not first.cancelled() and first.exception() is None and isinstance(first.result(), str):
                reason = first.result()
            elif not first.cancelled() and first.exception() is not None:
                status, reason = "failed", f"error: {first.exception()}"
            for t in pending:
                if t is not live.closing:
                    t.cancel()
        except Exception as exc:  # noqa: BLE001
            log.exception("ssh session failed")
            status, reason = "failed", str(exc)[:200]
        finally:
            try:
                self.conn.close()
            except Exception:  # noqa: BLE001
                pass
            if self.logf:
                local, label = to_local(utcnow())
                self.logf.write(f"\n\n# ended: {local:%Y-%m-%d %H:%M:%S} ({label}) - {reason}\n".encode())
                self.logf.close()
            live.finish(status, reason, self.log_bytes)
            self.ended = {"msg": live.reason or reason, "status": live.status if live.status != "active" else status}
            ws, self.ws = self.ws, None
            if ws is not None:
                await _send(ws, t="closed", **self.ended)
                try:
                    await ws.close()
                except Exception:  # noqa: BLE001
                    pass

    async def attach(self, ws: WebSocket, again: bool = False) -> None:
        """Show this session in a browser tab until the tab goes away (the session keeps running)."""
        if self.ended is not None:
            await _send(ws, t="closed", **self.ended)
            await ws.close()
            return
        old, self.ws = self.ws, ws
        if old is not None and old is not ws:  # opened in another tab / window: that one lets go
            await _send(old, t="closed", msg="opened in another browser tab", status="moved")
            try:
                await old.close(4409)
            except Exception:  # noqa: BLE001
                pass
        live = self.live
        live.attached = True
        await _send(ws, t="status", msg="connected", session=live.id, log=live.log_name, sftp=self.want_sftp,
                    again=again, login=live.login, host=self.host.name, address=self.host.address)
        if again and self.ring:
            await ws.send_bytes(bytes(self.ring))
        try:
            while self.ended is None:
                msg = await ws.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                if msg.get("text") is None:
                    continue
                m = json.loads(msg["text"])
                t = m.get("t")
                if t == "i":
                    live.touch()
                    self.proc.stdin.write(str(m.get("d", "")).encode())
                elif t == "close":  # the user closed the tab on purpose
                    live.request_close("ended", "closed by the user")
                elif t == "r":
                    self.proc.change_terminal_size(max(20, int(m.get("cols", 80))), max(5, int(m.get("rows", 24))))
                elif t == "sftp" and self.want_sftp:
                    live.touch()
                    if self.sftp is None:
                        self.sftp = await self.conn.start_sftp_client()
                    asyncio.create_task(_sftp(ws, self.sftp, m, self.sftp_max, self.user, self.host))
        except Exception:  # noqa: BLE001 - socket error = tab gone
            pass
        finally:
            if self.ws is ws:
                self.ws = None
                live.attached = False


async def attach_ssh(ws: WebSocket, user: User, sid: str) -> None:
    """A console tab that comes back: attach to the user's own running session."""
    from .live import LIVE
    lv = LIVE.get(sid)
    sess = lv.handler if lv is not None else None
    if not isinstance(sess, SshSession) or lv.user_email != user.email:
        await _send(ws, t="closed", msg="this session has ended", status="ended")
        await ws.close(4404)
        return
    await sess.attach(ws, again=True)


async def _sftp(ws: WebSocket, sftp, m: dict, max_bytes: int, user: User, host: SutraHost) -> None:
    rid, op = m.get("id"), m.get("op")
    path = str(m.get("path") or ".")
    try:
        if op == "home":
            await _send(ws, t="sftp", id=rid, ok=True, path=await sftp.realpath("."))
        elif op == "ls":
            real = await sftp.realpath(path)
            items = []
            for e in await sftp.readdir(real):
                if e.filename in (".", ".."):
                    continue
                a = e.attrs
                items.append({"name": e.filename, "dir": statmod.S_ISDIR(a.permissions or 0),
                              "link": statmod.S_ISLNK(a.permissions or 0), "size": a.size or 0, "mtime": a.mtime or 0,
                              "mode": statmod.filemode(a.permissions or 0)})
            items.sort(key=lambda x: (not x["dir"], x["name"].lower()))
            await _send(ws, t="sftp", id=rid, ok=True, path=real, items=items)
        elif op == "get":
            st = await sftp.stat(path)
            if (st.size or 0) > max_bytes:
                raise ValueError(f"file is larger than the download limit ({max_bytes // 1048576} MB)")
            async with sftp.open(path, "rb") as f:
                sent = 0
                while True:
                    data = await f.read(CHUNK)
                    if not data:
                        break
                    sent += len(data)
                    await _send(ws, t="sftp", id=rid, ok=True, chunk=base64.b64encode(data).decode(), size=st.size)
            await _send(ws, t="sftp", id=rid, ok=True, done=True, name=posixpath.basename(path), size=sent)
        elif op == "put":
            data = base64.b64decode(m.get("data") or "")
            offset = int(m.get("offset") or 0)
            if offset + len(data) > max_bytes:
                raise ValueError(f"file is larger than the upload limit ({max_bytes // 1048576} MB)")
            async with sftp.open(path, "r+b" if offset else "wb") as f:
                await f.seek(offset)
                await f.write(data)
            await _send(ws, t="sftp", id=rid, ok=True, written=offset + len(data))
        elif op == "mkdir":
            await sftp.mkdir(path)
            await _send(ws, t="sftp", id=rid, ok=True)
        elif op == "rm":
            await sftp.remove(path)
            await _send(ws, t="sftp", id=rid, ok=True)
        elif op == "rmdir":
            await sftp.rmdir(path)
            await _send(ws, t="sftp", id=rid, ok=True)
        elif op == "rename":
            await sftp.rename(path, str(m.get("to") or ""))
            await _send(ws, t="sftp", id=rid, ok=True)
        else:
            raise ValueError("unknown operation")
        if op in ("get", "put", "mkdir", "rm", "rmdir", "rename") and not (op == "put" and not m.get("last")):
            from ...core import audit
            with SessionLocal() as db:
                audit(db, user.email, f"sutra.sftp.{op}", host.name, path + (f" -> {m.get('to')}" if op == "rename" else ""),
                      module="sutra")
                db.commit()
    except (asyncssh.SFTPError, OSError, ValueError) as exc:
        await _send(ws, t="sftp", id=rid, ok=False, error=str(exc))


def connect_hint(address: str, exc: BaseException) -> str:
    """One plain sentence on the likely cause of a failed SSH connection (shown in the console)."""
    import ipaddress
    addr = (address or "").strip().lower()
    try:
        loop = addr == "localhost" or ipaddress.ip_address(addr).is_loopback
    except ValueError:
        loop = False
    if loop:
        return ("127.0.0.1 / localhost is the portal container itself, not the server. To reach the Baak SHOILI server, "
                "use its LAN address (e.g. 10.1.1.138) or the Docker gateway 172.18.0.1 as the host address.")
    if isinstance(exc, ConnectionRefusedError):
        return ("Nothing accepts SSH on that address and port: check that the SSH server runs there "
                "(sudo systemctl status ssh; on Linux Mint install it with sudo apt install openssh-server) "
                "and listens on that port (sudo ss -ltnp | grep sshd).")
    if isinstance(exc, (asyncio.TimeoutError, TimeoutError)) or "timed out" in str(exc).lower():
        return "No answer: a firewall drops the connection or the address / port is wrong."
    if "unreachable" in str(exc).lower():
        return "No route from the Baak SHOILI server to that address."
    return ""
