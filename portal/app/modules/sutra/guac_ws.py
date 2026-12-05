"""RDP / VNC / WinBox in the browser: guacamole-common-js <-> WebSocket ("guacamole" subprotocol) <-> guacd.

The browser first asks for a one-time ticket (POST, CSRF-checked) that carries the login, then opens the
Guacamole tunnel with ?ticket=...; nothing secret travels in a URL. This module does the guacd handshake
(select / args / size / audio / video / image / timezone / connect / ready) and then relays whole
instructions both ways. Element lengths in the Guacamole protocol count Unicode characters.
"""
from __future__ import annotations

import asyncio
import codecs
import logging
import secrets
import time

from fastapi import WebSocket

from ...config import config
from ...core import display_tz
from ...models import SutraHost, User
from . import procmem, winbox
from .live import Live, idle_watch

log = logging.getLogger("baaknet.sutra.guac")
TICKETS: dict[str, dict] = {}
TICKET_TTL = 60


def new_ticket(data: dict) -> str:
    now = time.time()
    for k in [k for k, v in TICKETS.items() if v["exp"] < now]:
        TICKETS.pop(k, None)
    t = secrets.token_urlsafe(24)
    TICKETS[t] = dict(data, exp=now + TICKET_TTL)
    return t


def take_ticket(t: str) -> dict | None:
    d = TICKETS.pop(t or "", None)
    return d if d and d["exp"] >= time.time() else None


def encode(*elements) -> str:
    return ",".join(f"{len(str(e))}.{e}" for e in elements) + ";"


class Parser:
    """Splits a character stream into complete Guacamole instructions."""
    def __init__(self) -> None:
        self.buf = ""

    def feed(self, text: str) -> str:
        """Add text; return the prefix made of complete instructions (may be '')."""
        self.buf += text
        i, last_end = 0, 0
        n = len(self.buf)
        while i < n:
            dot = self.buf.find(".", i)
            if dot < 0:
                break
            try:
                length = int(self.buf[i:dot])
            except ValueError:
                raise ValueError("bad guacamole data") from None
            end = dot + 1 + length
            if end >= n:
                break
            term = self.buf[end]
            i = end + 1
            if term == ";":
                last_end = i
            elif term != ",":
                raise ValueError("bad guacamole data")
        out, self.buf = self.buf[:last_end], self.buf[last_end:]
        return out


def split(chunk: str) -> list[list[str]]:
    """Complete instructions text -> [[opcode, args...], ...]."""
    out, cur, i = [], [], 0
    while i < len(chunk):
        dot = chunk.index(".", i)
        length = int(chunk[i:dot])
        cur.append(chunk[dot + 1:dot + 1 + length])
        term = chunk[dot + 1 + length]
        i = dot + 2 + length
        if term == ";":
            out.append(cur)
            cur = []
    return out


async def _read_instruction(reader: asyncio.StreamReader, parser: Parser, dec, pending: list) -> list[str]:
    while not pending:
        data = await reader.read(65536)
        if not data:
            raise ConnectionError("guacd closed the connection")
        done = parser.feed(dec.decode(data))
        if done:
            pending.extend(split(done))
    return pending.pop(0)


def _values(arg_names: list[str], host: SutraHost, protocol: str, t: dict) -> list[str]:
    v = {
        # WinBox: guacd talks VNC to the gateway's desktop (target_* / vnc_password), not to the router itself
        "hostname": t.get("target_host") or host.address, "port": str(t.get("target_port") or t.get("port") or host.port_for(protocol)),
        "username": "" if t.get("target_host") else t.get("username", ""),
        "password": t.get("vnc_password") or t.get("password", ""), "domain": t.get("domain", ""),
        "security": host.rdp_security if protocol == "rdp" else "",
        "ignore-cert": "true" if protocol == "rdp" and host.rdp_ignore_cert else "",
        "resize-method": "display-update" if protocol == "rdp" else "",
        "color-depth": "24" if protocol == "vnc" else "",
        "enable-wallpaper": "false", "enable-font-smoothing": "true",
        "server-layout": "en-us-qwerty" if protocol == "rdp" else "",
        "disable-audio": "false", "enable-audio": "true" if protocol == "vnc" else "",
        "timezone": display_tz() if protocol == "rdp" else "",
        "client-name": "Baak SHOILI",
    }
    out = []
    for name in arg_names:
        if name.startswith("VERSION_"):
            out.append(name)  # protocol version: echo it back
        else:
            out.append(v.get(name, ""))
    return out


async def _handshake(select: str, host: SutraHost, protocol: str, t: dict):
    """Open a guacd connection: new (select = protocol) or join a running one (select = "$<connection id>")."""
    reader, writer = await asyncio.wait_for(asyncio.open_connection(config.guacd_host, config.guacd_port), 10)
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    parser, pending = Parser(), []
    try:
        writer.write(encode("select", select).encode())
        await writer.drain()
        args = await asyncio.wait_for(_read_instruction(reader, parser, dec, pending), 15)
        if not args or args[0] != "args":
            raise ConnectionError(f"unexpected guacd answer {args[:1]}")
        w, h, dpi = (str(int(t.get(k) or d)) for k, d in (("width", 1280), ("height", 720), ("dpi", 96)))
        hello = (encode("size", w, h, dpi) + encode("audio", "audio/L8", "audio/L16") + encode("video")
                 + encode("image", "image/png", "image/jpeg", "image/webp") + encode("timezone", display_tz())
                 + encode("connect", *_values(args[1:], host, protocol, t)))
        writer.write(hello.encode())
        await writer.drain()
        ready = await asyncio.wait_for(_read_instruction(reader, parser, dec, pending), 20)
        if ready[0] == "error":
            raise ConnectionError(" ".join(ready[1:]))
        if ready[0] != "ready" or len(ready) < 2:
            raise ConnectionError(f"unexpected guacd answer {ready[:1]}")
    except BaseException:
        writer.close()
        raise
    return (reader, writer, parser, dec), ready[1], pending


async def run_guac(ws: WebSocket, user: User, host: SutraHost, protocol: str, t: dict, client_ip: str) -> None:
    gw_id, guac_proto = "", protocol
    if protocol == "winbox":  # start WinBox on the gateway, then show its screen like a VNC session
        try:
            gw = await winbox.start(host.address, int(t.get("port") or 0) or host.port_for("winbox"), t.get("username", ""), t.get("password", ""),
                                    int(t.get("width") or 1280), int(t.get("height") or 720))
        except winbox.WinboxError as exc:
            log.warning("winbox gateway: %s", exc)
            await ws.send_text(encode("error", f"WinBox: {exc}", "512"))
            await ws.close()
            return
        gw_id, guac_proto = gw["id"], "vnc"
        t = dict(t, target_host=config.winbox_vnc_host, target_port=gw["port"], vnc_password=gw["password"])
    try:
        chan, conn_id, pending = await _handshake(guac_proto, host, guac_proto, t)
    except (OSError, asyncio.TimeoutError) as exc:
        log.warning("guacd unreachable: %s", exc)
        if gw_id:
            await winbox.stop(gw_id)
        await ws.close(code=1011, reason="519")  # Guacamole status: UPSTREAM_NOT_FOUND
        return
    except (ConnectionError, ValueError) as exc:
        log.warning("guacd handshake failed: %s", exc)
        if gw_id:
            await winbox.stop(gw_id)
        await ws.close(code=1011, reason="512")  # SERVER_ERROR
        return
    t = {k: v for k, v in t.items() if k not in ("password", "vnc_password")}  # a rejoin needs no password
    live = Live(user.email, host, protocol, t.get("username", ""), client_ip, sid=t.get("sid", ""))
    live.closing = asyncio.get_running_loop().create_future()
    live.mem_pid = procmem.claim_guacd()  # guacd's process for this connection (server memory in the tab)
    sess = GuacSession(live, host, protocol, t, chan, conn_id)
    sess.gw_id = gw_id
    live.handler = sess
    asyncio.create_task(sess.run())
    await sess.attach(ws, pending=pending)


class GuacSession:
    """One RDP / VNC connection in guacd. When the browser tab goes away the portal stays connected to guacd
    (answering its sync / keep-alive), so the remote desktop keeps running; a returning tab joins the same guacd
    connection (and gets the whole screen), then the previous guacd user is let go."""

    def __init__(self, live: Live, host: SutraHost, protocol: str, t: dict, chan, conn_id: str):
        self.live, self.host, self.protocol, self.t = live, host, protocol, t
        self.chan, self.conn_id = chan, conn_id
        self.ws: WebSocket | None = None
        self.ended: str | None = None
        self.gw_id = ""  # WinBox gateway desktop to end with the session

    async def _pump(self) -> str:
        while True:
            reader, writer, parser, dec = self.chan
            data = await reader.read(65536)
            if self.chan[0] is not reader:  # switched to a newer guacd user meanwhile: drop the old one's data
                continue
            if not data:
                return "remote desktop closed"
            done = parser.feed(dec.decode(data))
            if not done:
                continue
            ws = self.ws
            if ws is not None:
                try:
                    await ws.send_text(done)
                    continue
                except Exception:  # noqa: BLE001 - tab gone
                    if self.ws is ws:
                        self.ws = None
                        self.live.attached = False
            for ins in split(done):  # nobody watching: acknowledge frames so guacd keeps the connection
                if ins and ins[0] == "sync" and len(ins) > 1:
                    writer.write(encode("sync", ins[1]).encode())

    async def _let_go(self, prev) -> None:
        """Leave guacd as the previous user only once the new one is in: guacd ends a connection whose last
        user leaves, and its join is handed to the connection process asynchronously."""
        await asyncio.sleep(3)
        try:
            prev[1].write(encode("disconnect").encode())
            prev[1].close()
        except Exception:  # noqa: BLE001
            pass

    async def _keepalive(self) -> None:
        while True:
            await asyncio.sleep(5)
            try:
                self.chan[1].write(encode("nop").encode())
            except Exception:  # noqa: BLE001
                pass

    async def run(self) -> None:
        live = self.live
        status, reason = "ended", "closed by the user"
        tasks = [asyncio.create_task(self._pump()), asyncio.create_task(self._keepalive()),
                 asyncio.create_task(idle_watch(live)), live.closing]
        try:
            done, pending_t = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
            first = next(iter(done))
            if first is live.closing:
                status, reason = live.status, live.reason
            elif not first.cancelled() and first.exception() is None:
                reason = str(first.result())
            elif not first.cancelled():
                status, reason = "failed", f"error: {first.exception()}"
            for x in pending_t:
                if x is not live.closing:
                    x.cancel()
        finally:
            try:
                self.chan[1].write(encode("disconnect").encode())
                self.chan[1].close()
            except Exception:  # noqa: BLE001
                pass
            if self.gw_id:
                asyncio.create_task(winbox.stop(self.gw_id))
            procmem.release(live.mem_pid)
            live.finish(status, reason)
            self.ended = live.reason or reason
            ws, self.ws = self.ws, None
            if ws is not None:
                try:
                    await ws.send_text(encode("error", f"Session {self.ended}", "521"))
                    await ws.close()
                except Exception:  # noqa: BLE001
                    pass

    async def attach(self, ws: WebSocket, pending: list | None = None, size: dict | None = None) -> None:
        if self.ended is not None:
            await ws.send_text(encode("error", f"Session {self.ended}", "521"))
            await ws.close()
            return
        old, self.ws = self.ws, None
        if old is not None and old is not ws:  # shown in another tab / window: that one lets go
            try:
                await old.send_text(encode("error", "Session opened in another browser tab", "521"))
                await old.close()
            except Exception:  # noqa: BLE001
                pass
        if size is not None:  # a returning tab: join the running guacd connection (full screen state)
            try:
                chan, conn_id, pending = await _handshake(self.conn_id, self.host, self.protocol, dict(self.t, **size))
            except (OSError, ConnectionError, ValueError, asyncio.TimeoutError) as exc:
                log.warning("guacd join failed: %s", exc)
                await ws.close(code=1011, reason="512")
                return
            prev, self.chan = self.chan, chan
            asyncio.create_task(self._let_go(prev))
        live = self.live
        await ws.send_text(encode("", self.conn_id))  # tunnel UUID for the client
        if pending:
            await ws.send_text("".join(encode(*i) for i in pending))
        self.ws = ws
        live.attached = True
        try:
            while self.ended is None:
                msg = await ws.receive()
                if msg.get("type") == "websocket.disconnect":
                    break
                text = msg.get("text")
                if text is None and msg.get("bytes") is not None:
                    text = msg["bytes"].decode("utf-8", "replace")
                if not text:
                    continue
                if text.startswith("0.,"):  # internal tunnel instruction (ping): answer it, never forward
                    if text.startswith("0.,4.ping,"):
                        await ws.send_text(text)
                    continue
                if text.startswith("10.disconnect;"):  # the tab closed the session on purpose
                    live.request_close("ended", "closed by the user")
                    break
                if "5.mouse," in text or "3.key," in text:
                    live.touch()
                self.chan[1].write(text.encode())
                await self.chan[1].drain()
        except Exception:  # noqa: BLE001 - socket error = tab gone
            pass
        finally:
            if self.ws is ws:
                self.ws = None
                live.attached = False


async def attach_guac(ws: WebSocket, user: User, sid: str, size: dict) -> None:
    from .live import LIVE
    lv = LIVE.get(sid)
    sess = lv.handler if lv is not None else None
    if not isinstance(sess, GuacSession) or lv.user_email != user.email:
        await ws.send_text(encode("error", "Session has ended", "521"))
        await ws.close()
        return
    await sess.attach(ws, size=size)
