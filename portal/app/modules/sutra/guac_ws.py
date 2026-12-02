"""RDP / VNC in the browser: guacamole-common-js <-> WebSocket ("guacamole" subprotocol) <-> guacd.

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
        "hostname": host.address, "port": str(host.port_for(protocol)),
        "username": t.get("username", ""), "password": t.get("password", ""), "domain": t.get("domain", ""),
        "security": host.rdp_security if protocol == "rdp" else "",
        "ignore-cert": "true" if protocol == "rdp" and host.rdp_ignore_cert else "",
        "resize-method": "display-update" if protocol == "rdp" else "",
        "color-depth": "24" if protocol == "vnc" else "",
        "enable-wallpaper": "false", "enable-font-smoothing": "true",
        "server-layout": "en-us-qwerty" if protocol == "rdp" else "",
        "disable-audio": "false", "enable-audio": "true" if protocol == "vnc" else "",
        "timezone": display_tz() if protocol == "rdp" else "",
        "client-name": "Baak SAL",
    }
    out = []
    for name in arg_names:
        if name.startswith("VERSION_"):
            out.append(name)  # protocol version: echo it back
        else:
            out.append(v.get(name, ""))
    return out


async def run_guac(ws: WebSocket, user: User, host: SutraHost, protocol: str, t: dict, client_ip: str) -> None:
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(config.guacd_host, config.guacd_port), 10)
    except (OSError, asyncio.TimeoutError) as exc:
        log.warning("guacd unreachable: %s", exc)
        await ws.close(code=1011, reason="519")  # Guacamole status: UPSTREAM_NOT_FOUND
        return
    dec = codecs.getincrementaldecoder("utf-8")("replace")
    parser, pending = Parser(), []
    try:
        writer.write(encode("select", protocol).encode())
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
        if ready[0] != "ready":
            raise ConnectionError(f"unexpected guacd answer {ready[:1]}")
    except (OSError, ConnectionError, ValueError, asyncio.TimeoutError) as exc:
        log.warning("guacd handshake failed: %s", exc)
        writer.close()
        await ws.close(code=1011, reason="512")  # SERVER_ERROR
        return

    live = Live(user.email, host, protocol, t.get("username", ""), client_ip)
    live.closing = asyncio.get_running_loop().create_future()
    await ws.send_text(encode("", ready[1] if len(ready) > 1 else live.id))  # tunnel UUID for the client
    if pending:  # instructions guacd sent right after "ready"
        await ws.send_text("".join(encode(*i) for i in pending))
        pending.clear()
    status, reason = "ended", "closed by the user"

    async def from_guacd():
        while True:
            data = await reader.read(65536)
            if not data:
                return "remote desktop closed"
            done = parser.feed(dec.decode(data))
            if done:
                await ws.send_text(done)

    async def to_guacd():
        while True:
            msg = await ws.receive()
            if msg.get("type") == "websocket.disconnect":
                return "browser tab closed"
            text = msg.get("text")
            if text is None and msg.get("bytes") is not None:
                text = msg["bytes"].decode("utf-8", "replace")
            if not text:
                continue
            if text.startswith("0.,"):  # internal tunnel instruction (ping): answer it, never forward
                if text.startswith("0.,4.ping,"):
                    await ws.send_text(text)
                continue
            if "5.mouse," in text or "3.key," in text:
                live.touch()
            writer.write(text.encode())
            await writer.drain()

    tasks = [asyncio.create_task(from_guacd()), asyncio.create_task(to_guacd()),
             asyncio.create_task(idle_watch(live)), live.closing]
    try:
        done, pending_t = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
        first = next(iter(done))
        if first is live.closing:
            status, reason = live.status, live.reason
            try:
                await ws.send_text(encode("error", f"Session {reason}", "521"))
            except Exception:  # noqa: BLE001
                pass
        elif not first.cancelled() and first.exception() is None:
            reason = str(first.result())
        elif not first.cancelled():
            reason = f"error: {first.exception()}"
        for x in pending_t:
            if x is not live.closing:
                x.cancel()
    finally:
        try:
            writer.write(encode("disconnect").encode())
            writer.close()
        except Exception:  # noqa: BLE001
            pass
        live.finish(status, reason)
        try:
            await ws.close()
        except Exception:  # noqa: BLE001
            pass
