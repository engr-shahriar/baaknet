"""High availability, the portal's side.

  HaGate        ASGI layer in front of everything: while this server is not the working one, people get the standby page
                (/ha), agents get their answer from the working server through this one, or 503 "standby" when that is not
                possible (they then try the other address and keep their rules).
  /ha           status page of a standby, with sign-in for superadmins and the Promote button
  Settings      POST /admin/settings/ha/<action> (superadmin); the page itself is a block of settings_routes.PAGES
  watch()       background task: tells the ha container which agents called, and starts the normal portal after a takeover
"""
from __future__ import annotations

import asyncio
import datetime as dt
import hmac
import json
import logging
import os
import secrets
import ssl
import time

import httpx
from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse, Response
from sqlalchemy import select
from sqlalchemy.orm import Session
from starlette.concurrency import run_in_threadpool

from . import active, live, live_age, paired, state
from .service_token import local_token
from ..config import config
from ..core import get_bool
from ..db import SessionLocal, get_db
from ..models import Host, User
from ..passwords import LoginLimiter, verify_password
from ..web import PermissionDenied, client_ip, csrf_token, flash, form_data, require, templates

log = logging.getLogger("baaknet.ha.portal")
logging.getLogger("httpx").setLevel(logging.WARNING)   # one line per call otherwise
router = APIRouter()
HA_URL = os.environ.get("BAAKNET_HA_URL", "http://ha:8090")
OPEN = ("/ha/", "/static/", "/healthz", "/favicon.ico", "/portal-cert.crt", "/branding/", "/api/app/version")
SIGNED_IN_SECONDS = 1800
MAX_BODY = 100 * 1024 ** 2
_ready = False              # the start-up work of a working portal is done in this process
_contacts: dict[str, dict] = {}
_codes: dict[str, dict] = {}
_join_codes: dict[int, tuple[str, float]] = {}   # superadmin id -> (code, until): shown on the page, kept out of the cookie
_limit = LoginLimiter(limit=8)


def working() -> bool:
    return active() and _ready


# ------------------------------------------------------------------ the ha container
def ha_call(method: str, path: str, body: dict | None = None, timeout: float = 10) -> dict:
    """-> its answer, or {"error": text}"""
    try:
        r = httpx.request(method, f"{HA_URL}/local/{path}", json=body, timeout=timeout, trust_env=False, headers={"X-HA-Local": local_token()})
        data = r.json()
        return data if r.status_code == 200 else {"error": str(data.get("detail", f"HTTP {r.status_code}"))}
    except (httpx.HTTPError, ValueError) as exc:
        return {"error": f"The ha service does not answer ({exc.__class__.__name__}). Check on the server: docker compose logs --tail=50 ha"}


def note_contact(agent_id: str, ha: dict, version: str) -> None:
    """An agent called. ha = what it knows: since_ok (seconds since its last good answer), term, peer (its other address)."""
    if not paired() or not isinstance(ha, dict):
        return
    try:
        _contacts[agent_id] = {"at": time.monotonic(), "since_ok": min(1e8, max(-1.0, float(ha.get("since_ok", -1)))),
                               "term": max(0, min(10 ** 9, int(ha.get("term") or 0))), "peer": str(ha.get("peer", ""))[:16], "v": version[:16]}
    except (TypeError, ValueError):
        pass


async def watch(start) -> None:
    global _ready
    was = active()
    while True:
        try:
            now = active()
            if now and not _ready:
                await run_in_threadpool(start)
                _ready = True
                log.info("this server works now")
            if was and not now:
                log.warning("this server stopped working (standby or waiting)")
                _ready = False   # after the next takeover the database may be from a newer or older release
            was = now
            if paired():
                sent = dict(_contacts)
                _contacts.clear()
                t = time.monotonic()
                out = [{"id": k, "age": t - v["at"], **{x: v[x] for x in ("since_ok", "term", "peer", "v")}} for k, v in sent.items()]
                r = await run_in_threadpool(ha_call, "POST", "contacts", {"contacts": out})
                if "error" in r:
                    for k, v in sent.items():
                        _contacts.setdefault(k, v)
        except Exception:  # noqa: BLE001
            log.exception("ha watch")
        await asyncio.sleep(2)


def started() -> None:
    global _ready
    _ready = True


# ------------------------------------------------------------------ gate
class HaGate:
    def __init__(self, app) -> None:
        self.app = app

    async def __call__(self, scope, receive, send) -> None:
        if scope["type"] not in ("http", "websocket") or working():
            return await self.app(scope, receive, send)
        path = scope["path"]
        if scope["type"] == "websocket":
            await receive()
            return await send({"type": "websocket.close", "code": 1012})
        if path == "/ha" or path.startswith(OPEN):
            return await self.app(scope, receive, send)
        request = Request(scope, receive)
        if path.startswith(("/api/agent/", "/agent/")):
            resp = await agent_call(request)
        elif path.startswith("/api/") or request.method != "GET":
            resp = JSONResponse({"detail": "This server is the standby.", "primary": live().get("peer_url", "")}, 503)
        else:
            resp = RedirectResponse("/ha", 303)
        await resp(scope, receive, send)


def _known_agent(agent_id: str, auth: str) -> str | None:
    """Version of the agent when its key is right (reads only)."""
    from ..modules.ruddho.agent_api import sha
    key = auth[7:] if auth.lower().startswith("bearer ") else ""
    with SessionLocal() as db:
        row = db.execute(select(Host.agent_key_hash, Host.agent_version).where(Host.agent_id == agent_id)).first()
    return row[1] or "" if row and row[0] and hmac.compare_digest(row[0], sha(key)) else None


async def agent_call(request: Request) -> Response:
    lv = live()
    body = bytearray()
    async for chunk in request.stream():
        body += chunk
        if len(body) > MAX_BODY:
            return JSONResponse({"detail": "too large"}, 413)
    if lv.get("peer_active") and live_age() < 30 and not request.headers.get("x-ha-forwarded"):
        try:   # the other server works: pass the call on (also helps agents that know only this address)
            ctx = ssl.create_default_context(cadata=lv["peer_ca"]) if lv.get("peer_ca") else ssl.create_default_context()
            keep = {k: v for k, v in request.headers.items() if k in ("content-type", "authorization", "x-agent-id", "user-agent")}
            keep.update({"x-ha-forwarded": "1", "x-forwarded-for": client_ip(request)})
            async with httpx.AsyncClient(verify=ctx, timeout=httpx.Timeout(20, connect=4), trust_env=False) as c:
                r = await c.request(request.method, lv["peer_url"] + request.url.path, params=request.query_params, content=bytes(body), headers=keep)
            if r.status_code not in (502, 503, 504):
                return Response(r.content, r.status_code, media_type=r.headers.get("content-type"))
        except (httpx.HTTPError, ssl.SSLError, OSError) as exc:
            log.info("agent call not passed on: %s", exc)
    if request.url.path == "/api/agent/sync":
        agent = request.headers.get("x-agent-id", "")
        try:
            version = await run_in_threadpool(_known_agent, agent, request.headers.get("authorization", "")) if agent else None
            if version is not None:
                data = json.loads(bytes(body) or b"{}")
                note_contact(agent, data.get("ha") or {}, str(data.get("agent_version") or version))
        except Exception as exc:  # noqa: BLE001 - e.g. the first copy is running
            log.info("agent not checked: %s", str(exc)[:200])
    return JSONResponse({"standby": True, "term": lv.get("term", 0), "detail": "this server is not working as primary"}, 503)


# ------------------------------------------------------------------ standby page
def _signed_in(request: Request) -> str:
    s = request.session.get("ha")
    return s["who"] if isinstance(s, dict) and time.time() - float(s.get("at", 0)) < SIGNED_IN_SECONDS and s.get("ok") else ""


@router.get("/ha")
async def standby_page(request: Request):
    if working():
        return RedirectResponse("/", 303)
    info = await run_in_threadpool(ha_call, "GET", "info")
    s = request.session.get("ha") or {}
    return templates.TemplateResponse(request, "ha_standby.html", {
        "request": request, "i": info, "st": state(), "peer_url": live().get("peer_url", "") or (state().get("peer") or {}).get("url", ""),
        "who": _signed_in(request), "code_sent": bool(s.get("id") and s["id"] in _codes and not s.get("ok")), "csrf": csrf_token(request),
        "flashes": request.session.pop("flash", []), "app_name": config.app_name, "version": config.version})


@router.post("/ha/login")
async def standby_login(request: Request):
    """Superadmin password or the .env break-glass admin, plus the emailed code like a normal sign-in. Writes nothing
    to the database; what the person then does is logged by the ha service and reaches the audit log after a takeover."""
    data = await form_data(request)
    if working():
        return RedirectResponse("/login", 303)
    login, pw, ip = str(data.get("username", "")).strip(), str(data.get("password", "")), client_ip(request)
    if _limit.blocked(ip) or _limit.blocked(login.lower()):
        flash(request, "Too many failed attempts. Try again in 10 minutes.", "danger")
        return RedirectResponse("/ha", 303)

    def check() -> tuple[str, str, bool]:
        from .. import twofa
        with SessionLocal() as db:
            if (config.local_admin_enabled and config.local_admin_password and hmac.compare_digest(login.encode(), config.local_admin_user.encode())
                    and hmac.compare_digest(pw.encode(), config.local_admin_password.encode())):
                to = twofa.breakglass_target(db)
                return login, to, bool(to) and get_bool(db, "twofa_enabled")
            u = db.scalar(select(User).where(User.email == login.lower()))
            if u and u.is_active and (u.is_superadmin or u.email in config.superadmin_emails) and verify_password(pw, u.password_hash):
                return u.email, u.email, twofa.enabled(db)
            return "", "", False
    who, to, need = await run_in_threadpool(check)
    if not who:
        _limit.fail(ip)
        _limit.fail(login.lower())
        flash(request, "Wrong user or password, or not a superadmin.", "danger")
        return RedirectResponse("/ha", 303)
    if not need:
        request.session["ha"] = {"who": who, "at": time.time(), "ok": True}
        return RedirectResponse("/ha", 303)
    from .. import twofa
    code, cid = f"{secrets.randbelow(10 ** 6):06d}", secrets.token_urlsafe(12)
    for k in [k for k, v in _codes.items() if time.time() > v["until"]]:
        _codes.pop(k, None)
    _codes[cid] = {"code": code, "until": time.time() + 600, "tries": 0, "who": who}
    err = await twofa._email_code(to, code, 10)  # noqa: SLF001
    if err:
        flash(request, f"The sign-in code could not be emailed: {err}. On the server you can run: sudo ./ha.sh promote", "danger")
    request.session["ha"] = {"id": cid}
    return RedirectResponse("/ha", 303)


@router.post("/ha/code")
async def standby_code(request: Request):
    data = await form_data(request)
    cid = (request.session.get("ha") or {}).get("id", "")
    c = _codes.get(cid)
    if not c or time.time() > c["until"] or c["tries"] >= 5:
        _codes.pop(cid, None)
        request.session.pop("ha", None)
        flash(request, "The code expired. Sign in again.", "warning")
    elif hmac.compare_digest(c["code"].encode(), str(data.get("code", "")).strip().encode()):
        _codes.pop(cid, None)
        request.session["ha"] = {"who": c["who"], "at": time.time(), "ok": True}
    else:
        c["tries"] += 1
        flash(request, "Wrong code.", "danger")
    return RedirectResponse("/ha", 303)


@router.post("/ha/promote")
async def standby_promote(request: Request):
    data = await form_data(request)
    who = _signed_in(request)
    if not who:
        raise PermissionDenied("Sign in first.")
    if data.get("sure") != "yes":
        flash(request, "Tick the box first.", "warning")
        return RedirectResponse("/ha", 303)
    r = await run_in_threadpool(ha_call, "POST", "promote", {"who": who, "force": data.get("force") == "yes"}, 900)
    flash(request, r.get("error") or r.get("message", ""), "danger" if "error" in r else "success")
    return RedirectResponse("/ha", 303)


# ------------------------------------------------------------------ Settings -> High availability
def page_ctx(user: User) -> dict:
    info = ha_call("GET", "info", timeout=5)
    if info.get("code_until"):
        info["code_until"] = dt.datetime.fromtimestamp(info["code_until"], dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")
    code, until = _join_codes.get(user.id, ("", 0))
    return {"ha": info, "join_code": code if user.is_superadmin and info.get("code_until") and time.time() < until else ""}


ACTIONS = {"code": "ha.join_code", "switch": "ha.switch", "auto": "ha.auto", "recopy": "ha.recopy", "unpair": "ha.unpair"}


@router.post("/admin/settings/ha/{action}")
async def settings_action(action: str, request: Request, user: User = Depends(require("settings.manage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    if not user.is_superadmin:
        raise PermissionDenied("Only a superadmin can change high availability.")
    if action not in ACTIONS:
        return RedirectResponse("/admin/settings/ha", 303)
    who = user.email
    db.close()   # a role change waits for open transactions
    if action in ("switch", "unpair", "recopy") and data.get("sure") != "yes":
        flash(request, "Tick the box first.", "warning")
        return RedirectResponse("/admin/settings/ha", 303)
    body = {"who": who, "url": str(data.get("url", "")).strip(), "on": data.get("on") == "yes"}
    r = await run_in_threadpool(ha_call, "POST", action, body, 900 if action == "switch" else 130)
    if "error" in r:
        flash(request, r["error"], "danger")
    elif action == "code":
        _join_codes[user.id] = (r["code"], time.time() + 1800)
    else:
        flash(request, r.get("message", "Done."), "success")
    return RedirectResponse("/admin/settings/ha", 303)
