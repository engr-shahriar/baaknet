"""Android app push notifications (3.6.0).

The phone has no browser session in the background, so a signed-in page in the app registers the phone once
(POST /api/app/device, normal login + CSRF) and gets a device token. The app's background check then asks
GET /api/app/notifications with "Authorization: Bearer <token>" for the user's new unread bell notifications
and shows them as Android notifications.

No new table: each user's phones are kept as JSON in the settings table (key app_devices:<user id>).
The token is signed with BAAKNET_SECRET_KEY and holds the user id + device id; it works only while that device
id is still in the user's list (Account page: Remove) and the user is active.
"""
from __future__ import annotations

import datetime as dt
import json
import os
import re
import secrets

from fastapi import APIRouter, Depends, Request
from fastapi.responses import JSONResponse, RedirectResponse
from itsdangerous import BadSignature, URLSafeSerializer
from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .auth import login_user
from .config import config
from .core import audit, fmt_ts, get_setting, set_setting
from .passwords import ip_limiter
from .db import SessionLocal, get_db
from .models import Notification, User
from .web import client_ip, current_user, flash, form_data, templates

router = APIRouter()
_signer = URLSafeSerializer(config.secret_key, salt="baaksal-app-device")
MAX_DEVICES = 10
SEEN_EVERY = 300  # seconds between last-seen updates (the phone asks every 30 s)


def _key(uid: int) -> str:
    return f"app_devices:{uid}"


def devices(db: Session, uid: int) -> list[dict]:
    try:
        rows = json.loads(get_setting(db, _key(uid)) or "[]")
        return rows if isinstance(rows, list) else []
    except ValueError:
        return []


def _save(db: Session, uid: int, rows: list[dict]) -> None:
    set_setting(db, _key(uid), json.dumps(rows[-MAX_DEVICES:]))


def _now() -> int:
    return int(dt.datetime.now(dt.timezone.utc).timestamp())


def _when(ts) -> str:
    return fmt_ts(dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).replace(tzinfo=None), True) if ts else "never"


def app_devices_for(user) -> list[dict]:
    """Jinja helper for the Account page."""
    if user is None:
        return []
    with SessionLocal() as db:
        return [dict(d, created_s=_when(d.get("created")), seen_s=_when(d.get("seen"))) for d in devices(db, user.id)]


templates.env.globals["app_devices_for"] = app_devices_for


@router.post("/api/app/device")
async def register_device(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    """Called by app.js inside the Android app. Answers a device token for the background check."""
    data = await form_data(request)
    name = re.sub(r"[^\w .,()+-]", "", str(data.get("name", "")))[:60] or "Android phone"
    old = str(data.get("device", ""))
    rows = [d for d in devices(db, user.id) if d.get("id") != old]  # a re-registering phone replaces its old entry
    dev = {"id": secrets.token_urlsafe(12), "name": name, "created": _now(), "seen": _now(), "ip": client_ip(request)}
    rows.append(dev)
    _save(db, user.id, rows)
    audit(db, user.email, "app.device.add", name, ip=client_ip(request))
    db.commit()
    request.session["app_dev"] = dev["id"]  # 3.45.0: signing out in the app removes this phone (see logout)
    last = db.scalar(select(func.max(Notification.id)).where(Notification.user_id == user.id)) or 0
    return {"token": _signer.dumps({"u": user.id, "d": dev["id"]}), "device": dev["id"], "user": user.email, "last": last}


def device_from_token(db: Session, token: str):
    """(user, rows, device) for a valid device token whose phone is still listed and whose user is active, else None."""
    try:
        tok = _signer.loads(token.strip()) if token else None
    except BadSignature:
        tok = None
    if not isinstance(tok, dict):
        return None
    try:
        uid = int(tok.get("u", 0))
    except (TypeError, ValueError):
        return None
    user = db.get(User, uid) if uid else None
    if user is None or user.is_active is False:
        return None
    rows = devices(db, uid)
    dev = next((d for d in rows if d.get("id") == tok.get("d")), None)
    return (user, rows, dev) if dev is not None else None


@router.get("/api/app/notifications")
def app_notifications(request: Request, after: int = 0, db: Session = Depends(get_db)):
    """The phone's background check: unread notifications newer than `after` (at most 20)."""
    auth = request.headers.get("authorization", "")
    found = device_from_token(db, auth[7:]) if auth.lower().startswith("bearer ") else None
    if found is None:
        return JSONResponse({"detail": "device not registered"}, 401)
    user, rows, dev = found
    uid = user.id
    if _now() - int(dev.get("seen", 0)) > SEEN_EVERY:
        dev["seen"] = _now()
        dev["ip"] = client_ip(request)
        _save(db, uid, rows)
        db.commit()
    base = select(Notification).where(Notification.user_id == uid, Notification.read_at.is_(None))
    unread = db.scalar(select(func.count()).select_from(base.subquery())) or 0
    last = db.scalar(select(func.max(Notification.id)).where(Notification.user_id == uid)) or 0
    if after < 0:  # unknown starting point: only learn where "new" starts (registration answers it already)
        return {"unread": unread, "last": last, "items": [], "user": user.email}
    items = [{"id": n.id, "severity": n.severity, "module": n.module, "title": n.title, "body": n.body[:500],
              "link": n.link if n.link.startswith("/") else "/notifications", "at": fmt_ts(n.created_at, True)}
             for n in db.scalars(base.where(Notification.id > after).order_by(Notification.id).limit(20))]
    return {"unread": unread, "last": last, "items": items, "user": user.email}


# ---- stay signed in (3.45.0). The portal's login cookie ends after BAAKNET_SESSION_HOURS without use, which
# signed the app out by itself. Now, when the app lands on /login while it holds a device token, it POSTs the
# token here (form field "token", no CSRF: there is no session yet, the token itself is the secret) and gets a
# fresh login. The phone stays signed in until the user signs out by hand (/logout removes this phone, so its
# token stops working), an admin removes the phone on the Account page, or the user is deactivated.
# Any app that holds a device token from POST /api/app/device can use this (the Android app, the Windows app).
@router.post("/auth/app/resume")
async def app_resume(request: Request, db: Session = Depends(get_db)):
    ip = client_ip(request)
    if ip_limiter.blocked(f"ip:{ip}"):
        return RedirectResponse("/login?app_resume=0", 303)
    form = await request.form()   # not form_data(): no CSRF token exists before sign-in
    found = device_from_token(db, str(form.get("token", "")))
    user = None
    if found is not None:
        user = login_user(request, db, found[0].email, method="app-resume")
    if user is None:
        ip_limiter.fail(f"ip:{ip}")
        audit(db, "?", "login.denied", "app", "bad or removed app device token", ip=ip)
        db.commit()
        flash(request, "This device was signed out. Sign in again.", "danger")
        return RedirectResponse("/login?app_resume=0", 303)
    request.session["app_dev"] = found[2]["id"]
    nxt = request.session.pop("next", "") or "/"
    return RedirectResponse(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/", 303)


def forget_session_device(request: Request, db: Session) -> None:
    """/logout inside an app: remove the phone this login came from, so the app cannot sign itself in again."""
    dev_id, uid = request.session.get("app_dev"), request.session.get("uid")
    if not dev_id or not uid:
        return
    rows = devices(db, int(uid))
    keep = [d for d in rows if d.get("id") != dev_id]
    if len(keep) != len(rows):
        _save(db, int(uid), keep)
        user = db.get(User, int(uid))
        audit(db, user.email if user else "?", "app.device.signout", str(dev_id), ip=client_ip(request))
        db.commit()


# ---- app self-update (app 1.3.0): the portal serves the newest APK from static/app/ (copied there by
# android-app/build.sh PUBLISH=1). The app compares version codes, downloads it, checks the sha256, installs.
_APP_DIR = os.path.join(os.path.dirname(__file__), "static", "app")


# Windows app (3.46.0): windows-app/build.sh PUBLISH=1 puts the installer and its version.json in static/app/windows/.
_PLATFORM_DIRS = {"android": _APP_DIR, "windows": os.path.join(_APP_DIR, "windows")}


def _app_info(platform: str) -> dict | None:
    folder = _PLATFORM_DIRS.get(platform)
    if folder is None:
        return None
    try:
        with open(os.path.join(folder, "version.json"), encoding="utf-8") as f:
            info = json.load(f)
        if not os.path.isfile(os.path.join(folder, info["file"])):
            raise FileNotFoundError(info["file"])
    except (OSError, ValueError, KeyError, TypeError):
        return None
    rel = os.path.relpath(folder, os.path.join(os.path.dirname(__file__), "static")).replace(os.sep, "/")
    return dict(info, path=f"/static/{rel}/{info['file']}")


@router.get("/api/app/version")
def app_version(platform: str = "android"):
    """Public (the app files are not secret): newest app this portal serves. ?platform=windows for the Windows app."""
    info = _app_info(platform)
    if info is None:
        return JSONResponse({"detail": "no app on this portal"}, 404)
    return {"version": info.get("version", ""), "code": int(info.get("code", 0)), "sha256": info.get("sha256", ""),
            "size": int(info.get("size", 0)), "url": f"{info['path']}?v={info.get('code', 0)}",
            "notes": info.get("notes", "")}


def app_downloads() -> list[dict]:
    """Jinja helper (Account page): the app installers this portal serves."""
    out = []
    for platform, label, icon in (("windows", "Windows 10/11 app", "windows"), ("android", "Android app", "android2")):
        info = _app_info(platform)
        if info:
            out.append({"label": label, "icon": icon, "version": info.get("version", ""),
                        "url": f"{info['path']}?v={info.get('code', 0)}", "size_mb": round(int(info.get("size", 0)) / 1048576, 1)})
    return out


templates.env.globals["app_downloads"] = app_downloads


@router.post("/account/app-devices/remove")
async def remove_device(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    rows = devices(db, user.id)
    keep = [d for d in rows if d.get("id") != data.get("id")]
    if len(keep) != len(rows):
        _save(db, user.id, keep)
        audit(db, user.email, "app.device.remove", str(data.get("id", "")), ip=client_ip(request))
        db.commit()
        flash(request, "Device removed: it gets no more notifications until it signs in again.")
    return RedirectResponse("/account", 303)
