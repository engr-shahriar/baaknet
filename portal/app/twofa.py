"""Forced email second factor at login (3.49.0) and remembered trusted devices.

After the first factor (a password, or Google) succeeds, the portal emails the user a one-time numeric
code and requires it before the session is granted. A browser the user chose to "remember" skips the code
until the remember window ends or the device is revoked (Account page).

Design notes
------------
* Forced on by default (setting ``twofa_enabled``) but only works when SMTP is configured: with no SMTP host
  the portal cannot deliver a code, so 2FA stays inert and a banner tells superadmins to set SMTP. This is how
  the owner is never locked out of a fresh install, and it is also why the ``.env`` break-glass admin
  (``BAAKNET_LOCAL_ADMIN_*``) is the escape hatch when mail is down (it has no deliverable address, so it skips).
* The pending challenge lives in the signed session cookie (a code never leaves the server in clear outside the
  email). Verification and send attempts are *also* capped server-side (``verify_limiter`` / ``send_limiter``) so a
  rolled-back session cookie cannot buy extra tries. Codes expire after ``twofa_code_minutes``.
* "Remember this device" stores a per-device record (Setting ``twofa_devices:<uid>``, same shape as the app
  devices in app_api.py) and a cookie signed with BAAKNET_SECRET_KEY holding the user id + device id. The cookie
  works only while that device id is still listed and not past its expiry, so revoking it on the Account page is
  instant. A moving phone / PC just re-does 2FA once its cookie expires or is revoked.
"""
from __future__ import annotations

import datetime as dt
import hmac
import json
import secrets
from hashlib import sha256

from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse, Response
from itsdangerous import BadSignature, URLSafeTimedSerializer
from starlette.concurrency import run_in_threadpool
from sqlalchemy.orm import Session

from .config import config
from .core import (alert_recipients, audit, fmt_ts, get_bool, get_int, get_setting,
                   mail_from, set_setting, smtp_configured, smtp_send)
from .db import SessionLocal, get_db
from .models import User
from .passwords import LoginLimiter
from .web import client_ip, current_user, flash, form_data, render, templates

router = APIRouter()

CODE_DIGITS = 6
DEVICE_COOKIE = "baaknet_2fa_device"
_device_signer = URLSafeTimedSerializer(config.secret_key, salt="baaknet-2fa-device")

# Server-side caps that survive a tampered / rolled-back session cookie (keyed by user id and by client IP).
verify_limiter = LoginLimiter(limit=6, window=600)   # wrong-code tries before the challenge is dropped
send_limiter = LoginLimiter(limit=6, window=600)     # code emails (initial + resend) per user


# ---------------------------------------------------------------- small helpers
def enabled(db: Session) -> bool:
    """Forced 2FA is active only when switched on AND mail can be delivered."""
    return get_bool(db, "twofa_enabled") and smtp_configured(db)


def code_minutes(db: Session) -> int:
    return max(1, get_int(db, "twofa_code_minutes", 10))


def remember_days(db: Session) -> int:
    return max(0, get_int(db, "twofa_remember_days", 30))


def _now() -> int:
    return int(dt.datetime.now(dt.timezone.utc).timestamp())


def _code_hash(uid: int, code: str) -> str:
    return hmac.new(config.secret_key.encode(), f"{uid}:{code}".encode(), sha256).hexdigest()


def mask_email(email: str) -> str:
    name, _, dom = (email or "").partition("@")
    if not dom:
        return email or ""
    shown = name[0] + "***" + name[-1] if len(name) > 2 else (name[0] + "***" if name else "***")
    return f"{shown}@{dom}"


def breakglass_target(db: Session) -> str:
    """Where a code goes for the .env break-glass admin (it has no address of its own). Empty = skip 2FA."""
    if not smtp_configured(db):
        return ""
    if config.superadmin_emails:
        return config.superadmin_emails[0]
    rcpts = alert_recipients(db)
    return rcpts[0] if rcpts else ""


# ---------------------------------------------------------------- sending mail now (not via the 20 s outbox)
def _send_text(to: str, subject: str, body: str) -> None:
    """Runs in a worker thread with its own DB session so a slow SMTP server never blocks the event loop."""
    with SessionLocal() as db:
        smtp_send(db, [to], subject, body, sender=mail_from(db, "core"))


async def email_message(to: str, subject: str, body: str) -> str:
    """Send one message now. Returns '' on success, else the error text (shown to the user as a flash)."""
    try:
        await run_in_threadpool(_send_text, to, subject, body)
        return ""
    except Exception as exc:  # noqa: BLE001
        return str(exc)


async def _email_code(to: str, code: str, minutes: int) -> str:
    subject = f"{config.app_name} sign-in verification code"
    body = (f"EVENT: Sign-in verification code\n"
            f"ACTION: Enter this code on the sign-in page to finish signing in.\n\n"
            f"Your code is:  {code}\n\n"
            f"It is valid for {minutes} minutes and can be used once.\n"
            f"If you did not just try to sign in to {config.app_name}, do not share this code and tell a "
            f"superadmin — someone may know your password.")
    return await email_message(to, subject, body)


# ---------------------------------------------------------------- the challenge
async def challenge(request: Request, db: Session, user: User, method: str, *, send_to: str | None = None,
                    app_challenge: str = "", app_started: float = 0.0) -> RedirectResponse:
    """First factor passed: email a fresh code, stash the pending challenge in the session, go to /2fa."""
    to = (send_to or user.email).strip()
    ip = client_ip(request)
    if send_limiter.blocked(f"{user.id}"):
        flash(request, "Too many sign-in codes were requested. Wait a few minutes and try again.", "danger")
        request.session.pop("2fa", None)
        return RedirectResponse("/login", 303)
    send_limiter.fail(f"{user.id}")
    code = f"{secrets.randbelow(10 ** CODE_DIGITS):0{CODE_DIGITS}d}"
    minutes = code_minutes(db)
    nxt = request.session.get("next", "")
    offer_remember = method in ("password", "google") and remember_days(db) > 0
    request.session["2fa"] = {"u": user.id, "h": _code_hash(user.id, code), "exp": _now() + minutes * 60,
                              "m": method, "to": to, "nxt": nxt if isinstance(nxt, str) else "",
                              "rem": offer_remember, "app": app_challenge or "", "app_t": float(app_started or 0)}
    audit(db, user.email, "login.2fa.sent", mask_email(to), method, ip=ip)
    db.commit()
    err = await _email_code(to, code, minutes)
    if err:
        flash(request, f"Could not email your sign-in code: {err}. Tell a superadmin to check SMTP settings.",
              "danger")
    return RedirectResponse("/2fa", 303)


def _pending(request: Request):
    p = request.session.get("2fa")
    if not isinstance(p, dict):
        return None
    if _now() > int(p.get("exp", 0)):
        request.session.pop("2fa", None)
        return None
    return p


@router.get("/2fa")
def twofa_page(request: Request, db: Session = Depends(get_db)):
    p = _pending(request)
    if p is None:
        flash(request, "Your sign-in request expired. Please sign in again.", "warning")
        return RedirectResponse("/login", 303)
    left = max(0, int(p.get("exp", 0)) - _now())
    return render(request, "twofa.html", {"to": mask_email(p.get("to", "")), "offer_remember": bool(p.get("rem")),
                                          "remember_days": remember_days(db), "seconds_left": left})


@router.post("/2fa/resend")
async def twofa_resend(request: Request, db: Session = Depends(get_db)):
    p = _pending(request)
    if p is None:
        return RedirectResponse("/login", 303)
    await form_data(request)   # CSRF
    user = db.get(User, int(p.get("u", 0)))
    if user is None or user.is_active is False:
        request.session.pop("2fa", None)
        return RedirectResponse("/login", 303)
    return await challenge(request, db, user, str(p.get("m", "password")), send_to=str(p.get("to", "")),
                           app_challenge=str(p.get("app", "")), app_started=float(p.get("app_t", 0)))


@router.post("/2fa")
async def twofa_verify(request: Request, db: Session = Depends(get_db)):
    p = _pending(request)
    if p is None:
        flash(request, "Your sign-in request expired. Please sign in again.", "warning")
        return RedirectResponse("/login", 303)
    data = await form_data(request)
    uid = int(p.get("u", 0))
    ip = client_ip(request)
    if verify_limiter.blocked(f"{uid}") or verify_limiter.blocked(f"ip:{ip}"):
        request.session.pop("2fa", None)
        audit(db, "?", "login.2fa.locked", mask_email(p.get("to", "")), ip=ip)
        db.commit()
        flash(request, "Too many wrong codes. Please sign in again.", "danger")
        return RedirectResponse("/login", 303)
    code = "".join(ch for ch in str(data.get("code", "")) if ch.isdigit())
    if not code or not hmac.compare_digest(_code_hash(uid, code), str(p.get("h", ""))):
        verify_limiter.fail(f"{uid}")
        verify_limiter.fail(f"ip:{ip}")
        audit(db, "?", "login.2fa.bad", mask_email(p.get("to", "")), ip=ip)
        db.commit()
        if verify_limiter.blocked(f"{uid}"):
            request.session.pop("2fa", None)
            flash(request, "Too many wrong codes. Please sign in again.", "danger")
            return RedirectResponse("/login", 303)
        flash(request, "That code is wrong or expired. Check the latest email and try again.", "danger")
        return RedirectResponse("/2fa", 303)

    user = db.get(User, uid)
    if user is None or user.is_active is False:
        request.session.pop("2fa", None)
        return RedirectResponse("/login", 303)
    want_remember = bool(p.get("rem")) and data.get("remember") == "on"
    method, app_challenge, app_started = str(p.get("m", "password")), str(p.get("app", "")), float(p.get("app_t", 0))
    verify_limiter.reset(f"{uid}")
    send_limiter.reset(f"{uid}")
    request.session.pop("2fa", None)
    audit(db, user.email, "login.2fa.ok", method, ip=ip)

    from .auth import finish_login   # lazy: auth imports this module at load time
    resp = finish_login(request, db, user, method, app_challenge=app_challenge, app_started=app_started)
    if want_remember and not app_challenge:
        remember_this_device(request, resp, db, user)
    return resp


# ---------------------------------------------------------------- remembered devices
def _dkey(uid: int) -> str:
    return f"twofa_devices:{uid}"


def _devices(db: Session, uid: int) -> list[dict]:
    try:
        rows = json.loads(get_setting(db, _dkey(uid)) or "[]")
        return rows if isinstance(rows, list) else []
    except ValueError:
        return []


def _save_devices(db: Session, uid: int, rows: list[dict]) -> None:
    set_setting(db, _dkey(uid), json.dumps(rows[-20:]))


def ua_label(request: Request) -> str:
    ua = request.headers.get("user-agent", "")
    os_name = next((o for o in ("Windows", "Android", "iPhone", "iPad", "Mac", "Linux") if o in ua), "")
    br = next((b for b in ("Edg", "Chrome", "Firefox", "Safari") if b in ua), "")
    br = {"Edg": "Edge"}.get(br, br)
    label = " on ".join(x for x in (br, os_name) if x) or "a browser"
    return label[:60]


def device_trusted(request: Request, db: Session, user: User) -> bool:
    days = remember_days(db)
    if days <= 0:
        return False
    tok = request.cookies.get(DEVICE_COOKIE)
    if not tok:
        return False
    try:
        data = _device_signer.loads(tok, max_age=days * 86400)
    except BadSignature:
        return False
    if not isinstance(data, dict) or int(data.get("u", 0) or 0) != user.id:
        return False
    rows = _devices(db, user.id)
    now = _now()
    dev = next((d for d in rows if d.get("id") == data.get("d")), None)
    if dev is None or int(dev.get("exp", 0)) < now:
        return False
    dev["last"], dev["ip"] = now, client_ip(request)
    _save_devices(db, user.id, rows)
    db.commit()
    return True


def remember_this_device(request: Request, resp: Response, db: Session, user: User) -> None:
    days = remember_days(db)
    if days <= 0:
        return
    did = secrets.token_urlsafe(12)
    now = _now()
    rows = _devices(db, user.id)
    rows.append({"id": did, "name": ua_label(request), "created": now, "last": now,
                 "ip": client_ip(request), "exp": now + days * 86400})
    _save_devices(db, user.id, rows)
    audit(db, user.email, "login.2fa.remember", did, ip=client_ip(request))
    db.commit()
    resp.set_cookie(DEVICE_COOKIE, _device_signer.dumps({"u": user.id, "d": did}), max_age=days * 86400,
                    httponly=True, secure=config.cookie_secure, samesite="lax", path="/")


def forget_all_devices(db: Session, uid: int) -> None:
    _save_devices(db, uid, [])


def _when(ts) -> str:
    if not ts:
        return "unknown"
    return fmt_ts(dt.datetime.fromtimestamp(int(ts), dt.timezone.utc).replace(tzinfo=None), True)


def twofa_devices_for(user) -> list[dict]:
    """Jinja helper (Account page): the browsers this user chose to remember."""
    if user is None:
        return []
    now = _now()
    with SessionLocal() as db:
        return [dict(d, created_s=_when(d.get("created")), last_s=_when(d.get("last")),
                     expires_s=_when(d.get("exp")), expired=int(d.get("exp", 0)) < now)
                for d in reversed(_devices(db, user.id))]


templates.env.globals["twofa_devices_for"] = twofa_devices_for


@router.post("/account/2fa-devices/remove")
async def remove_remembered(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    data = await form_data(request)
    rows = _devices(db, user.id)
    keep = [d for d in rows if d.get("id") != data.get("id")]
    if len(keep) != len(rows):
        _save_devices(db, user.id, keep)
        audit(db, user.email, "login.2fa.device.remove", str(data.get("id", "")), ip=client_ip(request))
        db.commit()
        flash(request, "Device forgotten: it will ask for an email code next time.")
    return RedirectResponse("/account", 303)


@router.post("/account/2fa-devices/forget-all")
async def forget_all(request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    await form_data(request)
    forget_all_devices(db, user.id)
    audit(db, user.email, "login.2fa.device.forget_all", ip=client_ip(request))
    db.commit()
    flash(request, "All remembered devices were forgotten. Each will ask for an email code next time.")
    return RedirectResponse("/account", 303)
