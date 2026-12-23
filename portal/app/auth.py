"""Login: Google OAuth (OpenID Connect) + optional break-glass local superadmin."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import secrets
import time
from urllib.parse import urlsplit

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import twofa
from .config import config
from .core import audit, email_matches_domain, get_bool, get_setting
from .db import get_db
from .models import AccessRule, Role, User, utcnow
from .passwords import hash_password, ip_limiter, limiter, verify_password
from .web import client_ip, flash, form_data, render

router = APIRouter()
oauth = OAuth()
if config.google_enabled:
    oauth.register(
        name="google",
        client_id=config.google_client_id,
        client_secret=config.google_client_secret,
        server_metadata_url="https://accounts.google.com/.well-known/openid-configuration",
        client_kwargs={"scope": "openid email profile", "prompt": "select_account"},
    )

LOCAL_ADMIN_EMAIL_SUFFIX = "@local"

# ---- Android app (3.4.0): Google blocks sign-in inside an app's WebView, so the app opens Google sign-in in the
# phone's browser (Custom Tab) and gets back a one-time code on its own link baaksal://auth?code=...
# PKCE style: the app sends sha256(verifier) as "challenge"; only the app knows the verifier, so a code caught by
# another app is useless. The code is signed with BAAKNET_SECRET_KEY, valid APP_CODE_SECONDS, usable once.
APP_SCHEME = "baaksal"
APP_CODE_SECONDS = 180
_app_signer = URLSafeTimedSerializer(config.secret_key, salt="baaksal-app-login")
_app_codes_used: dict[str, float] = {}


def match_access_rule(db: Session, email: str) -> AccessRule | None:
    """Exact email rule wins over a domain rule."""
    email = email.lower()
    rules = db.scalars(select(AccessRule)).all()
    for r in rules:
        if r.kind == "email" and r.value.lower() == email:
            return r
    for r in rules:
        if r.kind == "domain" and email_matches_domain(email, r.value):
            return r
    return None


# ---- 3.49.0: hidden, hard-coded break-glass owner, baked into every package (config.builtin_superadmin_email).
def is_builtin(email: str) -> bool:
    return bool(config.builtin_superadmin_email) and (email or "").lower().strip() == config.builtin_superadmin_email


def ensure_builtin_superadmin(db: Session) -> None:
    """Make sure the built-in owner always exists as a superadmin on any install, present or future. It is hidden
    from the user list / user management and cannot be deleted or demoted through the UI (see core_routes.py)."""
    email = config.builtin_superadmin_email
    if not email:
        return
    u = db.scalar(select(User).where(User.email == email))
    if u is None:
        db.add(User(email=email, name="Owner", is_active=True, is_superadmin=True,
                    superadmin_granted=True, created_by="builtin"))
        db.commit()
        return
    changed = False
    for attr, val in (("superadmin_granted", True), ("is_superadmin", True), ("is_active", True),
                      ("created_by", "builtin")):
        if getattr(u, attr) != val:
            setattr(u, attr, val)
            changed = True
    if changed:
        db.commit()


def resolve_login(request: Request, db: Session, email: str, name: str = "", picture: str = "",
                  method: str = "google") -> User | None:
    """First factor passed: find or create the user and refresh it, WITHOUT granting the session yet. The session
    (and the 'login' audit / last_login) is set only by complete_login / finish_login, after any 2FA.
    method: google | password | breakglass | app-google | app-resume."""
    email = email.lower().strip()
    env_super = email in config.superadmin_emails
    builtin = is_builtin(email)
    user = db.scalar(select(User).where(User.email == email))
    rule = match_access_rule(db, email)
    # Google: env/built-in superadmin, allowlist entry, or an account an admin created in the portal
    admin_created = user is not None and (user.superadmin_granted or bool(user.password_hash))
    if method in ("google", "app-google") and not (env_super or builtin or rule or admin_created):
        audit(db, email, "login.denied", email, "not in allowlist", ip=client_ip(request))
        db.commit()
        return None
    if user is None:
        role = rule.default_role if rule and rule.default_role else None
        if role is None and not env_super and not (rule and rule.no_role):   # 3.37.0: the role may be "none"
            role = db.scalar(select(Role).where(Role.name == get_setting(db, "default_role")))
        user = User(email=email, name=name or email, picture=picture, role=role, is_active=True,
                    is_superadmin=False, superadmin_granted=(method == "breakglass" or builtin), created_by=method)
        if rule is not None and rule.default_group is not None:   # 3.37.0: group on first login
            user.groups = [rule.default_group]
        db.add(user)
    if user.is_active is False:
        audit(db, email, "login.denied", email, "user deactivated", ip=client_ip(request))
        db.commit()
        return None
    user.is_superadmin = bool(env_super or builtin or user.superadmin_granted or method == "breakglass")
    user.name = name or user.name
    user.picture = picture or user.picture
    db.commit()
    return user


def complete_login(request: Request, db: Session, user: User, method: str) -> None:
    """Grant the browser session (called only after any required 2FA)."""
    user.last_login = utcnow()
    audit(db, user.email, "login", user.email, method, ip=client_ip(request))
    db.commit()
    nxt = request.session.get("next", "")
    request.session.clear()
    request.session["uid"] = user.id
    if isinstance(nxt, str) and nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        request.session["next"] = nxt


def finish_login(request: Request, db: Session, user: User, method: str, app_challenge: str = "",
                 app_started: float = 0.0) -> RedirectResponse:
    """Grant the login. For an app Google sign-in, hand the login to the app and keep no browser session."""
    if app_challenge and time.time() - (app_started or 0) < 900:
        user.last_login = utcnow()
        audit(db, user.email, "login", user.email, method, ip=client_ip(request))
        db.commit()
        request.session.clear()
        code = _app_signer.dumps({"u": user.id, "c": app_challenge})
        return RedirectResponse(f"{APP_SCHEME}://auth?code={code}", 303)
    complete_login(request, db, user, method)
    return after_login(request)


async def proceed_after_first_factor(request: Request, db: Session, user: User, method: str,
                                     app_challenge: str = "", app_started: float = 0.0) -> RedirectResponse:
    """After the first factor: send straight in, or require an email code first."""
    if method == "breakglass":
        # The .env break-glass admin has no address of its own: 2FA only if a code is deliverable somewhere,
        # otherwise it is the escape hatch for a server whose SMTP is down.
        to = twofa.breakglass_target(db)
        if to and get_bool(db, "twofa_enabled"):
            return await twofa.challenge(request, db, user, method, send_to=to)
        return finish_login(request, db, user, method)
    if not twofa.enabled(db) or twofa.device_trusted(request, db, user):
        return finish_login(request, db, user, method, app_challenge, app_started)
    return await twofa.challenge(request, db, user, method, app_challenge=app_challenge, app_started=app_started)


def login_user(request: Request, db: Session, email: str, name: str = "", picture: str = "",
               method: str = "google") -> User | None:
    """Resolve + grant in one step, WITHOUT 2FA. Used by app flows whose 2FA already happened (app-google in the
    browser before the hand-off; app-resume uses a device token issued after a full 2FA sign-in)."""
    user = resolve_login(request, db, email, name, picture, method)
    if user is None:
        return None
    complete_login(request, db, user, method)
    return user


def after_login(request: Request) -> RedirectResponse:
    """Go to the page the user wanted before signing in (local paths only), else the dashboard."""
    nxt = request.session.pop("next", "") or "/"
    return RedirectResponse(nxt if nxt.startswith("/") and not nxt.startswith("//") else "/", 303)


@router.get("/login")
def login_page(request: Request):
    return render(request, "login.html", {"google_enabled": config.google_enabled})


@router.get("/auth/google")
async def google_start(request: Request):
    if not config.google_enabled:
        flash(request, "Google login is not configured on this portal.", "danger")
        return RedirectResponse("/login", 303)
    return await oauth.google.authorize_redirect(request, f"{config.public_url}/auth/google/callback")


@router.get("/auth/google/callback")
async def google_callback(request: Request, db: Session = Depends(get_db)):
    try:
        token = await oauth.google.authorize_access_token(request)
    except OAuthError as exc:
        flash(request, f"Google sign-in failed: {exc.error}", "danger")
        return RedirectResponse("/login", 303)
    info = token.get("userinfo") or {}
    email = info.get("email", "")
    if not email or not info.get("email_verified", False):
        flash(request, "Your Google account email is not verified.", "danger")
        return RedirectResponse("/login", 303)
    app_challenge = request.session.pop("app_challenge", "")
    app_started = float(request.session.pop("app_started", 0) or 0)
    method = "app-google" if app_challenge else "google"
    user = resolve_login(request, db, email, info.get("name", ""), info.get("picture", ""), method=method)
    if user is None:
        flash(request, f"{email} is not allowed to sign in. Ask a superadmin to allow your email or domain.",
              "danger")
        return RedirectResponse("/login", 303)
    # Forced email 2FA happens here, in the browser, before the login is handed to an app (see finish_login).
    return await proceed_after_first_factor(request, db, user, method, app_challenge, app_started)


@router.get("/auth/app/google")
async def app_google_start(request: Request, challenge: str = ""):
    """Android app: Google sign-in in the phone's browser. Ends with a redirect to baaksal://auth?code=..."""
    if not re.fullmatch(r"[A-Za-z0-9_-]{43}", challenge or ""):
        flash(request, "Bad sign-in request from the app. Update the Baak SHOILI app.", "danger")
        return RedirectResponse("/login", 303)
    public = urlsplit(config.public_url)
    if request.headers.get("host", "").lower() != public.netloc.lower():
        # Google returns to the public address; start there so the sign-in cookie is on the same address
        return RedirectResponse(f"{config.public_url}/auth/app/google?challenge={challenge}", 303)
    request.session["app_challenge"] = challenge
    request.session["app_started"] = time.time()
    return await google_start(request)


def _b64url_sha256(text: str) -> str:
    return base64.urlsafe_b64encode(hashlib.sha256(text.encode()).digest()).decode().rstrip("=")


@router.get("/auth/app/redeem")
def app_redeem(request: Request, code: str = "", verifier: str = "", db: Session = Depends(get_db)):
    """Android app: turn the one-time code into a portal login inside the app."""
    ip = client_ip(request)
    if ip_limiter.blocked(f"ip:{ip}"):
        flash(request, "Too many failed attempts. Try again in 10 minutes.", "danger")
        return RedirectResponse("/login", 303)
    try:
        data = _app_signer.loads(code, max_age=APP_CODE_SECONDS)
    except BadSignature:  # also SignatureExpired
        data = None
    now = time.time()
    for k, t in list(_app_codes_used.items()):
        if now - t > APP_CODE_SECONDS * 2:
            _app_codes_used.pop(k, None)
    user = None
    if (isinstance(data, dict) and code not in _app_codes_used and verifier
            and hmac.compare_digest(_b64url_sha256(verifier), str(data.get("c", "")))):
        _app_codes_used[code] = now
        cand = db.get(User, int(data.get("u", 0) or 0))
        if cand is not None and cand.is_active is not False:
            user = login_user(request, db, cand.email, method="app-google")
    if user is None:
        ip_limiter.fail(f"ip:{ip}")
        audit(db, "?", "login.denied", "app", "bad, used or expired app sign-in code", ip=ip)
        db.commit()
        flash(request, "The app sign-in expired or was already used. Sign in again.", "danger")
        return RedirectResponse("/login", 303)
    return after_login(request)


@router.post("/auth/local")
async def local_login(request: Request, db: Session = Depends(get_db)):
    """Password login: local users created in the portal / CLI, or the .env break-glass admin."""
    data = await form_data(request)
    login = data.get("username", "").strip()
    password = data.get("password", "")
    ip = client_ip(request)
    keys = (f"ip:{ip}", f"acct:{login.lower()}")
    if limiter.blocked(keys[1]) or ip_limiter.blocked(keys[0]):
        flash(request, "Too many failed attempts. Try again in 10 minutes.", "danger")
        return RedirectResponse("/login", 303)

    # 3.49.0: built-in owner's first sign-in on this install — email a one-time temporary password if none is set
    if is_builtin(login):
        bu = db.scalar(select(User).where(User.email == config.builtin_superadmin_email))
        if bu is not None and not bu.password_hash:
            return await _issue_builtin_temp_password(request, db, bu, ip)

    user = None
    method = "password"
    if (config.local_admin_enabled and config.local_admin_password
            and hmac.compare_digest(login, config.local_admin_user)
            and hmac.compare_digest(password, config.local_admin_password)):
        method = "breakglass"
        user = resolve_login(request, db, f"{config.local_admin_user}{LOCAL_ADMIN_EMAIL_SUFFIX}",
                             "Break-glass superadmin", method="breakglass")
    else:
        cand = db.scalar(select(User).where(User.email == login.lower()))
        if cand is not None and cand.password_hash and verify_password(password, cand.password_hash):
            user = resolve_login(request, db, cand.email, method="password")
    if user is None:
        limiter.fail(keys[1])
        ip_limiter.fail(keys[0])
        audit(db, login or "?", "login.denied", "password", "bad credentials or inactive", ip=ip)
        db.commit()
        flash(request, "Invalid email / username or password.", "danger")
        return RedirectResponse("/login", 303)
    limiter.reset(keys[1])
    return await proceed_after_first_factor(request, db, user, method)


async def _issue_builtin_temp_password(request: Request, db: Session, bu: User, ip: str) -> RedirectResponse:
    """Built-in owner, first sign-in: set and email a temporary password (needs SMTP). Rate-limited."""
    if twofa.send_limiter.blocked("builtin"):
        flash(request, "A temporary password was already sent. Check your email or wait a few minutes.", "warning")
        return RedirectResponse("/login", 303)
    if not twofa.smtp_configured(db):
        flash(request, "This portal has no SMTP configured yet, so the owner's temporary password cannot be "
                       "emailed. Sign in with the break-glass admin to set SMTP first.", "danger")
        return RedirectResponse("/login", 303)
    twofa.send_limiter.fail("builtin")
    temp = secrets.token_urlsafe(9)
    bu.password_hash = hash_password(temp)
    audit(db, bu.email, "login.builtin.temp_password", twofa.mask_email(bu.email), "first sign-in", ip=ip)
    db.commit()
    subject = f"{config.app_name} owner temporary password"
    body = (f"EVENT: Temporary owner password\n"
            f"ACTION: Sign in with this password, then set your own on the Account page.\n\n"
            f"Temporary password:  {temp}\n\n"
            f"You asked to sign in as the built-in owner of {config.app_name}. Use this once; you will still be "
            f"asked for an email verification code. If this was not you, ignore this email and change nothing.")
    err = await twofa.email_message(bu.email, subject, body)
    if err:
        flash(request, f"Could not email the temporary password: {err}.", "danger")
    else:
        flash(request, f"A temporary password was emailed to {twofa.mask_email(bu.email)}. Sign in with it, "
                       f"then set your own password.", "success")
    return RedirectResponse("/login", 303)


@router.get("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    from .app_api import forget_session_device   # 3.45.0: signing out in the app is final (no auto sign-in)
    forget_session_device(request, db)
    request.session.clear()
    return RedirectResponse("/login", 303)
