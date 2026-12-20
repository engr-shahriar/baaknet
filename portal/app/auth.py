"""Login: Google OAuth (OpenID Connect) + optional break-glass local superadmin."""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
import time
from urllib.parse import urlsplit

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
from itsdangerous import BadSignature, URLSafeTimedSerializer
from sqlalchemy import select
from sqlalchemy.orm import Session

from .config import config
from .core import audit, email_matches_domain, get_setting
from .db import get_db
from .models import AccessRule, Role, User, utcnow
from .passwords import ip_limiter, limiter, verify_password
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


def login_user(request: Request, db: Session, email: str, name: str = "", picture: str = "",
               method: str = "google") -> User | None:
    """method: google | password | breakglass"""
    email = email.lower().strip()
    env_super = email in config.superadmin_emails
    user = db.scalar(select(User).where(User.email == email))
    rule = match_access_rule(db, email)
    # Google: env superadmin, allowlist entry, or an account an admin created in the portal
    admin_created = user is not None and (user.superadmin_granted or bool(user.password_hash))
    if method == "google" and not (env_super or rule or admin_created):
        audit(db, email, "login.denied", email, "not in allowlist", ip=client_ip(request))
        db.commit()
        return None
    if user is None:
        role = rule.default_role if rule and rule.default_role else None
        if role is None and not env_super and not (rule and rule.no_role):   # 3.37.0: the role may be "none"
            role = db.scalar(select(Role).where(Role.name == get_setting(db, "default_role")))
        user = User(email=email, name=name or email, picture=picture, role=role, is_active=True,
                    is_superadmin=False, superadmin_granted=(method == "breakglass"), created_by=method)
        if rule is not None and rule.default_group is not None:   # 3.37.0: group on first login
            user.groups = [rule.default_group]
        db.add(user)
    if user.is_active is False:
        audit(db, email, "login.denied", email, "user deactivated", ip=client_ip(request))
        db.commit()
        return None
    user.is_superadmin = bool(env_super or user.superadmin_granted or method == "breakglass")
    user.name = name or user.name
    user.picture = picture or user.picture
    user.last_login = utcnow()
    audit(db, email, "login", email, method, ip=client_ip(request))
    db.commit()
    nxt = request.session.get("next", "")
    request.session.clear()
    request.session["uid"] = user.id
    if isinstance(nxt, str) and nxt.startswith("/") and not nxt.startswith("//") and "\\" not in nxt:
        request.session["next"] = nxt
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
    user = login_user(request, db, email, info.get("name", ""), info.get("picture", ""))
    if user is None:
        flash(request, f"{email} is not allowed to sign in. Ask a superadmin to allow your email or domain.",
              "danger")
        return RedirectResponse("/login", 303)
    if app_challenge and time.time() - app_started < 900:
        # signed in for the Android app: hand the login over to the app, keep no login in this browser
        request.session.clear()
        code = _app_signer.dumps({"u": user.id, "c": app_challenge})
        return RedirectResponse(f"{APP_SCHEME}://auth?code={code}", 303)
    return after_login(request)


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

    user = None
    if (config.local_admin_enabled and config.local_admin_password
            and hmac.compare_digest(login, config.local_admin_user)
            and hmac.compare_digest(password, config.local_admin_password)):
        user = login_user(request, db, f"{config.local_admin_user}{LOCAL_ADMIN_EMAIL_SUFFIX}",
                          "Break-glass superadmin", method="breakglass")
    else:
        cand = db.scalar(select(User).where(User.email == login.lower()))
        if cand is not None and cand.password_hash and verify_password(password, cand.password_hash):
            user = login_user(request, db, cand.email, method="password")
    if user is None:
        limiter.fail(keys[1])
        ip_limiter.fail(keys[0])
        audit(db, login or "?", "login.denied", "password", "bad credentials or inactive", ip=ip)
        db.commit()
        flash(request, "Invalid email / username or password.", "danger")
        return RedirectResponse("/login", 303)
    limiter.reset(keys[1])
    return after_login(request)


@router.get("/logout")
def logout(request: Request, db: Session = Depends(get_db)):
    from .app_api import forget_session_device   # 3.45.0: signing out in the app is final (no auto sign-in)
    forget_session_device(request, db)
    request.session.clear()
    return RedirectResponse("/login", 303)
