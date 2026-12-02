"""Login: Google OAuth (OpenID Connect) + optional break-glass local superadmin."""
from __future__ import annotations

import hmac

from authlib.integrations.starlette_client import OAuth, OAuthError
from fastapi import APIRouter, Depends, Request
from fastapi.responses import RedirectResponse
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
        if role is None and not env_super:
            role = db.scalar(select(Role).where(Role.name == get_setting(db, "default_role")))
        user = User(email=email, name=name or email, picture=picture, role=role, is_active=True,
                    is_superadmin=False, superadmin_granted=(method == "breakglass"), created_by=method)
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
    user = login_user(request, db, email, info.get("name", ""), info.get("picture", ""))
    if user is None:
        flash(request, f"{email} is not allowed to sign in. Ask a superadmin to allow your email or domain.",
              "danger")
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
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", 303)
