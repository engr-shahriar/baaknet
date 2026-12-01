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
    email = email.lower().strip()
    is_super = email in config.superadmin_emails
    rule = match_access_rule(db, email)
    user = db.scalar(select(User).where(User.email == email))
    if not is_super and rule is None and not (method == "local"):
        audit(db, email, "login.denied", email, "not in allowlist", ip=client_ip(request))
        db.commit()
        return None
    if user is None:
        role = rule.default_role if rule and rule.default_role else None
        if role is None and not is_super:
            role = db.scalar(select(Role).where(Role.name == get_setting(db, "default_role")))
        user = User(email=email, name=name or email, picture=picture, role=role, is_active=True,
                    is_superadmin=False)
        db.add(user)
    if not user.is_active:
        audit(db, email, "login.denied", email, "user deactivated", ip=client_ip(request))
        db.commit()
        return None
    user.is_superadmin = is_super or method == "local"
    user.name = name or user.name
    user.picture = picture or user.picture
    user.last_login = utcnow()
    audit(db, email, "login", email, method, ip=client_ip(request))
    db.commit()
    request.session.clear()
    request.session["uid"] = user.id
    return user


@router.get("/login")
def login_page(request: Request):
    return render(request, "login.html", {
        "google_enabled": config.google_enabled,
        "local_enabled": config.local_admin_enabled and bool(config.local_admin_password),
    })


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
    return RedirectResponse("/", 303)


@router.post("/auth/local")
async def local_login(request: Request, db: Session = Depends(get_db)):
    data = await form_data(request)
    ok = (config.local_admin_enabled and config.local_admin_password
          and hmac.compare_digest(data.get("username", ""), config.local_admin_user)
          and hmac.compare_digest(data.get("password", ""), config.local_admin_password))
    if not ok:
        audit(db, data.get("username", "?"), "login.denied", "local", "bad credentials", ip=client_ip(request))
        db.commit()
        flash(request, "Invalid username or password.", "danger")
        return RedirectResponse("/login", 303)
    login_user(request, db, f"{config.local_admin_user}{LOCAL_ADMIN_EMAIL_SUFFIX}",
               "Local superadmin", method="local")
    return RedirectResponse("/", 303)


@router.get("/logout")
def logout(request: Request):
    request.session.clear()
    return RedirectResponse("/login", 303)
