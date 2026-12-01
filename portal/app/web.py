"""Web helpers: templates, current user, permission checks, CSRF and flash messages."""
from __future__ import annotations

import os
import secrets

from fastapi import Depends, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .config import config
from .core import fmt_ts
from .db import get_db
from .models import User
from .rbac import user_permissions

templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))
templates.env.filters["ts"] = fmt_ts

# Navigation registry: modules append (label, url, required_permission)
NAV: list[dict] = []


class LoginRequired(Exception):
    pass


class PermissionDenied(Exception):
    def __init__(self, message: str = "You do not have permission for this action."):
        super().__init__(message)
        self.message = message


def current_user(request: Request, db: Session = Depends(get_db)) -> User:
    uid = request.session.get("uid")
    user = db.get(User, uid) if uid else None
    if user is None or not user.is_active:
        request.session.pop("uid", None)
        raise LoginRequired()
    request.state.user = user
    return user


def require(*perms: str):
    """Dependency: user must hold ALL listed permissions."""
    def dep(user: User = Depends(current_user)) -> User:
        have = user_permissions(user)
        missing = [p for p in perms if p not in have]
        if missing:
            raise PermissionDenied(f"Missing permission: {', '.join(missing)}")
        return user
    return dep


def csrf_token(request: Request) -> str:
    tok = request.session.get("csrf")
    if not tok:
        tok = secrets.token_urlsafe(32)
        request.session["csrf"] = tok
    return tok


async def form_data(request: Request) -> dict:
    """Read a POSTed form and verify its CSRF token. Returns a dict (multi-values as lists)."""
    form = await request.form()
    sent = form.get("csrf_token", "")
    if not sent or not secrets.compare_digest(str(sent), request.session.get("csrf", "")):
        raise PermissionDenied("Invalid or expired form token. Reload the page and try again.")
    data: dict = {}
    for k in form.keys():
        vals = form.getlist(k)
        data[k] = vals if len(vals) > 1 or k.endswith("[]") else str(vals[0])
    return data


def flash(request: Request, message: str, category: str = "success") -> None:
    request.session.setdefault("flash", []).append([category, message])


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "")


def render(request: Request, name: str, ctx: dict | None = None, status_code: int = 200):
    user = getattr(request.state, "user", None)
    perms = user_permissions(user)
    ctx = dict(ctx or {})
    ctx.update(
        request=request,
        user=user,
        perms=perms,
        nav=[n for n in NAV if not n.get("perm") or n["perm"] in perms],
        csrf=csrf_token(request),
        flashes=request.session.pop("flash", []),
        app_name=config.app_name,
        version=config.version,
    )
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
