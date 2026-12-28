"""Web helpers: templates, current user, permission checks, CSRF and flash messages."""
from __future__ import annotations

import os
import secrets

from fastapi import Depends, Request
from fastapi.templating import Jinja2Templates
from sqlalchemy.orm import Session

from .config import config
from .core import SUBJECT_LABELS, fmt_ts, subject_choices
from .db import get_db
from .models import User
from .rbac import MODULES, user_permissions

templates = Jinja2Templates(directory=os.path.join(os.path.dirname(__file__), "templates"))
templates.env.filters["ts"] = fmt_ts
templates.env.globals["subject_choices"] = subject_choices
templates.env.globals["subject_labels"] = SUBJECT_LABELS
templates.env.globals["module_info"] = MODULES
templates.env.globals["config"] = config
from .apiclient import sched_label as _sched_label  # noqa: E402
templates.env.globals["sched_label"] = _sched_label

from .branding import install as _brand_install  # noqa: E402
_brand_install(templates.env)   # 3.61.0: customized product / module / agent names in every page

# Navigation registry: modules append {"section", "label", "url", "perm" | "perm_any": [...], "icon"}
NAV: list[dict] = []
# Modules can add pseudo-permissions for menus (e.g. "ruddho.scoped" when a user has scoped grants)
NAV_PERM_HOOKS: list = []


def nav_perms(user) -> set[str]:
    perms = set(user_permissions(user))
    if user is not None:
        for hook in NAV_PERM_HOOKS:
            try:
                perms |= hook(user)
            except Exception:  # noqa: BLE001 - a broken hook must not break every page
                pass
    return perms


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


async def form_with_files(request: Request, multi: bool = False) -> tuple[dict, dict]:
    """Like form_data() for multipart forms: returns (fields, {name: (filename, bytes)}).
    multi=True: {name: [(filename, bytes), ...]} with every file sent under that name (<input multiple>)."""
    form = await request.form()
    sent = form.get("csrf_token", "")
    if not sent or not secrets.compare_digest(str(sent), request.session.get("csrf", "")):
        raise PermissionDenied("Invalid or expired form token. Reload the page and try again.")
    data: dict = {}
    files: dict = {}
    for k in form.keys():
        vals = form.getlist(k)
        uploads = [v for v in vals if hasattr(v, "read")]
        if uploads:
            got = []
            for up in uploads if multi else uploads[:1]:
                content = await up.read()
                if content:
                    got.append((up.filename or "upload", content))
            if got:
                files[k] = got if multi else got[0]
            continue
        data[k] = vals if len(vals) > 1 or k.endswith("[]") else str(vals[0])
    return data, files


def flash(request: Request, message: str, category: str = "success") -> None:
    request.session.setdefault("flash", []).append([category, message])


def client_ip(request: Request) -> str:
    fwd = request.headers.get("x-forwarded-for", "")
    return fwd.split(",")[0].strip() if fwd else (request.client.host if request.client else "")


def _col_prefs(user) -> dict:
    """This user's list-page column settings (3.17.0), handed to static/app.js through base.html."""
    if not user:
        return {}
    from .prefs import get_pref
    v = get_pref(user, "cols", {})
    return v if isinstance(v, dict) else {}


def _kb_here(user, path: str) -> list:
    """3.29.0: knowledge base guides for this page (the "?" menu in the navbar)."""
    if user is None or path.startswith("/kb"):
        return []
    try:
        from .kb.routes import here
        return here(user, path)
    except Exception:  # noqa: BLE001 - help must never break a page
        return []


def render(request: Request, name: str, ctx: dict | None = None, status_code: int = 200):
    user = getattr(request.state, "user", None)
    perms = user_permissions(user)
    navp = nav_perms(user)
    ctx = dict(ctx or {})
    ctx.update(
        request=request,
        user=user,
        perms=perms,
        nav=[n for n in NAV if (n.get("section", "admin") == "admin" or n["section"] in config.modules)
             and ((not n.get("perm") and not n.get("perm_any")) or n.get("perm") in navp
                  or any(p in navp for p in n.get("perm_any", [])))],
        csrf=csrf_token(request),
        col_prefs=_col_prefs(user),
        kb_here=_kb_here(user, request.url.path),
        flashes=request.session.pop("flash", []),
        app_name=config.app_name,
        version=config.version,
    )
    return templates.TemplateResponse(request, name, ctx, status_code=status_code)
