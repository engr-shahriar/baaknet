"""Knowledge base pages (3.29.0): /kb (all guides), /kb/<module>, /kb/<module>/<slug>.

Each guide is shown only to users holding one of its permissions (the same permissions that open the feature), in
modules that are switched on. Guides and pictures live in kb/sops_*.py and static/kb/<module>/.
"""
from __future__ import annotations

import json
import os
import re

from fastapi import APIRouter, Depends, Request
from markupsafe import Markup, escape
from sqlalchemy import select
from sqlalchemy.orm import Session

from ..config import config
from ..db import get_db
from ..models import Role, User
from ..rbac import MODULES, PERMISSIONS
from ..web import PermissionDenied, current_user, nav_perms, render, templates
from . import catalog
from .model import SOP

router = APIRouter(prefix="/kb")
STATIC = os.path.join(os.path.dirname(os.path.dirname(__file__)), "static")

MODULE_LABELS = {"start": ("Getting started", "For everyone: sign in, your account, notifications and dashboard"),
                 "admin": ("Administration", "Users, roles, settings, email, backup and audit")}
MODULE_ICONS = {"start": "rocket-takeoff"}


def md(text: str) -> Markup:
    """Markdown-lite for guide text: **bold**, *italic*, `code` (everything else is escaped)."""
    s = str(escape(text))
    s = re.sub(r"`([^`]+)`", r"<code>\1</code>", s)
    s = re.sub(r"\*\*([^*]+)\*\*", r"<b>\1</b>", s)
    s = re.sub(r"(?<![\w*])\*([^*\s][^*]*)\*(?![\w*])", r"<i>\1</i>", s)
    return Markup(s)


templates.env.filters["kbmd"] = md


def module_on(module: str) -> bool:
    return module in ("start", "admin") or module in config.modules


def can_see(sop: SOP, perms: set[str]) -> bool:
    return module_on(sop.module) and (not sop.perms or any(p in perms for p in sop.perms))


def visible(user, module: str | None = None) -> list[SOP]:
    perms = nav_perms(user)
    return [s for s in catalog.SOPS if (module is None or s.module == module) and can_see(s, perms)]


def module_perms(module: str) -> list[str]:
    """Every permission that shows at least one guide of a module (for the menu link); [] = every user."""
    out: list[str] = []
    for s in catalog.by_module(module):
        if not s.perms:
            return []
        out += [p for p in s.perms if p not in out]
    return out


def has_image(sop: SOP, index: int) -> bool:
    return os.path.isfile(os.path.join(STATIC, sop.image(index)))


def here(user, path: str) -> list[SOP]:
    """Guides for the page at `path` (navbar help menu): the longest matching page prefix first."""
    if user is None:
        return []
    perms = nav_perms(user)
    found = []
    for s in catalog.SOPS:
        best = -1
        for p in s.pages:
            if p == "/" and path != "/":
                continue
            if path == p or (path.startswith(p) and (p.endswith("/") or path[len(p):len(p) + 1] in ("/", "?"))):
                best = max(best, len(p))
        if best >= 0 and can_see(s, perms):
            found.append((best, s))
    found.sort(key=lambda x: -x[0])
    return [s for _, s in found[:8]]


def module_title(module: str) -> tuple[str, str]:
    if module in MODULE_LABELS:
        return MODULE_LABELS[module]
    m = MODULES.get(module, {})
    return m.get("title", module), m.get("subtitle", "")


def _groups(user) -> list[dict]:
    out = []
    for m in catalog.MODULE_ORDER:
        items = visible(user, m)
        if items:
            title, sub = module_title(m)
            out.append({"module": m, "title": title, "subtitle": sub, "items": items,
                        "icon": MODULE_ICONS.get(m) or MODULES[m]["icon"]})
    return out


def load_meta(sop: SOP) -> list[dict]:
    """Marks of each picture written by tools/kb-screens/capture.py (3.31.0); [] if the guide has none yet."""
    try:
        with open(os.path.join(STATIC, sop.meta_file()), encoding="utf-8") as f:
            return json.load(f).get("shots", [])
    except (OSError, ValueError):
        return []


def player_data(sop: SOP, version: str) -> dict:
    """Everything the animated player needs: one entry per picture and one per step (text, picture, marks)."""
    meta = load_meta(sop)
    shots, steps = [], []
    for sec in sop.sections():
        i = sec["index"]
        m = meta[i - 1] if 0 < i <= len(meta) else {}
        if i and has_image(sop, i):
            shots.append({"img": f"/static/{sop.image(i)}?v={version}", "w": m.get("w", 1280), "h": m.get("h", 760),
                          "caption": str(md(sec["shot"].caption)) if sec["shot"].caption else ""})
            shot_no = len(shots) - 1
        else:
            shot_no = len(shots) - 1 if shots else None
        for n, text in sec["steps"]:
            marks = (m.get("marks") or {}).get(str(n), []) if shot_no is not None and i else []
            steps.append({"n": n, "html": str(md(text)), "shot": shot_no,
                          "marks": [{k: r[k] for k in ("x", "y", "w", "h", "kind", "value", "bg", "fg", "fs", "pl", "multi") if k in r}
                                    for r in marks]})
    return {"shots": shots, "steps": steps, "result": str(md(sop.result)) if sop.result else ""}


@router.get("")
def kb_home(request: Request, q: str = "", user: User = Depends(current_user)):
    return render(request, "kb/index.html", {"groups": _groups(user), "module": None, "q": q, "has_image": has_image})


@router.get("/{module}")
def kb_module(module: str, request: Request, user: User = Depends(current_user)):
    if module not in catalog.MODULE_ORDER or not module_on(module):
        raise PermissionDenied("There is no knowledge base for this module (or the module is switched off).")
    groups = [g for g in _groups(user) if g["module"] == module]
    if not groups:
        raise PermissionDenied("None of this module's guides fit your role. Ask an administrator if you need access.")
    return render(request, "kb/index.html", {"groups": groups, "module": module, "q": "", "has_image": has_image})


@router.get("/{module}/{slug}")
def kb_sop(module: str, slug: str, request: Request, user: User = Depends(current_user), db: Session = Depends(get_db)):
    sop = catalog.BY_KEY.get(f"{module}/{slug}")
    if sop is None:
        raise PermissionDenied("This guide does not exist.")
    perms = nav_perms(user)
    if not can_see(sop, perms):
        raise PermissionDenied("This guide is for roles that may use this feature. Ask an administrator if you need it.")
    roles = []
    if sop.perms:
        roles = [r.name for r in db.scalars(select(Role).order_by(Role.name)) if set(r.permissions) & set(sop.perms)]
    related = []
    for k in sop.related:
        r = catalog.BY_KEY.get(k if "/" in k else f"{module}/{k}")
        if r is not None and can_see(r, perms):
            related.append(r)
    same = visible(user, module)
    i = same.index(sop)
    return render(request, "kb/sop.html", {
        "sop": sop, "sections": sop.sections(),
        "open_url": next((p for p in sop.pages if not p.endswith("/") and p != "/login"), None), "has_image": has_image, "roles": roles,
        "perm_desc": [(p, PERMISSIONS[p][1]) for p in sop.perms if p in PERMISSIONS],
        "scoped": [p for p in sop.perms if p.endswith(".scoped")],
        "related": related, "mod_title": module_title(module)[0],
        "player": player_data(sop, config.version), "has_meta": bool(load_meta(sop)),
        "prev": same[i - 1] if i > 0 else None, "next": same[i + 1] if i + 1 < len(same) else None})
