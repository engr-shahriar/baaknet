"""Baak SAL - application entry point. Modules plug in via routers + NAV entries."""
from __future__ import annotations

import datetime as dt
import logging

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.middleware.sessions import SessionMiddleware

from . import auth, backup_routes, core_routes
from .config import config
from .db import SessionLocal, engine
from .migrate import migrate
from .modules.ruddho import agent_api as ruddho_agent_api
from .modules.ruddho import approvals as ruddho_approvals
from .modules.ruddho import routes as ruddho_routes
from .rbac import seed_roles
from .web import NAV, NAV_PERM_HOOKS, LoginRequired, PermissionDenied, render

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(name)s: %(message)s")
log = logging.getLogger("baaknet")

app = FastAPI(title=config.app_name, version=config.version, docs_url=None, redoc_url=None, openapi_url=None)
app.add_middleware(SessionMiddleware, secret_key=config.secret_key, session_cookie="baaknet_session",
                   max_age=config.session_hours * 3600, same_site="lax", https_only=config.cookie_secure)
app.mount("/static", StaticFiles(directory=__file__.rsplit("/", 1)[0] + "/static"), name="static")

app.include_router(auth.router)
app.include_router(core_routes.router)
app.include_router(backup_routes.router)
# ---- Module 1: Baak Ruddho
app.include_router(ruddho_routes.router)
app.include_router(ruddho_agent_api.router)
app.include_router(ruddho_approvals.router)


def _ruddho_scoped(user) -> set[str]:
    from .models import AccessGrant
    from .modules.ruddho.access import grant_matches_user
    with SessionLocal() as db:
        from sqlalchemy import select as _select
        return {"ruddho.scoped"} if any(grant_matches_user(g, user) for g in db.scalars(_select(AccessGrant))) else set()


NAV_PERM_HOOKS.append(_ruddho_scoped)
NAV.extend([
    {"section": "Baak Ruddho", "label": "Hosts", "url": "/ruddho/hosts", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "hdd-network"},
    {"section": "Baak Ruddho", "label": "Whitelist profiles", "url": "/ruddho/profiles", "perm_any": ["ruddho.profiles.view", "ruddho.scoped"], "icon": "shield-check"},
    {"section": "Baak Ruddho", "label": "Firewall events", "url": "/ruddho/events", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "bell"},
    {"section": "Baak Ruddho", "label": "Approvals", "url": "/ruddho/approvals", "perm_any": ["ruddho.hosts.view", "ruddho.scoped", "ruddho.approvals.manage"], "icon": "check2-square"},
    {"section": "Baak Ruddho", "label": "Import / export CSV", "url": "/ruddho/transfer", "perm_any": ["ruddho.hosts.view", "ruddho.profiles.view", "ruddho.scoped"], "icon": "filetype-csv"},
    {"section": "Baak Ruddho", "label": "Host groups & access", "url": "/ruddho/access", "perm": "ruddho.access.manage", "icon": "diagram-2"},
    {"section": "Administration", "label": "Login allowlist", "url": "/admin/access", "perm": "access.manage", "icon": "person-check"},
    {"section": "Administration", "label": "Users", "url": "/admin/users", "perm": "users.manage", "icon": "people"},
    {"section": "Administration", "label": "User groups", "url": "/admin/groups", "perm": "users.manage", "icon": "people-fill"},
    {"section": "Administration", "label": "Roles (RBAC)", "url": "/admin/roles", "perm": "roles.manage", "icon": "diagram-3"},
    {"section": "Administration", "label": "Backup & restore", "url": "/admin/backup", "perm": "backup.manage", "icon": "archive"},
    {"section": "Administration", "label": "Settings", "url": "/admin/settings", "perm": "settings.manage", "icon": "gear"},
    {"section": "Administration", "label": "Audit log", "url": "/admin/audit", "perm": "audit.view", "icon": "journal-text"},
])


@app.on_event("startup")
def startup() -> None:
    migrate()
    with SessionLocal() as db:
        seed_roles(db)
        from .core import upgrade_settings
        upgrade_settings(db)
    if config.secret_key.startswith("dev-insecure"):
        log.warning("BAAKNET_SECRET_KEY is not set - sessions are insecure")
    log.info("%s %s started, public URL %s", config.app_name, config.version, config.public_url)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Frame-Options", "DENY")
    resp.headers.setdefault("X-Content-Type-Options", "nosniff")
    resp.headers.setdefault("Referrer-Policy", "same-origin")
    return resp


@app.exception_handler(LoginRequired)
async def _login_required(request: Request, exc: LoginRequired):
    if request.url.path.startswith("/api/"):
        return JSONResponse({"detail": "login required"}, 401)
    if request.method == "GET" and request.url.path not in ("/", "/login"):
        # e.g. the approval link in an email: come back here after signing in
        request.session["next"] = request.url.path + (f"?{request.url.query}" if request.url.query else "")
    return RedirectResponse("/login", 303)


@app.exception_handler(PermissionDenied)
async def _denied(request: Request, exc: PermissionDenied):
    return render(request, "error.html", {"message": exc.message}, status_code=403)


@app.get("/favicon.ico", include_in_schema=False)
def favicon():
    return FileResponse(__file__.rsplit("/", 1)[0] + "/static/favicon.ico", media_type="image/x-icon")


@app.get("/healthz")
def healthz():
    with engine.connect() as conn:
        conn.execute(text("SELECT 1"))
    return {"status": "ok", "time": dt.datetime.utcnow().isoformat() + "Z"}
