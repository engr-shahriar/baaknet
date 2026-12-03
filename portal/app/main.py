"""Baak SAL - application entry point. Modules plug in via routers + NAV entries."""
from __future__ import annotations

import datetime as dt
import logging

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.middleware.sessions import SessionMiddleware

from . import app_api, auth, backup_routes, core_routes
from .config import config
from .db import SessionLocal, engine
from .migrate import migrate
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
app.include_router(app_api.router)  # Android app: device token + notifications for push (3.6.0)
# ---- Module 1: Baak Ruddho (installed when BAAKNET_MODULES contains "ruddho")
if "ruddho" in config.modules:
    from .modules.ruddho import agent_api as ruddho_agent_api
    from .modules.ruddho import approvals as ruddho_approvals
    from .modules.ruddho import bulk_enroll as ruddho_bulk_enroll
    from .modules.ruddho import routes as ruddho_routes
    app.include_router(ruddho_routes.router)
    app.include_router(ruddho_bulk_enroll.router)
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
        {"section": "ruddho", "label": "Hosts", "url": "/ruddho/hosts", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "hdd-network"},
        {"section": "ruddho", "label": "Whitelist policies", "url": "/ruddho/profiles", "perm_any": ["ruddho.profiles.view", "ruddho.scoped"], "icon": "shield-check"},
        {"section": "ruddho", "label": "Firewall events", "url": "/ruddho/events", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "bell"},
        {"section": "ruddho", "label": "Approvals", "url": "/ruddho/approvals", "perm_any": ["ruddho.hosts.view", "ruddho.scoped", "ruddho.approvals.manage"], "icon": "check2-square"},
        {"section": "ruddho", "label": "Import / export CSV", "url": "/ruddho/transfer", "perm_any": ["ruddho.hosts.view", "ruddho.profiles.view", "ruddho.scoped"], "icon": "filetype-csv"},
        {"section": "ruddho", "label": "Preset scripts", "url": "/ruddho/scripts", "perm_any": ["ruddho.scripts.manage", "ruddho.scripts.run"], "icon": "file-earmark-play"},
        {"section": "ruddho", "label": "Host groups & access", "url": "/ruddho/access", "perm": "ruddho.access.manage", "icon": "diagram-2"},
    ])

# ---- Module 2: Baakkalap (installed when BAAKNET_MODULES contains "sutra")
if "sutra" in config.modules:
    from .modules.sutra import routes as sutra_routes
    from .modules.sutra.access import nav_hook as _sutra_scoped
    app.include_router(sutra_routes.router)
    NAV_PERM_HOOKS.append(_sutra_scoped)
    NAV.extend([
        {"section": "sutra", "label": "Console", "url": "/sutra/console", "perm_any": ["sutra.connect", "sutra.scoped"], "icon": "terminal"},
        {"section": "sutra", "label": "Hosts", "url": "/sutra/hosts", "perm_any": ["sutra.hosts.view", "sutra.connect", "sutra.scoped"], "icon": "pc-display"},
        {"section": "sutra", "label": "My credentials", "url": "/sutra/credentials", "perm_any": ["sutra.connect", "sutra.scoped"], "icon": "key"},
        {"section": "sutra", "label": "Sessions & logs", "url": "/sutra/sessions", "perm_any": ["sutra.connect", "sutra.scoped", "sutra.sessions.manage", "sutra.logs.view"], "icon": "clock-history"},
        {"section": "sutra", "label": "Host groups & access", "url": "/sutra/access", "perm": "sutra.access.manage", "icon": "diagram-2"},
    ])

# ---- Module 3: Baak Boraddo (installed when BAAKNET_MODULES contains "boraddo")
if "boraddo" in config.modules:
    from .modules.boraddo import routes as boraddo_routes
    app.include_router(boraddo_routes.router)
    from .modules.boraddo import api_routes as boraddo_api_routes
    app.include_router(boraddo_api_routes.router)
    NAV.extend([
        {"section": "boraddo", "label": "Search & book", "url": "/boraddo", "perm_any": ["boraddo.view", "boraddo.approve"], "icon": "search"},
        {"section": "boraddo", "label": "Change requests", "url": "/boraddo/requests", "perm_any": ["boraddo.view", "boraddo.approve"], "icon": "check2-square"},
        {"section": "boraddo", "label": "Import / export CSV", "url": "/boraddo/transfer", "perm_any": ["boraddo.view", "boraddo.import"], "icon": "filetype-csv"},
        {"section": "boraddo", "label": "Prefixes & approvers", "url": "/boraddo/settings", "perm": "boraddo.settings", "icon": "sliders"},
        {"section": "boraddo", "label": "API sources", "url": "/boraddo/api", "perm": "boraddo.settings", "icon": "cloud-download"},
    ])

# ---- Administration (common to every module)
NAV.extend([
    {"section": "admin", "label": "Login allowlist", "url": "/admin/access", "perm": "access.manage", "icon": "person-check"},
    {"section": "admin", "label": "Users", "url": "/admin/users", "perm": "users.manage", "icon": "people"},
    {"section": "admin", "label": "User groups", "url": "/admin/groups", "perm": "users.manage", "icon": "people-fill"},
    {"section": "admin", "label": "Roles (RBAC)", "url": "/admin/roles", "perm": "roles.manage", "icon": "diagram-3"},
    {"section": "admin", "label": "Backup & restore", "url": "/admin/backup", "perm": "backup.manage", "icon": "archive"},
    {"section": "admin", "label": "Settings", "url": "/admin/settings", "perm": "settings.manage", "icon": "gear"},
    {"section": "admin", "label": "Audit log", "url": "/admin/audit", "perm": "audit.view", "icon": "journal-text"},
])


@app.on_event("startup")
def startup() -> None:
    migrate()
    with SessionLocal() as db:
        seed_roles(db)
        from .core import upgrade_settings
        upgrade_settings(db)
    if "sutra" in config.modules:  # nothing is live in a fresh portal process
        from .modules.sutra.live import mark_stale_ended
        mark_stale_ended()
    if "boraddo" in config.modules:  # numbers of the allowed prefixes exist as Free rows (fills what is missing)
        from .modules.boraddo.pool import generate_in_background
        generate_in_background()
    if config.secret_key.startswith("dev-insecure"):
        log.warning("BAAKNET_SECRET_KEY is not set - sessions are insecure")
    log.info("%s %s started, modules: %s, public URL %s", config.app_name, config.version,
             ",".join(sorted(config.modules)) or "administration only", config.public_url)


@app.middleware("http")
async def security_headers(request: Request, call_next):
    resp = await call_next(request)
    resp.headers.setdefault("X-Frame-Options", "SAMEORIGIN")   # 3.13.0: the host page popup frames our own pages; other sites still cannot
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
    return {"status": "ok", "version": config.version, "time": dt.datetime.utcnow().isoformat() + "Z"}
