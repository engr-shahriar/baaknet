"""ilmGRID - application entry point. Modules plug in via routers + NAV entries."""
from __future__ import annotations

import asyncio
import datetime as dt
import logging

from fastapi import FastAPI, Request
from fastapi.responses import FileResponse, JSONResponse, RedirectResponse
from fastapi.staticfiles import StaticFiles
from sqlalchemy import text
from starlette.concurrency import run_in_threadpool
from starlette.middleware.sessions import SessionMiddleware

from . import app_api, auth, backup_routes, branding_routes, core_routes, ha, settings_routes, twofa
from .config import config
from .db import SessionLocal, engine
from .ha import portal as ha_portal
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
app.include_router(branding_routes.router)   # 3.61.0: before settings_routes, which answers every other /admin/settings/...
app.include_router(ha_portal.router)         # 3.63.0: /ha and the actions of Settings -> High availability (also before settings_routes)
app.include_router(settings_routes.router)   # 3.51.0: Administration -> Settings, one page per topic
app.include_router(backup_routes.router)
app.include_router(app_api.router)  # Android app: device token + notifications for push (3.6.0)
app.include_router(twofa.router)    # 3.49.0: forced email 2FA + remembered devices


def _gate(key: str):
    """3.20.0: pages of a module switched off under Settings -> Modules answer "switched off". Its routes stay
    loaded; the IlmAIS Fortify agent API is not gated, so agents keep their rules and keep reporting in."""
    from fastapi import Depends

    def module_on() -> None:
        if key not in config.modules:
            raise PermissionDenied("This module is switched off. Someone with the permission settings.modules can switch it on under "
                                   "Administration → Settings → Modules on / off.")
    return [Depends(module_on)]

# ---- Module 1: IlmAIS Fortify (installed when BAAKNET_MODULES contains "ruddho")
if "ruddho" in config.installed_modules:
    from .modules.ruddho import agent_api as ruddho_agent_api
    from .modules.ruddho import approvals as ruddho_approvals
    from .modules.ruddho import bulk_enroll as ruddho_bulk_enroll
    from .modules.ruddho import global_baseline as ruddho_global_baseline
    from .modules.ruddho import routes as ruddho_routes
    app.include_router(ruddho_routes.router, dependencies=_gate("ruddho"))
    app.include_router(ruddho_bulk_enroll.router, dependencies=_gate("ruddho"))
    app.include_router(ruddho_global_baseline.router, dependencies=_gate("ruddho"))
    from .modules.ruddho import reports as ruddho_reports
    app.include_router(ruddho_reports.router, dependencies=_gate("ruddho"))
    app.include_router(ruddho_agent_api.router)
    app.include_router(ruddho_approvals.router, dependencies=_gate("ruddho"))
    from .modules.ruddho import grant_requests as ruddho_grant_requests
    app.include_router(ruddho_grant_requests.router, dependencies=_gate("ruddho"))

    def _ruddho_scoped(user) -> set[str]:
        from .models import AccessGrant
        from .modules.ruddho.access import grant_matches_user
        with SessionLocal() as db:
            from sqlalchemy import select as _select
            return {"ruddho.scoped"} if any(grant_matches_user(g, user) for g in db.scalars(_select(AccessGrant))) else set()

    NAV_PERM_HOOKS.append(_ruddho_scoped)

    def _ruddho_approver(user) -> set[str]:   # 3.37.0: the Approvals menu only for approvers
        from .modules.ruddho.approvals import is_approver
        return {"ruddho.approver"} if is_approver(user) else set()

    NAV_PERM_HOOKS.append(_ruddho_approver)
    NAV.extend([
        {"section": "ruddho", "label": "Hosts", "url": "/ruddho/hosts", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "hdd-network"},
        {"section": "ruddho", "label": "Whitelist policies", "url": "/ruddho/profiles", "perm_any": ["ruddho.profiles.view", "ruddho.scoped"], "icon": "shield-check"},
        {"section": "ruddho", "label": "Firewall events", "url": "/ruddho/events", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "bell"},
        {"section": "ruddho", "label": "Host report", "url": "/ruddho/reports", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "file-earmark-spreadsheet"},
        {"section": "ruddho", "label": "Hardening report", "url": "/ruddho/hardening", "perm_any": ["ruddho.hosts.view", "ruddho.scoped"], "icon": "clipboard2-check"},
        {"section": "ruddho", "label": "Approvals", "url": "/ruddho/approvals", "perm_any": ["ruddho.approver"], "icon": "check2-square"},
        {"section": "ruddho", "label": "Preset scripts", "url": "/ruddho/scripts", "perm_any": ["ruddho.scripts.manage", "ruddho.scripts.run"], "icon": "file-earmark-play"},
        {"section": "ruddho", "label": "Global baseline", "url": "/ruddho/baseline", "perm_any": ["ruddho.baseline.global", "ruddho.hosts.view", "ruddho.baseline.override"], "icon": "bricks"},
        {"section": "ruddho", "label": "Host groups & access", "url": "/ruddho/access", "perm": "ruddho.access.manage", "icon": "diagram-2"},
        {"section": "ruddho", "label": "GeoIP countries", "url": "/ruddho/geoip", "perm_any": ["ruddho.geoip.manage", "ruddho.profiles.view"], "icon": "globe2"},
    ])

# ---- Module 2: IlmAIS AccessHub (installed when BAAKNET_MODULES contains "sutra")
if "sutra" in config.installed_modules:
    from .modules.sutra import routes as sutra_routes
    from .modules.sutra.access import nav_hook as _sutra_scoped
    app.include_router(sutra_routes.router, dependencies=_gate("sutra"))
    NAV_PERM_HOOKS.append(_sutra_scoped)
    NAV.extend([
        {"section": "sutra", "label": "Console", "url": "/sutra/console", "perm_any": ["sutra.connect", "sutra.scoped"], "icon": "terminal"},
        {"section": "sutra", "label": "Hosts", "url": "/sutra/hosts", "perm_any": ["sutra.hosts.view", "sutra.connect", "sutra.scoped"], "icon": "pc-display"},
        {"section": "sutra", "label": "My credentials", "url": "/sutra/credentials", "perm_any": ["sutra.connect", "sutra.scoped"], "icon": "key"},
        {"section": "sutra", "label": "Sessions & logs", "url": "/sutra/sessions", "perm_any": ["sutra.connect", "sutra.scoped", "sutra.sessions.manage", "sutra.logs.view"], "icon": "clock-history"},
        {"section": "sutra", "label": "Host groups & access", "url": "/sutra/access", "perm": "sutra.access.manage", "icon": "diagram-2"},
    ])

# ---- Module 3: IlmAIS TelcoCore (installed when BAAKNET_MODULES contains "boraddo")
if "boraddo" in config.installed_modules:
    from .modules.boraddo import routes as boraddo_routes
    app.include_router(boraddo_routes.router, dependencies=_gate("boraddo"))
    from .modules.boraddo import api_routes as boraddo_api_routes
    app.include_router(boraddo_api_routes.router, dependencies=_gate("boraddo"))
    def _boraddo_approver(user) -> set[str]:   # 3.37.0: Change requests menu only for approvers
        from .modules.boraddo.changes import is_approver
        with SessionLocal() as db:
            return {"boraddo.approver"} if is_approver(db, user) else set()

    NAV_PERM_HOOKS.append(_boraddo_approver)
    NAV.extend([
        {"section": "boraddo", "label": "Search & book", "url": "/boraddo", "perm_any": ["boraddo.view", "boraddo.approve"], "icon": "search"},
        {"section": "boraddo", "label": "Change requests", "url": "/boraddo/requests", "perm_any": ["boraddo.approver"], "icon": "check2-square"},
        {"section": "boraddo", "label": "Import / export CSV", "url": "/boraddo/transfer", "perm_any": ["boraddo.view", "boraddo.import"], "icon": "filetype-csv"},
        {"section": "boraddo", "label": "Prefixes & approvers", "url": "/boraddo/settings", "perm": "boraddo.settings", "icon": "sliders"},
        {"section": "boraddo", "label": "API sources", "url": "/boraddo/api", "perm": "boraddo.settings", "icon": "cloud-download"},
    ])

# ---- Module 4: IlmAIS TeamFlow (installed when BAAKNET_MODULES contains "shutro"), 3.23.0
if "shutro" in config.installed_modules:
    from .modules.shutro import admin as shutro_admin
    from .modules.shutro import routes as shutro_routes
    app.include_router(shutro_routes.router, dependencies=_gate("shutro"))
    app.include_router(shutro_admin.router, dependencies=_gate("shutro"))
    _SH_ALL = ["shutro.view", "shutro.create", "shutro.edit", "shutro.delete", "shutro.update", "shutro.stakeholders",
               "shutro.settings"]
    NAV.extend([
        {"section": "shutro", "label": "My dashboard", "url": "/shutro", "perm_any": _SH_ALL, "icon": "kanban"},
        {"section": "shutro", "label": "New task", "url": "/shutro/tasks/new", "perm": "shutro.create", "icon": "plus-square"},
        {"section": "shutro", "label": "Eisenhower matrix", "url": "/shutro/matrix", "perm_any": _SH_ALL, "icon": "grid-fill"},
        {"section": "shutro", "label": "Stakeholders", "url": "/shutro/stakeholders", "perm_any": _SH_ALL, "icon": "people"},
        {"section": "shutro", "label": "Emails & schedules", "url": "/shutro/settings", "perm": "shutro.settings", "icon": "envelope-paper"},
    ])

# ---- Knowledge base (3.29.0): one "Knowledge base" link per module, shown to the roles that see at least one guide
from .kb import routes as kb_routes  # noqa: E402
app.include_router(kb_routes.router)
for _m in ("ruddho", "sutra", "boraddo", "shutro"):
    if _m in config.installed_modules:
        NAV.append({"section": _m, "label": "Knowledge base", "url": f"/kb/{_m}", "perm_any": kb_routes.module_perms(_m), "icon": "life-preserver"})

# ---- Administration (common to every module)
NAV_PERM_HOOKS.append(settings_routes.nav_perm)   # 3.64.0: Settings shows with any settings page
NAV.extend([
    {"section": "admin", "label": "Login allowlist", "url": "/admin/access", "perm": "access.manage", "icon": "person-check"},
    {"section": "admin", "label": "Users", "url": "/admin/users", "perm": "users.manage", "icon": "people"},
    {"section": "admin", "label": "User groups", "url": "/admin/groups", "perm": "users.manage", "icon": "people-fill"},
    {"section": "admin", "label": "Roles (RBAC)", "url": "/admin/roles", "perm": "roles.manage", "icon": "diagram-3"},
    {"section": "admin", "label": "Backup & restore", "url": "/admin/backup", "perm": "backup.manage", "icon": "archive"},
    {"section": "admin", "label": "Settings", "url": "/admin/settings", "perm_any": ["settings.any"], "icon": "gear"},
    {"section": "admin", "label": "Audit log", "url": "/admin/audit", "perm": "audit.view", "icon": "journal-text"},
    {"section": "admin", "label": "Knowledge base", "url": "/kb/admin", "perm_any": kb_routes.module_perms("admin"), "icon": "life-preserver"},
])


def _initial_switches() -> None:
    """First start of 3.20.0: modules that the installer did not run before stay switched off (until a
    superadmin switches them on under Settings -> Modules)."""
    from .models import Setting
    with SessionLocal() as db:
        if db.get(Setting, "modules_off") is None:
            before = {m.strip() for m in config.modules_initial.split(",") if m.strip()} if config.modules_initial else None
            off = sorted(config.installed_modules - before) if before is not None else []
            db.add(Setting(key="modules_off", value=",".join(off)))
            import os
            if db.get(Setting, "winbox_enabled") is None and os.environ.get("BAAKNET_WINBOX_INITIAL", "").lower() == "false":
                db.add(Setting(key="winbox_enabled", value="false"))   # it was off before 3.20.0: stays off
            db.commit()
            config.forget_switches()


app.add_middleware(ha_portal.HaGate)   # 3.63.0: outermost: a standby answers only its own page and the agents


@app.on_event("startup")
async def startup() -> None:
    if ha.active():
        await run_in_threadpool(start_working)
        ha_portal.started()
    else:   # 3.63.0: a standby must not touch its database; watch() does this after a takeover
        log.info("%s %s started as standby", config.app_name, config.version)
    app.state.ha_watch = asyncio.create_task(ha_portal.watch(start_working))


def start_working() -> None:
    """What a portal does before it answers people: at start, or on a standby when it takes over."""
    migrate()
    with SessionLocal() as db:
        seed_roles(db)
        auth.ensure_builtin_superadmin(db)   # 3.49.0: hidden break-glass owner exists on every install
        from .core import upgrade_settings
        upgrade_settings(db)
        if "ruddho" in config.installed_modules:   # 3.24.1: a rule address typed as "0.0.0.0" meant any address
            from sqlalchemy import update
            from .models import ProfileRule
            for col in (ProfileRule.src, ProfileRule.dst):
                db.execute(update(ProfileRule).where(col.in_(["0.0.0.0", "0.0.0.0/32"])).values({col.key: "0.0.0.0/0"}))
            db.commit()
    _initial_switches()
    if "sutra" in config.installed_modules:  # nothing is live in a fresh portal process
        from .modules.sutra.live import mark_stale_ended
        mark_stale_ended()
    if "boraddo" in config.installed_modules:  # numbers of the allowed prefixes exist as Free rows (fills what is missing)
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
