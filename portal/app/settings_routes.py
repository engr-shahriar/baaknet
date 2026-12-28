"""Administration -> Settings (3.51.0: one page per topic instead of one long page).

PAGES is the whole structure: groups, pages and sub-pages, the setting fields on each and the extra blocks (templates
settings/_<block>.html). To add a setting: put its default in core.SETTING_DEFAULTS and one field line on a page here.
Every page has its own permission (3.64.0): a new page also needs a line in rbac.SETTINGS_PERMS.
Saving a page touches only the fields that page posted, so nothing on other pages (or added by an upgrade after the
page was opened) can change by accident. The old address /admin/settings is the overview.
"""
from __future__ import annotations

import json
import re
from dataclasses import dataclass, field
from email.utils import parseaddr

from fastapi import APIRouter, Depends, Request
from fastapi.concurrency import run_in_threadpool
from fastapi.responses import JSONResponse, RedirectResponse
from sqlalchemy import select
from sqlalchemy.orm import Session

from . import retention
from .config import config
from .core import (MAIL_MODULES, SETTING_DEFAULTS, alert_recipients, audit, get_setting, queue_email, set_setting, smtp_send,
                   smtp_target)
from .db import SessionLocal, get_db
from .ha.portal import page_ctx as ha_page_ctx
from .models import EmailOutbox, Host, Role, User, UserGroup
from .rbac import MODULES, SETTINGS_PERMS, module_enabled, user_permissions
from .web import PermissionDenied, client_ip, current_user, flash, form_data, render, require

router = APIRouter()
URL = "/admin/settings"


def back(url: str) -> RedirectResponse:
    return RedirectResponse(url, 303)


# ------------------------------------------------------------------ structure
@dataclass
class Page:
    slug: str                    # address: /admin/settings/<slug>
    group: str                   # GROUPS key
    title: str
    icon: str
    about: str                   # one line, shown on the overview and on top of the page
    fields: list = field(default_factory=list)    # (setting key, label, kind)
    blocks: list = field(default_factory=list)    # templates settings/_<block>.html below the form
    modules: tuple = ()          # shown only while all of these modules are on
    parent: str = ""             # sub-page of this module (menu heading)
    links: list = field(default_factory=list)     # (url, label, permission): related pages elsewhere
    words: str = ""              # more words the search box finds it by

    @property
    def perm(self) -> str:
        return SETTINGS_PERMS[self.slug][0]


def _mail(m: str) -> list:
    """3.24.3: From address and subject prefix of one module's emails."""
    return [(f"mail_from_{m}", "From address of these emails (empty = the SMTP From)", "text"),
            (f"mail_prefix_{m}", "Subject prefix (empty = none, {app} = the product name)", "text")]


GROUPS = [("common", "Common", "for every module"), ("server", "Server & storage", "this portal server"),
          ("modules", "Modules", "one module only")]

PAGES = [
    # ---- common
    Page("general", "common", "General", "sliders", "Time zone of pages and emails.", [
        ("email_timezone", "Time zone for portal pages and emails (e.g. Asia/Dhaka = UTC+6, UTC)", "text"),
    ], links=[("/admin/settings/modules", "Switch modules on or off", "settings.modules"), ("/admin/settings/hosts", "One host list for IlmAIS Fortify and IlmAIS AccessHub", "settings.hosts")]),
    Page("branding", "common", "Branding", "palette", "Names, login page texts, links, logos and favicon of this portal. Locked until the "
         "product owner's code is entered.", words="logo favicon title heading tagline footer rename module agent white label unlock"),   # branding_routes.py
    Page("modules", "common", "Modules on / off", "grid-3x3-gap", "Switch whole modules and the WinBox gateway on or off.",
         blocks=["modules"], words="winbox gateway fortify accesshub telcocore teamflow songjom baakkalap boraddo shutro"),
    Page("security", "common", "Sign-in & security", "shield-lock", "Email code at sign-in (two-step verification), remembered devices, role of new users.", [
        ("twofa_enabled", "Force an email verification code at every password / Google sign-in (needs SMTP; "
                          "the .env break-glass admin stays exempt so you can never be locked out)", "bool"),
        ("twofa_code_minutes", "A sign-in code stays valid for (minutes)", "number"),
        ("twofa_remember_days", "\"Remember this device\" lets a browser skip the code for (days, 0 = never offer)", "number"),
        ("default_role", "Default role for new users (when allowlist entry has none)", "role"),
    ], links=[("/admin/access", "Login allowlist", "access.manage"), ("/admin/users", "Users", "users.manage"),
              ("/admin/roles", "Roles", "roles.manage")], words="2fa login otp password"),
    Page("certificate", "common", "HTTPS certificate", "patch-check", "Install your own certificate, e.g. a company wildcard, without the shell.",
         blocks=["certificate"], words="tls ssl https wildcard"),
    Page("email", "common", "Email (SMTP)", "envelope-at", "Mail server, test email, delivery list, sender of administration emails.", [
        ("smtp_host", "SMTP host", "text"), ("smtp_port", "SMTP port", "number"),
        ("smtp_tls", "Connection security", "choice:none=None|starttls=STARTTLS|ssl=SSL/TLS"),
        ("smtp_helo", "SMTP HELO name (e.g. your mail domain; empty = automatic)", "text"),
        ("smtp_user", "SMTP username (empty = no authentication)", "text"),
        ("smtp_password", "SMTP password (leave blank to keep)", "password"),
        ("smtp_from", "From (e.g. IPT Alert <iptalert@example.com>)", "text"),
        ("email_format", "Message format", "choice:html=HTML|text=Plain text"),
        ("mail_from_core", "Administration emails (messages, server alerts, test): From (empty = From above)", "text"),
        ("mail_prefix_core", "Administration emails: subject prefix (empty = none)", "text"),
    ], blocks=["mail_modules", "delivery"], words="mail server outbox failed test"),
    Page("alerts", "common", "Who gets alerts", "bell", "Alert recipients and notification rules (who × severity × hosts × channel).", [
        ("notify_emails", "Extra notification emails (comma separated)", "text"),
        ("notify_admins", "Also email every user whose role has 'alerts.receive'", "bool"),
        ("notify_admins_bell", "Bell notification for every user whose role has 'alerts.receive' (host alerts)", "bool"),
    ], blocks=["recipients", "notify_rules"], words="notification rules recipients severity bell"),
    Page("message", "common", "Send a message", "megaphone", "To users, user groups or roles, as a bell notification, an email or both.", blocks=["message"]),
    # ---- server & storage
    Page("storage", "server", "Storage & retention", "hdd-stack",
         "What takes space on the server and how long logs, emails, events, backups and history are kept.",
         words="retention rotation cleanup clean-up purge delete old logs database size disk optimize compact docker images installer logs "
               "session logs audit keep days"),
    Page("backups", "server", "Backups", "archive", "Automatic portal backups.", [
        ("auto_backup_hours", "Automatic backup to /opt/baaknet/backups every (hours, 0 = off)", "number"),
        ("auto_backup_keep", "Keep this many automatic backups", "number"),
    ], links=[("/admin/backup", "Backup & restore", "backup.manage"),
              ("/admin/settings/storage", "Other backup files: Storage & retention", "settings.storage")]),
    Page("monitor", "server", "Server monitor", "cpu", "Alerts for CPU, memory and storage of this server.", [
        ("sys_alert_cpu", "Alert when CPU use (1-minute average) reaches (%, 0 = off)", "number"),
        ("sys_alert_mem", "Alert when memory use reaches (%, 0 = off)", "number"),
        ("sys_alert_disk", "Alert when the root storage reaches (%, 0 = off)", "number"),
        ("sys_alert_repeat_minutes", "Repeat the alert while it lasts every (minutes, 0 = only once)", "number"),
    ]),
    Page("ha", "server", "High availability", "hdd-network", "A second server that keeps a live copy of this one and takes over when it fails.",
         blocks=["ha"], words="secondary standby failover replica replication cluster promote switch roles backup server"),   # 3.63.0: ha/portal.py
    # ---- modules
    Page("songjom/alerts", "modules", "Alerts & emails", "envelope-exclamation", "Which firewall events are emailed, and the email's subject and text.", [
        ("notify_on_apply", "Email when profiles are applied / fail to apply", "bool"),
        ("notify_portal_changes", "Email every change made in the portal (apply, remove, disable, push, baseline) to the alert recipients", "bool"),
        ("notify_any_change", "Email on ANY iptables change made outside the portal", "bool"),
        ("notify_resolved", "Email RESOLVED when an alerted problem is fixed (agent back online, DROP back, apply ok, ...), with the same subject as the alert so it joins its email thread; the alert's bell notification turns green either way", "bool"),
        *_mail("ruddho"),
        ("email_subject_template", "Email subject", "template"),
        ("email_body_template", "Email body", "textarea"),
    ], blocks=["template_help"], modules=("ruddho",), parent="ruddho",
        links=[("/admin/settings/alerts", "Who gets alerts", "settings.alerts")], words="template placeholders"),
    Page("songjom/agents", "modules", "Agents", "hdd-network", "Polling, auto-restore, offline detection and self-upgrade of the agents.", [
        ("agent_poll_seconds", "Agent poll interval (seconds)", "number"),
        ("offline_minutes", "Mark host offline after no contact for (minutes)", "number"),
        ("drop_grace_minutes", "Auto-restore when INPUT has no DROP for (minutes)", "number"),
        ("ignore_chain_regex", "Ignore changes in chains matching (regex, e.g. Docker)", "text"),
        ("auto_restore", "Auto-restore the last good filter table when DROP is missing", "bool"),
        ("enforce_managed", "Re-apply IlmAIS Fortify chains automatically when tampered", "bool"),
        ("agent_auto_upgrade", "Agents upgrade themselves automatically when the portal has a newer agent version (agent 1.9.0 or newer)", "bool"),
    ], modules=("ruddho",), parent="ruddho"),
    Page("songjom/policies", "modules", "Policy push & approvals", "shield-check", "When policy edits reach the hosts, when held changes are submitted, global baseline.", [
        ("auto_push_now", "Push policy edits to all hosts of the policy right away, on save (recommended)", "bool"),
        ("auto_push_minutes", "If the switch above is off: auto-push edited policies after (quiet minutes, 0 = only manual Push)", "number"),
        ("approval_submit_minutes", "Submit held change requests for approval automatically after (quiet minutes, 0 = only by the Submit button)", "number"),
    ], blocks=["global_base"], modules=("ruddho",), parent="ruddho"),
    Page("baakkalap", "modules", "Sessions & emails", "terminal", "Idle timeout, session logs, SFTP size, many-sessions alert, sender of its emails.", [
        ("sutra_idle_minutes", "Close SSH / RDP / VNC sessions after this many minutes without keyboard or mouse input (0 = never)", "number"),
        ("sutra_session_alert", "Email the session administrators (permission sutra.sessions.manage) when one user has this many sessions open at once (0 = off)", "number"),
        ("sutra_sftp_max_mb", "Largest file moved through the SFTP browser (MB)", "number"),
        ("sutra_log_default", "Tick \"keep a session log\" by default for new SSH sessions", "bool"),
        ("sutra_log_force", "Always log SSH sessions (users cannot switch the log off)", "bool"),
        *_mail("sutra"),
    ], modules=("sutra",), parent="sutra", links=[("/admin/settings/storage#cat-session_logs", "How long session logs are kept", "settings.storage")]),
    Page("hosts", "modules", "Shared host list", "pc-display", "One host list for IlmAIS Fortify and IlmAIS AccessHub, matched by IP address.", [
        ("host_sync", "One host list for both modules, matched by IP address (groups, policies and access stay separate per module)",
         "choice:off=Off: each module has its own host list|names=Same IP = same name: a rename in one module follows in the other|full=Same names, and a host added in one module is added to the other"),
    ], blocks=["host_sync"], modules=("ruddho", "sutra"), parent="sutra"),
    Page("boraddo", "modules", "Emails", "envelope", "Sender of IlmAIS TelcoCore's emails.", _mail("boraddo"), modules=("boraddo",), parent="boraddo",
         links=[("/boraddo/settings", "Prefixes, approvers and statuses", "boraddo.settings"), ("/boraddo/api", "API sources", "boraddo.settings")]),
    Page("shutro", "modules", "Emails", "envelope", "Sender of IlmAIS TeamFlow's emails.", _mail("shutro"), modules=("shutro",), parent="shutro",
         links=[("/shutro/settings", "Emails per event, cc / bcc, schedules", "shutro.settings")]),
]
BY_SLUG = {p.slug: p for p in PAGES}
assert {s: m for s, (_, _, m) in SETTINGS_PERMS.items()} == {p.slug: tuple(p.modules) for p in PAGES}, "rbac.SETTINGS_PERMS and PAGES differ"
# bookmarks and links from before 3.51.0: /admin/settings#<anchor>
OLD_ANCHORS = {"modules": "modules", "certificate": "certificate", "notifyRules": "alerts#notifyRules", "sendMessage": "message",
               "globalBaseline": "songjom/policies#globalBaseline"}


def visible(p: Page) -> bool:
    return all(module_enabled(m) for m in p.modules)


def allowed(user: User) -> list[Page]:
    """The settings pages this user may open (3.64.0: one permission per page)."""
    perms = user_permissions(user)
    return [p for p in PAGES if visible(p) and p.perm in perms]


def nav_perm(user: User) -> set[str]:
    return {"settings.any"} if allowed(user) else set()


def _open(user: User, slug: str) -> Page | None:
    """The page at this address; None = no such page or its module is off, PermissionDenied = not for this user."""
    page = BY_SLUG.get(slug.strip("/"))
    if page is None or not visible(page):
        return None
    if page.perm not in user_permissions(user):
        raise PermissionDenied(f"Missing permission: {page.perm}")
    return page


def _any_page(user: User = Depends(current_user)) -> User:
    if not allowed(user):
        raise PermissionDenied("Missing permission: none of the settings pages is open to your roles")
    return user


def menu(user: User) -> list[dict]:
    """Groups for the left menu and the overview: [{title, sub, pages, parents: [(module title, icon, pages)]}]"""
    mine = allowed(user)
    out = []
    for key, title, sub in GROUPS:
        pages = [p for p in mine if p.group == key]
        heads = list(dict.fromkeys(p.parent for p in pages))
        if pages:
            out.append({"key": key, "title": title, "sub": sub,
                        "parts": [{"head": MODULES[h] if h else None, "mod": h, "pages": [p for p in pages if p.parent == h]} for h in heads]})
    return out


# ------------------------------------------------------------------ show and save
def _values(db: Session, fields: list) -> dict:
    v = {k: get_setting(db, k) for k, _, _ in fields}
    for k in ("email_subject_template", "email_body_template"):
        if k in v:
            v[k] = v[k] or SETTING_DEFAULTS[k]
    return v


def _ctx(page: Page | None, user: User) -> dict:
    return {"menu": menu(user), "page": page}


def _block_ctx(db: Session, page: Page) -> dict:
    ctx: dict = {}
    b = set(page.blocks)
    if b & {"notify_rules", "message"}:
        ctx.update(_notify_ctx(db))
    if b & {"delivery", "recipients"}:
        ctx["recipients"] = alert_recipients(db)
    if "delivery" in b:
        ctx["outbox"] = db.scalars(select(EmailOutbox).order_by(EmailOutbox.id.desc()).limit(10)).all()
    if b & {"delivery", "mail_modules"}:
        ctx["mail_modules"] = [(k, v) for k, v in MAIL_MODULES.items() if k == "core" or module_enabled(k)]
        ctx["mail_pages"] = {"core": "email", "ruddho": "songjom/alerts", "sutra": "baakkalap", "boraddo": "boraddo", "shutro": "shutro"}
        ctx["mail_perms"] = {k: SETTINGS_PERMS[slug][0] for k, slug in ctx["mail_pages"].items()}
        ctx["senders"] = {k: (get_setting(db, f"mail_from_{k}"), get_setting(db, f"mail_prefix_{k}")) for k in MAIL_MODULES}
    if "certificate" in b:
        ctx["tls"] = _tls_ctx()
    if "global_base" in b:
        ctx["global_base"] = _global_base_counts(db)
    if "host_sync" in b:
        try:
            ctx["sync_skipped"] = json.loads(get_setting(db, "host_sync_skipped") or "[]")
        except ValueError:
            ctx["sync_skipped"] = []
        from .hostsync import exceptions
        ctx["sync_except"] = sorted(exceptions(db))
    if "modules" in b:
        ctx.update(mod_installed=[(k, MODULES[k]) for k in ("ruddho", "sutra", "boraddo", "shutro") if k in config.installed_modules],
                   mod_on=config.modules, winbox_installed=bool(config.winbox_installed), winbox_on=bool(config.winbox_gateway))
    return ctx


SECRET_KINDS = ("password", "textarea", "template")   # the audit log says only that these changed


def save_fields(request: Request, db: Session, data: dict, fields: list) -> list[str]:
    """Store the posted fields; returns the changes in words for the audit log. A field the form did not have (a page
    opened before an upgrade, a hidden module) is left alone; a switch counts as posted by its has_<key> marker,
    because browsers send nothing for a switch that is off (3.43.2)."""
    changes = []

    def put(key: str, kind: str, value: str) -> None:
        old = get_setting(db, key)
        if value != old:
            changes.append(f"{key} changed" if kind in SECRET_KINDS else f"{key}: {old or '(empty)'} → {value or '(empty)'}")
            set_setting(db, key, value)

    for key, _, kind in fields:
        if kind == "bool":
            if f"has_{key}" in data:
                put(key, kind, "true" if data.get(key) == "on" else "false")
            continue
        if key not in data:
            continue
        raw = str(data[key])
        if kind == "password":
            if raw:
                put(key, kind, raw)
        elif kind == "number":
            if raw.strip().isdigit():
                put(key, kind, raw.strip())
        elif kind.startswith("choice:"):
            if raw in [c.split("=", 1)[0] for c in kind[7:].split("|")]:
                put(key, kind, raw)
        elif kind == "textarea":
            v = raw.replace("\r\n", "\n").strip("\n")
            v = (v + "\n") if v else ""
            put(key, kind, "" if v == SETTING_DEFAULTS.get(key) else v)
        else:
            v = raw.strip()
            if key.startswith("mail_from_") and v and "@" not in parseaddr(v)[1]:
                flash(request, f"'{v}' is not an email address; kept the previous From.", "warning")
                continue
            if key == "email_timezone" and v:
                from zoneinfo import ZoneInfo
                try:
                    ZoneInfo(v)
                except Exception:  # noqa: BLE001 - unknown name or no such file
                    flash(request, f"'{v}' is not a known time zone (e.g. Asia/Dhaka); kept the previous one.", "warning")
                    continue
            if key == "ignore_chain_regex" and v:
                try:
                    re.compile(v)
                except re.error:
                    flash(request, "Ignore regex is invalid; kept the previous value.", "warning")
                    continue
            put(key, kind, v)
    return changes


def _saved(request: Request, db: Session, user: User, where: str, changes: list[str]) -> None:
    if changes:
        audit(db, user.email, "settings.update", where, "; ".join(changes)[:4000], ip=client_ip(request))
    db.commit()
    from .core import _TZ_CACHE
    _TZ_CACHE["at"] = 0.0  # time zone change shows at once


@router.get(URL)
def settings_index(request: Request, user: User = Depends(_any_page)):
    return render(request, "settings/index.html", {**_ctx(None, user), "old_anchors": OLD_ANCHORS,
                                                    "storage_labels": [c.title for c in retention.categories()]
                                                    + [h[2] for h in retention.HOST_FIELDS]})


@router.post(URL)
async def settings_save_old(request: Request, user: User = Depends(_any_page), db: Session = Depends(get_db)):
    """The one long form of 3.50 and older, still open in a browser during the upgrade."""
    data = await form_data(request)
    changes = save_fields(request, db, data, [f for p in allowed(user) for f in p.fields])
    _saved(request, db, user, "", changes)
    flash(request, "Settings saved. The settings now have one page per topic.")
    return back(URL)


# ------------------------------------------------------------------ storage & retention (3.51.0)
TIME_RE = re.compile(r"([01]?\d|2[0-3]):[0-5]\d")
COMPACT_CHOICES = {"off": "Never (only with the button)", "weekly": "Every week", "monthly": "Every month"}


@router.get(URL + "/storage")
def storage_page(request: Request, user: User = Depends(require("settings.storage")), db: Session = Depends(get_db)):
    ov = retention.overview(db)
    return render(request, "settings/storage.html", {
        **_ctx(BY_SLUG["storage"], user), **ov, "human": retention.human, "host_fields": retention.HOST_FIELDS,
        "compact_field": retention.COMPACT_FIELD, "compact_choices": COMPACT_CHOICES, "compact": get_setting(db, "db_compact"),
        "enabled": get_setting(db, "retention_enabled") == "true", "time": get_setting(db, "retention_time"),
        "history": retention.history(db), "job": retention.state(db)})


@router.post(URL + "/storage/preview")
async def storage_preview(request: Request, user: User = Depends(require("settings.storage"))):
    """What a clean-up would remove with the numbers typed on the page (nothing is saved or deleted)."""
    data = await form_data(request)

    def work() -> dict:
        with SessionLocal() as db:
            return {k: {"n": r["n"], "size": retention.human(r["bytes"]) if r["bytes"] else ""}
                    for k, r in retention.preview(db, data).items()}
    return JSONResponse(await run_in_threadpool(work))   # counting may take a moment: not on the event loop


@router.post(URL + "/storage")
async def storage_save(request: Request, user: User = Depends(require("settings.storage")), db: Session = Depends(get_db)):
    data = await form_data(request)
    changes = save_fields(request, db, data, [("retention_enabled", "", "bool"),
                                              ("db_compact", "", "choice:" + "|".join(f"{k}=" for k in COMPACT_CHOICES))])

    def put(key: str, value: str) -> None:
        old = get_setting(db, key)
        if value != old:
            changes.append(f"{key}: {old} → {value}")
            set_setting(db, key, value)

    at = str(data.get("retention_time", "")).strip()
    if TIME_RE.fullmatch(at):
        put("retention_time", at.zfill(5))
    raised = []
    for f in retention.all_fields():
        n = f.clean(data.get(f.key)) if f.key in data else None
        if n is not None:
            put(f.key, str(n))
            if str(data[f.key]).strip().lstrip("0") != str(n).lstrip("0"):
                raised.append(f"{data[f.key]} {f.unit} → {n}")
    _saved(request, db, user, "storage", changes)
    ok = await run_in_threadpool(_write_conf)
    if raised:
        flash(request, "Set to the nearest allowed value: " + "; ".join(raised), "warning")
    if not ok:
        flash(request, "The numbers for install.sh and backup.sh could not be written to /opt/baaknet/backups/retention.conf: "
                       "check that the folder belongs to uid 10001. Everything else is saved.", "warning")
    flash(request, "Storage settings saved. Nothing is deleted before the next clean-up.")
    return back(URL + "/storage")


def _write_conf() -> bool:
    with SessionLocal() as db:
        return retention.write_host_conf(db)


@router.post(URL + "/storage/run")
async def storage_run(request: Request, user: User = Depends(require("settings.storage")), db: Session = Depends(get_db)):
    """Clean up now / compact now: the worker does it (never inside a web request)."""
    data = await form_data(request)
    kind = "compact" if data.get("kind") == "compact" else "clean"
    if retention.request_run(db, user.email, kind):
        audit(db, user.email, "retention.request", kind, ip=client_ip(request))
        db.commit()
        flash(request, "Started: the worker " + ("compacts the database" if kind == "compact" else "cleans up with the saved numbers")
              + ". The result appears under Last clean-ups; reload this page in a minute.")
    else:
        flash(request, "A clean-up is already waiting or running.", "warning")
    return back(URL + "/storage#history")


def _global_base_counts(db: Session) -> dict | None:
    """3.30.0: how many global baseline rules IlmAIS Fortify has (None when the module is off)."""
    if not module_enabled("ruddho"):
        return None
    from .modules.ruddho.baseline import load_global
    g = load_global(db)
    return {c: len(g[c]) for c in g}


def _tls_ctx() -> dict:
    from . import tls_cert
    return {"https": config.public_url.startswith("https"), "info": tls_cert.describe(), "can_write": tls_cert.can_write(),
            "backup": tls_cert.has_backup(), "host": tls_cert.portal_host()}


@router.post("/admin/settings/modules")
async def settings_modules(request: Request, user: User = Depends(require("settings.modules")),
                           db: Session = Depends(get_db)):
    """3.20.0: switch installed modules (and the WinBox gateway) on or off without the installer."""
    data = await form_data(request)
    off = sorted(k for k in config.installed_modules if data.get(f"on_{k}") != "on")
    before_off = sorted(config.installed_modules - config.modules)
    set_setting(db, "modules_off", ",".join(off))
    wb = "true" if data.get("winbox") == "on" else "false"
    if config.winbox_installed:
        set_setting(db, "winbox_enabled", wb)
    audit(db, user.email, "settings.modules", "modules",
          f"on: {', '.join(sorted(config.installed_modules - set(off))) or 'none'}; off: {', '.join(off) or 'none'}"
          + (f"; WinBox gateway {'on' if wb == 'true' else 'off'}" if config.winbox_installed else ""), ip=client_ip(request))
    db.commit()
    config.forget_switches()
    flash(request, "Modules saved: " + (", ".join(MODULES[k]["title"] for k in sorted(config.modules)) or "Administration only")
          + ". Switched-off modules keep their data and come back as they were when switched on again."
          + (" The background worker follows within a minute." if off != before_off else ""))
    return back("/admin/settings/modules")


@router.post("/admin/settings/certificate")
async def settings_certificate(request: Request, user: User = Depends(require("settings.certificate")),
                               db: Session = Depends(get_db)):
    """3.42.0: install the portal's own TLS certificate (certificate file(s) + private key)."""
    from . import tls_cert
    from .web import form_with_files
    fields, files = await form_with_files(request, multi=True)
    action = str(fields.get("action", "install"))
    try:
        if action == "revert":
            tls_cert.revert()
            audit(db, user.email, "settings.certificate", "revert", "previous certificate restored", ip=client_ip(request))
            db.commit()
            flash(request, "The previous certificate is back. The web server reloads it within about 30 seconds.")
            return back("/admin/settings/certificate")
        certs = [b for _, b in (files.get("certs") or []) if b]
        keys = [b for _, b in (files.get("key") or []) if b]
        if not certs or not keys:
            raise tls_cert.CertError("Choose the certificate file(s) and the private key file.")
        if sum(len(b) for b in certs) > 200_000 or len(keys[0]) > 20_000:
            raise tls_cert.CertError("The files are too large for a certificate.")
        built = tls_cert.build(certs, keys[0], force=fields.get("force") == "on")
        note = tls_cert.install(built)
    except tls_cert.CertError as e:
        flash(request, str(e), "danger")
        return back("/admin/settings/certificate")
    audit(db, user.email, "settings.certificate", "install", built["info"], ip=client_ip(request))
    db.commit()
    flash(request, "Certificate installed: " + built["info"] + ". The web server reloads it within about 30 seconds "
          "(press Ctrl+F5 afterwards). Agents 1.10.0+ switch to the system trust store by themselves." + note)
    for w in built["warnings"]:
        flash(request, w, "warning")
    return back("/admin/settings/certificate")


# ------------------------------------------------- notification rules + messages (3.19.0)
RULE_SEVERITIES = ("critical", "warning", "approval", "info", "success")
CHANNELS = {"bell": "Bell", "email": "Email", "both": "Bell + email"}


def _notify_ctx(db: Session) -> dict:
    from .models import NotifyRule
    ctx = {"rules": db.scalars(select(NotifyRule).order_by(NotifyRule.id)).all(), "rule_sevs": RULE_SEVERITIES,
           "channels": CHANNELS, "host_groups": {}, "hosts_by_id": {}, "msg_choices": None}
    if module_enabled("ruddho"):
        from .models import HostGroup
        ctx["host_groups"] = {g.id: g for g in db.scalars(select(HostGroup).order_by(HostGroup.name))}
        ctx["hosts_by_id"] = {h.id: h for h in db.scalars(select(Host).order_by(Host.name))}
    users = [u for u in db.scalars(select(User).where(User.is_active.is_(True)).order_by(User.email))]
    ctx["msg_choices"] = {"roles": db.scalars(select(Role).order_by(Role.name)).all(),
                          "groups": db.scalars(select(UserGroup).order_by(UserGroup.name)).all(), "users": users}
    return ctx


def _id_list(data: dict, key: str) -> list[int]:
    v = data.get(key, [])
    return sorted({int(x) for x in ([v] if isinstance(v, str) else v) if str(x).isdigit()})


@router.post("/admin/settings/notify-rules")
async def notify_rule_save(request: Request, user: User = Depends(require("settings.alerts")),
                           db: Session = Depends(get_db)):
    from .core import parse_subject
    from .models import NotifyRule
    data = await form_data(request)
    rid = str(data.get("id", ""))
    if rid.isdigit() and data.get("action") in ("delete", "toggle"):
        r = db.get(NotifyRule, int(rid))
        if r is not None:
            if data["action"] == "delete":
                db.delete(r)
            else:
                r.enabled = not r.enabled
            audit(db, user.email, f"notify_rule.{data['action']}", f"{r.subject_kind}:{r.subject_value}", ip=client_ip(request))
            db.commit()
        return back("/admin/settings/alerts#notifyRules")
    kind, value = parse_subject(data)
    sevs = [x for x in RULE_SEVERITIES if x in (data.get("severities[]") if isinstance(data.get("severities[]"), list)
                                                 else [data.get("severities[]", "")])]
    scope = data.get("host_scope", "all") if data.get("host_scope") in ("all", "groups", "hosts") else "all"
    gids, hids = _id_list(data, "group_ids[]"), _id_list(data, "host_ids[]")
    channel = data.get("channel") if data.get("channel") in CHANNELS else "both"
    if not kind or not sevs:
        flash(request, "Choose who and at least one severity.", "danger")
        return back("/admin/settings/alerts#notifyRules")
    if (scope == "groups" and not gids) or (scope == "hosts" and not hids):
        flash(request, "Tick the host groups / hosts for this rule, or choose 'all hosts'.", "danger")
        return back("/admin/settings/alerts#notifyRules")
    r = NotifyRule(subject_kind=kind, subject_value=value, severities=",".join(sevs), host_scope=scope,
                   group_ids=",".join(map(str, gids)) if scope == "groups" else "",
                   host_ids=",".join(map(str, hids)) if scope == "hosts" else "", channel=channel,
                   created_by=user.email)
    db.add(r)
    audit(db, user.email, "notify_rule.add", f"{kind}:{value}", f"{r.severities} · {scope} · {channel}", ip=client_ip(request))
    db.commit()
    flash(request, f"Notification rule added for {kind} {value}.")
    return back("/admin/settings/alerts#notifyRules")


@router.post("/admin/settings/message")
async def send_message(request: Request, user: User = Depends(require("settings.message")),
                       db: Session = Depends(get_db)):
    """Send a text to users / user groups / roles as a bell notification, an email, or both."""
    from .core import notify, subject_matches_user
    data = await form_data(request)
    title = str(data.get("title", "")).strip()[:200]
    body = str(data.get("body", "")).replace("\r\n", "\n").strip()[:20000]
    sev = data.get("severity") if data.get("severity") in RULE_SEVERITIES else "info"
    channel = data.get("channel") if data.get("channel") in CHANNELS else "both"
    picks = data.get("to[]", [])
    picks = [picks] if isinstance(picks, str) else picks
    subjects = [p.split(":", 1) for p in picks if ":" in p and p.split(":", 1)[0] in ("role", "group", "email")]
    if not title or not subjects:
        flash(request, "Write a title and choose at least one user, user group or role.", "danger")
        return back("/admin/settings/message")
    users = [u for u in db.scalars(select(User).where(User.is_active.is_(True)))
             if any(subject_matches_user(k, v, u) for k, v in subjects)]
    if not users:
        flash(request, "Nobody active matches those choices.", "warning")
        return back("/admin/settings/message")
    n_bell = n_mail = 0
    text = body + f"\n\n— {user.name or user.email} ({user.email}) via {config.app_name}"
    if channel in ("bell", "both"):
        link = str(data.get("link", "")).strip()[:255]
        if not (link.startswith("/") and not link.startswith("//")) and not link.startswith("https://"):
            link = "/notifications"
        n_bell = notify(db, [u.email for u in users], sev, title, text, link)
    if channel in ("email", "both"):
        to = sorted({u.email.lower() for u in users if "@" in u.email and not u.email.endswith("@local")})
        for i in range(0, len(to), 50):   # at most 50 addresses per email
            queue_email(db, title, text, to=to[i:i + 50])
        n_mail = len(to)
    audit(db, user.email, "message.send", ", ".join(picks)[:255], f"[{sev}/{channel}] {title}: {body[:1500]}",
          ip=client_ip(request))
    db.commit()
    flash(request, f"Message sent: {n_bell} bell notification(s), {n_mail} email address(es)"
                   + (" (emails go out within a minute)" if n_mail else "") + ".")
    return back("/admin/settings/message")


@router.post("/admin/settings/test-email")
async def settings_test_email(request: Request, user: User = Depends(require("settings.email")),
                              db: Session = Depends(get_db)):
    data = await form_data(request)
    from .core import mail_from, mail_prefix
    module = data.get("module") if data.get("module") in MAIL_MODULES else "core"
    to = alert_recipients(db)
    if not to:
        flash(request, "No recipients: add notification emails or give a role 'alerts.receive'.", "warning")
        return back("/admin/settings/email#delivery")
    try:
        pre, sender = mail_prefix(db, module), mail_from(db, module)
        smtp_send(db, to, f"{pre} Test email ({MAIL_MODULES[module]})".strip(),
                  f"Test email sent by {user.email} from {config.public_url}.\nSMTP: {smtp_target(db)}\n"
                  f"Module: {MAIL_MODULES[module]}\nFrom: {sender}", sender=sender)
        flash(request, f"Test email ({MAIL_MODULES[module]}, From {sender}) sent to {', '.join(to)} via {smtp_target(db)}.")
    except Exception as exc:  # noqa: BLE001
        text = str(exc)
        hint = ""
        if "Relay access denied" in text or "relay" in text.lower() and ("454" in text or "554" in text):
            hint = (" The mail server refuses to relay for this server's IP address. Ask the mail admin to allow "
                    "this server's IP (as Zabbix's is) or set an SMTP username and password. "
                    "The From address does not matter.")
        elif "Connection refused" in text or "Errno 111" in text:
            hint = " Nothing listens on that host/port; check the port (25, 587 or 465) and the firewall."
        flash(request, f"Sending failed via {smtp_target(db)}: {text}{hint}", "danger")
    return back("/admin/settings/email#delivery")


@router.post("/admin/settings/retry-failed")
async def settings_retry_failed(request: Request, user: User = Depends(require("settings.email")),
                                db: Session = Depends(get_db)):
    await form_data(request)
    rows = db.scalars(select(EmailOutbox).where(EmailOutbox.status == "failed")).all()
    for r in rows:
        r.status, r.attempts, r.last_error = "pending", 0, ""
    audit(db, user.email, "settings.retry_failed_emails", str(len(rows)), ip=client_ip(request))
    db.commit()
    flash(request, f"{len(rows)} failed email(s) queued again; the worker retries within 20 s.")
    return back("/admin/settings/email#delivery")


# ------------------------------------------------------------------ every other page (last: the addresses above win)
@router.get(URL + "/{slug:path}")
def settings_page(slug: str, request: Request, user: User = Depends(_any_page), db: Session = Depends(get_db)):
    page = _open(user, slug)
    if page is None:
        flash(request, "This settings page does not exist, or its module is switched off.", "warning")
        return back(URL)
    return render(request, "settings/page.html", {
        **_ctx(page, user), "values": _values(db, page.fields), "roles": db.scalars(select(Role).order_by(Role.name)).all(),
        **_block_ctx(db, page), **(ha_page_ctx(user) if "ha" in page.blocks else {})})


@router.post(URL + "/{slug:path}")
async def settings_save(slug: str, request: Request, user: User = Depends(_any_page), db: Session = Depends(get_db)):
    data = await form_data(request)
    page = _open(user, slug)
    if page is None or not page.fields:
        flash(request, "This settings page does not exist, or its module is switched off. Nothing was saved.", "danger")
        return back(URL)
    changes = save_fields(request, db, data, page.fields)
    _saved(request, db, user, page.slug, changes)
    flash(request, "Settings saved." + (" Agents pick this up on their next poll." if page.slug == "songjom/agents" else ""))
    return back(f"{URL}/{page.slug}")
