"""Permission catalogue and default roles. Modules register their own permissions here."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Role

PERMISSIONS: dict[str, tuple[str, str]] = {
    # key: (group, description)
    "access.manage": ("admin", "Manage the login allowlist (emails / domains)"),
    "users.manage": ("admin", "Manage users: role, activate / deactivate"),
    "roles.manage": ("admin", "Create / edit roles and their permissions"),
    "audit.view": ("admin", "View the audit log"),
    "alerts.receive": ("admin", "Receive alert / notification emails"),
    "backup.manage": ("admin", "Download, store and restore backups (full or partial, including settings and users)"),
    "system.view": ("admin", "See the Server and Docker widgets on the dashboard (live CPU, memory, storage, containers) and get the server resource alerts"),
    # Module 1: IlmAIS Fortify
    "ruddho.hosts.view": ("ruddho", "View target hosts, status and events"),
    "ruddho.hosts.manage": ("ruddho", "Add / edit / delete target hosts and enroll agents"),
    "ruddho.profiles.view": ("ruddho", "View whitelist policies"),
    "ruddho.profiles.create": ("ruddho", "Create whitelist policies"),
    "ruddho.profiles.edit": ("ruddho", "Edit policies they created or are allowed on (policy ACL)"),
    "ruddho.profiles.edit_all": ("ruddho", "Edit any policy and manage policy editor ACLs"),
    "ruddho.profiles.delete": ("ruddho", "Delete whitelist policies"),
    "ruddho.apply": ("ruddho", "Apply / remove / push / disable policies on ALL target hosts"),
    "ruddho.access.manage": ("ruddho", "Manage host groups and scoped access grants (who may apply/edit which policies on which hosts)"),
    "ruddho.approvals.manage": ("ruddho", "Approve or reject any change request (besides the approvers named on the requester's role)"),
    "ruddho.scripts.manage": ("ruddho", "Add / edit / delete preset scripts (IlmAIS Fortify → Preset scripts)"),
    "ruddho.scripts.run": ("ruddho", "Run preset scripts as root on the hosts they may manage (Run preset script on the host page)"),
    "ruddho.geoip.manage": ("ruddho", "Update / upload the GeoIP country lists and set where they are downloaded from (IlmAIS Fortify → GeoIP countries)"),
    "ruddho.hosts.command": ("ruddho", "Run any shell command as root on the hosts they may manage (Run command on the host page; every command is audited)"),
    "ruddho.baseline.global": ("ruddho", "Add / edit / delete global baseline rules (BR_BASE_TOP_IN / BR_BASE_TOP_OUT on EVERY host, IlmAIS Fortify → Global baseline)"),
    "ruddho.baseline.override": ("ruddho", "Switch off or move a global baseline rule on a single host they may manage (host page)"),
}

MODULES: dict[str, dict] = {
    # key: shown in the sidebar (collapsible section) and on the role page
    "ruddho": {"title": "IlmAIS Fortify", "subtitle": "Securing Remote Host", "icon": "shield-lock"},
    "sutra": {"title": "IlmAIS AccessHub", "subtitle": "Accessing Remote Host", "icon": "terminal"},
    "boraddo": {"title": "IlmAIS TelcoCore", "subtitle": "Search, Book, Allot", "icon": "telephone-plus"},
    "shutro": {"title": "IlmAIS TeamFlow", "subtitle": "Agile Task, Ticket & Workflow Tracker", "icon": "kanban"},
    "admin": {"title": "Administration", "subtitle": "Common to all modules", "icon": "gear-wide-connected"},
}

# 3.64.0: every page of Administration -> Settings has its own permission. page slug: (permission, description,
# modules the page needs). settings_routes.PAGES must have the same slugs (checked there at import).
SETTINGS_PERMS: dict[str, tuple[str, str, tuple]] = {
    "general": ("settings.general", "General: time zone", ()),
    "branding": ("settings.branding", "Branding: unlock and change names, login page, links, logos (only a superadmin can grant this)", ()),
    "modules": ("settings.modules", "Modules on / off, WinBox gateway (only a superadmin can grant this)", ()),
    "security": ("settings.security", "Sign-in & security: two-step verification, remembered devices, default role", ()),
    "certificate": ("settings.certificate", "HTTPS certificate: install and roll back (only a superadmin can grant this)", ()),
    "email": ("settings.email", "Email (SMTP): mail server, test email, delivery list", ()),
    "alerts": ("settings.alerts", "Who gets alerts: recipients and notification rules", ()),
    "message": ("settings.message", "Send a message to users, groups or roles", ()),
    "storage": ("settings.storage", "Storage & retention: how long data is kept, clean up now", ()),
    "backups": ("settings.backups", "Backups: automatic backup schedule", ()),
    "monitor": ("settings.monitor", "Server monitor: CPU, memory and storage alerts", ()),
    "ha": ("settings.ha", "High availability: second server, takeover, switch roles (only a superadmin can grant this)", ()),
    "songjom/alerts": ("settings.ruddho.alerts", "IlmAIS Fortify: alerts & emails", ("ruddho",)),
    "songjom/agents": ("settings.ruddho.agents", "IlmAIS Fortify: agents", ("ruddho",)),
    "songjom/policies": ("settings.ruddho.policies", "IlmAIS Fortify: policy push & approvals", ("ruddho",)),
    "baakkalap": ("settings.sutra", "IlmAIS AccessHub: sessions & emails", ("sutra",)),
    "hosts": ("settings.hosts", "Shared host list of IlmAIS Fortify and IlmAIS AccessHub", ("ruddho", "sutra")),
    "boraddo": ("settings.boraddo", "IlmAIS TelcoCore: sender of its emails", ("boraddo",)),
    "shutro": ("settings.shutro", "IlmAIS TeamFlow: sender of its emails", ("shutro",)),
}
PERMISSIONS.update({key: ("settings", text) for key, text, _ in SETTINGS_PERMS.values()})
_PERM_MODULES = {key: mods for key, _, mods in SETTINGS_PERMS.values()}
SETTINGS_CARD = {"title": "Settings", "subtitle": "Administration → Settings, one permission per page", "icon": "gear"}

# superadmins only until a superadmin ticks them in a role
SUPERADMIN_GRANTS = {"access.manage", "settings.branding", "settings.modules", "settings.certificate", "settings.ha"}

# before 3.64.0 one permission opened every settings page; roles (and backups) that still hold it keep those pages
LEGACY_SETTINGS = "settings.manage"
LEGACY_SETTINGS_PERMS = frozenset(k for k in _PERM_MODULES if k not in SUPERADMIN_GRANTS)

# Module 2: IlmAIS AccessHub
PERMISSIONS.update({
    "sutra.hosts.view": ("sutra", "See ALL remote-access hosts"),
    "sutra.connect": ("sutra", "Connect (SSH / RDP / VNC) to ALL remote-access hosts (others only through access grants)"),
    "sutra.hosts.manage": ("sutra", "Add / edit / delete remote-access hosts, import / export CSV"),
    "sutra.access.manage": ("sutra", "Manage remote-access host groups and access grants"),
    "sutra.sessions.manage": ("sutra", "See every active session and terminate any of them"),
    "sutra.sessions.idle": ("sutra", "Change the idle timeout of own sessions from the console tab"),
    "sutra.logs.view": ("sutra", "Read and export every user's session logs (everyone can read their own)"),
})

# Module 3: IlmAIS TelcoCore
PERMISSIONS.update({
    "boraddo.view": ("boraddo", "Search the number pool, see status, history and change requests, export CSV"),
    "boraddo.request": ("boraddo", "Request changes of numbers (book, allot, release, client, remarks; single or bulk)"),
    "boraddo.import": ("boraddo", "Import numbers from CSV (creates a change request)"),
    "boraddo.approve": ("boraddo", "Approve / reject any number change request (besides the approvers set in IlmAIS TelcoCore settings)"),
    "boraddo.settings": ("boraddo", "Manage number prefixes, approvers and IlmAIS TelcoCore settings"),
    "boraddo.status_all": ("boraddo", "Request any status (Allotted, Discontinued); without it a requester may only "
                                      "request Free or Prebooked (3.31.0)"),
})

# Module 4: IlmAIS TeamFlow (3.23.0)
PERMISSIONS.update({
    "shutro.view": ("shutro", "See every task, the dashboard, the Eisenhower matrix and the task history"),
    "shutro.create": ("shutro", "Add tasks (and edit / delete the tasks they created or lead)"),
    "shutro.edit": ("shutro", "Edit any task: fields, lead, status, priority (drag and drop on the boards too)"),
    "shutro.delete": ("shutro", "Delete any task"),
    "shutro.update": ("shutro", "Add updates to any task, and edit / delete any update"),
    "shutro.stakeholders": ("shutro", "Stakeholder Management: add / edit / import stakeholders, API / curl sources"),
    "shutro.settings": ("shutro", "IlmAIS TeamFlow email settings (per event on / off, cc, bcc) and scheduled task-list emails"),
})


def module_enabled(key: str) -> bool:
    from .config import config
    return key in ("admin", "settings") or key in config.modules


def enabled_permissions() -> dict[str, tuple[str, str]]:
    return {k: v for k, v in PERMISSIONS.items() if module_enabled(v[0])
            and all(module_enabled(m) for m in _PERM_MODULES.get(k, ()))}


DEFAULT_ROLES: dict[str, tuple[str, list[str]]] = {
    "Admin": ("Full administration except the login allowlist, branding, modules, certificate and high availability (superadmin only by default)",
              [p for p in PERMISSIONS if p not in SUPERADMIN_GRANTS]),
    "Network Operator": ("Manage hosts, policies and apply them",
                         ["ruddho.hosts.view", "ruddho.hosts.manage", "ruddho.profiles.view",
                          "ruddho.profiles.create", "ruddho.profiles.edit", "ruddho.apply"]),
    "Policy Editor": ("Create and edit whitelist policies, no apply",
                       ["ruddho.hosts.view", "ruddho.profiles.view", "ruddho.profiles.create",
                        "ruddho.profiles.edit"]),
    "Viewer": ("Read only", ["ruddho.hosts.view", "ruddho.profiles.view", "sutra.hosts.view"]),
    "Remote Access User": ("IlmAIS AccessHub: connect to every remote-access host", ["sutra.hosts.view", "sutra.connect",
                                                                                     "sutra.sessions.idle"]),
    "Number Booking User": ("IlmAIS TelcoCore: search numbers and request bookings / allotments",
                            ["boraddo.view", "boraddo.request", "boraddo.import"]),
    "Number Approver": ("IlmAIS TelcoCore: approve or reject number change requests (default approver role)",
                        ["boraddo.view", "boraddo.approve", "boraddo.status_all"]),
    "Task User": ("IlmAIS TeamFlow: see all tasks, add tasks, edit own tasks, add updates",
                  ["shutro.view", "shutro.create", "shutro.update"]),
    "Task Manager": ("IlmAIS TeamFlow: everything on tasks and stakeholders",
                     ["shutro.view", "shutro.create", "shutro.edit", "shutro.delete", "shutro.update",
                      "shutro.stakeholders"]),
}


def seed_roles(db: Session) -> None:
    existing = {r.name for r in db.scalars(select(Role))}
    if "Profile Editor" in existing and "Policy Editor" not in existing:  # v2.0 wording: profiles are policies
        from .core_routes import _rename_subject
        r = db.scalar(select(Role).where(Role.name == "Profile Editor"))
        r.name = "Policy Editor"
        r.description = DEFAULT_ROLES["Policy Editor"][0]
        _rename_subject(db, "role", "Profile Editor", "Policy Editor")
        existing = {r.name for r in db.scalars(select(Role))}
    for name, (desc, perms) in DEFAULT_ROLES.items():
        if name not in existing:
            r = Role(name=name, description=desc, is_system=True)
            r.permissions = perms
            db.add(r)
    db.flush()
    from .core import get_setting, set_setting
    if get_setting(db, "roles_upgraded_v2") != "true":  # v2.0: the built-in Admin role also gets IlmAIS AccessHub, once
        admin = db.scalar(select(Role).where(Role.name == "Admin", Role.is_system.is_(True)))
        if admin is not None:
            admin.permissions = sorted(set(admin.permissions) | {p for p, (m, _) in PERMISSIONS.items() if m == "sutra"})
        set_setting(db, "roles_upgraded_v2", "true")
    if get_setting(db, "roles_upgraded_v21") != "true":  # v2.1: new permission sutra.sessions.idle, once
        for name in ("Admin", "Remote Access User"):
            r = db.scalar(select(Role).where(Role.name == name, Role.is_system.is_(True)))
            if r is not None:
                r.permissions = sorted(set(r.permissions) | {"sutra.sessions.idle"})
        set_setting(db, "roles_upgraded_v21", "true")
    if get_setting(db, "roles_upgraded_v3") != "true":  # v3.0: the built-in Admin role also gets IlmAIS TelcoCore, once
        admin = db.scalar(select(Role).where(Role.name == "Admin", Role.is_system.is_(True)))
        if admin is not None:
            admin.permissions = sorted(set(admin.permissions) | {p for p, (m, _) in PERMISSIONS.items() if m == "boraddo"})
        set_setting(db, "roles_upgraded_v3", "true")
    if get_setting(db, "roles_upgraded_v33") != "true":  # v3.3: new permission system.view for the built-in Admin, once
        admin = db.scalar(select(Role).where(Role.name == "Admin", Role.is_system.is_(True)))
        if admin is not None:
            admin.permissions = sorted(set(admin.permissions) | {"system.view"})
        set_setting(db, "roles_upgraded_v33", "true")
    if get_setting(db, "roles_upgraded_v321") != "true":  # v3.21: new permission ruddho.geoip.manage for the built-in Admin, once
        admin = db.scalar(select(Role).where(Role.name == "Admin", Role.is_system.is_(True)))
        if admin is not None:
            admin.permissions = sorted(set(admin.permissions) | {"ruddho.geoip.manage"})
        set_setting(db, "roles_upgraded_v321", "true")
    if get_setting(db, "roles_upgraded_v330") != "true":  # v3.30: global baseline permissions for the built-in Admin, once
        admin = db.scalar(select(Role).where(Role.name == "Admin", Role.is_system.is_(True)))
        if admin is not None:
            admin.permissions = sorted(set(admin.permissions) | {"ruddho.baseline.global", "ruddho.baseline.override"})
        set_setting(db, "roles_upgraded_v330", "true")
    if get_setting(db, "roles_upgraded_v331") != "true":  # v3.31: boraddo.status_all for Admin and Number Approver, once
        for name in ("Admin", "Number Approver"):
            r = db.scalar(select(Role).where(Role.name == name, Role.is_system.is_(True)))
            if r is not None:
                r.permissions = sorted(set(r.permissions) | {"boraddo.status_all"})
        set_setting(db, "roles_upgraded_v331", "true")
    if get_setting(db, "roles_upgraded_v323") != "true":  # v3.23: the built-in Admin role also gets IlmAIS TeamFlow, once
        admin = db.scalar(select(Role).where(Role.name == "Admin", Role.is_system.is_(True)))
        if admin is not None:
            admin.permissions = sorted(set(admin.permissions) | {p for p, (m, _) in PERMISSIONS.items() if m == "shutro"})
        set_setting(db, "roles_upgraded_v323", "true")
    db.commit()


def user_permissions(user) -> set[str]:
    if user is None or not user.is_active:
        return set()
    if user.is_superadmin:
        return set(PERMISSIONS)
    perms: set[str] = set()
    for role in user.roles:  # own role + roles carried by the user's groups
        perms |= role.permissions
    return perms
