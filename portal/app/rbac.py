"""Permission catalogue and default roles. Modules register their own permissions here."""
from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import Role

PERMISSIONS: dict[str, tuple[str, str]] = {
    # key: (group, description)
    "access.manage": ("Core", "Manage the login allowlist (emails / domains)"),
    "users.manage": ("Core", "Manage users: role, activate / deactivate"),
    "roles.manage": ("Core", "Create / edit roles and their permissions"),
    "settings.manage": ("Core", "Change SMTP, notification and agent settings"),
    "audit.view": ("Core", "View the audit log"),
    "alerts.receive": ("Core", "Receive alert / notification emails"),
    "backup.manage": ("Core", "Download, store and restore backups (full or partial, including settings and users)"),
    # Module 1: Baak Ruddho
    "ruddho.hosts.view": ("Baak Ruddho", "View target hosts, status and events"),
    "ruddho.hosts.manage": ("Baak Ruddho", "Add / edit / delete target hosts and enroll agents"),
    "ruddho.profiles.view": ("Baak Ruddho", "View whitelist profiles"),
    "ruddho.profiles.create": ("Baak Ruddho", "Create whitelist profiles"),
    "ruddho.profiles.edit": ("Baak Ruddho", "Edit profiles they created or are allowed on (profile ACL)"),
    "ruddho.profiles.edit_all": ("Baak Ruddho", "Edit any profile and manage profile editor ACLs"),
    "ruddho.profiles.delete": ("Baak Ruddho", "Delete whitelist profiles"),
    "ruddho.apply": ("Baak Ruddho", "Apply / remove / push / disable profiles on ALL target hosts"),
    "ruddho.access.manage": ("Baak Ruddho", "Manage host groups and scoped access grants (who may apply/edit which profiles on which hosts)"),
    "ruddho.approvals.manage": ("Baak Ruddho", "Approve or reject any change request (besides the approvers named on the requester's role)"),
}

DEFAULT_ROLES: dict[str, tuple[str, list[str]]] = {
    "Admin": ("Full administration except the login allowlist (superadmin only by default)",
              [p for p in PERMISSIONS if p != "access.manage"]),
    "Network Operator": ("Manage hosts, profiles and apply them",
                         ["ruddho.hosts.view", "ruddho.hosts.manage", "ruddho.profiles.view",
                          "ruddho.profiles.create", "ruddho.profiles.edit", "ruddho.apply"]),
    "Profile Editor": ("Create and edit whitelist profiles, no apply",
                       ["ruddho.hosts.view", "ruddho.profiles.view", "ruddho.profiles.create",
                        "ruddho.profiles.edit"]),
    "Viewer": ("Read only", ["ruddho.hosts.view", "ruddho.profiles.view"]),
}


def seed_roles(db: Session) -> None:
    existing = {r.name for r in db.scalars(select(Role))}
    for name, (desc, perms) in DEFAULT_ROLES.items():
        if name not in existing:
            r = Role(name=name, description=desc, is_system=True)
            r.permissions = perms
            db.add(r)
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
