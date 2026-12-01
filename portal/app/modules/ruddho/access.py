"""Scoped access for Baak Ruddho.

Global role permissions (rbac.PERMISSIONS) still work exactly as before and cover ALL hosts / profiles:
  ruddho.hosts.view, ruddho.hosts.manage, ruddho.profiles.view, ruddho.apply, ruddho.profiles.edit(_all).
On top of that, AccessGrant rows give a role, an email or a domain rights on a SUBSET:
  hosts:    all | one host group | one host
  profiles: all | one profile
  level:    view < apply < edit      (+ manage_host for host settings)
Example: "role Field Ops may apply + edit profile 'Customer SIP' on hosts of group 'Softswitches'",
without being able to add/edit/delete hosts or touch other profiles.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import email_matches_domain
from ...models import AccessGrant, Host, HostGroup, Profile, User
from ...rbac import user_permissions

LEVELS = {"view": 1, "apply": 2, "edit": 3}


def grant_matches_user(g: AccessGrant, user: User) -> bool:
    if g.subject_kind == "email":
        return g.subject_value.lower() == user.email.lower()
    if g.subject_kind == "domain":
        return email_matches_domain(user.email, g.subject_value)
    if g.subject_kind == "role":
        return bool(user.role) and user.role.name == g.subject_value
    return False


class Access:
    def __init__(self, user: User, db: Session):
        self.user, self.db = user, db
        self.perms = user_permissions(user)
        self.grants = [g for g in db.scalars(select(AccessGrant)) if grant_matches_user(g, user)]
        self._group_hosts: dict[int, set[int]] = {}

    # ---- scope helpers
    def _hosts_of_group(self, gid: int) -> set[int]:
        if gid not in self._group_hosts:
            g = self.db.get(HostGroup, gid)
            self._group_hosts[gid] = {h.id for h in g.hosts} if g else set()
        return self._group_hosts[gid]

    def _covers_host(self, g: AccessGrant, host_id: int | None) -> bool:
        if g.host_scope == "all":
            return True
        if host_id is None:
            return False
        if g.host_scope == "host":
            return g.host_ref == host_id
        if g.host_scope == "group":
            return g.host_ref is not None and host_id in self._hosts_of_group(g.host_ref)
        return False

    @staticmethod
    def _covers_profile(g: AccessGrant, profile_id: int | None) -> bool:
        return g.profile_scope == "all" or (profile_id is not None and g.profile_ref == profile_id)

    def _granted(self, level: str, host_id: int | None = None, profile_id: int | None = None,
                 any_host: bool = False, any_profile: bool = False, manage: bool = False) -> bool:
        need = LEVELS[level]
        for g in self.grants:
            if LEVELS.get(g.level, 0) < need or (manage and not g.manage_host):
                continue
            if not any_host and not self._covers_host(g, host_id):
                continue
            if not any_profile and not self._covers_profile(g, profile_id):
                continue
            return True
        return False

    # ---- questions the routes ask
    @property
    def has_grants(self) -> bool:
        return bool(self.grants)

    def can_view_host(self, host: Host) -> bool:
        return "ruddho.hosts.view" in self.perms or self._granted("view", host.id, any_profile=True)

    def visible_hosts(self) -> list[Host]:
        hosts = self.db.scalars(select(Host).order_by(Host.name)).all()
        return [h for h in hosts if self.can_view_host(h)]

    def can_manage_host(self, host: Host) -> bool:
        return "ruddho.hosts.manage" in self.perms or self._granted("view", host.id, any_profile=True, manage=True)

    def can_apply(self, host: Host, profile: Profile) -> bool:
        return "ruddho.apply" in self.perms or self._granted("apply", host.id, profile.id)

    def can_apply_any(self, host: Host) -> bool:
        return "ruddho.apply" in self.perms or self._granted("apply", host.id, any_profile=True)

    def can_view_profile(self, profile: Profile) -> bool:
        return ("ruddho.profiles.view" in self.perms
                or self._granted("view", profile_id=profile.id, any_host=True))

    def visible_profiles(self) -> list[Profile]:
        rows = self.db.scalars(select(Profile).order_by(Profile.name)).all()
        return [p for p in rows if self.can_view_profile(p)]

    def can_edit_profile(self, profile: Profile) -> bool:
        from .routes import can_edit_profile  # role permission + per-profile editor ACL
        return can_edit_profile(self.user, profile) or self._granted("edit", profile_id=profile.id, any_host=True)

    def can_see_module(self) -> bool:
        return bool({"ruddho.hosts.view", "ruddho.profiles.view"} & self.perms) or self.has_grants


def describe(g: AccessGrant, db: Session) -> dict:
    """Human readable scope for the admin page."""
    if g.host_scope == "group":
        grp = db.get(HostGroup, g.host_ref) if g.host_ref else None
        hosts = f"group {grp.name}" if grp else "group (deleted)"
    elif g.host_scope == "host":
        h = db.get(Host, g.host_ref) if g.host_ref else None
        hosts = f"host {h.name}" if h else "host (deleted)"
    else:
        hosts = "all hosts"
    if g.profile_scope == "profile":
        p = db.get(Profile, g.profile_ref) if g.profile_ref else None
        profiles = f"profile {p.name}" if p else "profile (deleted)"
    else:
        profiles = "all profiles"
    return {"hosts": hosts, "profiles": profiles}
