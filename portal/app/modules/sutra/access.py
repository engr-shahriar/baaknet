"""Who may see / connect to / manage which IlmAIS AccessHub hosts.

Role permissions cover ALL hosts: sutra.hosts.view, sutra.connect, sutra.hosts.manage.
SutraGrant rows add rights on a subset: who (role / user group / email / domain) -> hosts (all, a group, one
host) -> level view < connect < manage, limited to some protocols.
"""
from __future__ import annotations

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...core import subject_matches_user
from ...models import SutraGrant, SutraHost, SutraHostGroup, User
from ...rbac import user_permissions

LEVELS = {"view": 1, "connect": 2, "manage": 3}
PROTOCOLS = ("ssh", "telnet", "rdp", "vnc", "winbox")
TERMINAL = ("ssh", "telnet")   # xterm.js console (ssh_ws / telnet_ws); the rest go through guacd


def offers(host: SutraHost, protocol: str) -> bool:
    """WinBox only for MikroTik hosts (WinBox port set or WinBox as default) and only with the gateway on."""
    if protocol != "winbox":
        return True
    from ...config import config
    return bool(config.winbox_gateway) and bool(host.winbox_port or host.protocol == "winbox")


def grant_matches(g: SutraGrant, user: User) -> bool:
    return subject_matches_user(g.subject_kind, g.subject_value, user)


def nav_hook(user) -> set[str]:
    from ...db import SessionLocal
    with SessionLocal() as db:
        return {"sutra.scoped"} if any(grant_matches(g, user) for g in db.scalars(select(SutraGrant))) else set()


class SutraAccess:
    def __init__(self, user: User, db: Session):
        self.user, self.db = user, db
        self.perms = user_permissions(user)
        self.grants = [g for g in db.scalars(select(SutraGrant)) if grant_matches(g, user)]
        self._groups: dict[int, set[int]] = {}

    def _group_hosts(self, gid: int) -> set[int]:
        if gid not in self._groups:
            g = self.db.get(SutraHostGroup, gid)
            self._groups[gid] = {h.id for h in g.hosts} if g else set()
        return self._groups[gid]

    def _covers(self, g: SutraGrant, host: SutraHost) -> bool:
        if g.host_scope == "all":
            return True
        if g.host_scope == "host":
            return g.host_ref == host.id
        return g.host_ref is not None and host.id in self._group_hosts(g.host_ref)

    def _granted(self, host: SutraHost, level: str, protocol: str | None = None) -> bool:
        for g in self.grants:
            if LEVELS.get(g.level, 0) >= LEVELS[level] and self._covers(g, host):
                if protocol is None or protocol in (g.protocols or "").split(","):
                    return True
        return False

    @property
    def has_grants(self) -> bool:
        return bool(self.grants)

    def can_see_module(self) -> bool:
        return bool({"sutra.hosts.view", "sutra.connect", "sutra.hosts.manage"} & self.perms) or self.has_grants

    def can_view(self, host: SutraHost) -> bool:
        return bool({"sutra.hosts.view", "sutra.connect", "sutra.hosts.manage"} & self.perms) \
            or self._granted(host, "view")

    def can_connect(self, host: SutraHost, protocol: str | None = None) -> bool:
        return "sutra.connect" in self.perms or self._granted(host, "connect", protocol)

    def protocols(self, host: SutraHost) -> list[str]:
        return [p for p in PROTOCOLS if offers(host, p) and self.can_connect(host, p)]

    def can_manage(self, host: SutraHost) -> bool:
        return "sutra.hosts.manage" in self.perms or self._granted(host, "manage")

    def visible_hosts(self) -> list[SutraHost]:
        hosts = self.db.scalars(select(SutraHost).order_by(SutraHost.name)).all()
        return [h for h in hosts if self.can_view(h)]


def dashboard_summary(user: User, db: Session) -> dict | None:
    """IlmAIS AccessHub card on the dashboard: counters the user may see (None = no access to the module)."""
    import datetime as dt

    from sqlalchemy import func

    from ...models import SutraCredential, SutraSession, utcnow
    from .live import LIVE
    acc = SutraAccess(user, db)
    if not acc.can_see_module():
        return None
    manage = "sutra.sessions.manage" in acc.perms
    live = [x for x in LIVE.values() if manage or x.user_email == user.email]
    since = utcnow() - dt.timedelta(hours=24)
    stmt = select(func.count()).select_from(SutraSession).where(SutraSession.started_at >= since)
    if not (manage or "sutra.logs.view" in acc.perms):
        stmt = stmt.where(SutraSession.user_email == user.email)
    hosts = acc.visible_hosts()
    return {
        "scope": "all users" if manage else "yours",
        "boxes": [
            ("Active sessions", len(live), "success", "broadcast", "/sutra/sessions"),
            ("Sessions (24 h)", db.scalar(stmt) or 0, "primary", "clock-history", "/sutra/sessions"),
            ("Remote hosts", len(hosts), "info", "pc-display", "/sutra/hosts"),
            ("You can connect to", sum(bool(acc.protocols(h)) for h in hosts), "secondary", "plug", "/sutra/console"),
            ("My credentials", db.scalar(select(func.count()).select_from(SutraCredential)
                                         .where(SutraCredential.owner_id == user.id)) or 0, "warning", "key", "/sutra/credentials"),
        ],
        "live": sorted(live, key=lambda x: x.started)[:8],
    }
