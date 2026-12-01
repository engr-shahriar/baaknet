"""Per-user dashboard: a list of widgets stored as JSON in users.dashboard_json.

Widget = {"type": summary|hosts|groups|events|profiles, "title": str, "scope": "all" | "group:<id>" | "host:<id>",
          "severity": "" | "warning" | "critical", "limit": int, "width": "half" | "full"}
Every widget only shows hosts / profiles / events the user may see (role permissions + scoped grants).
"""
from __future__ import annotations

import datetime as dt
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from .models import HostEvent, HostGroup, User, utcnow
from .modules.ruddho.access import Access

WIDGET_TYPES = {
    "summary": ("Summary", "speedometer2", "Counters: hosts, online, offline, awaiting agent, profiles, critical events (24 h)"),
    "hosts": ("Hosts", "hdd-network", "Host list with status, DROP check and profiles"),
    "groups": ("Host groups", "collection", "Online / offline / problem count per host group"),
    "events": ("Firewall events", "bell", "Latest events, optionally only warnings or critical"),
    "profiles": ("Profiles", "shield-check", "Profiles with rule count, hosts and pending pushes"),
}
DEFAULT_LAYOUT = [
    {"type": "summary", "title": "Summary", "scope": "all", "width": "full"},
    {"type": "groups", "title": "Host groups", "scope": "all", "width": "half"},
    {"type": "hosts", "title": "Hosts needing attention", "scope": "all", "severity": "warning", "limit": 10, "width": "half"},
    {"type": "events", "title": "Latest firewall events", "scope": "all", "limit": 15, "width": "full"},
]


def load_layout(user: User) -> list[dict]:
    try:
        layout = json.loads(user.dashboard_json or "")
        if isinstance(layout, list):
            return [w for w in layout if isinstance(w, dict) and w.get("type") in WIDGET_TYPES]
    except ValueError:
        pass
    return [dict(w) for w in DEFAULT_LAYOUT]


def save_layout(user: User, layout: list[dict]) -> None:
    user.dashboard_json = json.dumps(layout[:24])


def _scoped_hosts(acc: Access, db: Session, scope: str):
    hosts = acc.visible_hosts()
    kind, _, ref = (scope or "all").partition(":")
    if kind == "group" and ref.isdigit():
        g = db.get(HostGroup, int(ref))
        ids = {h.id for h in g.hosts} if g else set()
        hosts = [h for h in hosts if h.id in ids]
    elif kind == "host" and ref.isdigit():
        hosts = [h for h in hosts if h.id == int(ref)]
    return hosts


def _needs_attention(h) -> bool:
    st = h.last_status
    return (h.status != "online" or (st and not st.get("has_input_drop")) or (st and not st.get("managed_ok", True))
            or h.applied_revision != h.desired_revision)


def scope_label(db: Session, scope: str) -> str:
    kind, _, ref = (scope or "all").partition(":")
    if kind == "group" and ref.isdigit():
        g = db.get(HostGroup, int(ref))
        return f"group {g.name}" if g else "group (deleted)"
    if kind == "host" and ref.isdigit():
        from .models import Host
        h = db.get(Host, int(ref))
        return f"host {h.name}" if h else "host (deleted)"
    return "all hosts"


def build(user: User, db: Session) -> tuple[list[dict], bool]:
    acc = Access(user, db)
    if not acc.can_see_module():
        return [], False
    out = []
    for i, w in enumerate(load_layout(user)):
        t, scope = w["type"], w.get("scope", "all")
        limit = max(1, min(int(w.get("limit") or 15), 100))
        hosts = _scoped_hosts(acc, db, scope)
        data: dict = {}
        if t == "summary":
            ids = [h.id for h in hosts]
            since = utcnow() - dt.timedelta(hours=24)
            crit = db.scalars(select(HostEvent).where(HostEvent.host_id.in_(ids or [0]), HostEvent.ts >= since,
                                                      HostEvent.severity == "critical")).all()
            profiles = acc.visible_profiles()
            data = {"boxes": [
                ("Hosts", len(hosts), "primary", "hdd-network", "/ruddho/hosts"),
                ("Online", sum(h.status == "online" for h in hosts), "success", "check-circle", "/ruddho/hosts"),
                ("Offline", sum(h.status == "offline" for h in hosts), "danger", "x-octagon", "/ruddho/hosts"),
                ("Awaiting agent", sum(h.status == "pending" for h in hosts), "secondary", "hourglass-split", "/ruddho/hosts"),
                ("No DROP in INPUT", sum(bool(h.last_status) and not h.last_status.get("has_input_drop") for h in hosts), "warning", "exclamation-triangle", "/ruddho/hosts"),
                ("Profiles", len(profiles), "info", "shield-check", "/ruddho/profiles"),
                ("Disabled profiles", sum(not p.enabled for p in profiles), "secondary", "pause-circle", "/ruddho/profiles"),
                ("Critical events (24 h)", len(crit), "danger", "bell", "/ruddho/events?severity=critical"),
            ]}
        elif t == "hosts":
            rows = [h for h in hosts if _needs_attention(h)] if w.get("severity") else hosts
            data = {"hosts": rows[:limit], "more": max(0, len(rows) - limit)}
        elif t == "groups":
            visible = {h.id for h in acc.visible_hosts()}
            rows = []
            for g in db.scalars(select(HostGroup).order_by(HostGroup.name)):
                gh = [h for h in g.hosts if h.id in visible]
                if gh:
                    rows.append({"g": g, "total": len(gh), "online": sum(h.status == "online" for h in gh),
                                 "offline": sum(h.status == "offline" for h in gh),
                                 "attention": sum(_needs_attention(h) for h in gh)})
            data = {"groups": rows}
        elif t == "events":
            stmt = select(HostEvent).where(HostEvent.host_id.in_([h.id for h in hosts] or [0]))
            if w.get("severity") == "warning":
                stmt = stmt.where(HostEvent.severity.in_(["warning", "critical"]))
            elif w.get("severity") == "critical":
                stmt = stmt.where(HostEvent.severity == "critical")
            data = {"events": db.scalars(stmt.order_by(HostEvent.id.desc()).limit(limit)).all()}
        elif t == "profiles":
            ids = {h.id for h in hosts}
            rows = []
            for p in acc.visible_profiles():
                on = [a for a in p.assignments if a.host_id in ids]
                if scope != "all" and not on:
                    continue
                rows.append({"p": p, "hosts": len(on), "pending": sum(a.out_of_date for a in on)})
            data = {"profiles": rows[:limit], "more": max(0, len(rows) - limit)}
        out.append({"i": i, "w": w, "data": data, "scope_label": scope_label(db, scope)})
    return out, True
