"""Portal-level backup / restore (JSON, optionally gzip) - full or partial.

A backup is one JSON document:
  {"format": "baaksal-backup", "format_version": 1, "app_version": ..., "created_at": ..., "created_by": ...,
   "sections": [...], "secrets": bool, "<section>": [...] | {...}}

Sections (restore order): settings, roles, users, allowlist, profiles, hosts, groups, grants, events, audit.
Rows are matched by natural keys (role/profile/host/group name, user email, allowlist kind+value), never by id,
so a backup restores into a fresh install or into a different database.

Restore modes:
  merge   - insert missing rows, update existing ones, leave everything else alone
  replace - delete the existing rows of the chosen sections first, then insert (your own user is never deleted)
With secrets=False (default) the SMTP password, user password hashes and agent keys are left out: restored hosts
then keep their current agent key (merge) or need re-enrolling (new hosts).
"""
from __future__ import annotations

import base64
import datetime as dt
import gzip
import hashlib
import json
import os

from sqlalchemy import delete, select
from sqlalchemy.orm import Session

from .branding import ASSETS, MIMES, sniff
from .config import config
from .core import new_setting_names
from .models import (AccessGrant, AccessRule, AuditLog, BrandAsset, Host, HostEvent, HostGroup, HostProfile, PolicyGroup, Profile,
                     ProfileEditor, ProfileRule, Role, Setting, User, UserGroup, utcnow)

SECTIONS = ["settings", "roles", "users", "allowlist", "profiles", "hosts", "groups", "grants", "sutra", "boraddo", "shutro", "events", "audit"]
SECTION_LABELS = {
    "settings": "Settings (notifications, SMTP, agent monitoring, email templates, branding with its logos)",
    "roles": "Roles and their permissions",
    "users": "Users (role, superadmin flag, theme, dashboard; password hashes only with secrets) and user groups",
    "allowlist": "Login allowlist (emails / domains)",
    "profiles": "Whitelist policies with rules and editor ACLs",
    "hosts": "Hosts with baseline, applied policies (snapshots, order, enabled) and agent identity",
    "groups": "Host groups and policy groups (3.31.0) with their members",
    "grants": "Scoped access grants",
    "sutra": "IlmAIS AccessHub: remote hosts (with trusted SSH host keys), host groups and access grants. "
             "Users' saved credentials and session logs are never in a backup",
    "boraddo": "IlmAIS TelcoCore: stored numbers (every number that is not plainly Free) and all change requests with "
               "their numbers. Prefixes and approvers are in Settings",
    "shutro": "IlmAIS TeamFlow: tasks (same Taskid) with all updates and change history, stakeholders, dashboard widgets "
              "and scheduled task-list emails. Email settings and API sources are in Settings",
    "events": "Firewall events (can be large)",
    "audit": "Audit log (can be large)",
}
DEFAULT_SECTIONS = [s for s in SECTIONS if s not in ("events", "audit")]
SECRET_SETTINGS = {"smtp_password"}
BACKUP_DIR = os.environ.get("BAAKNET_BACKUP_DIR", "/backups")


# what this server did last, not a choice: neither exported nor restored
STATE_SETTINGS = {"auto_backup_last", "retention_request", "retention_running", "retention_history", "retention_last_slot",
                  "retention_last_compact", "branding_unlock", "branding_requests", "names_upgraded_v360"}


def _ts(v):
    return v.isoformat() if isinstance(v, (dt.datetime, dt.date)) else v


def _dt(v):
    if not v:
        return None
    try:
        return dt.datetime.fromisoformat(str(v))
    except ValueError:
        return None


def _d(v):
    try:
        return dt.date.fromisoformat(str(v)[:10])
    except ValueError:
        return dt.date.today()


# ------------------------------------------------------------------ export
def export(db: Session, sections: list[str], secrets: bool = False, actor: str = "",
           event_days: int = 0) -> dict:
    sections = [s for s in SECTIONS if s in sections]
    out: dict = {"format": "baaksal-backup", "format_version": 1, "app": config.app_name,
                 "app_version": config.version, "created_at": utcnow().isoformat() + "Z", "created_by": actor,
                 "sections": sections, "secrets": bool(secrets)}
    if "settings" in sections:
        out["settings"] = {s.key: s.value for s in db.scalars(select(Setting))
                           if (secrets or s.key not in SECRET_SETTINGS) and s.key not in STATE_SETTINGS}
        out["brand_assets"] = [{"key": a.key, "b64": base64.b64encode(a.data).decode()} for a in db.scalars(select(BrandAsset))]
    if "roles" in sections:
        out["roles"] = [{"name": r.name, "description": r.description, "permissions": sorted(r.permissions),
                         "is_system": r.is_system, "approvers": r.approvers} for r in db.scalars(select(Role).order_by(Role.name))]
    if "users" in sections:
        out["users"] = [{
            "email": u.email, "name": u.name, "role": u.role.name if u.role else None,
            "extra_roles": [r.name for r in u.extra_roles],
            "superadmin_granted": bool(u.superadmin_granted), "is_active": bool(u.is_active),
            "theme": u.theme, "dashboard_json": u.dashboard_json or "", "prefs_json": u.prefs_json or "", "created_by": u.created_by,
            "created_at": _ts(u.created_at), **({"password_hash": u.password_hash} if secrets else {}),
        } for u in db.scalars(select(User).order_by(User.email)) if not u.email.endswith("@local")]
        out["user_groups"] = [{"name": g.name, "description": g.description, "role": g.role.name if g.role else None,
                               "extra_roles": [r.name for r in g.extra_roles],
                               "members": [m.email for m in g.members]}
                              for g in db.scalars(select(UserGroup).order_by(UserGroup.name))]
    if "allowlist" in sections:
        out["allowlist"] = [{"kind": a.kind, "value": a.value, "role": a.default_role.name if a.default_role else None,
                             "group": a.default_group.name if a.default_group else None, "no_role": bool(a.no_role),
                             "created_by": a.created_by} for a in db.scalars(select(AccessRule))]
    if "profiles" in sections:
        out["profiles"] = [{
            "name": p.name, "slug": p.slug, "description": p.description, "version": p.version,
            "enabled": bool(p.enabled), "backend": p.backend or "iptables", "created_by": p.created_by, "created_at": _ts(p.created_at),
            "updated_by": p.updated_by, "updated_at": _ts(p.updated_at),
            "rules": [{"table": r.table_name, "chain": r.chain, "src": r.src, "sport": r.sport, "dst": r.dst,
                       "protocol": r.protocol, "dport": r.dport, "in_iface": r.in_iface, "out_iface": r.out_iface,
                       "date": _ts(r.rule_date), "reference": r.reference, "src_geo": r.src_geo or "",
                       "target": r.target or "ACCEPT", "raw": r.raw or "", "created_by": r.created_by} for r in p.rules],
            "editors": [{"kind": e.kind, "value": e.value} for e in p.editors],
        } for p in db.scalars(select(Profile).order_by(Profile.name))]
    if "hosts" in sections:
        hosts = []
        for h in db.scalars(select(Host).order_by(Host.name)):
            row = {k: getattr(h, k) for k in ("name", "ip", "description", "agent_id", "baseline_drop",
                                               "base_established", "base_loopback", "base_icmp", "base_top", "base_docker", "base_docker_open", "base_rules_json", "fw_backend", "desired_revision",
                                               "hostname", "os_info", "agent_version", "created_by")}
            row["created_at"] = _ts(h.created_at)
            row["enrolled_at"] = _ts(h.enrolled_at)
            if secrets:
                row["agent_key_hash"] = h.agent_key_hash
            row["groups"] = [g.name for g in h.groups]
            row["assignments"] = [{
                "profile": a.profile.name, "position": a.position, "enabled": bool(a.enabled),
                "applied_version": a.applied_version, "snapshot": json.loads(a.snapshot_json or "[]"),
                "applied_by": a.applied_by, "applied_at": _ts(a.applied_at),
            } for a in h.assignments]
            hosts.append(row)
        out["hosts"] = hosts
    if "groups" in sections:
        out["groups"] = [{"name": g.name, "description": g.description, "hosts": [h.name for h in g.hosts]}
                         for g in db.scalars(select(HostGroup).order_by(HostGroup.name))]
        out["policy_groups"] = [{"name": g.name, "description": g.description, "policies": [p.name for p in g.profiles]}
                                for g in db.scalars(select(PolicyGroup).order_by(PolicyGroup.name))]
    if "grants" in sections:
        rows = []
        for g in db.scalars(select(AccessGrant)):
            ref_name = None
            if g.host_scope == "group" and g.host_ref:
                ref_name = (db.get(HostGroup, g.host_ref) or HostGroup(name=None)).name
            elif g.host_scope == "host" and g.host_ref:
                ref_name = (db.get(Host, g.host_ref) or Host(name=None)).name
            prof = db.get(Profile, g.profile_ref).name if g.profile_scope == "profile" and g.profile_ref \
                and db.get(Profile, g.profile_ref) else None
            if g.profile_scope == "group" and g.profile_ref:   # 3.31.0: policy group, by name
                prof = (db.get(PolicyGroup, g.profile_ref) or PolicyGroup(name=None)).name
            rows.append({"subject_kind": g.subject_kind, "subject_value": g.subject_value, "host_scope": g.host_scope,
                         "host": ref_name, "profile_scope": g.profile_scope, "profile": prof, "level": g.level,
                         "manage_host": bool(g.manage_host), "created_by": g.created_by})
        out["grants"] = rows
    if "sutra" in sections:
        from .models import SutraGrant, SutraHost, SutraHostGroup
        shosts = db.scalars(select(SutraHost).order_by(SutraHost.name)).all()
        sgroups = db.scalars(select(SutraHostGroup).order_by(SutraHostGroup.name)).all()
        hname, gname = {h.id: h.name for h in shosts}, {g.id: g.name for g in sgroups}
        out["sutra"] = {
            "hosts": [{k: getattr(h, k) for k in ("name", "address", "protocol", "ssh_port", "rdp_port", "vnc_port",
                                                   "winbox_port", "telnet_port", "rdp_security", "rdp_ignore_cert", "description",
                                                   "ssh_host_key", "created_by")} for h in shosts],
            "groups": [{"name": g.name, "description": g.description, "hosts": [h.name for h in g.hosts]} for g in sgroups],
            "grants": [{"subject_kind": g.subject_kind, "subject_value": g.subject_value, "host_scope": g.host_scope,
                        "ref": (gname if g.host_scope == "group" else hname).get(g.host_ref) if g.host_ref else None,
                        "level": g.level, "protocols": g.protocols, "created_by": g.created_by}
                       for g in db.scalars(select(SutraGrant).order_by(SutraGrant.id))],
        }
    if "boraddo" in sections:
        from .models import BoraddoNumber, BoraddoRequest
        out["boraddo"] = {
            "numbers": [{"number": r.number, "prefix": r.prefix, "status": r.status, "client": r.client,
                         "status_by": r.status_by, "status_on": _ts(r.status_on), "remarks": r.remarks, "channel": r.channel,
                         "shortcode": r.shortcode, "cdr_name": r.cdr_name, "rate": r.rate, "rec_date": _ts(r.rec_date),
                         "address": r.address, "credit_limit": r.credit_limit, "history": r.history or "", "category": r.category or "",
                         "updated_at": _ts(r.updated_at), "updated_by": r.updated_by}
                        # plain Free numbers are left out: the worker generates them again after a restore
                        for r in db.scalars(select(BoraddoNumber).where(
                            (BoraddoNumber.status != "free") | (BoraddoNumber.client != "") | (BoraddoNumber.remarks != "")
                            | (BoraddoNumber.channel != "") | (BoraddoNumber.shortcode != "") | (BoraddoNumber.status_by != "")
                            | BoraddoNumber.status_on.isnot(None) | (BoraddoNumber.cdr_name != "") | (BoraddoNumber.rate != "")
                            | BoraddoNumber.rec_date.isnot(None) | (BoraddoNumber.address != "") | (BoraddoNumber.credit_limit != "")
                            | ((BoraddoNumber.history != "") & BoraddoNumber.history.isnot(None))).order_by(BoraddoNumber.number))],
            "requests": [{**{k: _ts(getattr(q, k)) for k in ("created_at", "requested_by", "source", "status", "fields_json",
                                                             "requested_fields_json", "note", "count", "first_number",
                                                             "last_number", "decided_by", "decided_at", "decision_note")},
                          "items": [[i.number, i.values_json, i.before_json, i.after_json] for i in q.items]}
                         for q in db.scalars(select(BoraddoRequest).order_by(BoraddoRequest.id))],
        }
    if "shutro" in sections:
        out["shutro"] = _export_shutro(db)
    if "events" in sections:
        stmt = select(HostEvent).order_by(HostEvent.id)
        if event_days > 0:
            stmt = stmt.where(HostEvent.ts >= utcnow() - dt.timedelta(days=event_days))
        out["events"] = [{"host": e.host.name, "ts": _ts(e.ts), "type": e.type, "severity": e.severity,
                          "message": e.message, "details": e.details, "actor": e.actor} for e in db.scalars(stmt)]
    if "audit" in sections:
        stmt = select(AuditLog).order_by(AuditLog.id)
        if event_days > 0:
            stmt = stmt.where(AuditLog.ts >= utcnow() - dt.timedelta(days=event_days))
        out["audit"] = [{"ts": _ts(a.ts), "actor": a.actor, "module": a.module, "action": a.action,
                         "target": a.target, "details": a.details, "ip": a.ip} for a in db.scalars(stmt)]
    return out


def dumps(data: dict, compress: bool = True) -> bytes:
    raw = json.dumps(data, ensure_ascii=False, indent=1, default=str).encode()
    return gzip.compress(raw) if compress else raw


def loads(blob: bytes) -> dict:
    if blob[:2] == b"\x1f\x8b":
        try:
            blob = gzip.decompress(blob)
        except (OSError, EOFError):
            raise ValueError("The .gz file is damaged or incomplete.") from None
    try:
        data = json.loads(blob.decode("utf-8-sig"))
    except (UnicodeDecodeError, json.JSONDecodeError, EOFError, OSError):
        raise ValueError("Not a ilmGRID backup file (not JSON or .json.gz). Server backups made by "
                         "backup.sh (.tar.gz) are restored with restore.sh on the server.") from None
    if not isinstance(data, dict) or data.get("format") != "baaksal-backup":
        raise ValueError("Not a ilmGRID backup file (missing format: baaksal-backup).")
    return data


def write_to_dir(data: dict, prefix: str) -> str | None:
    """Store a backup in BACKUP_DIR (mounted ./backups). Returns the file name or None if not writable."""
    try:
        os.makedirs(BACKUP_DIR, exist_ok=True)
        name = f"{prefix}-{utcnow():%Y%m%d-%H%M%S}.json.gz"
        with open(os.path.join(BACKUP_DIR, name), "wb") as fh:
            fh.write(dumps(data))
        return name
    except OSError:
        return None


def list_dir() -> list[dict]:
    try:
        names = sorted((n for n in os.listdir(BACKUP_DIR) if n.endswith((".json.gz", ".json"))), reverse=True)
    except OSError:
        return []
    out = []
    for n in names:
        st = os.stat(os.path.join(BACKUP_DIR, n))
        out.append({"name": n, "size": st.st_size, "mtime": dt.datetime.utcfromtimestamp(st.st_mtime)})
    return out


def prune_dir(prefix: str, keep: int) -> int:
    files = [f["name"] for f in list_dir() if f["name"].startswith(prefix + "-")]
    removed = 0
    for n in files[keep:]:
        try:
            os.remove(os.path.join(BACKUP_DIR, n))
            removed += 1
        except OSError:
            pass
    return removed


# ------------------------------------------------------------------ restore
class Report:
    def __init__(self):
        self.lines: list[str] = []
        self.warnings: list[str] = []

    def add(self, section, created=0, updated=0, deleted=0, skipped=0):
        self.lines.append(f"{section}: {created} created, {updated} updated"
                          + (f", {deleted} deleted first" if deleted else "") + (f", {skipped} skipped" if skipped else ""))

    def warn(self, msg):
        if len(self.warnings) < 50:
            self.warnings.append(msg)


def restore(db: Session, data: dict, sections: list[str], mode: str, actor: User) -> Report:
    """Restore the chosen sections. Caller commits (or rolls back for a dry run)."""
    rep = Report()
    available = set(data.get("sections") or [])
    sections = [s for s in SECTIONS if s in sections and s in available]
    replace = mode == "replace"
    roles = lambda: {r.name: r for r in db.scalars(select(Role))}  # noqa: E731

    if "settings" in sections:
        n = 0
        if replace:
            db.execute(delete(Setting).where(Setting.key.notin_([*SECRET_SETTINGS, *STATE_SETTINGS])))
        for k, v in (data.get("settings") or {}).items():
            if k in STATE_SETTINGS:
                continue
            v = new_setting_names(k, str(v))   # 3.61.0: backups from before the new names
            row = db.get(Setting, k)
            if row is None:
                db.add(Setting(key=k, value=str(v)))
            else:
                row.value = str(v)
            n += 1
        if "brand_assets" in data:   # 3.61.0: logos; shown only while branding is unlocked on this server
            if replace:
                db.execute(delete(BrandAsset))
            for a in data["brand_assets"] or []:
                try:
                    raw = base64.b64decode(a["b64"], validate=True)
                except (KeyError, TypeError, ValueError):
                    continue
                ext = sniff(raw)
                if a.get("key") in ASSETS and ext in ASSETS[a["key"]][3] and len(raw) <= ASSETS[a["key"]][2] * 1024:
                    db.merge(BrandAsset(key=a["key"], mime=MIMES[ext], sha=hashlib.sha256(raw).hexdigest(), data=raw,
                                        updated_by=actor.email))
        db.flush()
        rep.add("settings", n)

    if "roles" in sections:
        c = u = 0
        existing = roles()
        for r in data.get("roles") or []:
            role = existing.get(r["name"])
            if role is None:
                role = Role(name=r["name"], is_system=bool(r.get("is_system")))
                db.add(role)
                c += 1
            else:
                u += 1
            role.description = r.get("description", "")
            role.permissions = r.get("permissions") or []
            if "approvers" in r:
                role.approvers_json = json.dumps(r.get("approvers") or [])
        db.flush()
        rep.add("roles", c, u)
        if replace:
            rep.warn("roles: replace mode keeps roles that are not in the backup (users may still use them)")

    if "users" in sections:
        c = u = d = 0
        rmap = roles()
        if replace:
            for usr in db.scalars(select(User)):
                if usr.id != actor.id and not usr.email.endswith("@local"):
                    db.delete(usr)
                    d += 1
            db.flush()
        for r in data.get("users") or []:
            email = str(r.get("email", "")).lower()
            if not email or email.endswith("@local"):
                continue
            usr = db.scalar(select(User).where(User.email == email))
            if usr is None:
                usr = User(email=email, created_by=r.get("created_by") or actor.email)
                db.add(usr)
                c += 1
            else:
                u += 1
            usr.name = r.get("name") or email
            usr.role_id = rmap[r["role"]].id if r.get("role") in rmap else None
            if r.get("role") and r["role"] not in rmap:
                rep.warn(f"user {email}: role '{r['role']}' not found, left without role")
            if "extra_roles" in r:
                usr.extra_roles = [rmap[n] for n in r.get("extra_roles") or [] if n in rmap]
            if usr.id != actor.id:
                usr.superadmin_granted = bool(r.get("superadmin_granted"))
                usr.is_superadmin = usr.is_superadmin or usr.superadmin_granted
                usr.is_active = bool(r.get("is_active", True))
            usr.theme = r.get("theme") or "system"
            usr.dashboard_json = r.get("dashboard_json") or ""
            if "prefs_json" in r:
                usr.prefs_json = r.get("prefs_json") or None
            if r.get("password_hash"):
                usr.password_hash = r["password_hash"]
        db.flush()
        rep.add("users", c, u, d)
        gc = gu = 0
        for r in data.get("user_groups") or []:
            name = str(r.get("name", "")).strip()[:64]
            if not name:
                continue
            grp = db.scalar(select(UserGroup).where(UserGroup.name == name))
            if grp is None:
                grp = UserGroup(name=name)
                db.add(grp)
                gc += 1
            else:
                gu += 1
            grp.description = str(r.get("description") or "")[:255]
            grp.role_id = rmap[r["role"]].id if r.get("role") in rmap else None
            grp.extra_roles = [rmap[n] for n in r.get("extra_roles") or [] if n in rmap]
            emails = {str(e).lower() for e in r.get("members") or []}
            grp.members = [x for x in db.scalars(select(User)) if x.email.lower() in emails]
        db.flush()
        if gc or gu:
            rep.add("user groups", gc, gu)

    if "allowlist" in sections:
        c = u = d = 0
        rmap = roles()
        if replace:
            d = len(db.scalars(select(AccessRule)).all())
            db.execute(delete(AccessRule))
        for r in data.get("allowlist") or []:
            row = db.scalar(select(AccessRule).where(AccessRule.kind == r["kind"], AccessRule.value == r["value"]))
            if row is None:
                row = AccessRule(kind=r["kind"], value=r["value"], created_by=r.get("created_by") or actor.email)
                db.add(row)
                c += 1
            else:
                u += 1
            row.default_role_id = rmap[r["role"]].id if r.get("role") in rmap else None
            row.no_role = bool(r.get("no_role"))
            if r.get("group"):   # 3.37.0
                grp = db.scalar(select(UserGroup).where(UserGroup.name == r["group"]))
                row.default_group_id = grp.id if grp else None
        db.flush()
        rep.add("allowlist", c, u, d)

    if "profiles" in sections:
        from .modules.ruddho.rules import RuleError, make_slug, validate_rule
        c = u = d = sk = 0
        if replace:
            for p in db.scalars(select(Profile)):
                for a in list(p.assignments):
                    a.host.desired_revision += 1
                db.delete(p)
                d += 1
            db.flush()
        for r in data.get("profiles") or []:
            p = db.scalar(select(Profile).where(Profile.name == r["name"]))
            if p is None:
                try:
                    slug = r.get("slug") or make_slug(r["name"])
                except RuleError as exc:
                    rep.warn(f"policy {r['name']}: {exc}")
                    sk += 1
                    continue
                if db.scalar(select(Profile).where(Profile.slug == slug)):
                    rep.warn(f"policy {r['name']}: chain id {slug} already used by another policy; skipped")
                    sk += 1
                    continue
                p = Profile(name=r["name"], slug=slug, created_by=r.get("created_by") or actor.email,
                            created_at=_dt(r.get("created_at")) or utcnow())
                db.add(p)
                c += 1
            else:
                u += 1
            p.description = r.get("description", "")
            p.enabled = bool(r.get("enabled", True))
            p.backend = r.get("backend") if r.get("backend") in ("nftables", "ufw") else "iptables"   # 3.62.0
            p.version = max(int(r.get("version") or 1), p.version or 1)
            p.updated_by = r.get("updated_by") or actor.email
            p.updated_at = _dt(r.get("updated_at")) or utcnow()
            p.rules.clear()
            for i, rr in enumerate(r.get("rules") or [], 1):
                try:
                    vals = validate_rule({"table_name": rr.get("table", "filter"), "chain": rr.get("chain", "INPUT"),
                                          "src": rr.get("src", ""), "sport": rr.get("sport", ""),
                                          "dst": rr.get("dst", ""), "protocol": rr.get("protocol", "tcp"),
                                          "dport": rr.get("dport", ""), "in_iface": rr.get("in_iface", ""),
                                          "out_iface": rr.get("out_iface", ""), "rule_date": rr.get("date", ""),
                                          "reference": rr.get("reference", ""), "src_geo": rr.get("src_geo", ""),
                                          "target": rr.get("target", "ACCEPT"), "raw": rr.get("raw", "")}, p.backend)
                except RuleError as exc:
                    rep.warn(f"policy {r['name']} rule {i}: {exc}")
                    continue
                rule = ProfileRule(position=i, created_by=rr.get("created_by") or actor.email)
                for k, v in vals.items():
                    setattr(rule, k, v)
                p.rules.append(rule)
            p.editors.clear()
            for e in r.get("editors") or []:
                if e.get("kind") in ("role", "group", "email", "domain") and e.get("value"):
                    p.editors.append(ProfileEditor(kind=e["kind"], value=e["value"]))
        db.flush()
        rep.add("profiles", c, u, d, sk)

    if "hosts" in sections:
        c = u = d = 0
        if replace:
            for h in db.scalars(select(Host)):
                db.delete(h)
                d += 1
            db.flush()
        pmap = {p.name: p for p in db.scalars(select(Profile))}
        for r in data.get("hosts") or []:
            h = db.scalar(select(Host).where(Host.name == r["name"]))
            if h is None:
                h = Host(name=r["name"], ip=r.get("ip", ""), created_by=r.get("created_by") or actor.email,
                         created_at=_dt(r.get("created_at")) or utcnow())
                db.add(h)
                c += 1
            else:
                u += 1
            for k in ("ip", "description", "baseline_drop", "hostname", "os_info", "agent_version", "base_rules_json",
                      "base_docker_open", "fw_backend"):
                if r.get(k) is not None:
                    setattr(h, k, r[k])
            for k in ("base_established", "base_loopback", "base_icmp", "base_top", "base_docker"):
                if k in r:
                    setattr(h, k, bool(r[k]))
            h.base_portal = True
            if r.get("agent_key_hash") and r.get("agent_id"):
                clash = db.scalar(select(Host).where(Host.agent_id == r["agent_id"], Host.name != h.name))
                if clash is None:
                    h.agent_id, h.agent_key_hash = r["agent_id"], r["agent_key_hash"]
                    h.enrolled_at = _dt(r.get("enrolled_at")) or h.enrolled_at
                    if h.status in (None, "pending"):
                        h.status = "offline"
                else:
                    rep.warn(f"host {h.name}: agent id belongs to host {clash.name}; agent identity not restored")
            elif not h.agent_id:
                why = "not enrolled when the backup was made" if data.get("secrets") else "backup has no secrets"
                rep.warn(f"host {h.name}: no agent key ({why}) - use the enrollment command on its page")
            h.desired_revision = max(int(r.get("desired_revision") or 1), h.desired_revision or 1) + 1
            h.last_change_by = f"{actor.email} (restore)"
            h.assignments.clear()
            db.flush()
            for a in r.get("assignments") or []:
                p = pmap.get(a.get("profile"))
                if p is None:
                    rep.warn(f"host {h.name}: policy '{a.get('profile')}' not found; assignment skipped")
                    continue
                h.assignments.append(HostProfile(
                    profile=p, position=int(a.get("position") or 0), enabled=bool(a.get("enabled", True)),
                    applied_version=int(a.get("applied_version") or p.version),
                    snapshot_json=json.dumps(a.get("snapshot") or []), applied_by=a.get("applied_by") or actor.email,
                    applied_at=_dt(a.get("applied_at")) or utcnow()))
            if "groups" not in sections and r.get("groups"):
                gmap = {g.name: g for g in db.scalars(select(HostGroup))}
                h.groups = [gmap[n] for n in r["groups"] if n in gmap]
        db.flush()
        rep.add("hosts", c, u, d)

    if "groups" in sections:
        c = u = d = 0
        if replace:
            for g in db.scalars(select(HostGroup)):
                db.delete(g)
                d += 1
            db.flush()
        hmap = {h.name: h for h in db.scalars(select(Host))}
        for r in data.get("groups") or []:
            g = db.scalar(select(HostGroup).where(HostGroup.name == r["name"]))
            if g is None:
                g = HostGroup(name=r["name"])
                db.add(g)
                c += 1
            else:
                u += 1
            g.description = r.get("description", "")
            g.hosts = [hmap[n] for n in r.get("hosts") or [] if n in hmap]
            missing = [n for n in r.get("hosts") or [] if n not in hmap]
            if missing:
                rep.warn(f"group {g.name}: hosts not found: {', '.join(missing[:10])}")
        db.flush()
        rep.add("groups", c, u, d)
        c = u = d = 0   # 3.31.0: policy groups
        if replace:
            for g in db.scalars(select(PolicyGroup)):
                db.delete(g)
                d += 1
            db.flush()
        pmap = {p.name: p for p in db.scalars(select(Profile))}
        for r in data.get("policy_groups") or []:
            g = db.scalar(select(PolicyGroup).where(PolicyGroup.name == r["name"]))
            if g is None:
                g = PolicyGroup(name=r["name"])
                db.add(g)
                c += 1
            else:
                u += 1
            g.description = r.get("description", "")
            g.profiles = [pmap[n] for n in r.get("policies") or [] if n in pmap]
            missing = [n for n in r.get("policies") or [] if n not in pmap]
            if missing:
                rep.warn(f"policy group {g.name}: policies not found: {', '.join(missing[:10])}")
        db.flush()
        if c or u or d:
            rep.add("policy groups", c, u, d)

    if "grants" in sections:
        c = d = sk = 0
        if replace:
            d = len(db.scalars(select(AccessGrant)).all())
            db.execute(delete(AccessGrant))
        for r in data.get("grants") or []:
            host_ref = profile_ref = None
            if r.get("host_scope") == "group":
                g = db.scalar(select(HostGroup).where(HostGroup.name == r.get("host")))
                host_ref = g.id if g else None
            elif r.get("host_scope") == "host":
                h = db.scalar(select(Host).where(Host.name == r.get("host")))
                host_ref = h.id if h else None
            if r.get("profile_scope") == "profile":
                p = db.scalar(select(Profile).where(Profile.name == r.get("profile")))
                profile_ref = p.id if p else None
            elif r.get("profile_scope") == "group":
                pg = db.scalar(select(PolicyGroup).where(PolicyGroup.name == r.get("profile")))
                profile_ref = pg.id if pg else None
            if (r.get("host_scope") in ("group", "host") and host_ref is None) or \
                    (r.get("profile_scope") in ("profile", "group") and profile_ref is None):
                rep.warn(f"grant {r.get('subject_kind')}:{r.get('subject_value')}: its host/group/profile is missing; skipped")
                sk += 1
                continue
            dup = db.scalar(select(AccessGrant).where(
                AccessGrant.subject_kind == r["subject_kind"], AccessGrant.subject_value == r["subject_value"],
                AccessGrant.host_scope == r.get("host_scope", "all"), AccessGrant.host_ref == host_ref,
                AccessGrant.profile_scope == r.get("profile_scope", "all"), AccessGrant.profile_ref == profile_ref,
                AccessGrant.level == r.get("level", "view")))
            if dup:
                dup.manage_host = bool(r.get("manage_host"))
                continue
            db.add(AccessGrant(subject_kind=r["subject_kind"], subject_value=r["subject_value"],
                               host_scope=r.get("host_scope", "all"), host_ref=host_ref,
                               profile_scope=r.get("profile_scope", "all"), profile_ref=profile_ref,
                               level=r.get("level", "view"), manage_host=bool(r.get("manage_host")),
                               created_by=r.get("created_by") or actor.email))
            c += 1
        db.flush()
        rep.add("grants", c, 0, d, sk)

    if "sutra" in sections:
        _restore_sutra(db, data.get("sutra") or {}, replace, actor, rep)

    if "boraddo" in sections:
        _restore_boraddo(db, data.get("boraddo") or {}, replace, rep)

    if "shutro" in sections:
        _restore_shutro(db, data.get("shutro") or {}, replace, rep)

    if "events" in sections:
        c = d = 0
        if replace:
            d = len(db.scalars(select(HostEvent.id)).all())
            db.execute(delete(HostEvent))
        hmap = {h.name: h for h in db.scalars(select(Host))}
        for r in data.get("events") or []:
            h = hmap.get(r.get("host"))
            if h is None:
                continue
            db.add(HostEvent(host=h, ts=_dt(r.get("ts")) or utcnow(), type=r.get("type", "event"),
                             severity=r.get("severity", "info"), message=r.get("message", ""),
                             details=r.get("details", ""), actor=r.get("actor", "")))
            c += 1
        db.flush()
        rep.add("events", c, 0, d)
        if not replace:
            rep.warn("events: merge mode appends; restoring the same backup twice duplicates events")

    if "audit" in sections:
        # The audit log is append-only: replace mode never deletes it, and rows already present are skipped.
        c = d = 0
        have = {(_ts(a.ts), a.actor, a.action, a.target) for a in db.scalars(select(AuditLog))}
        for r in data.get("audit") or []:
            if (r.get("ts"), r.get("actor", ""), r.get("action", ""), r.get("target", "")) in have:
                d += 1
                continue
            db.add(AuditLog(ts=_dt(r.get("ts")) or utcnow(), actor=r.get("actor", ""), module=r.get("module", "core"),
                            action=r.get("action", ""), target=r.get("target", ""), details=r.get("details", ""),
                            ip=r.get("ip", "")))
            c += 1
        db.flush()
        rep.lines.append(f"audit: {c} added, {d} already present (the audit log is never deleted)")
    return rep


def _restore_sutra(db: Session, data: dict, replace: bool, actor: User, rep: Report) -> None:
    """IlmAIS AccessHub hosts, host groups and grants (matched by names). Credentials / sessions are untouched."""
    from .models import SutraGrant, SutraHost, SutraHostGroup
    d = 0
    if replace:
        d = len(db.scalars(select(SutraGrant)).all())
        db.execute(delete(SutraGrant))
        for g in db.scalars(select(SutraHostGroup)):
            db.delete(g)
        for h in db.scalars(select(SutraHost)):
            db.delete(h)
        db.flush()
    c = u = 0
    hosts = {h.name.lower(): h for h in db.scalars(select(SutraHost))}
    for r in data.get("hosts") or []:
        h = hosts.get(str(r.get("name", "")).lower())
        if h is None:
            h = SutraHost(name=r["name"], created_by=r.get("created_by") or actor.email)
            db.add(h)
            hosts[h.name.lower()] = h
            c += 1
        else:
            u += 1
        for k in ("address", "protocol", "ssh_port", "rdp_port", "vnc_port", "winbox_port", "telnet_port", "rdp_security", "rdp_ignore_cert",
                  "description", "ssh_host_key"):
            if k in r:
                setattr(h, k, r[k])
    db.flush()
    rep.add("sutra hosts", c, u)
    c = u = 0
    groups = {g.name.lower(): g for g in db.scalars(select(SutraHostGroup))}
    for r in data.get("groups") or []:
        g = groups.get(str(r.get("name", "")).lower())
        if g is None:
            g = SutraHostGroup(name=r["name"])
            db.add(g)
            groups[g.name.lower()] = g
            c += 1
        else:
            u += 1
        g.description = r.get("description", "")
        g.hosts = [hosts[n.lower()] for n in r.get("hosts") or [] if n.lower() in hosts]
    db.flush()
    rep.add("sutra groups", c, u)
    c = sk = 0
    for r in data.get("grants") or []:
        scope, ref = r.get("host_scope", "all"), None
        if scope in ("group", "host"):
            obj = (groups if scope == "group" else hosts).get(str(r.get("ref") or "").lower())
            if obj is None:
                rep.warn(f"sutra grant {r.get('subject_kind')}:{r.get('subject_value')}: {scope} '{r.get('ref')}' missing; skipped")
                sk += 1
                continue
            ref = obj.id
        dup = db.scalar(select(SutraGrant).where(
            SutraGrant.subject_kind == r["subject_kind"], SutraGrant.subject_value == r["subject_value"],
            SutraGrant.host_scope == scope, SutraGrant.host_ref == ref, SutraGrant.level == r.get("level", "connect")))
        if dup:
            dup.protocols = r.get("protocols") or dup.protocols
            continue
        db.add(SutraGrant(subject_kind=r["subject_kind"], subject_value=r["subject_value"], host_scope=scope,
                          host_ref=ref, level=r.get("level", "connect"), protocols=r.get("protocols") or "ssh,rdp,vnc",
                          created_by=r.get("created_by") or actor.email))
        c += 1
    db.flush()
    rep.add("sutra grants", c, 0, d, sk)


def _restore_boraddo(db: Session, data: dict, replace: bool, rep: Report) -> None:
    """Numbers (matched by number) and change requests (matched by requester + time; merge never duplicates)."""
    from .models import BoraddoNumber, BoraddoRequest, BoraddoRequestItem
    d = 0
    if replace:
        d = len(db.scalars(select(BoraddoNumber.id)).all())
        db.execute(delete(BoraddoRequestItem))
        db.execute(delete(BoraddoRequest))
        db.execute(delete(BoraddoNumber))
        db.flush()
    have = {r.number: r for r in db.scalars(select(BoraddoNumber))}
    c = u = 0
    for r in data.get("numbers") or []:
        num = str(r.get("number", ""))
        if not num:
            continue
        row = have.get(num)
        if row is None:
            row = BoraddoNumber(number=num, prefix=r.get("prefix") or num[:5])
            db.add(row)
            have[num] = row
            c += 1
        else:
            u += 1
        row.status, row.client, row.status_by = r.get("status", "free"), r.get("client", ""), r.get("status_by", "")
        row.remarks, row.updated_by = r.get("remarks", ""), r.get("updated_by", "")
        row.channel, row.shortcode = str(r.get("channel") or ""), str(r.get("shortcode") or "")
        for k in ("cdr_name", "rate", "address", "credit_limit", "history"):
            setattr(row, k, str(r.get(k) or ""))
        if r.get("category"):
            row.category = str(r["category"])[:32]
        rd = r.get("rec_date")
        row.rec_date = dt.date.fromisoformat(rd[:10]) if rd else None
        on = r.get("status_on")
        row.status_on = dt.date.fromisoformat(on[:10]) if on else None
        row.updated_at = _dt(r.get("updated_at")) or utcnow()
    db.flush()
    rep.add("boraddo numbers", c, u, d)
    if replace:  # the plain Free rows went with the delete: let the worker generate the pools again
        from .core import set_setting
        set_setting(db, "boraddo_generated", "[]")
    seen = {(q.requested_by, _ts(q.created_at)) for q in db.scalars(select(BoraddoRequest))}
    c = sk = 0
    for r in data.get("requests") or []:
        if (r.get("requested_by"), r.get("created_at")) in seen:
            sk += 1
            continue
        q = BoraddoRequest(created_at=_dt(r.get("created_at")) or utcnow(), decided_at=_dt(r.get("decided_at")),
                           **{k: r.get(k) for k in ("requested_by", "source", "status", "fields_json",
                                                    "requested_fields_json", "note", "count", "first_number",
                                                    "last_number", "decided_by", "decision_note") if r.get(k) is not None})
        for num, vals, before, after in r.get("items") or []:
            q.items.append(BoraddoRequestItem(number=num, values_json=vals or "{}", before_json=before or "{}",
                                              after_json=after or ""))
        db.add(q)
        c += 1
    db.flush()
    rep.add("boraddo requests", c, 0, 0, sk)


# ---------------------------------------------------------------- IlmAIS TeamFlow (3.23.0)
_SH_TASK = ("stakeholder", "agenda", "status", "matrix", "weight", "details", "additional_info", "reference", "start_at", "deadline",
            "reminder_at", "reminder_state", "lead_only", "position", "created_at", "created_by", "updated_at", "updated_by",
            "completed_at")
_SH_DT = {"start_at", "deadline", "reminder_at", "created_at", "updated_at", "completed_at", "at", "edited_at", "last_sent"}


def _row(obj, keys) -> dict:
    return {k: (_ts(getattr(obj, k)) if k in _SH_DT else getattr(obj, k)) for k in keys}


def _export_shutro(db: Session) -> dict:
    from .models import ShChange, ShDigest, ShStakeholder, ShTask, ShUpdate, ShWidget
    emails = {u.id: u.email for u in db.scalars(select(User))}
    ups, chs = {}, {}
    for x in db.scalars(select(ShUpdate).order_by(ShUpdate.id)):
        ups.setdefault(x.task_id, []).append(_row(x, ("body", "created_at", "created_by", "edited_at", "edited_by")))
    for x in db.scalars(select(ShChange).order_by(ShChange.id)):
        chs.setdefault(x.task_id, []).append(_row(x, ("at", "by", "kind", "field", "old", "new")))
    return {
        "stakeholders": [_row(x, ("name", "description", "description2", "description3", "description4", "source", "active")) for x in
                         db.scalars(select(ShStakeholder).order_by(ShStakeholder.name))],
        "tasks": [{"id": t.id, **_row(t, _SH_TASK), "lead": emails.get(t.lead_id, ""),
                   "coleads": [u.email for u in t.coleads],
                   "updates": ups.get(t.id, []), "changes": chs.get(t.id, [])}
                  for t in db.scalars(select(ShTask).order_by(ShTask.id))],
        "widgets": [{"user": emails.get(w.user_id, ""), **_row(w, ("title", "group_by", "scope", "show_done", "sort",
                                                                   "width", "height", "position"))}
                    for w in db.scalars(select(ShWidget).order_by(ShWidget.id))],
        "digests": [{**_row(g, ("name", "enabled", "to_addrs", "cc_addrs", "bcc_addrs", "statuses", "matrices",
                                "stakeholders", "days", "at_time", "last_sent", "created_by")),
                     "leads": [emails[int(i)] for i in (g.lead_ids or "").split(",") if i.strip().isdigit()
                               and int(i) in emails]}
                    for g in db.scalars(select(ShDigest).order_by(ShDigest.id))],
    }


def _restore_shutro(db: Session, data: dict, replace: bool, rep: Report) -> None:
    """Tasks keep their Taskid (row id). Merge: a task whose id is taken by a different task (other creator or
    creation time) is skipped; the same task is updated, its updates and history replaced from the backup."""
    from .models import ShChange, ShDigest, ShStakeholder, ShTask, ShUpdate, ShWidget
    users = {u.email: u for u in db.scalars(select(User))}
    d = 0
    if replace:
        d = len(db.scalars(select(ShTask.id)).all())
        for m in (ShChange, ShUpdate, ShTask, ShWidget, ShDigest, ShStakeholder):
            db.execute(delete(m))
        db.flush()
    have = {x.name: x for x in db.scalars(select(ShStakeholder))}
    c = u = 0
    for r in data.get("stakeholders") or []:
        name = str(r.get("name") or "").strip()
        if not name:
            continue
        x = have.get(name)
        if x is None:
            x = ShStakeholder(name=name)
            db.add(x)
            have[name] = x
            c += 1
        else:
            u += 1
        x.description, x.source, x.active = r.get("description") or "", r.get("source") or "manual", bool(r.get("active", True))
        for k in ("description2", "description3", "description4"):   # 2 / 3: not in backups before 3.57.0, 4: before 3.58.0
            if k in r:
                setattr(x, k, r[k] or "")
    db.flush()
    rep.add("shutro stakeholders", c, u)
    c = u = sk = 0
    for r in data.get("tasks") or []:
        tid = int(r.get("id") or 0)
        t = db.get(ShTask, tid) if tid else None
        if t is not None and (t.created_by != r.get("created_by") or _ts(t.created_at) != r.get("created_at")):
            sk += 1
            rep.warn(f"shutro: T-{tid:05d} is a different task here; the backup's task was skipped")
            continue
        if t is None:
            t = ShTask(id=tid) if tid else ShTask()
            db.add(t)
            c += 1
        else:
            u += 1
            db.execute(delete(ShUpdate).where(ShUpdate.task_id == t.id))
            db.execute(delete(ShChange).where(ShChange.task_id == t.id))
        for k in _SH_TASK:
            v = r.get(k)
            if k in _SH_DT:
                v = _dt(v)
            if v is not None or k in ("weight", "start_at", "deadline", "reminder_at", "completed_at"):
                setattr(t, k, v)
        lead = users.get(r.get("lead") or "")
        t.lead_id = lead.id if lead else None
        t.coleads = [users[e] for e in (r.get("coleads") or []) if e in users]   # 3.38.0
        if r.get("lead") and not lead:
            rep.warn(f"shutro: lead {r.get('lead')} of T-{tid:05d} is not a user here; the task has no lead")
        db.flush()
        for x in r.get("updates") or []:
            db.add(ShUpdate(task_id=t.id, body=x.get("body") or "", created_at=_dt(x.get("created_at")) or utcnow(),
                            created_by=x.get("created_by") or "", edited_at=_dt(x.get("edited_at")),
                            edited_by=x.get("edited_by") or ""))
        for x in r.get("changes") or []:
            db.add(ShChange(task_id=t.id, at=_dt(x.get("at")) or utcnow(), by=x.get("by") or "", kind=x.get("kind") or "field",
                            field=x.get("field") or "", old=x.get("old") or "", new=x.get("new") or ""))
    db.flush()
    rep.add("shutro tasks", c, u, d, sk)
    c = sk = 0
    mine = {(w.user_id, w.title) for w in db.scalars(select(ShWidget))}
    for r in data.get("widgets") or []:
        usr = users.get(r.get("user") or "")
        if usr is None or (usr.id, r.get("title", "")) in mine:
            sk += 1
            continue
        db.add(ShWidget(user_id=usr.id, **{k: r[k] for k in ("title", "group_by", "scope", "show_done", "sort", "width",
                                                              "height", "position") if k in r}))
        c += 1
    rep.add("shutro widgets", c, 0, 0, sk)
    c = u = 0
    digs = {g.name: g for g in db.scalars(select(ShDigest))}
    for r in data.get("digests") or []:
        g = digs.get(r.get("name") or "")
        if g is None:
            g = ShDigest(name=r.get("name") or "Task list")
            db.add(g)
            c += 1
        else:
            u += 1
        for k in ("enabled", "to_addrs", "cc_addrs", "bcc_addrs", "statuses", "matrices", "stakeholders", "days",
                  "at_time", "created_by"):
            if k in r:
                setattr(g, k, r[k])
        g.last_sent = _dt(r.get("last_sent"))
        g.lead_ids = ",".join(str(users[e].id) for e in r.get("leads") or [] if e in users)
    db.flush()
    rep.add("shutro schedules", c, u)
