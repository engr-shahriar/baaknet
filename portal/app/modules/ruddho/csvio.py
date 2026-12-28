"""CSV export / import of hosts, host groups and whitelist profiles (spreadsheet friendly).

hosts.csv     name, ip, description, groups, profiles, baseline_drop, accept_established, accept_loopback, accept_icmp
              groups   = "Softswitches;Dhaka"         (created if missing, needs ruddho.access.manage)
              profiles = "Web Servers;!Customer SIP"  (in order; "!" = applied but disabled on this host)
groups.csv    name, description, hosts            hosts = "web-01;web-02"
profiles.csv  profile, description, enabled, table, chain, src, sport, dst, in_iface, out_iface, protocol, dport, date, reference, raw, firewall
              one row per rule; a profile without rules = one row with empty rule columns;
              raw = a raw rule as a whole iptables / nft command (3.48.0; it wins over the other columns)
              firewall = iptables (also when empty) | nftables | ufw (3.62.0); read from the policy's first row; an existing
              policy never changes its type
hosts.csv also has "firewall" (3.62.0): empty = leave as it is; a switch that needs a confirmation is made on the host page only
Lists inside a cell are separated by ";" (or "|"). Booleans: yes/no, true/false, 1/0.
"""
from __future__ import annotations

import csv
import re
import os
import io
import json

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import Host, HostGroup, HostProfile, Profile, ProfileRule, User, utcnow
from .access import Access
from .approvals import begin_change, drop_if_empty, record_change
from . import fwbackend as fwb
from .rawrule import command
from .rules import RuleError, make_slug, profile_snapshot, validate_rule

COLUMNS = {
    "hosts": ["name", "ip", "description", "groups", "profiles", "baseline_drop", "accept_established",
              "accept_loopback", "accept_icmp", "firewall"],
    "groups": ["name", "description", "hosts"],
    "profiles": ["profile", "description", "enabled", "table", "chain", "src", "src_countries", "sport", "dst",
                 "in_iface", "out_iface", "protocol", "dport", "action", "date", "reference", "raw", "firewall"],
    "scripts": ["name", "description", "timeout", "script"],   # 3.22.0: preset scripts (script = the whole body)
}


# The UI calls profiles "policies" (v2.0): files use the new names, old names still import.
HEADER_OUT = {"profile": "policy", "profiles": "policies"}
HEADER_IN = {"policy": "profile", "policies": "profiles", "src_geo": "src_countries", "countries": "src_countries",
             "target": "action", "jump": "action", "command": "raw", "iptables": "raw", "backend": "firewall",
             "firewall_type": "firewall"}


def _yn(v: bool) -> str:
    return "yes" if v else "no"


def _bool(v, default=True) -> bool:
    s = str(v or "").strip().lower()
    if not s:
        return default
    return s in ("1", "yes", "y", "true", "on", "enabled")


def _list(v) -> list[str]:
    return [x.strip() for x in str(v or "").replace("|", ";").split(";") if x.strip()]


def _csv(rows: list[list], header: list[str]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow([HEADER_OUT.get(c, c) for c in header])
    w.writerows(rows)
    return "﻿" + buf.getvalue()  # BOM: Excel opens UTF-8 correctly


# ------------------------------------------------------------------ export
def export_csv(kind: str, acc: Access, db: Session, ids: set[int] | None = None, group_id: int | None = None) -> str:
    if kind == "hosts":
        hosts = acc.visible_hosts()
        if group_id:
            g = db.get(HostGroup, group_id)
            members = {h.id for h in g.hosts} if g else set()
            hosts = [h for h in hosts if h.id in members]
        if ids:
            hosts = [h for h in hosts if h.id in ids]
        rows = [[h.name, h.ip, h.description, ";".join(g.name for g in h.groups),
                 ";".join(("" if a.enabled else "!") + a.profile.name
                          for a in sorted(h.assignments, key=lambda a: (a.position, a.id))),
                 h.baseline_drop, _yn(h.base_established), _yn(h.base_loopback), _yn(h.base_icmp),
                 h.fw_backend or "iptables"] for h in hosts]
        return _csv(rows, COLUMNS["hosts"])
    if kind == "groups":
        visible = {h.id for h in acc.visible_hosts()}
        groups = db.scalars(select(HostGroup).order_by(HostGroup.name)).all()
        if ids:
            groups = [g for g in groups if g.id in ids]
        rows = [[g.name, g.description, ";".join(h.name for h in g.hosts if h.id in visible)] for g in groups]
        return _csv(rows, COLUMNS["groups"])
    if kind == "profiles":
        profiles = acc.visible_profiles()
        if ids:
            profiles = [p for p in profiles if p.id in ids]
        rows = []
        for p in profiles:
            if not p.rules:
                rows.append([p.name, p.description, _yn(p.enabled)] + [""] * 14 + [fwb.of_policy(p)])
            for r in p.rules:
                rows.append([p.name, p.description, _yn(p.enabled), r.table_name, r.chain, r.src, r.src_geo or "", r.sport, r.dst,
                             r.in_iface, r.out_iface, r.protocol, r.dport, r.target or "ACCEPT", r.rule_date.isoformat(),
                             r.reference, command(r.table_name, r.chain, r.raw, fwb.of_policy(p)) if r.raw else "",
                             fwb.of_policy(p)])
        return _csv(rows, COLUMNS["profiles"])
    if kind == "scripts":
        from ...models import RuddhoScript
        if not {"ruddho.scripts.manage", "ruddho.scripts.run"} & acc.perms:
            raise ValueError("Exporting preset scripts needs ruddho.scripts.manage or ruddho.scripts.run.")
        scripts = db.scalars(select(RuddhoScript).order_by(RuddhoScript.name)).all()
        if ids:
            scripts = [s for s in scripts if s.id in ids]
        return _csv([[s.name, s.description, s.timeout, s.body] for s in scripts], COLUMNS["scripts"])
    raise ValueError("unknown export type")


# ------------------------------------------------------------------ import
def detect_kind(header: list[str]) -> str | None:
    h = {c.strip().lower() for c in header}
    if "profile" in h and "src" in h:
        return "profiles"
    if "ip" in h and "name" in h:
        return "hosts"
    if "hosts" in h and "name" in h:
        return "groups"
    if "script" in h and "name" in h:
        return "scripts"
    return None


class ImportReport:
    def __init__(self, kind: str):
        self.kind, self.created, self.updated, self.skipped = kind, 0, 0, 0
        self.messages: list[str] = []

    def msg(self, line: int, text: str):
        if len(self.messages) < 100:
            self.messages.append(f"line {line}: {text}")

    @property
    def summary(self) -> str:
        label = {"profiles": "policies"}.get(self.kind, self.kind)  # UI word since 2.0
        return f"{label}: {self.created} created, {self.updated} updated, {self.skipped} skipped"


def read_rows(text: str) -> tuple[list[str], list[dict]]:
    text = text.lstrip("﻿")
    sample = text[:4096]
    try:
        dialect = csv.Sniffer().sniff(sample, delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    header = [HEADER_IN.get(c.strip().lower(), c.strip().lower()) for c in (reader.fieldnames or [])]
    reader.fieldnames = header
    return header, [{k: (v or "").strip() for k, v in row.items() if k} for row in reader]


def import_csv(text: str, mode: str, user: User, db: Session, kind: str | None = None,
               new_groups: set[str] | None = None) -> ImportReport:
    """mode: add (skip existing) | update (add + update existing). Caller commits or rolls back (dry run).
    new_groups: names of groups that did not exist before this import started (a hosts file imported in the same go
    may have created them): a groups file fills them in even in mode 'add'."""
    header, rows = read_rows(text)
    kind = kind or detect_kind(header)
    if kind not in COLUMNS:
        raise ValueError("Cannot tell what the CSV contains. Use the header row of an exported file "
                         "(hosts: name,ip,...; groups: name,description,hosts; policies: policy,...,src,...).")
    acc = Access(user, db)
    rep = ImportReport(kind)
    update = mode == "update"
    if kind == "profiles":
        _import_profiles(rows, update, acc, user, db, rep)
    elif kind == "hosts":
        _import_hosts(rows, update, acc, user, db, rep)
    elif kind == "scripts":
        _import_scripts(rows, update, acc, user, db, rep)
    else:
        _import_groups(rows, update, acc, user, db, rep, new_groups or set())
    return rep


def _import_profiles(rows, update, acc: Access, user: User, db: Session, rep: ImportReport):
    grouped: dict[str, list[tuple[int, dict]]] = {}
    for i, r in enumerate(rows, 2):
        if r.get("profile"):
            grouped.setdefault(r["profile"], []).append((i, r))
    can_create = "ruddho.profiles.create" in acc.perms
    for name, items in grouped.items():
        line = items[0][0]
        p = db.scalar(select(Profile).where(Profile.name == name))
        if p is not None and not update:
            rep.skipped += 1
            rep.msg(line, f"policy '{name}' exists (mode 'add only')")
            continue
        if p is None and not can_create:
            rep.skipped += 1
            rep.msg(line, f"policy '{name}': you may not create policies (ruddho.profiles.create)")
            continue
        if p is not None and not acc.can_edit_profile(p):
            rep.skipped += 1
            rep.msg(line, f"policy '{name}': you may not edit it")
            continue
        try:   # 3.62.0: firewall type
            backend = fwb.norm_backend(items[0][1].get("firewall", ""), fwb.of_policy(p) if p is not None else "iptables")
            if p is not None and backend != fwb.of_policy(p):
                raise RuleError(f"it is made for {fwb.of_policy(p)} and a policy never changes its firewall type; use a new policy name")
        except RuleError as exc:
            rep.skipped += 1
            rep.msg(line, f"policy '{name}': {exc}")
            continue
        rules, bad = [], False
        for i, r in items:
            if not r.get("src") and not r.get("dport") and not r.get("protocol") and not r.get("src_countries") and not r.get("raw"):
                continue  # profile-only row
            try:
                rules.append(validate_rule({"table_name": r.get("table") or "filter", "chain": (r.get("chain") or "INPUT").upper(),
                                            "src": r.get("src", ""), "src_geo": r.get("src_countries", ""), "sport": r.get("sport", ""), "dst": r.get("dst", ""),
                                            "protocol": r.get("protocol") or "tcp", "dport": r.get("dport", ""),
                                            "in_iface": r.get("in_iface", ""), "out_iface": r.get("out_iface", ""),
                                            "rule_date": r.get("date", ""), "target": r.get("action", ""), "raw": r.get("raw", ""),
                                            # a reference is required for every rule; old CSV files may have none
                                            "reference": r.get("reference", "").strip()
                                            or f"CSV import by {user.email.split('@')[0]}"}, backend))
            except RuleError as exc:
                rep.msg(i, f"policy '{name}': {exc}")
                bad = True
        if bad:
            rep.skipped += 1
            rep.msg(line, f"policy '{name}' not imported because of the errors above")
            continue
        if p is None:
            try:
                slug = make_slug(name)
            except RuleError as exc:
                rep.skipped += 1
                rep.msg(line, f"policy '{name}': {exc}")
                continue
            if db.scalar(select(Profile).where(Profile.slug == slug)):
                rep.skipped += 1
                rep.msg(line, f"policy '{name}': chain id {slug} is used by another policy")
                continue
            p = Profile(name=name, slug=slug, backend=backend, created_by=user.email, updated_by=user.email)
            db.add(p)
            rep.created += 1
        else:
            p.version += 1
            rep.updated += 1
        first = items[0][1]
        p.description = first.get("description", p.description or "")[:255]
        p.enabled = _bool(first.get("enabled"), True)
        p.updated_by, p.updated_at = user.email, utcnow()
        p.rules.clear()
        for k, vals in enumerate(rules, 1):
            rule = ProfileRule(position=k, created_by=user.email)
            for key, v in vals.items():
                setattr(rule, key, v)
            p.rules.append(rule)
        db.flush()


SCRIPT_FILE_EXT = (".csv",)   # any other file is one script (3.22.2)


def script_row_from_file(filename: str, text: str) -> dict:
    """3.22.2: a .sh / .txt / .md / .py / any text file becomes one preset script. Name = the file name without
    its extension; description = the script's first comment line (or the .md title); a .md file gives the first
    fenced code block when it has one; timeout 60 s (change it on the script afterwards)."""
    if "\x00" in text:
        raise ValueError("not a text file")
    base = os.path.basename(filename.replace("\\", "/"))
    stem, ext = os.path.splitext(base)
    name = re.sub(r"[^A-Za-z0-9 ._-]+", "-", stem).strip(" .-_")[:64] or "script"
    if not name[0].isalnum():
        name = "s" + name[:63]
    body = text.replace("\r\n", "\n").replace("\r", "\n")
    desc = ""
    if ext.lower() in (".md", ".markdown"):
        m = re.search(r"^```[^\n]*\n(.*?)^```", body, re.S | re.M)
        title = re.search(r"^#{1,6}\s+(.+)$", body, re.M)
        desc = title.group(1).strip() if title else ""
        if m:
            body = m.group(1)
    if not desc:
        for line in body.split("\n")[:15]:
            t = line.strip()
            if t.startswith("#!") or not t:
                continue
            if t.startswith(("#", "//", "--", "REM ")):
                desc = t.lstrip("#/- ").removeprefix("REM ").strip()
                break
            break
    desc = desc or f"Uploaded from {base}"
    return {"name": name, "description": desc[:255], "timeout": "60", "script": body.strip("\n")}


def import_script_file(filename: str, text: str, mode: str, user: User, db: Session) -> ImportReport:
    rep = ImportReport("scripts")
    _import_scripts([script_row_from_file(filename, text)], mode == "update", Access(user, db), user, db, rep)
    rep.messages = [m.removeprefix("line 2: ") for m in rep.messages]
    return rep


def _import_scripts(rows, update, acc: Access, user: User, db: Session, rep: ImportReport):
    """3.22.0: preset scripts. name, description, timeout (seconds), script (the body, line breaks kept)."""
    from sqlalchemy import func
    from ...models import RuddhoScript
    from .routes import NAME_RE, SCRIPT_TIMEOUTS
    if "ruddho.scripts.manage" not in acc.perms:
        raise ValueError("Importing preset scripts needs the permission ruddho.scripts.manage.")
    seen = set()
    for i, r in enumerate(rows, 2):
        name, body = r.get("name", "").strip(), (r.get("script") or "").replace("\r\n", "\n").strip("\n")
        if not name:
            continue
        if not NAME_RE.match(name):
            rep.skipped += 1
            rep.msg(i, f"script '{name}': name may have letters, digits, space, dot, dash, underscore (max 64)")
            continue
        if name.lower() in seen:
            rep.skipped += 1
            rep.msg(i, f"script '{name}' is twice in the file")
            continue
        seen.add(name.lower())
        if not body.strip() or len(body) > 60000:
            rep.skipped += 1
            rep.msg(i, f"script '{name}': the script is empty or longer than 60,000 characters")
            continue
        try:
            timeout = int(r.get("timeout") or 60)
        except ValueError:
            timeout = 60
        if timeout not in SCRIPT_TIMEOUTS:
            rep.msg(i, f"script '{name}': stop after {timeout} s is not offered; using "
                       f"{min(SCRIPT_TIMEOUTS, key=lambda t: abs(t - timeout))} s")
            timeout = min(SCRIPT_TIMEOUTS, key=lambda t: abs(t - timeout))
        sc = db.scalar(select(RuddhoScript).where(func.lower(RuddhoScript.name) == name.lower()))
        if sc is not None and not update:
            rep.skipped += 1
            rep.msg(i, f"script '{name}' exists (mode 'add only')")
            continue
        if sc is None:
            sc = RuddhoScript(name=name, body=body, created_by=user.email)
            db.add(sc)
            rep.created += 1
        else:
            rep.updated += 1
        sc.description, sc.body, sc.timeout = (r.get("description") or "")[:255], body, timeout
        sc.updated_by, sc.updated_at = user.email, utcnow()
        db.flush()


def _import_groups(rows, update, acc: Access, user: User, db: Session, rep: ImportReport, new_groups: set[str]):
    if "ruddho.access.manage" not in acc.perms:
        raise ValueError("Importing host groups needs the permission ruddho.access.manage.")
    hmap = {h.name: h for h in db.scalars(select(Host))}
    for i, r in enumerate(rows, 2):
        name = r.get("name", "")
        if not name:
            continue
        g = db.scalar(select(HostGroup).where(HostGroup.name == name))
        if g is not None and not update and name not in new_groups:
            rep.skipped += 1
            rep.msg(i, f"group '{name}' exists (mode 'add only')")
            continue
        if g is None or name in new_groups:
            new_groups.discard(name)
            if g is None:
                g = HostGroup(name=name[:64])
                db.add(g)
            rep.created += 1
        else:
            rep.updated += 1
        g.description = r.get("description", "")[:255]
        names = _list(r.get("hosts"))
        missing = [n for n in names if n not in hmap]
        if missing:
            rep.msg(i, f"group '{name}': unknown hosts {', '.join(missing[:10])}")
        g.hosts = [hmap[n] for n in names if n in hmap]
        db.flush()


def _import_hosts(rows, update, acc: Access, user: User, db: Session, rep: ImportReport):
    import ipaddress
    from .routes import NAME_RE, new_enroll_token
    can_create = "ruddho.hosts.manage" in acc.perms
    can_groups = "ruddho.access.manage" in acc.perms
    pmap = {p.name: p for p in db.scalars(select(Profile))}
    for i, r in enumerate(rows, 2):
        name, ip = r.get("name", ""), r.get("ip", "")
        if not name:
            continue
        if not NAME_RE.match(name):
            rep.skipped += 1
            rep.msg(i, f"'{name}': invalid host name")
            continue
        try:
            ipaddress.ip_address(ip)
        except ValueError:
            rep.skipped += 1
            rep.msg(i, f"'{name}': invalid IP '{ip}'")
            continue
        h = db.scalar(select(Host).where(Host.name == name))
        if h is not None and not update:
            rep.skipped += 1
            rep.msg(i, f"host '{name}' exists (mode 'add only')")
            continue
        if h is None:
            if not can_create:
                rep.skipped += 1
                rep.msg(i, f"host '{name}': you may not add hosts (ruddho.hosts.manage)")
                continue
            h = Host(name=name, ip=ip, created_by=user.email)
            new_enroll_token(h)
            db.add(h)
            db.flush()
            rep.created += 1
            changed = True
        else:
            if not acc.can_manage_host(h):
                rep.skipped += 1
                rep.msg(i, f"host '{name}': you may not change it")
                continue
            rep.updated += 1
            changed = False
            begin_change(db, h, user)  # held for approval when the user's role needs it
        h.ip = ip
        h.description = r.get("description", h.description or "")[:255]
        mode = (r.get("baseline_drop") or h.baseline_drop or "auto").lower()
        new_base = (mode if mode in ("auto", "always", "off") else "auto", _bool(r.get("accept_established"), True),
                    _bool(r.get("accept_loopback"), True), _bool(r.get("accept_icmp"), False))
        if new_base != (h.baseline_drop, h.base_established, h.base_loopback, h.base_icmp):
            h.baseline_drop, h.base_established, h.base_loopback, h.base_icmp = new_base
            changed = True
        if r.get("groups"):
            if can_groups:
                gs = []
                for gname in _list(r["groups"]):
                    g = db.scalar(select(HostGroup).where(HostGroup.name == gname))
                    if g is None:
                        g = HostGroup(name=gname[:64])
                        db.add(g)
                        db.flush()
                    gs.append(g)
                h.groups = gs
            else:
                rep.msg(i, f"host '{name}': groups ignored (needs ruddho.access.manage)")
        pos = max([a.position for a in h.assignments] or [0])
        for item in _list(r.get("profiles")):
            enabled = not item.startswith("!")
            pname = item.lstrip("!").strip()
            p = pmap.get(pname)
            if p is None:
                rep.msg(i, f"host '{name}': policy '{pname}' not found")
                continue
            if not acc.can_apply(h, p):
                rep.msg(i, f"host '{name}': you may not apply '{pname}'")
                continue
            a = next((x for x in h.assignments if x.profile_id == p.id), None)
            if a is None:
                if not p.rules:
                    rep.msg(i, f"host '{name}': policy '{pname}' has no rules; not applied")
                    continue
                pos += 1
                h.assignments.append(HostProfile(profile=p, position=pos, enabled=enabled,
                                                 applied_version=p.version,
                                                 snapshot_json=json.dumps(profile_snapshot(p)),
                                                 applied_by=user.email))
                changed = True
            elif a.enabled != enabled:
                a.enabled = enabled
                changed = True
        if r.get("firewall"):   # 3.62.0, after the policies: the check looks at them
            try:
                new = fwb.norm_backend(r["firewall"])
                if new != (h.fw_backend or "iptables"):
                    db.flush()
                    stop, warn = fwb.switch_check(h, new)
                    if h.agent_id and (stop or warn):
                        rep.msg(i, f"host '{name}': firewall type not changed to {new}, do it on the host page: {' '.join(stop + warn)}")
                    elif stop:
                        rep.msg(i, f"host '{name}': firewall type not changed to {new}: {' '.join(stop)}")
                    else:
                        h.fw_backend, changed = new, True
            except RuleError as exc:
                rep.msg(i, f"host '{name}': {exc}")
        if changed:
            record_change(db, h, f"{user.email} (CSV import)", "CSV import: host settings / policies")
        else:
            drop_if_empty(db, h)
        db.flush()
