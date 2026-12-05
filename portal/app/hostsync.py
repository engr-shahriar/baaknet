"""One host list for Baak Songjom and Baakkalap, matched by IP address (setting `host_sync`).

  off    each module keeps its own host list (default before 3.7.0)
  names  hosts with the same IP get the same name in both modules: a rename in one module follows in the other
  full   names, plus a host added in one module is added to the other one
         (Baak Songjom -> Baakkalap: an SSH host; Baakkalap -> Baak Songjom: a host awaiting its agent)

Only the name and the host itself are shared. Groups, policies, access grants, ports and credentials stay separate
per module. The worker runs `sync()` every cycle; hosts that share their IP with another host in the same module
(or whose Baakkalap address is a DNS name) are left alone.
"""
from __future__ import annotations

import ipaddress
import json
import logging

from sqlalchemy import select
from sqlalchemy.orm import Session

from .core import audit, get_setting, set_setting
from .models import Host, SutraHost

log = logging.getLogger("baaknet.hostsync")
MODES = ("off", "names", "full")


def _ip(value: str) -> str:
    try:
        return str(ipaddress.ip_address((value or "").strip()))
    except ValueError:
        return ""


def _by_ip(rows, attr: str) -> dict[str, list]:
    out: dict[str, list] = {}
    for r in rows:
        ip = _ip(getattr(r, attr))
        if ip:
            out.setdefault(ip, []).append(r)
    return out


def sync(db: Session, mode: str | None = None) -> dict:
    """Make the two host lists agree; returns counts. Commits only when something changed."""
    from .modules.ruddho.routes import NAME_RE as R_NAME, new_enroll_token
    from .modules.sutra.routes import NAME_RE as S_NAME
    mode = mode or get_setting(db, "host_sync") or "off"
    rep = {"renamed": 0, "added_sutra": 0, "added_ruddho": 0, "skipped": []}
    if mode not in ("names", "full"):
        return rep
    try:
        last = json.loads(get_setting(db, "host_sync_names") or "{}")
    except ValueError:
        last = {}
    r_hosts = db.scalars(select(Host)).all()
    s_hosts = db.scalars(select(SutraHost)).all()
    r_names = {h.name for h in r_hosts}
    s_names = {h.name for h in s_hosts}
    R, S = _by_ip(r_hosts, "ip"), _by_ip(s_hosts, "address")
    changed = False

    def rename(obj, new: str, names: set, ok, module: str) -> bool:
        nonlocal changed
        if not ok.match(new) or new in names:
            rep["skipped"].append(f"{module}: cannot rename {obj.name} to {new} (name not allowed or taken)")
            return False
        names.discard(obj.name)
        audit(db, "host sync", f"{module}.host.rename", obj.name, f"renamed to {new} (same IP in the other module)", module=module)
        obj.name = new
        names.add(new)
        rep["renamed"] += 1
        changed = True
        return True

    for ip in sorted(set(R) & set(S)):
        if len(R[ip]) != 1 or len(S[ip]) != 1:
            continue
        r, s = R[ip][0], S[ip][0]
        if r.name != s.name:
            before = last.get(ip)
            if before == r.name:          # renamed in Baakkalap since the last sync
                rename(r, s.name, r_names, R_NAME, "ruddho")
            else:                         # renamed in Baak Songjom (or first sync: Baak Songjom's name wins)
                rename(s, r.name, s_names, S_NAME, "sutra")
        if r.name == s.name and last.get(ip) != r.name:
            last[ip] = r.name
            changed = True

    if mode == "full":
        for ip in sorted(set(R) - set(S)):
            if len(R[ip]) != 1:
                continue
            r = R[ip][0]
            if not S_NAME.match(r.name) or r.name in s_names:
                rep["skipped"].append(f"Baakkalap: cannot add {r.name} ({ip}): name not allowed or taken")
                continue
            db.add(SutraHost(name=r.name, address=ip, protocol="ssh", description=r.description[:255],
                             created_by="host sync (Baak Songjom)"))
            audit(db, "host sync", "sutra.host.create", r.name, f"{ip}, from Baak Songjom", module="sutra")
            s_names.add(r.name)
            last[ip] = r.name
            rep["added_sutra"] += 1
            changed = True
        for ip in sorted(set(S) - set(R)):
            if len(S[ip]) != 1:
                continue
            s = S[ip][0]
            if not R_NAME.match(s.name) or s.name in r_names:
                rep["skipped"].append(f"Baak Songjom: cannot add {s.name} ({ip}): name not allowed or taken")
                continue
            h = Host(name=s.name, ip=ip, description=s.description[:255], created_by="host sync (Baakkalap)")
            new_enroll_token(h)   # nobody knows this token: "Generate enrollment command" on the host page makes one
            db.add(h)
            audit(db, "host sync", "ruddho.host.create", s.name, f"{ip}, from Baakkalap (awaiting agent)", module="ruddho")
            r_names.add(s.name)
            last[ip] = s.name
            rep["added_ruddho"] += 1
            changed = True

    skipped = json.dumps(sorted(set(rep["skipped"]))[:50])
    if skipped != (get_setting(db, "host_sync_skipped") or "[]"):
        set_setting(db, "host_sync_skipped", skipped)   # shown under the setting
        changed = True
    if changed:
        set_setting(db, "host_sync_names", json.dumps(last))
        db.commit()
        log.info("host sync (%s): %s", mode, {k: v for k, v in rep.items() if k != "skipped"})
    for msg in rep["skipped"]:
        log.debug("host sync: %s", msg)
    return rep
