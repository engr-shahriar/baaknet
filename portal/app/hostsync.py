"""One host list for IlmAIS Fortify and IlmAIS AccessHub, matched by IP address (setting `host_sync`).

  off    each module keeps its own host list (default before 3.7.0)
  names  hosts with the same IP get the same name in both modules: a rename in one module follows in the other
  full   names, plus a host added in one module is added to the other one
         (IlmAIS Fortify -> IlmAIS AccessHub: an SSH host; IlmAIS AccessHub -> IlmAIS Fortify: a host awaiting its agent)

3.59.0: whatever the mode, a user who adds or deletes a host is asked about the other module (second half of this
file: on_create / finish_create, on_delete / finish_delete). There a host is matched by IP address or by name.
"Only here" answers are kept in `host_sync_except` (IP addresses), so that `full` does not add the host back.

Only the name and the host itself are shared. Groups, policies, access grants, ports and credentials stay separate
per module. The worker runs `sync()` every cycle; hosts that share their IP with another host in the same module
(or whose IlmAIS AccessHub address is a DNS name) are left alone.
"""
from __future__ import annotations

import functools
import ipaddress
import json
import logging

from sqlalchemy import func, select
from sqlalchemy.orm import Session

from .config import config
from .core import audit, get_setting, set_setting
from .models import Host, SutraHost, User
from .rbac import user_permissions
from .web import client_ip, flash, render

log = logging.getLogger("baaknet.hostsync")
MODES = ("off", "names", "full")


@functools.lru_cache(maxsize=8192)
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
    # "only here" answers: done with once the host is in both modules, or in neither
    skip = exceptions(db)
    keep = {ip for ip in skip if (ip in R) != (ip in S)}
    if keep != skip:
        _save_exceptions(db, keep)
        changed = True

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
            if before == r.name:          # renamed in IlmAIS AccessHub since the last sync
                rename(r, s.name, r_names, R_NAME, "ruddho")
            else:                         # renamed in IlmAIS Fortify (or first sync: IlmAIS Fortify's name wins)
                rename(s, r.name, s_names, S_NAME, "sutra")
        if r.name == s.name and last.get(ip) != r.name:
            last[ip] = r.name
            changed = True

    if mode == "full":
        for ip in sorted(set(R) - set(S)):
            if len(R[ip]) != 1 or ip in keep:
                continue
            r = R[ip][0]
            if not S_NAME.match(r.name) or r.name in s_names:
                rep["skipped"].append(f"IlmAIS AccessHub: cannot add {r.name} ({ip}): name not allowed or taken")
                continue
            db.add(SutraHost(name=r.name, address=ip, protocol="ssh", description=r.description[:255],
                             created_by="host sync (IlmAIS Fortify)"))
            audit(db, "host sync", "sutra.host.create", r.name, f"{ip}, from IlmAIS Fortify", module="sutra")
            s_names.add(r.name)
            last[ip] = r.name
            rep["added_sutra"] += 1
            changed = True
        for ip in sorted(set(S) - set(R)):
            if len(S[ip]) != 1 or ip in keep:
                continue
            s = S[ip][0]
            if not R_NAME.match(s.name) or s.name in r_names:
                rep["skipped"].append(f"IlmAIS Fortify: cannot add {s.name} ({ip}): name not allowed or taken")
                continue
            h = Host(name=s.name, ip=ip, description=s.description[:255], created_by="host sync (IlmAIS AccessHub)")
            new_enroll_token(h)   # nobody knows this token: "Generate enrollment command" on the host page makes one
            db.add(h)
            audit(db, "host sync", "ruddho.host.create", s.name, f"{ip}, from IlmAIS AccessHub (awaiting agent)", module="ruddho")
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


# ------------------------------------------------------------------ 3.59.0: ask when a host is added or deleted
TITLES = {"ruddho": "IlmAIS Fortify", "sutra": "IlmAIS AccessHub"}
PROTOCOL_PORTS = {"ssh": 22, "telnet": 23, "rdp": 3389, "vnc": 5900, "winbox": 8291}


def exceptions(db: Session) -> set[str]:
    """IP addresses the user wants in one module only."""
    try:
        return set(json.loads(get_setting(db, "host_sync_except") or "[]"))
    except (ValueError, TypeError):
        return set()


def _save_exceptions(db: Session, ips: set[str]) -> None:
    set_setting(db, "host_sync_except", json.dumps(sorted(ips)))


def _keep_apart(db: Session, ips: set[str]) -> None:
    """Remember "only here"; needed only in mode `full`, the other modes never add a host."""
    ips = {ip for ip in ips if ip}
    if ips and get_setting(db, "host_sync") == "full":
        _save_exceptions(db, exceptions(db) | ips)


def _other(source: str) -> str:
    return "sutra" if source == "ruddho" else "ruddho"


def _may(user: User, module: str, what: str = "manage") -> bool:
    return module in config.modules and f"{module}.hosts.{what}" in user_permissions(user)


def address_of(h) -> str:
    return h.ip if isinstance(h, Host) else h.address


def _names(name: str, address: str = "", hostname: str = "") -> set[str]:
    """Names a host goes by: its name, its DNS address (IlmAIS AccessHub), the hostname its agent reported (IlmAIS Fortify)."""
    out = {name.strip().lower()}
    for x in (address, hostname):
        x = (x or "").strip().lower()
        if x and not _ip(x) and not x.startswith("localhost"):
            out.add(x)
    return out


def why_same(r_name: str, r_ip: str, r_hostname: str, s_name: str, s_address: str) -> str:
    """Why a IlmAIS Fortify host and a IlmAIS AccessHub host are the same machine ("" = they are not)."""
    ip = bool(_ip(r_ip)) and _ip(r_ip) == _ip(s_address)
    name = r_name.strip().lower() == s_name.strip().lower()
    if ip or name:
        return "same IP and name" if ip and name else "same IP" if ip else "same name"
    dns = _names("", s_address) - {""}
    return "same DNS name" if dns & _names(r_name, "", r_hostname) else ""


def _why(a, b) -> str:
    r, s = (a, b) if isinstance(a, Host) else (b, a)
    return why_same(r.name, r.ip, r.hostname or "", s.name, s.address)


def on_create(request, db: Session, user: User, source: str, name: str, address: str, data: dict, cancel: str):
    """Before a host is added: (page that asks, None), or (None, what finish_create() needs) once it is answered."""
    other = _other(source)
    if not _may(user, other):
        return None, None
    if source == "ruddho":
        found = [s for s in db.scalars(select(SutraHost)) if why_same(name, address, "", s.name, s.address)]
    else:
        found = [r for r in db.scalars(select(Host)) if why_same(r.name, r.ip, r.hostname or "", name, address)]
    if found:
        x = found[0]
        flash(request, f"Already in {TITLES[other]} as {x.name} ({address_of(x)}); nothing was added there.", "info")
        return None, None
    answer, error = data.get("host_other"), ""
    if answer == "no":
        return None, {"add": False}
    v = {"name": str(data.get("other_name") or name).strip(), "ip": str(data.get("other_ip") or _ip(address)).strip(),
         "protocol": str(data.get("other_protocol") or "ssh"), "port": str(data.get("other_port") or "").strip()}
    if answer == "yes":
        error = _check_other(db, other, v)
        if not error:
            return None, {"add": True, **v}
    from .modules.ruddho.routes import NAME_RE as R_NAME
    return render(request, "host_confirm.html", {
        "what": "create", "here": TITLES[source], "there": TITLES[other], "other": other, "name": name, "address": address,
        "v": v, "error": error, "ask_name": other == "ruddho" and not R_NAME.match(name),
        "ask_ip": other == "ruddho" and not _ip(address), "mode": get_setting(db, "host_sync"),
        "ports": PROTOCOL_PORTS, "carry": _carry(data), "action": request.url.path, "cancel": cancel}), None


def _check_other(db: Session, other: str, v: dict) -> str:
    if other == "ruddho":
        from .modules.ruddho.routes import NAME_RE as R_NAME
        if not R_NAME.match(v["name"]):
            return "IlmAIS Fortify host name: letters, digits, space, dot, dash, underscore (max 64)."
        if not _ip(v["ip"]):
            return "IlmAIS Fortify needs the IP address of the host."
        if db.scalar(select(Host.id).where(func.lower(Host.name) == v["name"].lower())):
            return f"IlmAIS Fortify already has a host called '{v['name']}'."
        return ""
    if v["protocol"] not in PROTOCOL_PORTS:
        return "Protocol: ssh, telnet, rdp, vnc or winbox."
    if v["port"] and not (v["port"].isascii() and v["port"].isdigit() and 1 <= int(v["port"]) <= 65535):
        return "Port: 1-65535."
    return ""


def finish_create(request, db: Session, user: User, source: str, host, plan: dict | None) -> None:
    """After db.add(host), before the commit: add it to the other module too, or remember that it stays here."""
    if plan is None:
        return
    if not plan["add"]:
        _keep_apart(db, {_ip(address_of(host))})
        return
    twin, token = _add_twin(request, db, user, source, host, plan)
    db.flush()
    if token:   # shown once on the new host's page
        request.session[f"enroll_{twin.id}"] = token
        flash(request, f"{twin.name} was added to IlmAIS Fortify too; it waits for its agent. "
                       "Open it in IlmAIS Fortify for the enrollment command.")
    else:
        flash(request, f"{twin.name} was added to IlmAIS AccessHub too ({twin.protocol.upper()}).")


def _add_twin(request, db: Session, user: User, source: str, host, v: dict):
    if source == "ruddho":
        twin = SutraHost(name=v["name"], address=host.ip, protocol=v["protocol"], description=(host.description or "")[:255],
                         created_by=user.email)
        if v["protocol"] == "winbox":
            twin.winbox_port = 8291
        if v["port"]:
            setattr(twin, f"{v['protocol']}_port", int(v["port"]))
        token = ""
    else:
        from .modules.ruddho.routes import new_enroll_token
        twin = Host(name=v["name"], ip=_ip(v["ip"]), description=(host.description or "")[:255], created_by=user.email)
        token = new_enroll_token(twin)
    db.add(twin)
    other = _other(source)
    audit(db, user.email, "sutra.host.create" if other == "sutra" else "host.create", twin.name,
          f"{address_of(twin)}, together with {TITLES[source]}", module=other, ip=client_ip(request))
    return twin, token


def add_imported(request, db: Session, user: User, source: str, before: set[int]) -> str:
    """CSV import with "also add new hosts to the other module": twins of the hosts not in `before` (ids)."""
    other = _other(source)
    if not _may(user, other):
        return ""
    db.flush()
    Mine, Theirs = (Host, SutraHost) if source == "ruddho" else (SutraHost, Host)
    theirs, n, left = list(db.scalars(select(Theirs))), 0, []
    for h in db.scalars(select(Mine).order_by(Mine.id)).all():
        if h.id in before or any(_why(h, t) for t in theirs):
            continue
        v = {"name": h.name, "ip": _ip(address_of(h)), "protocol": "ssh", "port": ""}
        if _check_other(db, other, v):
            left.append(h.name)
            continue
        theirs.append(_add_twin(request, db, user, source, h, v)[0])
        db.flush()
        n += 1
    text = f"{n} new host(s) also added to {TITLES[other]}."
    if left:
        text += f" {len(left)} not added there (name not allowed, or no IP address): {_short(left)}."
    return text


def _short(names: list[str], n: int = 10) -> str:
    return ", ".join(names[:n]) + (f" and {len(names) - n} more" if len(names) > n else "")


def _carry(data: dict) -> list[tuple[str, str]]:
    """The posted form again as hidden fields, without this page's own ones."""
    own = {"csrf_token", "host_other", "other_ids", "other_name", "other_ip", "other_protocol", "other_port"}
    return [(k, x) for k, v in data.items() if k not in own for x in (v if isinstance(v, list) else [v])]


def on_delete(request, db: Session, user: User, source: str, hosts: list, data: dict, cancel: str):
    """Before hosts are deleted: (page that asks, []), or (None, the hosts of the other module to delete too)."""
    other = _other(source)
    if not hosts or other not in config.modules:
        return None, []
    Mine, Theirs = (Host, SutraHost) if source == "ruddho" else (SutraHost, Host)
    going = {h.id for h in hosts}
    staying = [h for h in db.scalars(select(Mine)) if h.id not in going]
    rows = []
    for t in db.scalars(select(Theirs).order_by(Theirs.name)):
        why = [(h, w) for h in hosts if (w := _why(h, t))]
        if why:   # shared with a host that stays (several machines behind one IP): not ticked
            shared = next((h.name for h in staying if _why(h, t)), "")
            rows.append({"h": t, "address": address_of(t), "of": why[0][0], "why": why[0][1], "shared": shared})
    if not rows:
        return None, []
    if not _may(user, other):
        if _may(user, other, "view"):
            flash(request, f"Still in {TITLES[other]} (you may not delete hosts there): {_short([r['h'].name for r in rows])}.", "info")
        return None, []
    if data.get("host_other") == "no":
        return None, []
    if data.get("host_other") == "yes":
        ids = data.get("other_ids", [])
        ids = {ids} if isinstance(ids, str) else set(ids)
        return None, [r["h"] for r in rows if str(r["h"].id) in ids]
    return render(request, "host_confirm.html", {
        "what": "delete", "here": TITLES[source], "there": TITLES[other], "other": other, "hosts": hosts, "rows": rows,
        "carry": _carry(data), "action": request.url.path, "cancel": cancel}), []


def finish_delete(request, db: Session, user: User, source: str, hosts: list, others: list) -> None:
    """Together with the deletion of `hosts`, before the commit."""
    other = _other(source)
    names = [t.name for t in others]
    for t in others:
        audit(db, user.email, "sutra.host.delete" if other == "sutra" else "host.delete", t.name,
              f"together with {TITLES[source]}", module=other, ip=client_ip(request))
        if other == "sutra":
            from .modules.sutra.routes import drop_host
            drop_host(db, t)
        else:
            db.delete(t)
    db.flush()
    Theirs = SutraHost if source == "ruddho" else Host
    left = {_ip(address_of(t)) for t in db.scalars(select(Theirs))}
    _keep_apart(db, {_ip(address_of(h)) for h in hosts} & left)
    if names:
        flash(request, f"Also deleted from {TITLES[other]}: {_short(names)}."
              + (" Uninstall the agent on each with: sudo /opt/nirbaak/uninstall.sh" if other == "ruddho" else ""))
