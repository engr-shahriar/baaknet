"""CSV import / export of IlmAIS AccessHub hosts and host groups (same rules as IlmAIS Fortify's CSV)."""
from __future__ import annotations

import csv
import io
import ipaddress
import re

from sqlalchemy import select
from sqlalchemy.orm import Session

from ...models import SutraHost, SutraHostGroup, User

COLUMNS = {
    "hosts": ["name", "address", "protocol", "ssh_port", "rdp_port", "vnc_port", "winbox_port", "telnet_port", "rdp_security", "description",
              "groups"],
    "groups": ["name", "description", "hosts"],
}
NAME_RE = re.compile(r"^[^\W_][\w\u0980-\u09ff .()\[\]@#+,:/&'-]{0,63}$")  # starts with a letter or digit (any language); max 64
NAME_RULE = "starts with a letter or digit; then letters, digits, space and . _ - ( ) [ ] @ # + , : / & ' (max 64; not ; or |)"
ADDR_RE = re.compile(r"^[A-Za-z0-9]([A-Za-z0-9.-]{0,253})$")
SECURITY = ("any", "nla", "tls", "rdp")


class Report:
    def __init__(self, kind: str):
        self.kind, self.created, self.updated, self.skipped, self.lines = kind, 0, 0, 0, []

    def msg(self, line: int, text: str) -> None:
        if len(self.lines) < 200:
            self.lines.append(f"line {line}: {text}")

    def summary(self) -> str:
        return f"{self.kind}: {self.created} created, {self.updated} updated, {self.skipped} skipped"


def _csv(rows: list[list], header: list[str]) -> str:
    buf = io.StringIO()
    w = csv.writer(buf, lineterminator="\r\n")
    w.writerow(header)
    w.writerows(rows)
    return "﻿" + buf.getvalue()


def export_csv(kind: str, hosts: list[SutraHost], groups: list[SutraHostGroup]) -> str:
    if kind == "groups":
        return _csv([[g.name, g.description, ";".join(h.name for h in g.hosts)] for g in groups], COLUMNS["groups"])
    return _csv([[h.name, h.address, h.protocol, h.ssh_port, h.rdp_port, h.vnc_port, h.winbox_port, h.telnet_port, h.rdp_security, h.description,
                  ";".join(g.name for g in h.groups)] for h in hosts], COLUMNS["hosts"])


def read_rows(text: str) -> tuple[list[str], list[dict]]:
    text = text.lstrip("﻿")
    try:
        dialect = csv.Sniffer().sniff(text[:4096], delimiters=",;\t")
    except csv.Error:
        dialect = csv.excel
    reader = csv.DictReader(io.StringIO(text), dialect=dialect)
    header = [c.strip().lower() for c in (reader.fieldnames or [])]
    reader.fieldnames = header
    return header, [{k: (v or "").strip() for k, v in row.items() if k} for row in reader]


def valid_address(v: str) -> bool:
    try:
        ipaddress.ip_address(v)
        return True
    except ValueError:
        return bool(ADDR_RE.match(v)) and ".." not in v


def _port(v: str, default: int) -> int:
    if not v:
        return default
    p = int(v)
    if not (0 if default == 0 else 1) <= p <= 65535:
        raise ValueError(f"port {p} out of range")
    return p


def _list(v: str) -> list[str]:
    return [x.strip() for x in re.split(r"[;|]", v or "") if x.strip()]


def import_csv(text: str, mode: str, user: User, db: Session, can_groups: bool) -> Report:
    header, rows = read_rows(text)
    kind = "hosts" if "address" in header else "groups" if {"name", "hosts"} <= set(header) else None
    if kind is None:
        raise ValueError("Cannot tell what the CSV contains: use the header of an exported file "
                         "(hosts: name,address,...; groups: name,description,hosts).")
    rep, update = Report(kind), mode == "update"
    for i, r in enumerate(rows, start=2):
        name = r.get("name", "")
        if not NAME_RE.match(name):
            rep.skipped += 1
            rep.msg(i, f"invalid name '{name}': " + (f"{len(name)} characters, max 64" if len(name) > 64 else NAME_RULE))
            continue
        if kind == "groups":
            if not can_groups:
                raise ValueError("Importing host groups needs sutra.access.manage.")
            g = db.scalar(select(SutraHostGroup).where(SutraHostGroup.name == name))
            if g is not None and not update:
                rep.skipped += 1
                rep.msg(i, f"group '{name}' exists (mode 'add only')")
                continue
            if g is None:
                g = SutraHostGroup(name=name)
                db.add(g)
                rep.created += 1
            else:
                rep.updated += 1
            g.description = r.get("description", "")[:255]
            members = []
            for hn in _list(r.get("hosts", "")):
                h = db.scalar(select(SutraHost).where(SutraHost.name == hn))
                if h is None:
                    rep.msg(i, f"group '{name}': host '{hn}' not found")
                else:
                    members.append(h)
            g.hosts = members
            continue
        addr = r.get("address", "")
        proto = (r.get("protocol") or "ssh").lower()
        try:
            if not valid_address(addr):
                raise ValueError(f"invalid address '{addr}'")
            if proto not in ("ssh", "telnet", "rdp", "vnc", "winbox"):
                raise ValueError(f"protocol must be ssh, telnet, rdp, vnc or winbox (got '{proto}')")
            sec = (r.get("rdp_security") or "any").lower()
            if sec not in SECURITY:
                raise ValueError(f"rdp_security must be one of {', '.join(SECURITY)}")
            ports = (_port(r.get("ssh_port", ""), 22), _port(r.get("rdp_port", ""), 3389), _port(r.get("vnc_port", ""), 5900),
                     _port(r.get("winbox_port", ""), 0) or (8291 if proto == "winbox" else 0))
        except ValueError as exc:
            rep.skipped += 1
            rep.msg(i, f"host '{name}': {exc}")
            continue
        h = db.scalar(select(SutraHost).where(SutraHost.name == name))
        if h is not None and not update:
            rep.skipped += 1
            rep.msg(i, f"host '{name}' exists (mode 'add only')")
            continue
        if h is None:
            h = SutraHost(name=name, created_by=user.email)
            db.add(h)
            rep.created += 1
        else:
            rep.updated += 1
            if h.address != addr:
                h.ssh_host_key = ""  # another machine: trust its key on first use again
        h.address, h.protocol, (h.ssh_port, h.rdp_port, h.vnc_port), h.rdp_security = addr, proto, ports[:3], sec
        if "winbox_port" in r or h.winbox_port is None or (proto == "winbox" and not h.winbox_port):  # older CSVs have no winbox_port: keep it
            h.winbox_port = ports[3]
        if r.get("telnet_port", ""):   # 3.35.0, optional column (older CSVs: keep / default 23)
            h.telnet_port = _port(r["telnet_port"], 23)
        h.description = r.get("description", "")[:255]
        if r.get("groups") and can_groups:
            for gn in _list(r["groups"]):
                g = db.scalar(select(SutraHostGroup).where(SutraHostGroup.name == gn))
                if g is None:
                    g = SutraHostGroup(name=gn)
                    db.add(g)
                if g not in h.groups:
                    h.groups.append(g)
        elif r.get("groups"):
            rep.msg(i, f"host '{name}': groups ignored (needs sutra.access.manage)")
        db.flush()
    return rep
