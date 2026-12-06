"""Editable baseline rules of a host (3.23.2): the rules inside BR_BASE_TOP_IN and BR_BASE_END_IN
(and since 3.24.0 your own rules in BR_BASE_TOP_OUT, after the portal rule).

Stored per host in `br_hosts.base_rules_json`:
    {"top": [{"id", "kind", "on", ...}, ...], "end": [...], "out": [...]}
kind = portal | loopback | established | icmp (built-in, top only) | custom (any chain).
A custom rule: protocol, src, dst, in_iface (out_iface in "out"), sport, dport, comment,
target (ACCEPT | DROP | REJECT | RETURN).

The portal rule is always first in BR_BASE_TOP_IN and the default DROP is always last in BR_BASE_END_IN,
so the agent can never lock itself out and nothing placed after the DROP would be dead.
The old flags (base_established / base_loopback / base_icmp) are kept in step for agents before 1.19.0.
"""
from __future__ import annotations

import json
import secrets

from .rules import RuleError, norm_iface, norm_ip, norm_ports

BUILTIN_TOP = ("portal", "loopback", "established", "icmp")
TARGETS = ("ACCEPT", "DROP", "REJECT", "RETURN")
CHAINS = {"top": "BR_BASE_TOP_IN", "end": "BR_BASE_END_IN", "out": "BR_BASE_TOP_OUT"}
LABELS = {"portal": "Baak SHOILI portal (always on, always first)", "loopback": "Loopback (-i lo)",
          "established": "RELATED,ESTABLISHED", "icmp": "ICMP (ping) from anywhere"}
BASE_RULES_AGENT_MIN = (1, 20, 0)   # order 1.19.0; RETURN and BR_BASE_TOP_OUT rules 1.20.0


def _new_id() -> str:
    return secrets.token_hex(4)


def load(host) -> dict:
    """The host's baseline rules; built from the old flags when never edited."""
    data = None
    try:
        data = json.loads(host.base_rules_json or "null")
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {"top": [{"id": k, "kind": k, "on": True} for k in BUILTIN_TOP], "end": [], "out": []}
    top = [r for r in data.get("top") or [] if isinstance(r, dict) and r.get("kind") in BUILTIN_TOP + ("custom",)]
    end = [r for r in data.get("end") or [] if isinstance(r, dict) and r.get("kind") == "custom"]
    out = [r for r in data.get("out") or [] if isinstance(r, dict) and r.get("kind") == "custom"]
    have = {r["kind"] for r in top}
    for k in BUILTIN_TOP:   # every built-in is always in the list (switched off at most)
        if k not in have:
            top.append({"id": k, "kind": k, "on": k == "portal"})
    flags = {"loopback": host.base_loopback, "established": host.base_established, "icmp": host.base_icmp}
    for r in top:
        r.setdefault("id", _new_id())
        if r["kind"] in flags:
            r["on"] = bool(flags[r["kind"]])   # the flags win (CSV import, backup, older pages change them)
        elif r["kind"] == "portal":
            r["on"] = True
    top.sort(key=lambda r: 0 if r["kind"] == "portal" else 1)   # stable: portal first, the rest as stored
    for r in end + out:
        r.setdefault("id", _new_id())
    return {"top": top, "end": end, "out": out}


def save(host, data: dict) -> None:
    host.base_rules_json = json.dumps({k: data[k] for k in ("top", "end", "out")}, separators=(",", ":"))
    on = {r["kind"]: bool(r.get("on")) for r in data["top"] if r["kind"] in ("loopback", "established", "icmp")}
    host.base_loopback, host.base_established, host.base_icmp = on["loopback"], on["established"], on["icmp"]


def validate_custom(form: dict, chain: str = "top") -> dict:
    proto = (form.get("protocol") or "all").lower()
    if proto not in ("tcp", "udp", "icmp", "all"):
        raise RuleError("Protocol must be tcp, udp, icmp or all.")
    target = (form.get("target") or "ACCEPT").upper()
    if target not in TARGETS:
        raise RuleError("Action must be ACCEPT, DROP, REJECT or RETURN.")
    src = norm_ip(form.get("src", ""), False, "Source IP")
    dst = norm_ip(form.get("dst", ""), False, "Destination IP")
    sport = norm_ports(form.get("sport", ""), "Source port")
    dport = norm_ports(form.get("dport", ""), "Destination port")
    if (sport or dport) and proto not in ("tcp", "udp"):
        raise RuleError("Ports can only be used with tcp or udp.")
    iface = norm_iface(form.get("in_iface", ""), "Interface")
    comment = " ".join(str(form.get("comment") or "").replace('"', "").split())[:120]
    return {"kind": "custom", "protocol": proto, "src": src, "dst": dst, "sport": sport, "dport": dport,
            "in_iface": "" if chain == "out" else iface, "out_iface": iface if chain == "out" else "",
            "target": target, "comment": comment}


def is_catch_all(r: dict) -> bool:
    return r["kind"] == "custom" and r.get("target") in ("DROP", "REJECT") and not any(
        r.get(k) for k in ("src", "dst", "in_iface", "out_iface", "sport", "dport")) and r.get("protocol", "all") == "all"


def text(r: dict) -> str:
    """iptables-like text of one rule, for the page and the preview."""
    if r["kind"] != "custom":
        return {"portal": "-s <portal IP> -j ACCEPT", "loopback": "-i lo -j ACCEPT",
                "established": "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "icmp": "-p icmp -j ACCEPT"}[r["kind"]]
    a = []
    if r.get("src"):
        a += ["-s", r["src"]]
    if r.get("dst"):
        a += ["-d", r["dst"]]
    if r.get("in_iface"):
        a += ["-i", r["in_iface"]]
    if r.get("out_iface"):
        a += ["-o", r["out_iface"]]
    if r.get("protocol", "all") != "all":
        a += ["-p", r["protocol"]]
    for key, flag in (("sport", "--sport"), ("dport", "--dport")):
        if r.get(key):
            a += (["-m", "multiport", flag + "s", r[key]] if "," in r[key] else [flag, r[key]])
    if r.get("comment"):
        a += ["-m", "comment", "--comment", f'"{r["comment"]}"']
    a += ["-j", r.get("target", "ACCEPT")]
    return " ".join(a)


def for_agent(data: dict) -> dict:
    """What the agent (1.19.0+) gets: the switched-on rules in order (portal first / DROP last are added by it)."""
    keys = ("kind", "protocol", "src", "dst", "in_iface", "out_iface", "sport", "dport", "target", "comment")
    return {"top_rules": [{k: r[k] for k in keys if k in r} for r in data["top"] if r.get("on") and r["kind"] != "portal"],
            "end_rules": [{k: r[k] for k in keys if k in r} for r in data["end"] if r.get("on")],
            "out_rules": [{k: r[k] for k in keys if k in r} for r in data["out"] if r.get("on")]}


def find(data: dict, rid: str):
    for chain in ("top", "end", "out"):
        for r in data[chain]:
            if r["id"] == rid:
                return chain, r
    return None, None


def move(data: dict, chain: str, r: dict, action: str, to=None) -> None:
    """top / up / down / bottom / move (to = 1-based position). The portal rule never moves."""
    lst = data[chain]
    if r["kind"] == "portal":
        return
    first = 1 if chain == "top" else 0   # position 1 of BR_BASE_TOP_IN is the portal
    i = lst.index(r)
    lst.pop(i)
    if action == "up":
        j = max(first, i - 1)
    elif action == "down":
        j = min(len(lst), i + 1)
    elif action == "top":
        j = first
    elif action == "bottom":
        j = len(lst)
    else:
        try:
            j = min(max(int(str(to).strip()) - 1, first), len(lst))
        except (TypeError, ValueError):
            j = i
    lst.insert(j, r)
