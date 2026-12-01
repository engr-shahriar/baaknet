"""Validation of whitelist rules and rendering of a host's desired state for the agent.

The agent re-validates everything it receives, so a compromised portal cannot inject
arbitrary iptables arguments.
"""
from __future__ import annotations

import datetime as dt
import ipaddress
import json
import re

# Which built-in chains are valid per table
TABLE_CHAINS: dict[str, list[str]] = {
    "filter": ["INPUT", "FORWARD", "OUTPUT"],
    "nat": ["PREROUTING", "INPUT", "OUTPUT", "POSTROUTING"],
    "mangle": ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"],
    "raw": ["PREROUTING", "OUTPUT"],
}
CHAIN_ABBR = {"INPUT": "IN", "OUTPUT": "OUT", "FORWARD": "FWD", "PREROUTING": "PRE", "POSTROUTING": "POST"}
PROTOCOLS = ["tcp", "udp", "icmp", "all"]
CHAIN_PREFIX = "BR_"
SLUG_MAX = 18  # BR_ + 18 + _POST = 26 <= 28 (iptables chain name limit)
PORT_RE = re.compile(r"^\d{1,5}(:\d{1,5})?$")
REF_BAD = re.compile(r"[\"'\\`$\x00-\x1f\x7f]")


class RuleError(ValueError):
    pass


def make_slug(name: str) -> str:
    slug = re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")
    if not slug:
        raise RuleError("Profile name must contain letters or digits.")
    return slug[:SLUG_MAX].rstrip("_")


def chain_name(slug: str, parent: str) -> str:
    return f"{CHAIN_PREFIX}{slug}_{CHAIN_ABBR[parent]}"


def norm_ip(value: str, required: bool, label: str) -> str:
    v = (value or "").strip()
    if not v:
        if required:
            raise RuleError(f"{label} is required (use 0.0.0.0/0 for any).")
        return ""
    if v.lower() in ("any", "*"):
        v = "0.0.0.0/0"
    try:
        net = ipaddress.ip_network(v, strict=False)
    except ValueError as exc:
        raise RuleError(f"{label} '{v}' is not a valid IPv4 address or CIDR.") from exc
    if net.version != 4:
        raise RuleError(f"{label}: only IPv4 is supported in this version.")
    return str(net.network_address) if net.prefixlen == 32 else str(net)


def norm_ports(value: str, label: str) -> str:
    v = (value or "").replace(" ", "").replace("-", ":")
    if not v:
        return ""
    parts = v.split(",")
    if len(parts) > 15:
        raise RuleError(f"{label}: at most 15 ports / ranges.")
    for p in parts:
        if not PORT_RE.match(p):
            raise RuleError(f"{label} '{p}' is not a port (22), range (1000:2000) or list (80,443).")
        nums = [int(x) for x in p.split(":")]
        if any(n < 1 or n > 65535 for n in nums) or (len(nums) == 2 and nums[0] > nums[1]):
            raise RuleError(f"{label} '{p}' is out of range 1-65535.")
    return ",".join(parts)


def clean_reference(value: str) -> str:
    v = REF_BAD.sub(" ", (value or "")).strip()
    return re.sub(r"\s+", " ", v)[:120]


def validate_rule(form: dict) -> dict:
    table = form.get("table_name", "filter")
    chain = form.get("chain", "INPUT")
    if table not in TABLE_CHAINS:
        raise RuleError("Unknown table.")
    if chain not in TABLE_CHAINS[table]:
        raise RuleError(f"Chain {chain} does not exist in table {table}.")
    proto = form.get("protocol", "tcp").lower()
    if proto not in PROTOCOLS:
        raise RuleError("Protocol must be tcp, udp, icmp or all.")
    src = norm_ip(form.get("src", ""), True, "Source IP")
    dst = norm_ip(form.get("dst", ""), False, "Destination IP")
    sport = norm_ports(form.get("sport", ""), "Source port")
    dport = norm_ports(form.get("dport", ""), "Destination port")
    if proto in ("tcp", "udp"):
        if not dport:
            raise RuleError("Destination port is required for tcp/udp.")
    elif sport or dport:
        raise RuleError("Ports can only be used with tcp or udp.")
    raw_date = (form.get("rule_date") or "").strip()
    try:
        rule_date = dt.date.fromisoformat(raw_date) if raw_date else dt.date.today()
    except ValueError as exc:
        raise RuleError("Date must be YYYY-MM-DD.") from exc
    return {"table_name": table, "chain": chain, "protocol": proto, "src": src, "dst": dst,
            "sport": sport, "dport": dport, "rule_date": rule_date,
            "reference": clean_reference(form.get("reference", ""))}


def rule_comment(rule) -> str:
    """e.g. On 2025.04.16, by shahriar.kabir, CR-1234 firewall request"""
    who = (rule.created_by or "unknown").split("@", 1)[0]
    text = f"On {rule.rule_date:%Y.%m.%d}, by {who}"
    if rule.reference:
        text += f", {rule.reference}"
    return REF_BAD.sub(" ", text)[:250]


def profile_snapshot(profile) -> list[dict]:
    return [{
        "table": r.table_name, "chain": r.chain, "protocol": r.protocol, "src": r.src, "dst": r.dst,
        "sport": r.sport, "dport": r.dport, "comment": rule_comment(r),
    } for r in profile.rules]


def build_desired(host) -> dict:
    """Desired managed chains for a host, in apply order (first profile = first jump)."""
    chains: list[dict] = []
    for hp in sorted(host.assignments, key=lambda a: (a.position, a.id)):
        if not hp.active:  # disabled on this host or disabled everywhere: its chains are removed
            continue
        rules = json.loads(hp.snapshot_json or "[]")
        groups: dict[tuple[str, str], list[dict]] = {}
        for r in rules:
            groups.setdefault((r["table"], r["chain"]), []).append(r)
        for (table, parent), rs in groups.items():
            chains.append({
                "table": table, "parent": parent, "name": chain_name(hp.profile.slug, parent),
                "profile": hp.profile.name,
                "rules": [{k: r[k] for k in ("protocol", "src", "dst", "sport", "dport", "comment")} for r in rs],
            })
    return {"chains": chains, "baseline": {
        "drop_mode": host.baseline_drop or "off", "established": bool(host.base_established),
        "loopback": bool(host.base_loopback), "icmp": bool(host.base_icmp),
        "allow_portal": True}}  # the agent must always be able to reach the portal


def ssh_allowed(host) -> bool:
    """True if some applied profile accepts tcp/22 in filter/INPUT (lockout guard)."""
    for hp in host.assignments:
        if not hp.active:
            continue
        for r in json.loads(hp.snapshot_json or "[]"):
            if r["table"] == "filter" and r["chain"] == "INPUT" and r["protocol"] in ("tcp", "all"):
                if r["protocol"] == "all" or not r["dport"]:
                    return True
                for part in r["dport"].split(","):
                    lo, _, hi = part.partition(":")
                    if int(lo) <= 22 <= int(hi or lo):
                        return True
    return False


def preview_commands(host) -> list[str]:
    """Human readable iptables commands equivalent to the desired state (for the UI)."""
    out = []
    for c in build_desired(host)["chains"]:
        t, n = c["table"], c["name"]
        out.append(f"iptables -t {t} -N {n}  # profile: {c['profile']}")
        for r in c["rules"]:
            out.append(f"iptables -t {t} -A {n} " + " ".join(render_args(r)))
        out.append(f"iptables -t {t} -I {c['parent']} -j {n}")
    top = []
    if host.base_portal:
        top.append("-s <portal IP, resolved by the agent from the portal URL> -j ACCEPT")
    if host.base_loopback:
        top.append("-i lo -j ACCEPT")
    if host.base_established:
        top.append("-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT")
    if host.base_icmp:
        top.append("-p icmp -j ACCEPT")
    if top:
        out.append("# baseline (top of INPUT)")
        out.append("iptables -N BR_BASE_TOP_IN")
        out += [f"iptables -A BR_BASE_TOP_IN {x}" for x in top]
        out.append("iptables -I INPUT 1 -j BR_BASE_TOP_IN")
    if host.base_portal:
        out.append("# keep agent -> portal open even if OUTPUT is set to DROP")
        out.append("iptables -N BR_BASE_TOP_OUT && iptables -A BR_BASE_TOP_OUT -d <portal IP> -p tcp --dport <portal port> -j ACCEPT")
        out.append("iptables -I OUTPUT 1 -j BR_BASE_TOP_OUT")
    if host.baseline_drop in ("auto", "always"):
        out.append("# default DROP (last rule of INPUT)" + (
            " - unless INPUT itself already has a DROP policy / DROP rule" if host.baseline_drop == "auto" else ""))
        out.append("iptables -N BR_BASE_END_IN && iptables -A BR_BASE_END_IN -j DROP")
        out.append("iptables -A INPUT -j BR_BASE_END_IN")
    return out


def render_args(r: dict) -> list[str]:
    a: list[str] = []
    if r.get("src"):
        a += ["-s", r["src"]]
    if r.get("dst"):
        a += ["-d", r["dst"]]
    if r.get("protocol") and r["protocol"] != "all":
        a += ["-p", r["protocol"]]
    for key, single, multi in (("sport", "--sport", "--sports"), ("dport", "--dport", "--dports")):
        if r.get(key):
            if "," in r[key]:
                a += ["-m", "multiport", multi, r[key]]
            else:
                a += [single, r[key]]
    a += ["-m", "comment", "--comment", f'"{r["comment"]}"', "-j", "ACCEPT"]
    return a
