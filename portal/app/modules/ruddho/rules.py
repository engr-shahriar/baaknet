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
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}\+?$")  # eth0, ens192, bond0.100, ppp+
IN_CHAINS = {"INPUT", "FORWARD", "PREROUTING"}     # chains where -i (in-interface) is allowed
OUT_CHAINS = {"OUTPUT", "FORWARD", "POSTROUTING"}  # chains where -o (out-interface) is allowed
GEO_AGENT_MIN = (1, 15, 0)  # GeoIP rules (src_geo, ipset brgeo_<cc>), 3.21.0
GEO_CC_RE = re.compile(r"^[A-Z]{2}$")
IFACE_AGENT_MIN = (1, 7, 0)  # first agent version that understands in_iface / out_iface
PORT_RE = re.compile(r"^\d{1,5}(:\d{1,5})?$")
TARGETS = ["ACCEPT", "DROP", "REJECT", "RETURN"]   # 3.24.0: rule action (-j)
TARGET_AGENT_MIN = (1, 20, 0)   # first agent that applies an action other than ACCEPT


def target_allowed(table: str, chain: str, target: str) -> str:
    """'' when iptables accepts this action in table/chain, else the reason."""
    if target == "REJECT" and (table != "filter" or chain not in ("INPUT", "FORWARD", "OUTPUT")):
        return "REJECT works only in the filter table (INPUT, FORWARD, OUTPUT)."
    if target == "DROP" and table == "nat":
        return "DROP is not allowed in the nat table; use the filter table."
    return ""


def norm_target(value: str, table: str = "filter", chain: str = "INPUT") -> str:
    t = (value or "ACCEPT").strip().upper() or "ACCEPT"
    if t not in TARGETS:
        raise RuleError("Action must be ACCEPT, DROP, REJECT or RETURN.")
    why = target_allowed(table, chain, t)
    if why:
        raise RuleError(why)
    return t
REF_BAD = re.compile(r"[\"'\\`$\x00-\x1f\x7f]")


class RuleError(ValueError):
    pass


def make_slug(name: str) -> str:
    slug = re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")
    if not slug:
        raise RuleError("Policy name must contain letters or digits.")
    return slug[:SLUG_MAX].rstrip("_")


def chain_name(slug: str, parent: str) -> str:
    return f"{CHAIN_PREFIX}{slug}_{CHAIN_ABBR[parent]}"


def norm_ip(value: str, required: bool, label: str) -> str:
    v = (value or "").strip()
    if not v:
        if required:
            raise RuleError(f"{label} is required (use 0.0.0.0/0 for any).")
        return ""
    if v.lower() in ("any", "*", "0", "0.0.0.0", "0.0.0.0/32"):
        v = "0.0.0.0/0"   # 3.24.1: "0.0.0.0" alone meant "any" (iptables would read it as the single address 0.0.0.0/32)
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


_MONTHS = {m: i for i, m in enumerate(("jan", "feb", "mar", "apr", "may", "jun", "jul", "aug", "sep", "oct", "nov", "dec"), 1)}


def parse_rule_date(raw: str) -> dt.date:
    """A rule date as typed or as a spreadsheet saved it (3.21.1): 2026-12-05, 2026/12/05, 2026.12.05, 12/5/2026
    (Excel, US), 5/12/2026, 05-12-2026, 5-Dec-2026, 05-Dec-26, optionally followed by a time ("12/5/2026 0:00").
    When both could be the month: with "/" month first (what Excel writes in its default US locale), with "-" or "."
    day first (05-12-2026 = 5 December)."""
    v = raw.strip().split(" ")[0].split("T")[0]
    try:
        return dt.date.fromisoformat(v)
    except ValueError:
        pass
    parts = [x for x in re.split(r"[-/.]", v) if x]
    try:
        if len(parts) == 3:
            a, b, c = parts
            if len(a) == 4:                                   # yyyy/mm/dd
                return dt.date(int(a), int(b), int(c))
            year = int(c) + (2000 if len(c) <= 2 else 0)
            if b[:3].lower() in _MONTHS:                       # 5-Dec-2026
                return dt.date(year, _MONTHS[b[:3].lower()], int(a))
            if a[:3].lower() in _MONTHS:                       # Dec-5-2026
                return dt.date(year, _MONTHS[a[:3].lower()], int(b))
            x, y = int(a), int(b)
            if x > 12 or (y <= 12 and "/" not in v):           # 25/12/2026, 05-12-2026, 05.12.2026: day first
                return dt.date(year, y, x)
            return dt.date(year, x, y)                         # 12/5/2026 or 12/25/2026: month first
    except ValueError:
        pass
    raise RuleError(f"Date '{raw}' is not a date: use YYYY-MM-DD (e.g. 2026-12-05).")


def norm_geo(value: str) -> str:
    """Source countries (GeoIP, 3.21.0): ISO two-letter codes, e.g. "BD, SG" -> "BD,SG"; empty = any country."""
    codes = [x for x in re.split(r"[\s,;|]+", (value or "").upper()) if x]
    for c in codes:
        if not GEO_CC_RE.match(c):
            raise RuleError(f"Source country '{c}' is not a two-letter country code (e.g. BD, SG, US).")
    codes = list(dict.fromkeys(codes))
    if len(codes) > 20:
        raise RuleError("At most 20 source countries per rule.")
    return ",".join(codes)


def agent_supports_target(host) -> bool:
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= TARGET_AGENT_MIN
    except ValueError:
        return False


def target_chains_held(host) -> list[str]:
    """Policies whose chains an agent before 1.20.0 does not get, because they use DROP / REJECT / RETURN."""
    if agent_supports_target(host) or not host.agent_version:
        return []
    return [hp.profile.name for hp in host.assignments if hp.active and any(
        (r.get("target") or "ACCEPT") != "ACCEPT" and not r.get("raw") for r in json.loads(hp.snapshot_json or "[]"))]


def agent_supports_raw(host) -> bool:
    from .rawrule import RAW_AGENT_MIN
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= RAW_AGENT_MIN
    except ValueError:
        return False


def raw_rules_held(host) -> int:
    """Raw rules (3.48.0) an agent before 1.22.0 does not get yet (shown as a warning on the host page)."""
    if agent_supports_raw(host) or not host.agent_version:
        return 0
    from .baseline import load
    n = sum(1 for hp in host.assignments if hp.active for r in json.loads(hp.snapshot_json or "[]") if r.get("raw"))
    return n + sum(1 for rows in load(host).values() for r in rows if r.get("raw") and r.get("on"))


def agent_supports_geo(host) -> bool:
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= GEO_AGENT_MIN
    except ValueError:
        return False


def geo_expand(rules: list[dict]) -> list[dict]:
    """For previews: one rule per source country (the agent does the same), with "_cc" set."""
    out = []
    for r in rules:
        codes = [c for c in (r.get("src_geo") or "").split(",") if c]
        out.extend(dict(r, _cc=c) for c in codes) if codes else out.append(r)
    return out


def norm_iface(value: str, label: str) -> str:
    v = (value or "").strip()
    if v.lower() in ("", "any", "*"):
        return ""
    if not IFACE_RE.match(v):
        raise RuleError(f"{label}: '{v}' is not a valid interface name (e.g. eth0, ens192, bond0.100, ppp+).")
    return v


def agent_supports_iface(host) -> bool:
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= IFACE_AGENT_MIN
    except ValueError:
        return False


def iface_rules_skipped(host) -> int:
    """Interface rules an old agent (< 1.7.0) does not get (shown as a warning on the host page)."""
    if agent_supports_iface(host) or not host.agent_version:
        return 0
    n = 0
    for hp in host.assignments:
        if hp.active:
            n += sum(1 for r in json.loads(hp.snapshot_json or "[]") if r.get("in_iface") or r.get("out_iface"))
    return n


def _rule_date(form: dict) -> dt.date:
    raw_date = str(form.get("rule_date") or "").strip()
    return parse_rule_date(raw_date) if raw_date else dt.date.today()


def raw_values(parsed: dict, rule_date: dt.date, reference: str) -> dict:
    """The columns of a raw rule (3.48.0). target "RAW": whatever does not know raw rules must never read it as an
    ACCEPT / DROP of everything."""
    return {"table_name": parsed["table"], "chain": parsed["chain"], "protocol": "all", "src": "", "dst": "", "src_geo": "",
            "sport": "", "dport": "", "in_iface": "", "out_iface": "", "rule_date": rule_date,
            "reference": clean_reference(reference), "target": "RAW", "raw": parsed["raw"]}


def validate_rule(form: dict, backend: str = "iptables") -> dict:
    """backend (3.62.0) = the policy's firewall type: ufw cannot hold every rule, raw rules are typed in its own words."""
    from .fwbackend import parse_nft, unsupported
    if (form.get("raw") or "").strip() and backend == "nftables":
        return raw_values(parse_nft(form["raw"], form.get("table_name") or "filter", form.get("chain") or ""),
                          _rule_date(form), form.get("reference", ""))
    if (form.get("raw") or "").strip():   # 3.48.0 (CSV import, restore): a raw iptables rule
        if backend == "ufw":
            raise RuleError(unsupported("ufw", "filter", "", {"raw": form["raw"]}))
        from .rawrule import parse
        return raw_values(parse(form["raw"], form.get("table_name") or "filter", form.get("chain") or ""),
                          _rule_date(form), form.get("reference", ""))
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
    in_iface = norm_iface(form.get("in_iface", ""), "In interface")
    out_iface = norm_iface(form.get("out_iface", ""), "Out interface")
    if in_iface and chain not in IN_CHAINS:
        raise RuleError(f"In interface (-i) cannot be used in {chain}; use it in INPUT, FORWARD or PREROUTING.")
    if out_iface and chain not in OUT_CHAINS:
        raise RuleError(f"Out interface (-o) cannot be used in {chain}; use it in OUTPUT, FORWARD or POSTROUTING.")
    rule_date = _rule_date(form)
    src_geo = norm_geo(form.get("src_geo", ""))
    target = norm_target(form.get("target", ""), table, chain)
    why = unsupported(backend, table, chain, {"protocol": proto, "src_geo": src_geo, "target": target})
    if why:
        raise RuleError(why)
    if src_geo and chain not in IN_CHAINS:
        raise RuleError(f"Source countries need a chain that sees incoming traffic (INPUT, FORWARD, PREROUTING), not {chain}.")
    return {"table_name": table, "chain": chain, "protocol": proto, "src": src, "dst": dst, "src_geo": src_geo,
            "sport": sport, "dport": dport, "in_iface": in_iface, "out_iface": out_iface, "rule_date": rule_date,
            "reference": clean_reference(form.get("reference", "")), "target": target, "raw": ""}


def rule_comment(rule) -> str:
    """e.g. On 2025.04.16, by shahriar.kabir, CR-1234 firewall request"""
    who = (rule.created_by or "unknown").split("@", 1)[0]
    text = f"On {rule.rule_date:%Y.%m.%d}, by {who}"
    if rule.reference:
        text += f", {rule.reference}"
    return REF_BAD.sub(" ", text)[:250]


def profile_snapshot(profile) -> list[dict]:
    raw_key = "raw_nft" if getattr(profile, "backend", "") == "nftables" else "raw"   # 3.62.0
    return [{
        "table": r.table_name, "chain": r.chain, "protocol": r.protocol, "src": r.src, "dst": r.dst,
        "sport": r.sport, "dport": r.dport, "in_iface": r.in_iface or "", "out_iface": r.out_iface or "",
        "src_geo": r.src_geo or "", "comment": rule_comment(r), "target": r.target or "ACCEPT",
        **({raw_key: r.raw} if r.raw else {}),
    } for r in profile.rules]


def _any(ip: str) -> str:
    """3.24.1: a source / destination stored as plain "0.0.0.0" (before 3.24.1) means any address."""
    return "0.0.0.0/0" if ip in ("0.0.0.0", "0.0.0.0/32") else ip


def build_desired(host) -> dict:
    """Desired managed chains for a host, in apply order (first profile = first jump)."""
    from .fwbackend import effective, of_policy
    chains: list[dict] = []
    backend = effective(host)   # 3.62.0: only the policies made for the host's firewall type
    iface_ok = agent_supports_iface(host)
    geo_ok = agent_supports_geo(host)
    target_ok = agent_supports_target(host)
    raw_ok = agent_supports_raw(host)
    for hp in sorted(host.assignments, key=lambda a: (a.position, a.id)):
        if not hp.active or of_policy(hp.profile) != backend:  # disabled on this host or everywhere: its chains are removed
            continue
        rules = json.loads(hp.snapshot_json or "[]")
        groups: dict[tuple[str, str], list[dict]] = {}
        for r in rules:
            if r.get("raw") and not raw_ok:   # 3.48.0: only this rule waits for agent 1.22.0, the others stay in place
                continue
            groups.setdefault((r["table"], r["chain"]), []).append(r)
        for (table, parent), rs in groups.items():
            if not target_ok and any((r.get("target") or "ACCEPT") != "ACCEPT" for r in rs):
                # an agent before 1.20.0 would turn DROP / REJECT / RETURN into ACCEPT: the whole chain is held back
                # from it (narrower, never wider than intended) until it upgrades
                continue
            chains.append({
                "table": table, "parent": parent, "name": chain_name(hp.profile.slug, parent),
                "profile": hp.profile.name,
                # An agent older than 1.7.0 ignores in/out interface and would accept on EVERY interface,
                # so interface rules are held back from it (narrower, never wider than intended).
                # GeoIP rules likewise only go to agents 1.15.0+ (an older agent would accept every country)
                "rules": [dict({k: _any(r.get(k, "")) if k in ("src", "dst") else r.get(k, "")
                                for k in ("protocol", "src", "dst", "in_iface", "out_iface", "sport", "dport", "comment")},
                               **({"src_geo": r["src_geo"]} if r.get("src_geo") else {}),
                               **({"raw": r["raw"]} if r.get("raw") else {}),
                               **({"raw_nft": r["raw_nft"]} if r.get("raw_nft") else {}),
                               **({"target": r["target"]} if (r.get("target") or "ACCEPT") != "ACCEPT" else {}))
                          for r in rs if (iface_ok or not (r.get("in_iface") or r.get("out_iface")))
                          and (geo_ok or not r.get("src_geo"))],
            })
    # "backend" is left out for iptables: the desired state (and the hash of open change requests) stays as it was
    return {**({"backend": backend} if backend != "iptables" else {}), "chains": chains, "baseline": {
        "drop_mode": host.baseline_drop or "off", "established": bool(host.base_established),
        "loopback": bool(host.base_loopback), "icmp": bool(host.base_icmp),
        "top": bool(getattr(host, "base_top", True)),   # 3.23.1: False = no BR_BASE_TOP_IN (agent 1.18.0+)
        **_base_rules(host, backend=backend),           # 3.23.2: rule order + custom rules (agent 1.19.0+)
        "docker": _docker(host),                        # 3.25.0: BR_BASE_DOCKER (agent 1.21.0+, older ignore it)
        "allow_portal": True}}


def _docker(host) -> dict:
    from .baseline import parse_open_ports
    try:
        ports = parse_open_ports(getattr(host, "base_docker_open", "") or "")
    except Exception:  # noqa: BLE001 - stored text was validated on save
        ports = []
    from .fwbackend import effective
    return {"on": bool(getattr(host, "base_docker", False)) and effective(host) != "ufw", "open": ports}


def _base_rules(host, data: dict | None = None, backend: str = "") -> dict:
    """data: baseline rules already loaded (3.30.0: a held host's approved baseline with new global rules)."""
    from .baseline import for_agent, load
    from .fwbackend import base_filter, effective
    d = base_filter(for_agent(data if data is not None else load(host)), backend or effective(host))
    if not agent_supports_target(host):   # agent 1.19.0 knows ACCEPT / DROP / REJECT only and no out_rules
        d = {k: [r for r in v if r.get("target", "ACCEPT") != "RETURN"] for k, v in d.items() if k != "out_rules"}
    if not agent_supports_raw(host):   # 3.48.0
        d = {k: [r for r in v if not r.get("raw")] for k, v in d.items()}
    return d  # the agent must always be able to reach the portal


def ssh_allowed(host, backend: str = "") -> bool:
    """True if some applied profile accepts tcp/22 in filter/INPUT (lockout guard). backend: as if the host ran it."""
    from .fwbackend import effective, of_policy
    backend = backend or effective(host)
    for hp in host.assignments:
        if not hp.active or of_policy(hp.profile) != backend:
            continue
        for r in json.loads(hp.snapshot_json or "[]"):
            if r.get("src_geo") or (r.get("target") or "ACCEPT") != "ACCEPT":
                continue   # only some countries, or not an ACCEPT rule: does not keep the admin's SSH open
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
    desired = build_desired(host)
    if desired.get("backend"):   # 3.62.0: nft / ufw commands
        from .fwbackend import preview
        return preview(host, desired)
    for c in desired["chains"]:
        t, n = c["table"], c["name"]
        out.append(f"iptables -t {t} -N {n}  # policy: {c['profile']}")
        for r in geo_expand(c["rules"]):
            out.append(f"iptables -t {t} -A {n} " + " ".join(render_args(r)))
        out.append(f"iptables -t {t} -I {c['parent']} -j {n}")
    from .baseline import load, text
    base = load(host)
    portal = "-s <portal IP, resolved by the agent from the portal URL> -j ACCEPT"
    top_on = bool(getattr(host, "base_top", True))
    top = [portal] + [text(r) for r in base["top"] if r.get("on") and r["kind"] != "portal"] if top_on else []
    end_rules = [text(r) for r in base["end"] if r.get("on")]
    if not top_on:
        out.append("# BR_BASE_TOP_IN is switched off on this host (agent 1.18.0+; older agents keep it).")
        out.append("# The portal is accepted in BR_BASE_END_IN; when no BR_BASE_END_IN is placed (default DROP off, or")
        out.append("# 'auto' with INPUT dropping by itself) BR_BASE_TOP_IN stays with the portal rule only.")
        if host.baseline_drop == "off":
            top = [portal]
    if top:
        out.append("# baseline (top of INPUT), in the order of the host page")
        out.append("iptables -N BR_BASE_TOP_IN")
        out += [f"iptables -A BR_BASE_TOP_IN {x}" for x in top]
        out.append("iptables -I INPUT 1 -j BR_BASE_TOP_IN")
    if host.base_portal:
        out.append("# keep agent -> portal open even if OUTPUT is set to DROP")
        out.append("iptables -N BR_BASE_TOP_OUT && iptables -A BR_BASE_TOP_OUT -d <portal IP> -p tcp --dport <portal port> -j ACCEPT")
        out += [f"iptables -A BR_BASE_TOP_OUT {text(r)}" for r in base["out"] if r.get("on")]
        out.append("iptables -I OUTPUT 1 -j BR_BASE_TOP_OUT")
    if host.baseline_drop in ("auto", "always"):
        out.append("# default DROP (last rule of INPUT)" + (
            " - unless INPUT itself already has a DROP policy / DROP rule" if host.baseline_drop == "auto" else ""))
        out.append("iptables -N BR_BASE_END_IN")
        if not top_on:
            out.append("iptables -A BR_BASE_END_IN -s <portal IP> -j ACCEPT"
                       "  # BR_BASE_TOP_IN is off: the portal is let through first")
        out += [f"iptables -A BR_BASE_END_IN {x}" for x in end_rules]
        out.append("iptables -A BR_BASE_END_IN -j DROP")
        out.append("iptables -A INPUT -j BR_BASE_END_IN")
    return out


def _raw_line(r: dict) -> str:
    from .rawrule import with_comment
    return with_comment(r["raw"], r.get("comment") or "")


def render_args(r: dict) -> list[str]:
    if r.get("raw"):
        return [_raw_line(r)]
    a: list[str] = []
    if r.get("src"):
        a += ["-s", r["src"]]
    if r.get("dst"):
        a += ["-d", r["dst"]]
    if r.get("in_iface"):
        a += ["-i", r["in_iface"]]
    if r.get("out_iface"):
        a += ["-o", r["out_iface"]]
    if r.get("protocol") and r["protocol"] != "all":
        a += ["-p", r["protocol"]]
    if r.get("_cc"):
        a += ["-m", "set", "--match-set", "brgeo_" + r["_cc"].lower(), "src"]
    for key, single, multi in (("sport", "--sport", "--sports"), ("dport", "--dport", "--dports")):
        if r.get(key):
            if "," in r[key]:
                a += ["-m", "multiport", multi, r[key]]
            else:
                a += [single, r[key]]
    a += ["-m", "comment", "--comment", f'"{r["comment"]}"', "-j", r.get("target") or "ACCEPT"]
    return a


# ------------------------------------------------------------------ expected iptables-save (approvals)
CATCHALL_RE = re.compile(r'^-A \S+( -m comment --comment ("[^"]*"|\S+))? -j (DROP|REJECT)( --reject-with \S+)?\s*$')
BASE_TOP, BASE_END, BASE_TOP_OUT = "BR_BASE_TOP_IN", "BR_BASE_END_IN", "BR_BASE_TOP_OUT"


def _save_args(r: dict) -> str:
    """One profile rule the way iptables-save prints it (approximately)."""
    if r.get("raw"):
        return _raw_line(r)
    a = []
    for key, flag in (("src", "-s"), ("dst", "-d")):
        if r.get(key) and str(ipaddress.ip_network(r[key], strict=False)) != "0.0.0.0/0":
            a += [flag, str(ipaddress.ip_network(r[key], strict=False))]
    if r.get("in_iface"):
        a += ["-i", r["in_iface"]]
    if r.get("out_iface"):
        a += ["-o", r["out_iface"]]
    proto = r.get("protocol") or "all"
    if proto != "all":
        a += ["-p", proto]
    for key, single, multi in (("sport", "--sport", "--sports"), ("dport", "--dport", "--dports")):
        if r.get(key):
            a += (["-m", "multiport", multi, r[key]] if "," in r[key] else ["-m", proto, single, r[key]])
    if r.get("_cc"):
        a += ["-m", "set", "--match-set", "brgeo_" + r["_cc"].lower(), "src"]
    if r.get("comment"):
        a += ["-m", "comment", "--comment", f'"{r["comment"]}"' if not r.get("_cc") else f'"{r["comment"]} [{r["_cc"]}]"']
    t = r.get("target") or "ACCEPT"
    return " ".join(a + ["-j", "REJECT --reject-with icmp-port-unreachable" if t == "REJECT" else t])


def _parse_save(text: str) -> tuple[list[str], dict]:
    order, tables, cur = [], {}, None
    for line in (text or "").splitlines():
        line = line.rstrip()
        if line.startswith("*"):
            cur = line[1:].strip()
            order.append(cur)
            tables[cur] = {"decl": [], "rules": []}
        elif cur and line.startswith(":"):
            tables[cur]["decl"].append(re.sub(r"\[\d+:\d+\]", "[0:0]", line))
        elif cur and line.startswith("-A "):
            tables[cur]["rules"].append(line)
    return order, tables


def expected_save(host, desired: dict | None = None) -> str:
    """The host's iptables-save as it should look once `desired` is applied: the last ruleset the agent
    reported, with every IlmAIS Fortify chain and jump replaced by the desired ones. An approximation of
    what the agent does (same placement rules), used for approval emails and the approval page."""
    desired = desired if desired is not None else build_desired(host)
    if desired.get("backend"):   # 3.62.0
        from .fwbackend import expected
        return expected(host, desired)
    order, tables = _parse_save(host.last_ruleset or "")
    head = ["# Expected iptables-save for %s after the change (based on the ruleset the agent last reported)"
            % host.name]
    if not order:
        head.append("# The agent has not reported a ruleset yet: only the IlmAIS Fortify part is shown.")
    portal_top = [l for l in tables.get("filter", {}).get("rules", [])
                  if (l.startswith(f"-A {BASE_TOP} ") or l.startswith(f"-A {BASE_END} "))
                  and ("Baak SHOILI portal" in l or "Baak SAL portal" in l)]
    portal_out = [l for l in tables.get("filter", {}).get("rules", []) if l.startswith(f"-A {BASE_TOP_OUT} ")
                  and ("Baak SHOILI portal" in l or "Baak SAL portal" in l)]
    for t in tables.values():  # strip everything managed
        t["decl"] = [d for d in t["decl"] if not d.startswith(":BR_")]
        t["rules"] = [r for r in t["rules"] if not r.split()[1].startswith("BR_")
                      and not re.search(r"\s-[jg]\s+BR_", r)]

    def tbl(name):
        if name not in tables:
            order.append(name)
            builtin = TABLE_CHAINS.get(name, [])
            tables[name] = {"decl": [f":{c} ACCEPT [0:0]" for c in builtin], "rules": []}
        return tables[name]

    def insert_jump(t, parent, name):
        rules = t["rules"]
        idx = [i for i, r in enumerate(rules) if r.split()[1] == parent]
        drop = next((i for i in idx if CATCHALL_RE.match(r"%s" % rules[i])), None)
        line = f"-A {parent} -j {name}"
        if drop is not None:
            rules.insert(drop, line)
        elif idx:
            rules.insert(idx[-1] + 1, line)
        else:
            rules.append(line)

    b = desired.get("baseline") or {}
    tag = '-m comment --comment "Baak Songjom baseline"'
    no_live = not order
    top_on = b.get("top", True)
    # portal allow rules: copied from the live ruleset (the agent resolves the portal IP itself)
    portal_in = [re.sub(r"^-A \S+ ", "", l) for l in portal_top] or (
        ['-s <portal IP> -m comment --comment "Baak SHOILI portal" -j ACCEPT'] if no_live else [])
    top = []
    builtin = {"loopback": f"-i lo {tag} -j ACCEPT",
               "established": f"-m conntrack --ctstate RELATED,ESTABLISHED {tag} -j ACCEPT",
               "icmp": f"-p icmp {tag} -j ACCEPT"}

    def base_line(r: dict) -> str:   # 3.23.2: one baseline rule as iptables-save prints it
        if r.get("kind") in builtin:
            return builtin[r["kind"]]
        return _save_args(dict(r, comment=r.get("comment") or "Baak Songjom baseline"))

    top_rules = b.get("top_rules")
    if top_rules is None:   # portal before 3.23.2: fixed order from the flags
        top_rules = [{"kind": k} for k in ("loopback", "established", "icmp") if b.get(k)]
    if top_on:
        top = [f"-A {BASE_TOP} {x}" for x in portal_in] + [f"-A {BASE_TOP} {base_line(r)}" for r in top_rules]
    f = tbl("filter")
    body: dict[str, list[str]] = {}
    if top_on:
        f["decl"].append(f":{BASE_TOP} - [0:0]")
    body.setdefault("filter", []).extend(top)
    out_rules = portal_out or ([f'-A {BASE_TOP_OUT} -d <portal IP> -p tcp -m tcp --dport <portal port> '
                                f'-m comment --comment "Baak SHOILI portal" -j ACCEPT'] if no_live else [])
    out_rules = out_rules + [f"-A {BASE_TOP_OUT} {base_line(r)}" for r in b.get("out_rules") or []]
    if out_rules:
        f["decl"].append(f":{BASE_TOP_OUT} - [0:0]")
        body["filter"].extend(out_rules)
    for c in desired.get("chains", []):
        t = tbl(c["table"])
        t["decl"].append(f":{c['name']} - [0:0]")
        body.setdefault(c["table"], []).extend(f"-A {c['name']} {_save_args(r)}" for r in geo_expand(c["rules"]))
        insert_jump(t, c["parent"], c["name"])
    if out_rules:
        f["rules"].insert(0, f"-A OUTPUT -j {BASE_TOP_OUT}")
    if top_on:
        f["rules"].insert(0, f"-A INPUT -j {BASE_TOP}")
    top_fallback = not top_on and bool(portal_in)   # agent 1.18.0 keeps the portal rule when no END chain is placed
    mode = b.get("drop_mode", "off")
    if mode in ("auto", "always"):
        own_drop = any(d.startswith(":INPUT DROP") for d in f["decl"]) or any(
            r.split()[1] == "INPUT" and CATCHALL_RE.match(r) for r in f["rules"])
        if mode == "always" or not own_drop:
            f["decl"].append(f":{BASE_END} - [0:0]")
            if not top_on:   # 3.23.1: no BR_BASE_TOP_IN -> the agent lets the portal through just before the DROP
                body["filter"].extend(f"-A {BASE_END} {x}" for x in portal_in)
                top_fallback = False
            body["filter"].extend(f"-A {BASE_END} {base_line(r)}" for r in b.get("end_rules") or [])
            body["filter"].append(f'-A {BASE_END} -m comment --comment "Baak Songjom default DROP" -j DROP')
            f["rules"].append(f"-A INPUT -j {BASE_END}")
    if top_fallback:
        f["decl"].append(f":{BASE_TOP} - [0:0]")
        body["filter"][0:0] = [f"-A {BASE_TOP} {x}" for x in portal_in]
        f["rules"].insert(0, f"-A INPUT -j {BASE_TOP}")
    dk = b.get("docker") or {}
    if dk.get("on"):   # 3.25.0: BR_BASE_DOCKER first in DOCKER-USER (agent 1.21.0+)
        g = '-m comment --comment "Baak Songjom Docker guard" -j RETURN'
        f["decl"].append(":BR_BASE_DOCKER - [0:0]")
        if not any(d.startswith(":DOCKER-USER ") for d in f["decl"]):
            f["decl"].append(":DOCKER-USER - [0:0]")
        lines = [f"-m conntrack --ctstate RELATED,ESTABLISHED {g}", f"-m conntrack ! --ctstate DNAT {g}",
                 f"-i docker0 {g}", f"-i br-+ {g}"]
        lines += [f'-p {i["protocol"]} -m conntrack --ctorigdstport {i["port"]} -m comment --comment '
                  f'"Baak Songjom Docker port open to everyone" -j ACCEPT' for i in dk.get("open") or []]
        lines += portal_in
        lines += [base_line(r) for r in (b.get("top_rules") or []) if r.get("kind") == "custom"]
        lines += [f"-j {c['name']}" for c in desired.get("chains", []) if c["table"] == "filter" and c["parent"] == "INPUT"]
        lines.append('-m comment --comment "Baak Songjom Docker default DROP" -j DROP')
        body["filter"].extend(f"-A BR_BASE_DOCKER {x}" for x in lines)
        first = next((i for i, r in enumerate(f["rules"]) if r.split()[1] == "DOCKER-USER"), len(f["rules"]))
        f["rules"].insert(first, "-A DOCKER-USER -j BR_BASE_DOCKER")
    out = head[:]
    for name in order:
        t = tables[name]
        out.append(f"*{name}")
        out += t["decl"]
        rank = {d[1:].split()[0]: i for i, d in enumerate(t["decl"])}
        rules = t["rules"] + body.get(name, [])  # iptables-save lists rules chain by chain
        out += sorted(rules, key=lambda r: rank.get(r.split()[1], len(rank)))
        out.append("COMMIT")
    return "\n".join(out) + "\n"


def current_save(host) -> str:
    """Last reported ruleset, counters zeroed and comments dropped (for diffs)."""
    lines = []
    for line in (host.last_ruleset or "").splitlines():
        if line.startswith("#") or not line.strip():
            continue
        lines.append(re.sub(r"\[\d+:\d+\]", "[0:0]", line.rstrip()))
    return "\n".join(lines) + "\n"


def desired_hash(host) -> str:
    import hashlib
    return hashlib.sha256(json.dumps(build_desired(host), sort_keys=True).encode()).hexdigest()


# ------------------------------------------------------------------ managed rules for emails
BUILTIN_ORDER = ["PREROUTING", "INPUT", "FORWARD", "OUTPUT", "POSTROUTING"]


def managed_lines(save_text: str) -> list[str]:
    """Only the IlmAIS Fortify part of an iptables-save (BR_* chains, their rules, the jumps into them), in a
    stable order (tables, chain names; rule order inside a chain kept) so a diff shows only real changes."""
    from .fwbackend import is_native, managed_lines as native_lines
    if is_native(save_text):   # 3.62.0: reported by an agent on nftables / ufw
        return native_lines(save_text)
    decl, rules, table = [], [], ""
    for line in (save_text or "").splitlines():
        line = line.rstrip()
        if line.startswith("*"):
            table = line[1:]
        elif "BR_" in line and not line.startswith("#"):
            tag = f"[{table}] " if table and table != "filter" else ""
            if line.startswith(":"):
                decl.append((table, tag + line.split()[0]))
            elif line.startswith("-A "):
                chain = line.split()[1]
                rank = BUILTIN_ORDER.index(chain) if chain in BUILTIN_ORDER else len(BUILTIN_ORDER)
                rules.append((table, rank, chain, len(rules), tag + line))
    return [d for _, d in sorted(decl)] + [r[-1] for r in sorted(rules)]


def managed_compare(host, desired: dict | None = None) -> dict:
    """Current (agent's last report) vs requested (portal) managed rules, plus the changed lines."""
    import difflib
    cur = managed_lines(host.last_ruleset or "")
    req = managed_lines(expected_save(host, desired))
    changes = [l for l in difflib.unified_diff(cur, req, lineterm="", n=0)
               if l[:1] in "+-" and not l.startswith(("+++", "---"))]
    return {
        "current_rules": "\n".join(cur) if cur else "(none reported yet)" if not host.last_ruleset else "(none)",
        "requested_rules": "\n".join(req) or "(none)",
        "changes": "\n".join(f"{c[0]} {c[1:]}" for c in changes) or "(no difference)",
    }


def listing_from_save(save_text: str) -> str:
    """'iptables -nL --line-numbers'-style view built from an iptables-save text (no packet counters).
    Used when the agent is older than 1.10.0 and cannot send the real 'iptables -nvL'."""
    import shlex
    out: list[str] = []
    table, policies, order, rules = "", {}, [], {}

    def flush() -> None:
        if not table:
            return
        if table != "filter" and not any(rules.values()):
            return
        out.append(f"# table {table}  (built from iptables-save: no packet/byte counters)")
        for ch in order:
            pol = policies.get(ch)
            refs = sum(1 for rs in rules.values() for r in rs if r[0] == ch)
            head = f"Chain {ch} (policy {pol})" if pol and pol != "-" else f"Chain {ch} ({refs} references)"
            out.append(head)
            out.append(f"{'num':<4} {'target':<22} {'prot':<5} {'opt':<3} {'in':<8} {'out':<8} {'source':<18} {'destination':<18} ")
            for i, (_, target, prot, inn, outt, src, dst, extra) in enumerate(rules.get(ch, []), 1):
                out.append(f"{i:<4} {target:<22} {prot:<5} {'--':<3} {inn:<8} {outt:<8} {src:<18} {dst:<18} {extra}".rstrip())
            out.append("")

    for line in (save_text or "").splitlines():
        line = line.strip()
        if line.startswith("*"):
            flush()
            table, policies, order, rules = line[1:], {}, [], {}
        elif line.startswith(":"):
            parts = line[1:].split()
            policies[parts[0]] = parts[1] if len(parts) > 1 else "-"
            order.append(parts[0])
            rules.setdefault(parts[0], [])
        elif line.startswith("-A "):
            try:
                args = shlex.split(line)
            except ValueError:
                args = line.split()
            ch = args[1]
            vals = {"-p": "all", "-s": "0.0.0.0/0", "-d": "0.0.0.0/0", "-i": "*", "-o": "*", "-j": "", "-g": ""}
            extra: list[str] = []
            i, neg = 2, ""
            while i < len(args):
                a = args[i]
                if a == "!":
                    neg = "!"
                    i += 1
                    continue
                if a in vals and i + 1 < len(args):
                    vals[a] = neg + args[i + 1]
                    i += 2
                elif a == "-m" and i + 1 < len(args):
                    i += 2  # the match module name; its options follow
                elif a == "--comment" and i + 1 < len(args):
                    extra.append(f"/* {args[i + 1]} */")
                    i += 2
                else:
                    extra.append(neg + a)
                    i += 1
                neg = ""
            target = vals["-j"] or vals["-g"]
            rules.setdefault(ch, []).append((ch, target, vals["-p"], vals["-i"], vals["-o"], vals["-s"], vals["-d"],
                                             " ".join(extra)))
            if ch not in order:
                order.append(ch)
        elif line == "COMMIT":
            flush()
            table = ""
    flush()
    return "\n".join(out).rstrip() + "\n" if out else ""
