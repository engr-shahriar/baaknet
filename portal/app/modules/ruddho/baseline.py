"""Editable baseline rules of a host (3.23.2): the rules inside BR_BASE_TOP_IN and BR_BASE_END_IN
(and since 3.24.0 your own rules in BR_BASE_TOP_OUT, after the portal rule).

Stored per host in `br_hosts.base_rules_json`:
    {"top": [{"id", "kind", "on", ...}, ...], "end": [...], "out": [...]}
kind = portal | loopback | established | icmp (built-in, top only) | custom (any chain).
A custom rule: protocol, src, dst, in_iface (out_iface in "out"), sport, dport, comment,
target (ACCEPT | DROP | REJECT | RETURN).
3.48.0: or a raw iptables rule: "raw" = its match / action part (rawrule.py), target "RAW", the other fields empty.

The portal rule is always first in BR_BASE_TOP_IN and the default DROP is always last in BR_BASE_END_IN,
so the agent can never lock itself out and nothing placed after the DROP would be dead.
The old flags (base_established / base_loopback / base_icmp) are kept in step for agents before 1.19.0.

3.30.0: global baseline rules (IlmAIS Fortify -> Global baseline, setting `ruddho_global_base`)
    {"top": [{"id", "on", <custom rule fields>}, ...], "out": [...]}
are merged into every host's BR_BASE_TOP_IN / BR_BASE_TOP_OUT when the host is loaded, so a new host has them
from the start and an edit reaches every host. On a host a global rule is a row of kind "global"; the host keeps
only {"id": "g<gid>", "kind": "global", "gid", "on", "pinned"} of it:
    on      False = switched off on this host (permission ruddho.baseline.override)
    pinned  True  = moved on this host (same permission) and kept at that position;
            (moving one pins all of that chain's global rules on that host);
            not pinned = enforced: the global rules sit right after the portal rule, in the global order,
            and the host's own rules cannot be placed above them.
"Enforce on all hosts" drops these host entries again. The agent sees a global rule as an ordinary custom rule.
"""
from __future__ import annotations

import json
import re
import secrets

from sqlalchemy.orm import object_session

from .rules import REF_BAD, RuleError, norm_iface, norm_ip, norm_ports

BUILTIN_TOP = ("portal", "loopback", "established", "icmp")
TARGETS = ("ACCEPT", "DROP", "REJECT", "RETURN")
CHAINS = {"top": "BR_BASE_TOP_IN", "end": "BR_BASE_END_IN", "out": "BR_BASE_TOP_OUT"}
LABELS = {"portal": "ilmGRID portal (always on, always first)", "loopback": "Loopback (-i lo)",
          "established": "RELATED,ESTABLISHED", "icmp": "ICMP (ping) from anywhere"}
BASE_RULES_AGENT_MIN = (1, 20, 0)   # order 1.19.0; RETURN and BR_BASE_TOP_OUT rules 1.20.0
DOCKER_AGENT_MIN = (1, 21, 0)       # 3.25.0: BR_BASE_DOCKER in DOCKER-USER


def parse_open_ports(text: str) -> list[dict]:
    """3.25.0: "14135/tcp, 443, 5060/udp, 10000:20000/udp" -> [{"protocol", "port"}] (tcp when not given)."""
    out = []
    for part in str(text or "").replace(";", ",").replace(" ", ",").split(","):
        part = part.strip().lower()
        if not part:
            continue
        port, _, proto = part.partition("/")
        proto = proto or "tcp"
        bits = port.split(":")
        if proto not in ("tcp", "udp") or len(bits) > 2 or not all(b.isdigit() and 1 <= int(b) <= 65535 for b in bits) \
                or (len(bits) == 2 and int(bits[0]) > int(bits[1])):
            raise RuleError(f"Bad open port '{part}': use PORT or FROM:TO, optionally /tcp or /udp (e.g. 14135/tcp).")
        item = {"protocol": proto, "port": ":".join(bits)}
        if item not in out:
            out.append(item)
    return out


def open_ports_text(items: list[dict]) -> str:
    return ", ".join(f"{i['port']}/{i['protocol']}" for i in items)


def _new_id() -> str:
    return secrets.token_hex(4)


GLOBAL_KEY = "ruddho_global_base"
GLOBAL_CHAINS = ("top", "out")
RULE_KEYS = ("protocol", "src", "dst", "in_iface", "out_iface", "sport", "dport", "target", "comment", "raw", "raw_fw")   # raw_fw 3.62.0: "nftables" = an nft rule


def load_global(db) -> dict:
    """3.30.0: the global baseline rules (all of them, switched off ones too)."""
    from ...core import get_setting
    try:
        data = json.loads(get_setting(db, GLOBAL_KEY) or "{}")
    except ValueError:
        data = {}
    if not isinstance(data, dict):
        data = {}
    out = {}
    for c in GLOBAL_CHAINS:
        out[c] = [r for r in data.get(c) or [] if isinstance(r, dict) and r.get("id")]
        for r in out[c]:
            r["kind"] = "custom"
            r.setdefault("on", True)
    return out


def save_global(db, data: dict) -> None:
    from ...core import set_setting
    keep = ("id", "on") + RULE_KEYS
    set_setting(db, GLOBAL_KEY, json.dumps({c: [{k: r[k] for k in keep if k in r} for r in data[c]]
                                            for c in GLOBAL_CHAINS}, separators=(",", ":")))


def _host_global(host) -> dict:
    db = object_session(host)
    return load_global(db) if db is not None else {c: [] for c in GLOBAL_CHAINS}


def _merge_global(lst: list, glob: list, after_portal: bool) -> list:
    """Host list with the global rules put in: enforced ones (not pinned) as one block right after the portal
    (or first), in the global order; pinned ones where the host placed them. Gone / globally off ones dropped."""
    g = {r["id"]: r for r in glob if r.get("on", True)}
    host_entry, rest = {}, []
    for r in lst:
        if r.get("kind") == "global":
            gid = str(r.get("gid") or "")
            if gid in g and gid not in host_entry:
                host_entry[gid] = r
                if r.get("pinned"):
                    rest.append(r)
        else:
            rest.append(r)

    def full(gid):
        h = host_entry.get(gid, {})
        row = {k: g[gid][k] for k in RULE_KEYS if k in g[gid]}
        row.update(id="g" + gid, kind="global", gid=gid, on=bool(h.get("on", True)), pinned=bool(h.get("pinned")))
        return row

    rest = [full(r["gid"]) if r.get("kind") == "global" else r for r in rest]
    block = [full(gid) for gid in g if not host_entry.get(gid, {}).get("pinned")]
    at = 1 if after_portal and rest and rest[0].get("kind") == "portal" else 0
    return rest[:at] + block + rest[at:]


def enforced_count(data: dict, chain: str) -> int:
    """Rows at the start of the chain that only the global rules may take (portal + enforced global block)."""
    lst = data[chain]
    i = 1 if chain == "top" else 0
    while i < len(lst) and lst[i].get("kind") == "global" and not lst[i].get("pinned"):
        i += 1
    return i


def load(host, glob: dict | None = None) -> dict:
    """The host's baseline rules; built from the old flags when never edited. 3.30.0: with the global rules
    (`glob`, default: read from the host's database session)."""
    data = None
    try:
        data = json.loads(host.base_rules_json or "null")
    except ValueError:
        data = None
    if not isinstance(data, dict):
        data = {"top": [{"id": k, "kind": k, "on": True} for k in BUILTIN_TOP], "end": [], "out": []}
    top = [r for r in data.get("top") or [] if isinstance(r, dict) and r.get("kind") in BUILTIN_TOP + ("custom", "global")]
    end = [r for r in data.get("end") or [] if isinstance(r, dict) and r.get("kind") == "custom"]
    out = [r for r in data.get("out") or [] if isinstance(r, dict) and r.get("kind") in ("custom", "global")]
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
    glob = glob if glob is not None else _host_global(host)
    top = _merge_global(top, glob.get("top", []), True)
    out = _merge_global(out, glob.get("out", []), False)
    return {"top": top, "end": end, "out": out}


def _stored(r: dict) -> dict:
    if r.get("kind") == "global":   # the rule itself lives in the global list; the host keeps only its overrides
        return {"id": r["id"], "kind": "global", "gid": r["gid"], "on": bool(r.get("on")), "pinned": bool(r.get("pinned"))}
    return r


def save(host, data: dict) -> None:
    host.base_rules_json = json.dumps({k: [_stored(r) for r in data[k]] for k in ("top", "end", "out")},
                                      separators=(",", ":"))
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
            "target": target, "comment": comment, "raw": ""}


def raw_rule(parsed: dict, comment: str = "") -> dict:
    """3.48.0: a parsed raw command (rawrule.parse) as a baseline rule."""
    comment = " ".join(REF_BAD.sub(" ", str(comment or "")).split())[:120]
    return {"kind": "custom", "protocol": "all", "src": "", "dst": "", "sport": "", "dport": "", "in_iface": "",
            "out_iface": "", "target": "RAW", "comment": comment, "raw": parsed["raw"], "raw_fw": parsed.get("fw", "")}


def raw_chain(parsed: list[dict], chosen: str, strict: bool) -> str:
    """The baseline chain ("top" | "end" | "out") the commands belong to: the BR_BASE_* chain they name, else
    BR_BASE_TOP_OUT for OUTPUT and the chosen chain for INPUT. strict: only the chosen chain ("+" on a row, edit)."""
    found = set()
    for p in parsed:
        if p["table"] != "filter" or p["chain"] not in ("INPUT", "OUTPUT"):
            raise RuleError(f"The baseline chains are in filter / INPUT and OUTPUT; {p['table']} / {p['chain']} rules go "
                            "in a whitelist policy.")
        named = next((k for k, v in CHAINS.items() if v == p["br"]), None)
        found.add(named or ("out" if p["chain"] == "OUTPUT" else chosen if chosen in ("top", "end") else "top"))
    if len(found) > 1:
        raise RuleError("Add the commands of one baseline chain at a time (INPUT and OUTPUT go to different chains).")
    chain = found.pop()
    if strict and chain != chosen:
        raise RuleError(f"This command is for {CHAINS[chain]} ({'OUTPUT' if chain == 'out' else 'INPUT'}), not {CHAINS[chosen]}.")
    return chain


def parse_raw(text_in: str, chosen, strict: bool, at=None) -> tuple[str, list[dict]]:
    """The commands of the raw form -> (chain, parsed commands). Raises RuleError."""
    from .rawrule import parse_many
    chosen = chosen if chosen in CHAINS else "top"
    # 3.62.0: "nft ..." lines are nftables rules; hosts on iptables leave them out, and the other way round
    nft = re.match(r"^\s*(sudo\s+)?(\S*/)?nft\s", "\n".join(x for x in str(text_in or "").splitlines() if x.strip()
                                                             and not x.strip().startswith("#"))) is not None
    parsed = parse_many(text_in, "filter", "OUTPUT" if chosen == "out" else "INPUT", "nftables" if nft else "iptables")
    for p in parsed:
        p["fw"] = "nftables" if nft else ""
    chain = raw_chain(parsed, chosen, strict or at is not None)
    if strict and len(parsed) != 1:
        raise RuleError("One command only when editing a rule.")
    if chain in ("top", "out") and any(is_catch_all(raw_rule(p)) for p in parsed):
        raise RuleError(f"A rule that drops everything cannot go in {CHAINS[chain]}: it would stop every policy below "
                        "it. Use the default DROP (BR_BASE_END_IN) for that.")
    return chain, parsed


def insert_raw(lst: list, rules: list[dict], parsed: list[dict], first: int, at=None) -> int:
    """Put new raw rules in a chain's list: at a position (1-based, "+" on a row), else where the command says
    (-I [n] = position n, -A = last). Never above `first`. Returns the position of the first new rule."""
    where = None
    for k, (r, p) in enumerate(zip(rules, parsed)):
        if at is not None:
            j = at - 1 + k
        else:
            j = p["pos"] - 1 if p["insert"] else len(lst)
        j = min(max(j, first), len(lst))
        lst.insert(j, r)
        where = j if where is None else where
    return where + 1

def is_catch_all(r: dict) -> bool:
    if r.get("raw") and r.get("raw_fw") == "nftables":
        from .fwbackend import nft_catch_all
        return nft_catch_all(r["raw"])
    if r.get("raw"):
        from .rawrule import matches_some, split
        args = split(r["raw"])
        act = next((args[i + 1] for i, a in enumerate(args[:-1]) if a == "-j"), "")
        return act in ("DROP", "REJECT") and not matches_some(args)
    return r["kind"] in ("custom", "global") and r.get("target") in ("DROP", "REJECT") and not any(
        r.get(k) for k in ("src", "dst", "in_iface", "out_iface", "sport", "dport")) and r.get("protocol", "all") == "all"


def text(r: dict) -> str:
    """iptables-like text of one rule, for the page and the preview."""
    if r["kind"] in BUILTIN_TOP:
        return {"portal": "-s <portal IP> -j ACCEPT", "loopback": "-i lo -j ACCEPT",
                "established": "-m conntrack --ctstate RELATED,ESTABLISHED -j ACCEPT",
                "icmp": "-p icmp -j ACCEPT"}[r["kind"]]
    if r.get("raw") and r.get("raw_fw") == "nftables":
        return "nft: " + r["raw"] + (f' comment "{r["comment"]}"' if r.get("comment") and "comment " not in r["raw"] else "")
    if r.get("raw"):
        from .rawrule import with_comment
        return with_comment(r["raw"], r.get("comment") or "")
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


def raw_command(r: dict, chain: str) -> str:
    """3.62.0: a raw baseline rule as the command to edit (iptables or nft)."""
    from .rawrule import command
    return command("filter", "OUTPUT" if chain == "out" else "INPUT", r["raw"], r.get("raw_fw") or "iptables")


def for_agent(data: dict) -> dict:
    """What the agent (1.19.0+) gets: the switched-on rules in order (portal first / DROP last are added by it)."""
    keys = ("kind",) + RULE_KEYS

    def one(r):   # a global rule is an ordinary own rule for the agent (no agent change)
        d = {k: r[k] for k in keys if k in r and (k not in ("raw", "raw_fw") or r[k])}
        if d["kind"] == "global":
            d["kind"] = "custom"
        return d
    return {"top_rules": [one(r) for r in data["top"] if r.get("on") and r["kind"] != "portal"],
            "end_rules": [one(r) for r in data["end"] if r.get("on")],
            "out_rules": [one(r) for r in data["out"] if r.get("on")]}


def find(data: dict, rid: str):
    for chain in ("top", "end", "out"):
        for r in data[chain]:
            if r["id"] == rid:
                return chain, r
    return None, None


def move(data: dict, chain: str, r: dict, action: str, to=None) -> None:
    """top / up / down / bottom / move (to = 1-based position). The portal rule never moves.
    3.30.0: an own rule cannot go above the enforced global rules; moving a global rule pins every global rule
    of the chain (the host keeps its own order of them from then on)."""
    lst = data[chain]
    if r["kind"] == "portal":
        return
    first = 1 if chain == "top" else 0   # position 1 of BR_BASE_TOP_IN is the portal
    if r["kind"] == "global":   # the host takes over the order of the global rules of this chain
        for x in lst:
            if x["kind"] == "global":
                x["pinned"] = True
    else:
        first = enforced_count(data, chain)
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
