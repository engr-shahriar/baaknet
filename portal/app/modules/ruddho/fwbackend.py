"""Firewall types (3.62.0, agent 1.24.0): a whitelist policy is made for iptables, nftables or ufw, and every host runs
ONE of them (Host.fw_backend, set on the host page; the agent reports what it found and suggests one).

Why one per host: every firewall on a host sees every packet. What an nftables policy accepts would still be stopped by
the default DROP of an iptables baseline next to it, and the other way round.

So a policy of another type than the host's may be applied there, but waits: build_desired() leaves it out until the
host is switched (a host group with mixed servers gets both versions of a policy, each host uses its own).

How the same design looks in each type:
    iptables   chains BR_<POLICY>_IN ..., BR_BASE_TOP_IN / END_IN / TOP_OUT, jumps in INPUT / OUTPUT / FORWARD
    nftables   the same chain names in own tables (ip BR_FILTER, BR_NAT, BR_MANGLE, BR_RAW); comment "..." on each rule
    ufw        ordinary ufw rules in the same order; the chain name starts each rule's comment
               ("BR_WEB_IN: On 2026.12.28, by ..."); the default DROP is ufw's own "default deny incoming"

The texts made here (nft_rule, ufw_rule) must stay equal to to_nft() / ufw_text() in agent/nirbaak-agent.py: approval
pages and emails compare them with what the agent reports.
"""
from __future__ import annotations

import ipaddress
import re

from .rules import CHAIN_ABBR, RuleError, TABLE_CHAINS

BACKENDS = {"iptables": "iptables", "nftables": "nftables", "ufw": "ufw"}
BADGE = {"iptables": "secondary", "nftables": "primary", "ufw": "success"}
BACKEND_AGENT_MIN = (1, 24, 0)
NFT_TABLES = {"filter": "BR_FILTER", "nat": "BR_NAT", "mangle": "BR_MANGLE", "raw": "BR_RAW"}
COMMENT_MAX = 128   # bytes, nft's limit
BASE_TOP, BASE_END, BASE_TOP_OUT = "BR_BASE_TOP_IN", "BR_BASE_END_IN", "BR_BASE_TOP_OUT"
BASE_TAG = "Baak Songjom baseline"
PORTAL_TAG = "Baak SHOILI portal"
END_DROP = "Baak Songjom default DROP"


def norm_backend(value: str, default: str = "iptables") -> str:
    v = (value or "").strip().lower() or default
    v = {"nft": "nftables", "iptable": "iptables"}.get(v, v)
    if v not in BACKENDS:
        raise RuleError("Firewall type must be iptables, nftables or ufw.")
    return v


def of_policy(profile) -> str:
    return getattr(profile, "backend", "") or "iptables"


def agent_ok(host) -> bool:
    try:
        return tuple(int(x) for x in (host.agent_version or "0").split(".")[:3]) >= BACKEND_AGENT_MIN
    except ValueError:
        return False


def effective(host) -> str:
    """The type the host's rules are sent for. An agent before 1.24.0 knows iptables only."""
    b = getattr(host, "fw_backend", "") or "iptables"
    return "iptables" if b != "iptables" and host.agent_version and not agent_ok(host) else b


def waiting(host) -> list:
    """Assignments that are on but made for another firewall type than the host runs."""
    b = effective(host)
    return [hp for hp in host.assignments if hp.active and of_policy(hp.profile) != b]


# ------------------------------------------------------------------ what a type cannot hold
def unsupported(backend: str, table: str, chain: str, r: dict) -> str:
    """'' or why this type cannot hold the rule (r: protocol, src_geo, target, raw)."""
    if backend != "ufw":
        return ""
    if r.get("raw") or r.get("raw_nft"):
        return "ufw has no raw rules: use a policy for iptables or nftables."
    if table != "filter":
        return f"ufw has only the filter table (INPUT, OUTPUT, FORWARD), not {table}."
    if r.get("src_geo"):
        return "ufw has no source countries (GeoIP): use a policy for iptables or nftables."
    if (r.get("target") or "ACCEPT") == "RETURN":
        return "ufw has no RETURN: use ACCEPT (allow), DROP (deny) or REJECT (reject)."
    if r.get("protocol") == "icmp":
        return "ufw has no ICMP rules: it always answers ping by itself (/etc/ufw/before.rules)."
    return ""


def base_filter(rows: dict, backend: str) -> dict:
    """The baseline rules (baseline.for_agent) this type can hold. A raw baseline rule belongs to the type it was
    typed for (raw_fw)."""
    out = {}
    for key, rules in rows.items():
        keep = []
        for r in rules:
            r = dict(r)
            fw = r.pop("raw_fw", "") or "iptables"
            if r.get("raw"):
                if fw != backend:
                    continue
                if fw == "nftables":
                    r["raw_nft"] = r.pop("raw")
            elif r.get("kind") == "custom" and unsupported(backend, "filter", "", r):
                continue
            keep.append(r)
        out[key] = keep
    return out


def base_left_out(host) -> int:
    """Switched-on baseline rules the host's type cannot hold (shown on the host page)."""
    from .baseline import for_agent, load
    d = for_agent(load(host))
    return sum(len(v) for v in d.values()) - sum(len(v) for v in base_filter(d, effective(host)).values())


# ------------------------------------------------------------------ raw nftables rules
NFT_RAW_OK = re.compile(r'^(?:[A-Za-z0-9 _.,:/{}=!<>&|^@*()+-]|"[A-Za-z0-9 _.,:/@*()+-]{0,64}")+$')
NFT_RAW_BAD_WORDS = re.compile(r"\b(jump|goto|include|define|table|chain|flush|delete|destroy|ruleset)\b")
NFT_RAW_ACTION = re.compile(r"\b(accept|drop|reject|return|queue|log|counter|masquerade|dnat|snat|redirect|notrack|set)\b")
CHAIN_IN = {c.lower(): c for v in TABLE_CHAINS.values() for c in v}
ABBR = {v: k for k, v in CHAIN_ABBR.items()}
NFT_EXAMPLE = "nft add rule ip filter output oifname != \"lo\" tcp dport 25 ct state new drop"


def parse_nft(line: str, table: str = "", chain: str = "") -> dict:
    """One 'nft add rule ...' / 'nft insert rule ...' command, or only its rule part (then chain must be given).
    Same answer as rawrule.parse()."""
    text = " ".join((line or "").split())
    text = re.sub(r"^(sudo )?(/\S*/)?nft ", "", text)
    if len(text) > 1 and text[0] == text[-1] == "'":
        text = text[1:-1].strip()
    t = c = br = ""
    insert, pos = False, None
    m = re.match(r"^(add|insert) rule (?:(ip6?|inet|arp|bridge|netdev) )?(\S+) (\S+)((?: (?:position|handle|index) \d+)?) (.+)$", text)
    if m:
        if m.group(2) not in (None, "ip", "inet"):
            raise RuleError("Only IPv4 rules are supported: nft add rule ip <table> <chain> ...")
        insert, tname, cname, text = m.group(1) == "insert", m.group(3), m.group(4), m.group(6)
        pos = 1 if insert else None
        t = {v: k for k, v in NFT_TABLES.items()}.get(tname.upper(), tname.lower())
        t = t if t in TABLE_CHAINS else ""
        if cname.startswith("BR_"):
            br, c = cname, ABBR.get(cname.rsplit("_", 1)[-1], "")
        else:
            c = CHAIN_IN.get(cname.lower(), "")
        if not c:
            raise RuleError(f"Chain '{cname}': use input, output, forward, prerouting or postrouting.")
    elif re.match(r"^(add|insert|delete|flush|replace|create|destroy|list|reset)\b", text):
        raise RuleError("A raw command only adds one rule: nft add rule ip <table> <chain> <rule>, or nft insert rule ...")
    elif re.match(r"^(iptables|ufw)\b", text):
        raise RuleError(f"This is an nftables rule list: write an nft command, e.g. {NFT_EXAMPLE}")
    t, c = t or table or "filter", c or chain
    if not c:
        raise RuleError(f"Say which chain the rule is for, e.g. {NFT_EXAMPLE}")
    if c not in TABLE_CHAINS[t]:
        raise RuleError(f"Chain {c} does not exist in table {t} (use {', '.join(TABLE_CHAINS[t])}).")
    bare = re.sub(r'"[^"]*"', '""', text)
    if ";" in bare:
        raise RuleError("';' is not allowed: write one nft command per line.")
    if not NFT_RAW_OK.match(text):
        raise RuleError("Only letters, digits, simple double quotes and the signs of nft rules are allowed (no $, `, \\, # or ').")
    if len(text) > 1000:
        raise RuleError("The rule is longer than 1000 characters.")
    if re.search(r"\bip6\b", bare):
        raise RuleError("Only IPv4 rules are supported.")
    bad = NFT_RAW_BAD_WORDS.search(bare)
    if bad:
        raise RuleError(f"'{bad.group(1)}' is not allowed in a raw rule.")
    if bare.count("{") != bare.count("}"):
        raise RuleError("The { } brackets do not match.")
    if not NFT_RAW_ACTION.search(bare):
        raise RuleError("The rule has no action: end it with accept, drop, reject, return, log ...")
    return {"table": t, "chain": c, "br": br, "insert": insert, "pos": pos, "raw": text, "info": {}}


def nft_command(table: str, chain: str, raw: str) -> str:
    return f"nft add rule ip {table} {chain.lower()} {raw}"


def nft_view(raw: str) -> dict:
    """Source, port ... of a raw nft rule for the table on the policy page (best effort)."""
    def get(rx):
        m = re.search(rx + r" ((?:!= )?(?:\{[^}]*\}|\S+))", raw)
        return m.group(1).replace('"', "") if m else ""
    proto = re.search(r"\b(tcp|udp|icmp)\b", raw)
    act = [a for a in re.findall(r"\b(accept|drop|reject|return|masquerade|dnat|snat|redirect|notrack|queue|log)\b",
                                 re.sub(r'"[^"]*"', "", raw))]
    return {"src": get("ip saddr"), "dst": get("ip daddr"), "in": get("iif(?:name)?"), "out": get("oif(?:name)?"),
            "proto": proto.group(1) if proto else "all", "sport": get("sport"), "dport": get("dport"),
            "target": (act[-1] if act else "?").upper()}


def nft_catch_all(raw: str) -> bool:
    left = re.sub(r'comment "[^"]*"|log( (prefix "[^"]*"|level \w+|flags \w+))*|counter', "", raw).strip()
    return left == "drop" or re.match(r"^reject( with .*)?$", left) is not None


# ------------------------------------------------------------------ the same rule in the words of nft and ufw
def _comment(text: str) -> str:
    return (text or "").strip().encode()[:COMMENT_MAX].decode("utf-8", "ignore").strip()


def _ports(value: str, sep: str) -> list[str]:
    out: list[tuple[int, int]] = []
    for lo, hi in sorted((int(p.split(":")[0]), int(p.split(":")[-1])) for p in value.split(",")):
        if out and lo <= out[-1][1]:
            out[-1] = (out[-1][0], max(hi, out[-1][1]))
        else:
            out.append((lo, hi))
    return [str(a) if a == b else f"{a}{sep}{b}" for a, b in out]


def _addr(value: str) -> str:
    """'' for any address."""
    net = ipaddress.ip_network(value or "0.0.0.0/0", strict=False)
    return "" if net.prefixlen == 0 else str(net.network_address) if net.prefixlen == 32 else str(net)


def nft_rule(r: dict) -> str:
    comment = _comment((r.get("comment") or "") + (f" [{r['_cc']}]" if r.get("_cc") else ""))
    if r.get("raw_nft"):
        has = re.search(r"\bcomment\b", re.sub(r'"[^"]*"', '""', r["raw_nft"]))
        return r["raw_nft"] + (f' comment "{comment}"' if comment and not has else "")
    a = []
    for key, word in (("in_iface", "iifname"), ("out_iface", "oifname")):
        if r.get(key):
            a.append(f'{word} "{re.sub(r"[+]$", "*", r[key])}"')
    for key, word in (("src", "saddr"), ("dst", "daddr")):
        if r.get(key) and _addr(r[key]):
            a.append(f"ip {word} {_addr(r[key])}")
    if r.get("_cc"):
        a.append(f"ip saddr @brgeo_{r['_cc'].lower()}")
    proto = r.get("protocol") or "all"
    if r.get("sport") or r.get("dport"):
        for key in ("sport", "dport"):
            if r.get(key):
                p = _ports(r[key], "-")
                a.append(f"{proto} {key} " + (p[0] if len(p) == 1 else "{ " + ", ".join(p) + " }"))
    elif proto != "all":
        a.append(f"ip protocol {proto}")
    a += ["counter", (r.get("target") or "ACCEPT").lower()]
    return " ".join(a) + (f' comment "{comment}"' if comment else "")


def ufw_rule(r: dict, parent: str, chain: str) -> str:
    act = {"ACCEPT": "allow", "DROP": "deny", "REJECT": "reject"}[r.get("target") or "ACCEPT"]
    route = parent == "FORWARD"
    w = ["ufw route" if route else "ufw", act]
    if route:
        w += [f"in on {r['in_iface']}"] if r.get("in_iface") else []
        w += [f"out on {r['out_iface']}"] if r.get("out_iface") else []
    else:
        iface = r.get("in_iface") or r.get("out_iface")
        w += ["out" if parent == "OUTPUT" else "in"] + ([f"on {iface}"] if iface else [])
    for word, addr, port in (("from", "src", "sport"), ("to", "dst", "dport")):
        w.append(f"{word} {_addr(r.get(addr, '')) or '0.0.0.0/0'}")
        if r.get(port):
            w.append("port " + ",".join(_ports(r[port], ":")))
    if (r.get("protocol") or "all") != "all":
        w.append("proto " + r["protocol"])
    comment = f"{chain}: {r.get('comment') or ''}".strip()[:250].replace("'", "")
    return " ".join(w) + f" comment '{comment}'"


# ------------------------------------------------------------------ the whole desired state
BUILTIN_NFT = {"loopback": f'iifname "lo" counter accept comment "{BASE_TAG}"',
               "established": f'ct state established,related counter accept comment "{BASE_TAG}"',
               "icmp": f'ip protocol icmp counter accept comment "{BASE_TAG}"'}


def _portal_lines(live: str, chain: str) -> list[str]:
    """The portal rules of a chain as the agent reported them (it resolves the portal's address itself)."""
    if live.startswith("# backend: nftables"):
        return [x.split(": ", 1)[1] for x in _nft_managed(live) if x.split(": ", 1)[0].endswith(" " + chain) and PORTAL_TAG in x]
    if live.startswith("# backend: ufw"):
        return [x for x in _ufw_managed(live) if f"comment '{chain}: {PORTAL_TAG}" in x]
    return []


def _layout(host, desired: dict) -> tuple[list[dict], bool]:
    """Chains in jump order: [{"table", "parent", "name", "rules": [text, ...]}] in the words of the desired type."""
    from .rules import geo_expand
    b = desired.get("baseline") or {}
    nft = desired.get("backend") == "nftables"
    live = host.last_ruleset or ""

    def portal(chain: str) -> list[str]:
        got = _portal_lines(live, chain) if live.startswith(f"# backend: {desired.get('backend')}") else []
        if got:
            return got
        if nft:
            return [f'ip {"daddr" if chain == BASE_TOP_OUT else "saddr"} <portal IP> '
                    + ("tcp dport <portal port> " if chain == BASE_TOP_OUT else "") + f'counter accept comment "{PORTAL_TAG}"']
        return ["ufw allow " + ("out from 0.0.0.0/0 to <portal IP> port <portal port> proto tcp" if chain == BASE_TOP_OUT
                                else "in from <portal IP> to 0.0.0.0/0") + f" comment '{chain}: {PORTAL_TAG}'"]

    def rows(rules, parent, chain, base=False):
        out = []
        for r in geo_expand(rules):
            if r.get("kind") in BUILTIN_NFT:
                out += [BUILTIN_NFT[r["kind"]]] if nft else []
                continue
            r = dict(r, comment=r.get("comment") or BASE_TAG) if base else r
            out.append(nft_rule(r) if nft else ufw_rule(r, parent, chain))
        return out

    end = b.get("drop_mode", "off") != "off"
    if nft and b.get("drop_mode") == "auto" and (host.last_status.get("conflicts") or (host.last_status.get("fw") or {}).get("conflicts")) \
            and live.startswith("# backend: nftables") and BASE_END not in live:
        end = False   # 'auto': something else on the host drops already
    top_on = b.get("top", True)
    chains = []
    if top_on or not end:
        chains.append({"table": "filter", "parent": "INPUT", "name": BASE_TOP, "rules": portal(BASE_TOP)
                       + (rows(b.get("top_rules") or [], "INPUT", BASE_TOP, True) if top_on else [])})
    chains.append({"table": "filter", "parent": "OUTPUT", "name": BASE_TOP_OUT,
                   "rules": portal(BASE_TOP_OUT) + rows(b.get("out_rules") or [], "OUTPUT", BASE_TOP_OUT, True)})
    dk = b.get("docker") or {}
    pol = [{"table": c["table"], "parent": c["parent"], "name": c["name"], "rules": rows(c["rules"], c["parent"], c["name"])}
           for c in desired.get("chains") or []]
    if nft and dk.get("on"):
        g = 'counter return comment "Baak Songjom Docker guard"'
        lines = [f"ct state established,related {g}", f"ct status ! dnat {g}", f'iifname "docker0" {g}', f'iifname "br-*" {g}']
        lines += [f'meta l4proto {i["protocol"]} ct original proto-dst {i["port"].replace(":", "-")} counter accept '
                  'comment "Baak Songjom Docker port open to everyone"' for i in dk.get("open") or []]
        lines += portal(BASE_TOP) + rows([r for r in b.get("top_rules") or [] if r.get("kind") == "custom"], "FORWARD", "", True)
        lines += [f"counter jump {c['name']}" for c in pol if (c["table"], c["parent"]) == ("filter", "INPUT")]
        lines.append('counter drop comment "Baak Songjom Docker default DROP"')
        chains.append({"table": "filter", "parent": "FORWARD", "name": "BR_BASE_DOCKER", "rules": lines})
    chains += pol
    if end:
        chains.append({"table": "filter", "parent": "INPUT", "name": BASE_END, "rules":
                       ([] if top_on else portal(BASE_END)) + rows(b.get("end_rules") or [], "INPUT", BASE_END, True)
                       + ([f'counter drop comment "{END_DROP}"'] if nft else [])})
    return chains, end


def _ufw_dedupe(chains: list[dict]) -> list[str]:
    """ufw keeps one rule per match; the first one decides (the agent does the same)."""
    out, seen = [], set()
    for c in chains:
        for x in c["rules"]:
            key = re.sub(r"^(ufw (?:route )?)\w+ ", r"\1", x.split(" comment '", 1)[0])
            if key not in seen:
                seen.add(key)
                out.append(x)
    return out


def expected(host, desired: dict) -> str:
    """The managed part of the host's firewall as it should look with `desired`, in the format the agent reports."""
    chains, end = _layout(host, desired)
    if desired["backend"] == "ufw":
        pol = "DROP" if end else "not changed by the portal"
        return "\n".join(["# backend: ufw", f"# ufw active, default incoming: {pol}"] + _ufw_dedupe(chains)) + "\n"
    out = ["# backend: nftables"]
    for table, name in NFT_TABLES.items():
        cs = [c for c in chains if c["table"] == table]
        if not cs:
            continue
        out.append(f"table ip {name} {{")
        for c in cs:
            out += [f"\tchain {c['name']} {{"] + [f"\t\t{x}" for x in c["rules"]] + ["\t}", ""]
        for parent in TABLE_CHAINS[table]:
            jumps = [c["name"] for c in cs if c["parent"] == parent]
            if jumps:
                out += [f"\tchain {parent} {{"] + [f"\t\tjump {j}" for j in jumps] + ["\t}", ""]
        out[-1] = "}"
    return "\n".join(out) + "\n"


def preview(host, desired: dict) -> list[str]:
    """The commands that would give the same result by hand (host page)."""
    chains, end = _layout(host, desired)
    if desired["backend"] == "ufw":
        out = ["# loopback, RELATED,ESTABLISHED and ping are always accepted by ufw itself (/etc/ufw/before.rules)"]
        out += _ufw_dedupe(chains)
        return out + ([f"ufw default deny incoming  # {BASE_END}: default DROP"] if end else []) + ["ufw --force enable"]
    out = []
    for table, name in NFT_TABLES.items():
        cs = [c for c in chains if c["table"] == table]
        if not cs:
            continue
        out.append(f"nft add table ip {name}")
        for c in cs:
            out.append(f"nft add chain ip {name} {c['name']}")
        for c in cs:
            out += [f"nft 'add rule ip {name} {c['name']} {x}'" for x in c["rules"]]
        for parent in TABLE_CHAINS[table]:
            jumps = [c["name"] for c in cs if c["parent"] == parent]
            if jumps:
                kind = "nat" if table == "nat" else "route" if (table, parent) == ("mangle", "OUTPUT") else "filter"
                prio = {"filter": 0, "mangle": -150, "raw": -300}.get(table, -100 if parent in ("PREROUTING", "OUTPUT") else 100)
                out.append(f"nft 'add chain ip {name} {parent} {{ type {kind} hook {parent.lower()} priority {prio} ; policy accept ; }}'")
                out += [f"nft add rule ip {name} {parent} jump {j}" for j in jumps]
    return out


# ------------------------------------------------------------------ managed rules out of a reported ruleset
def is_native(text: str) -> bool:
    return (text or "").startswith(("# backend: nftables", "# backend: ufw"))


def base_words(r: dict, chain: str, backend: str) -> tuple[str, str]:
    """A baseline rule on the host page in the words of the host's firewall type, and '' or why it has no effect there."""
    from .baseline import text
    fw = r.get("raw_fw") or "iptables"
    if backend == "iptables" or r.get("raw"):
        return text(r), (f"typed as {fw} command: no effect while this host uses {backend}" if r.get("raw") and fw != backend else "")
    key = {"top": "top", "out": "out"}.get(chain, "end")
    if r["kind"] == "portal":
        return ('ip saddr <portal IP> counter accept' if backend == "nftables" else "ufw allow in from <portal IP>"), ""
    if r["kind"] in BUILTIN_NFT:
        return (BUILTIN_NFT[r["kind"]].split(" comment ")[0], "") if backend == "nftables" else (text(r), "ufw always does this by itself")
    why = unsupported(backend, "filter", "", r)
    if why:
        return text(r), why
    r = dict(r, comment=r.get("comment") or BASE_TAG)
    if backend == "nftables":
        return nft_rule(r), ""
    return ufw_rule(r, "OUTPUT" if key == "out" else "INPUT", {"top": BASE_TOP, "end": BASE_END, "out": BASE_TOP_OUT}[key]), ""


def managed_lines(text: str) -> list[str]:
    return _ufw_managed(text) if text.startswith("# backend: ufw") else _nft_managed(text)


def _ufw_managed(text: str) -> list[str]:
    return [x for x in text.splitlines() if x.startswith("# ufw ") or (x.startswith("ufw ") and " comment 'BR_" in x)]


def _nft_managed(text: str) -> list[str]:
    chains: dict[str, list[str]] = {}
    table = chain = None
    skip = False
    for line in text.splitlines():
        s = line.strip()
        m = re.match(r"^table ip (BR_[A-Z]+) \{$", line)
        if line.startswith(("table ", "*", "}")):
            table, chain, skip = m.group(1) if m else None, None, False
        elif table is None or not s:
            continue
        elif skip:
            skip = line.rstrip() != "\t}"
        elif s == "}":
            chain = None
        elif chain is None:
            c = re.match(r"^chain (\S+) \{$", s)
            if c:
                chain = f"{table} {c.group(1)}"
                chains[chain] = []
            else:
                skip = s.endswith("{")
        elif not re.match(r"^type \w+ hook ", s):
            chains[chain].append(re.sub(r"counter packets \d+ bytes \d+", "counter", s).replace(" burst 5 packets", ""))   # 5 = nft's default
    return [f"{c}: {r}" for c in sorted(chains) for r in chains[c]]


# ------------------------------------------------------------------ switching a host
def switch_check(host, new: str) -> tuple[list[str], list[str]]:
    """(what forbids switching the host to `new`, what the user must confirm first)"""
    from .rules import ssh_allowed
    stop, warn = [], []
    old = effective(host)
    fw = host.last_status.get("fw") or {}
    if new != "iptables" and host.agent_version and not agent_ok(host):
        stop.append(f"{new} needs agent 1.24.0; this host has {host.agent_version} (agents upgrade themselves).")
    if fw and new in ("nftables", "ufw") and not fw.get(new):
        stop.append(f"{new} is not installed on this host. Install it first: apt install {new}"
                    + (" / yum install nftables." if new == "nftables" else "."))
    if new == "ufw" and host.base_docker:
        stop.append("ufw cannot do the Docker guard (BR_BASE_DOCKER): switch the guard off first, or use nftables.")
    active = [hp for hp in host.assignments if hp.active]
    mine = [hp.profile.name for hp in active if of_policy(hp.profile) == new]
    idle = [hp.profile.name for hp in active if of_policy(hp.profile) != new]
    if idle:
        warn.append(f"These policies stop working on this host, because they are not made for {new}: {', '.join(idle)}. To keep "
                    f"their rules, open each one, press Duplicate, choose {new}, and apply the copy here before you switch.")
    if not mine:
        warn.append(f"No {new} policy is applied on this host yet.")
    if host.baseline_drop != "off" and not ssh_allowed(host, new):
        warn.append("The default DROP is on and none of the policies that will be active allows SSH (tcp/22): new SSH sessions "
                    "will be dropped.")
    if fw.get("firewalld"):
        warn.append("firewalld is running on this host and drops what it does not know itself: systemctl disable --now firewalld.")
    if new == "nftables" and fw.get("ufw") == "active" and old != "ufw":
        warn.append("ufw is active on this host and would still drop what the nftables policies accept: run 'ufw disable' on it "
                    "right after the switch, or choose ufw.")
    other = [c for c in fw.get("conflicts") or [] if not c.startswith("iptables")]
    if other and new != "iptables":
        warn.append(f"The host's own nftables rules ({', '.join(other)}) also drop incoming traffic; what the policies accept must "
                    "be accepted there as well.")
    return stop, warn


def convert_rules(rules: list, old: str, new: str) -> tuple[list, list[str]]:
    """Rules a copy of a policy keeps when its type changes, and why the others were left out."""
    keep, out = [], []
    for i, r in enumerate(rules, 1):
        if r.raw and old != new:
            why = f"typed as a raw {old} command"
        else:
            why = unsupported(new, r.table_name, r.chain, {"protocol": r.protocol, "src_geo": r.src_geo, "target": r.target, "raw": r.raw})
        if why:
            out.append(f"#{i}: {why}")
        else:
            keep.append(r)
    return keep, out

