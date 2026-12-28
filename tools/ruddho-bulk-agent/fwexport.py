"""Bulk installer: a host's own firewall, read before the agent is installed, as a policy CSV for the portal (3.65.0).

read_firewall() gets the text remote-setup.sh ("fwread") collected on the host: iptables-save of the filter table,
"nft -j list ruleset" for the host's own nftables tables, and what else runs (ufw, firewalld).
convert() walks INPUT, OUTPUT and FORWARD the way a packet does, through every chain they jump to (ISSABEL_INPUT,
WAN-Filter, ufw-user-input, firewalld zones ...), and returns the ACCEPT / DROP / REJECT rules in that order.
A policy has no chains of its own, so the condition of a jump is added to each rule of the chain behind it.
What cannot be written as one rule without changing its meaning is left out and named in the report, never guessed.

The CSV columns are those of portal/app/modules/ruddho/csvio.py (COLUMNS["profiles"]); keep them the same.
Standard library only.
"""
from __future__ import annotations

import csv
import datetime as dt
import ipaddress
import json
import os
import re
import shlex
from collections import Counter

HEADER = ["policy", "description", "enabled", "table", "chain", "src", "src_countries", "sport", "dst", "in_iface",
          "out_iface", "protocol", "dport", "action", "date", "reference", "raw", "firewall"]
VERDICTS = ("ACCEPT", "DROP", "REJECT")
HOOKS = ("INPUT", "OUTPUT", "FORWARD")
MAX_RULES = 5000     # per host
MAX_SPLIT = 500      # rules one nftables rule with address sets may become
QUIET_MODULES = {"tcp", "udp", "multiport", "state", "conntrack", "comment", "icmp"}   # say nothing without an option
IFACE_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_.@-]{0,14}\+?$")
BAD_CHARS = re.compile(r"[^\x20-\x7e]|[\"'\\`$]")    # not possible in a raw rule of the portal


class CannotMerge(Exception):
    """Two conditions that no single rule can hold."""


class Unsupported(Exception):
    pass


# ------------------------------------------------------------------ conditions of a rule
def _net(v: str):
    return ipaddress.ip_network(v, strict=False)


def _ranges(ports: str) -> list[tuple[int, int]]:
    out = []
    for p in ports.split(","):
        a, _, b = p.partition(":")
        out.append((int(a or 0), int(b or (65535 if ":" in p else a))))
    return out


def _ports(ranges) -> str:
    return ",".join(str(a) if a == b else f"{a}:{b}" for a, b in ranges)


class Match:
    """p s d i o = (negated, value) or None; sport dport = "22,80:90" or ""; states = set or None;
    extra = other matches, each a list of iptables arguments."""
    __slots__ = ("p", "s", "d", "i", "o", "sport", "dport", "states", "extra")

    def __init__(self, **kw):
        self.p = self.s = self.d = self.i = self.o = self.states = None
        self.sport = self.dport = ""
        self.extra: list[list[str]] = []
        for k, v in kw.items():
            setattr(self, k, v)

    def empty(self) -> bool:
        return not (self.p or self.s or self.d or self.i or self.o or self.sport or self.dport or self.extra
                    or self.states is not None)

    def key(self):
        return (self.p, self.s, self.d, self.i, self.o, self.sport, self.dport,
                tuple(sorted(self.states)) if self.states is not None else None, tuple(tuple(e) for e in self.extra))


def _one(a, b, inside):
    """Both conditions on one field. inside(x, y): x is part of y; apart when neither is part of the other
    (true for networks and interface names). None = nothing can match both."""
    if a is None or b is None or a == b:
        return a or b
    (na, va), (nb, vb) = a, b
    if not na and not nb:
        return a if inside(va, vb) else b if inside(vb, va) else None
    if na and nb:
        if inside(va, vb):
            return b
        if inside(vb, va):
            return a
        raise CannotMerge
    pos, neg = (va, vb) if nb else (vb, va)
    if inside(pos, neg):
        return None
    if inside(neg, pos):
        raise CannotMerge
    return (False, pos)


def _in_net(a, b):
    return _net(a).subnet_of(_net(b))


def _in_iface(a, b):
    return a == b or b.endswith("+") and a.rstrip("+").startswith(b[:-1])


def merge(a: Match, b: Match) -> Match | None:
    """Condition "a and b"; None when no packet can match both."""
    m = Match()
    for f, inside in (("p", lambda x, y: x == y), ("s", _in_net), ("d", _in_net), ("i", _in_iface), ("o", _in_iface)):
        x, y = getattr(a, f), getattr(b, f)
        v = _one(x, y, inside)
        if v is None and (x or y):
            return None
        setattr(m, f, v)
    for f in ("sport", "dport"):
        x, y = getattr(a, f), getattr(b, f)
        if x and y and x != y:
            both = [(max(p[0], q[0]), min(p[1], q[1])) for p in _ranges(x) for q in _ranges(y)]
            both = [r for r in both if r[0] <= r[1]]
            if not both:
                return None
            setattr(m, f, _ports(both))
        else:
            setattr(m, f, x or y)
    if a.states is not None and b.states is not None:
        m.states = a.states & b.states
        if not m.states:
            return None
    else:
        m.states = a.states if a.states is not None else b.states
    m.extra = a.extra + [e for e in b.extra if e not in a.extra]
    return m


def apart(a: Match, b: Match) -> bool:
    try:
        return merge(a, b) is None
    except CannotMerge:
        return False


class Rule:
    __slots__ = ("match", "target", "goto", "opts", "comment", "text")

    def __init__(self, match, target="", goto=False, opts=None, comment="", text=""):
        self.match, self.target, self.goto, self.opts = match, target, goto, opts or []
        self.comment, self.text = comment, text


# ------------------------------------------------------------------ iptables-save
def parse_save(text: str) -> tuple[dict[str, list[Rule]], dict[str, str], list[str]]:
    """Filter table -> ({chain: rules}, {built-in chain: default policy}, lines that could not be read)."""
    chains: dict[str, list[Rule]] = {}
    policy: dict[str, str] = {}
    bad: list[str] = []
    table = "filter"
    for line in text.splitlines():
        line = line.strip()
        if line.startswith("*"):
            table = line[1:]
        if table != "filter":
            continue
        if line.startswith(":"):
            name, pol = (line[1:].split() + ["-"])[:2]
            chains.setdefault(name, [])
            if pol != "-":
                policy[name] = pol
        elif line.startswith("-A "):
            try:
                args = shlex.split(line)
                chains.setdefault(args[1], []).append(_save_rule(args[2:], line))
            except (ValueError, IndexError):
                bad.append(line)
    return chains, policy, bad


def _save_rule(args: list[str], line: str) -> Rule:
    m, r = Match(), Rule(None, text=line)
    groups: list[list[str]] = []
    single = {"-p": "p", "-s": "s", "-d": "d", "-i": "i", "-o": "o"}
    i, neg = 0, False
    while i < len(args):
        a = args[i]
        if a == "!":
            neg = True
            i += 1
            continue
        if a in single:
            v = args[i + 1]
            if a in ("-s", "-d"):
                v = str(_net(v))
            if not (a == "-p" and v in ("all", "0")) and not (a in ("-s", "-d") and v == "0.0.0.0/0" and not neg):
                setattr(m, single[a], (neg, v))
            i, neg = i + 2, False
            continue
        if a in ("-j", "-g"):
            r.target, r.goto, r.opts = args[i + 1], a == "-g", args[i + 2:]
            break
        if a == "-m":
            groups.append(["-m", args[i + 1]])
            i += 2
            continue
        if a == "-f":
            groups.append((["!"] if neg else []) + ["-f"])
            i, neg = i + 1, False
            continue
        j = i + 1       # a module option and its values
        while j < len(args) and not args[j].startswith("-") and args[j] != "!":
            j += 1
        if a == "--comment":
            j = i + 2   # any text, even one that starts with "-"
            r.comment = args[i + 1]
        elif a in ("--sport", "--sports", "--dport", "--dports") and not neg:
            f = a[2:7]
            setattr(m, f, args[i + 1] if not getattr(m, f) else _raise(ValueError(line)))
            _ranges(args[i + 1])
        elif a in ("--state", "--ctstate") and not neg:
            m.states = set(args[i + 1].split(","))
        else:
            if not groups:
                raise ValueError(line)
            groups[-1] += (["!"] if neg else []) + args[i:j]
        i, neg = j, False
    m.extra = [g for g in groups if not (g[0] == "-m" and len(g) == 2 and g[1] in QUIET_MODULES)]
    r.match = m
    return r


def _raise(exc):
    raise exc


# ------------------------------------------------------------------ nftables (nft -j list ruleset)
def parse_nft(text: str, skip_ip_filter: bool) -> list[tuple]:
    """The host's own nftables tables -> [(table, chains, {hook: [base chains]}, {hook: policy}, left out)].
    skip_ip_filter: "ip filter" was already read with iptables-save (iptables-nft keeps its rules there)."""
    items = json.loads(text).get("nftables", [])
    tables: dict[tuple, dict] = {}
    for it in items:
        c = it.get("chain")
        if c and c["family"] in ("ip", "inet") and not c["table"].startswith("BR_"):
            t = tables.setdefault((c["family"], c["table"]), {"chains": {}, "hooks": [], "sets": {}, "bad": []})
            t["chains"][c["name"]] = []
            if c.get("type") == "filter" and c.get("hook", "").upper() in HOOKS:
                t["hooks"].append((c.get("prio", 0), c["hook"].upper(), c["name"], c.get("policy", "accept").upper()))
    for it in items:
        for kind in ("set", "map"):
            s = it.get(kind)
            if s and (s["family"], s["table"]) in tables:
                tables[(s["family"], s["table"])]["sets"][s["name"]] = s.get("elem", [])
    for it in items:
        r = it.get("rule")
        if r and (r["family"], r["table"]) in tables:
            t = tables[(r["family"], r["table"])]
            try:
                t["chains"][r["chain"]] += _nft_rules(r, t["sets"])
            except (Unsupported, CannotMerge, KeyError, TypeError, ValueError, IndexError) as exc:
                why = str(exc) if isinstance(exc, Unsupported) else "not readable"
                t["bad"].append(f"ATTENTION: {r['chain']}: left out: nftables rule ({why})")
    out = []
    for (family, name), t in tables.items():
        if family == "ip" and name in ("filter", "nat", "mangle", "raw", "security") and skip_ip_filter \
                and "INPUT" in t["chains"]:
            continue
        if not t["hooks"]:
            continue
        # several base chains on one hook: in the order of their priority
        hooks, pol = {}, {}
        for _, hook, chain, policy in sorted(t["hooks"], key=lambda h: h[0] if isinstance(h[0], int) else 0):
            hooks.setdefault(hook, []).append(chain)
            pol[hook] = "DROP" if policy == "DROP" else pol.get(hook, policy)
        out.append((f"{family} {name}", t["chains"], hooks, pol, t["bad"]))
    return out


def _values(right, sets) -> list:
    if isinstance(right, str) and right.startswith("@"):
        return _values({"set": sets[right[1:]]}, sets)
    if isinstance(right, dict) and "set" in right:
        return [v for x in right["set"] for v in _values(x, sets)]
    if isinstance(right, dict) and "elem" in right:
        return _values(right["elem"]["val"], sets)
    if isinstance(right, list):
        return [v for x in right for v in _values(x, sets)]
    return [right]


def _nets(v) -> list[str]:
    if isinstance(v, dict) and "prefix" in v:
        return [str(_net(f"{v['prefix']['addr']}/{v['prefix']['len']}"))]
    if isinstance(v, dict) and "range" in v:
        a, b = (ipaddress.ip_address(x) for x in v["range"])
        return [str(n) for n in ipaddress.summarize_address_range(a, b)]
    return [str(_net(v))]


def _nft_port(v) -> str:
    if isinstance(v, dict) and "range" in v:
        return f"{int(v['range'][0])}:{int(v['range'][1])}"
    return str(int(v))


def _nft_match(left, op, right, sets) -> list[Match]:
    """One nftables condition -> the iptables conditions it equals (any of them)."""
    vals, neg = _values(right, sets), op == "!="
    if op not in ("==", "in", "!=") or not isinstance(left, dict):
        raise Unsupported(f"comparison {op}")
    if neg and len(vals) != 1:
        raise Unsupported("a negated list")
    kind, d = next(iter(left.items()))
    if kind == "payload":
        proto, field = d.get("protocol"), d.get("field")
        if proto in ("ip6", "icmpv6"):
            return []
        if proto == "ip" and field in ("saddr", "daddr"):
            nets = [n for v in vals for n in _nets(v)]
            if neg and len(nets) != 1:
                raise Unsupported("a negated address range")
            return [Match(**{field[0]: (neg, n)}) for n in nets if n != "0.0.0.0/0" or neg] or [Match()]
        if proto == "ip" and field == "protocol":
            return [Match(p=(neg, str(v))) for v in vals]
        if proto in ("tcp", "udp", "th") and field in ("sport", "dport"):
            ports = [_nft_port(v) for v in vals]
            protos = [proto] if proto != "th" else ["tcp", "udp"]
            if neg:
                return [Match(p=(False, p), extra=[["-m", p, "!", "--" + field, ports[0]]]) for p in protos]
            return [Match(**{"p": (False, p), field: ",".join(ports[k:k + 7])}) for p in protos
                    for k in range(0, len(ports), 7)]     # iptables takes 15 ports a rule, a range counts twice
        if proto == "icmp" and field == "type":
            return [Match(p=(False, "icmp"), extra=[["-m", "icmp"] + (["!"] if neg else []) + ["--icmp-type", str(v)]])
                    for v in vals]
    elif kind == "meta":
        key = d.get("key")
        if key in ("iifname", "iif", "oifname", "oif"):
            return [Match(**{key[0]: (neg, re.sub(r"\*$", "+", str(v)))}) for v in vals]
        if key == "l4proto":
            return [Match(p=(neg, str(v))) for v in vals if v not in ("ipv6-icmp", "icmpv6")]
        if key in ("nfproto", "protocol"):
            four = any(v in ("ipv4", "ip") for v in vals)
            return [Match()] if four != neg else []
    elif kind == "ct":
        if d.get("key") == "state":
            st = {str(v).upper() for v in vals}
            return [Match(extra=[["-m", "conntrack", "!", "--ctstate", ",".join(sorted(st))]]) if neg else Match(states=st)]
        if d.get("key") == "status" and vals == ["dnat"] and not neg:
            return [Match(extra=[["-m", "conntrack", "--ctstate", "DNAT"]])]
    raise Unsupported(f"{kind} {d.get('protocol', '')} {d.get('field') or d.get('key') or ''}".replace("  ", " ").strip())


def _verdict(e) -> tuple[str, bool] | None:
    for k in ("accept", "drop", "return"):
        if k in e:
            return k.upper(), False
    if "reject" in e:
        return "REJECT", False
    for k in ("jump", "goto"):
        if k in e:
            return e[k]["target"], k == "goto"
    return None


def _nft_rules(r: dict, sets: dict) -> list[Rule]:
    alts, comment, problem = [Match()], r.get("comment", ""), None
    for e in r["expr"]:
        v = _verdict(e)
        if v:
            if problem and alts:
                raise problem
            return [Rule(m, v[0], v[1], comment=comment) for m in alts]
        if "match" in e:
            x = e["match"]
            try:
                conds = _nft_match(x["left"], x["op"], x["right"], sets)
            except Unsupported as exc:
                problem = problem or exc
                continue
            alts = [m for a in alts for c in conds if (m := merge(a, c)) is not None]
        elif "vmap" in e:
            if problem:
                raise problem
            data = e["vmap"]["data"]
            pairs = sets[data[1:]] if isinstance(data, str) else data["set"]
            out = []
            for k, verdict in pairs:
                conds = _nft_match(e["vmap"]["key"], "==", k, sets)
                t = _verdict(verdict)
                out += [Rule(m, t[0], t[1], comment=comment) for a in alts for c in conds
                        if t and (m := merge(a, c)) is not None]
            return out
        elif "limit" in e and not e["limit"].get("inv") and e["limit"].get("rate_unit", "packets") == "packets" \
                and e["limit"].get("per") in ("second", "minute", "hour", "day"):
            x = e["limit"]
            alts = [merge(a, Match(extra=[["-m", "limit", "--limit", f"{x['rate']}/{x['per']}", "--limit-burst",
                                           str(x.get("burst") or 5)]])) for a in alts]
        elif not ({"counter", "log", "notrack", "mangle"} & set(e)):
            problem = problem or Unsupported(next(iter(e), "?"))
        if len(alts) > MAX_SPLIT:
            raise Unsupported(f"it would become more than {MAX_SPLIT} rules")
    return []   # nothing decided (counter, log ...)


# ------------------------------------------------------------------ walk the chains like a packet
class Export:
    def __init__(self, host: str):
        self.host = host
        self.rows: list[dict] = []
        self.notes: Counter = Counter()
        self.seen: set = set()

    def note(self, text: str, n: int = 1):
        self.notes[text] += n

    def walk_hook(self, hook: str, start: str, chains: dict[str, list[Rule]]):
        self.hook, self.chains, self.ufw_done = hook, chains, False
        self.closed = self._walk(start, Match(), [], ())

    def _walk(self, chain: str, base: Match, left: list, path: tuple) -> bool:
        """left = packets that left a chain above early (RETURN, goto): rules after that do not see them.
        True when every packet that came in was decided here."""
        left = list(left)
        for r in self.chains.get(chain, []):
            if len(self.rows) >= MAX_RULES:
                self.note(f"stopped after {MAX_RULES} rules")
                return True
            t, cond = r.target, r.match
            if self.hook == "INPUT" and cond.states and "NEW" in cond.states:
                # the baseline accepts RELATED,ESTABLISHED first, so NEW says nothing more in INPUT
                cond = merge(cond, Match())
                cond.states = None
            always = cond.empty()
            if re.match(r"Baak (Songjom|SHOILI|SAL|Ruddho)\b", r.comment or ""):    # iptables comments of the agent
                self.note("rule of the portal's agent or of an earlier bulk run")
                continue
            if t not in VERDICTS and t != "RETURN" and t not in self.chains:
                if t:
                    self.note(f"{t} rule (decides nothing)")
                elif any("recent" in e for e in r.match.extra):
                    self.note(f"ATTENTION: left out: rule of {chain} that only counts (recent); the rule using it needs it")
                continue
            try:
                m = merge(base, cond)
            except CannotMerge:
                self.note(f"ATTENTION: left out: rule of {chain} that does not fit in one rule with the condition of its jump")
                continue
            if m is None:
                continue
            if t in VERDICTS:
                closing = self.hook == "INPUT" and t != "ACCEPT" and m.empty()
                if not closing and any(not apart(x, m) for x, _ in left):
                    self.note(f"ATTENTION: left out: {t} rule of {chain} after an exception (RETURN) it would ignore")
                else:
                    self.emit(m, r, chain)
                if always:
                    return True
            elif t == "RETURN":
                if always:
                    return False
                left.append((m, ""))
            else:
                done = self._jump(t, m, [x for x in left if x[1] != t], path + (chain,))
                if always and (done or r.goto):
                    return done
                if r.goto:
                    left.append((m, t))
        return False

    def _jump(self, name: str, m: Match, left: list, path: tuple) -> bool:
        if name in path or len(path) > 15:
            return False
        if name.startswith("BR_"):
            self.note("chain of the portal's agent (already managed)")
            return False
        if re.match(r"^(DOCKER|KUBE-|CNI-|cali-|f2b-|fail2ban-|LIBVIRT_|ts-)", name):
            self.note(f"chain {name} (its own program writes it)")
            return False
        if name.startswith("ufw-") and not name.startswith("ufw-user-"):
            # ufw: its fixed chains are left out, the rules the admin made are in ufw-user-*
            if not self.ufw_done:
                self.ufw_done = True
                self.note("ufw's own fixed rules (ping, DHCP, broadcast ...)")
                self._walk(f"ufw-user-{self.hook.lower()}", m, left, path)
            return False
        return self._walk(name, m, left, path)

    def emit(self, m: Match, r: Rule, chain: str):
        t, inp = r.target, self.hook == "INPUT"
        for f in (m.i, m.o):
            if f and re.match(r"^(docker0|br-[0-9a-f]{12})$", f[1]):
                self.note("Docker's rule")
                return
        if inp:     # what the portal's baseline does on every host
            if t == "ACCEPT" and m.i == (False, "lo"):
                self.note("loopback (baseline has it)")
                return
            if t == "ACCEPT" and m.states is not None and m.states <= {"RELATED", "ESTABLISHED"}:
                self.note("RELATED,ESTABLISHED (baseline has it)")
                return
            if m.empty() and t != "ACCEPT":
                self.note("closing DROP / REJECT (baseline: default DROP)")
                return
        if m.empty() and t == "ACCEPT":
            self.note(f"ATTENTION: a rule in {self.hook} accepts everything")
        if (self.hook, t, m.key()) in self.seen:
            self.note("duplicate")
            return
        self.seen.add((self.hook, t, m.key()))
        row = self._form(m, r) or self._raw(m, r)
        if row is None:
            self.note(f"ATTENTION: left out: {t} rule of {chain} with characters or options the portal does not take")
            return
        ref = f"From {chain} on {self.host}" + (f": {r.comment}" if r.comment else "")
        self.rows.append({"table": "filter", "chain": self.hook, "reference": re.sub(r"[\"'\\`$\s]+", " ", ref)[:120].strip(), **row})

    @staticmethod
    def _form(m: Match, r: Rule) -> dict | None:
        """The rule in the columns of the rule form, or None when it needs a raw command."""
        fields = [m.p, m.s, m.d, m.i, m.o]
        if m.extra or m.states is not None or any(f and f[0] for f in fields):
            return None
        proto = m.p[1] if m.p else "all"
        if proto not in ("tcp", "udp", "icmp", "all") or r.target == "REJECT" and "tcp-reset" in r.opts:
            return None
        for ports in (m.sport, m.dport):
            if ports and (ports.count(",") > 14 or any(a < 1 for a, _ in _ranges(ports))):
                return None
        if any(f and not IFACE_RE.match(f[1]) for f in (m.i, m.o)):
            return None
        val = lambda f: f[1].removesuffix("/32") if f else ""   # noqa: E731
        return {"src": val(m.s) or "0.0.0.0/0", "dst": val(m.d), "in_iface": val(m.i), "out_iface": val(m.o),
                "protocol": proto, "sport": m.sport, "action": r.target,
                "dport": m.dport or ("1:65535" if proto in ("tcp", "udp") else "")}   # the form wants a port

    def _raw(self, m: Match, r: Rule) -> dict | None:
        a: list[str] = []
        for opt, f in (("-s", m.s), ("-d", m.d), ("-i", m.i), ("-o", m.o), ("-p", m.p)):
            if f:
                a += (["!"] if f[0] else []) + [opt, f[1]]
        for name, ports in (("--sport", m.sport), ("--dport", m.dport)):
            if ports:
                if not m.p:
                    return None
                a += ["-m", "multiport", name + "s", ports] if "," in ports else ["-m", m.p[1], name, ports]
        if m.states is not None:
            a += ["-m", "conntrack", "--ctstate", ",".join(sorted(m.states))]
        for e in m.extra:
            a += e
        a += ["-j", r.target] + (r.opts if r.target == "REJECT" else [])
        if any(not x or BAD_CHARS.search(x) for x in a) or len(" ".join(a)) > 950:
            return None
        if any(e[:3] == ["-m", "set", "--match-set"] or "--match-set" in e for e in m.extra):
            self.note("ATTENTION: a rule uses an ipset; the set must stay on the host")
        text = " ".join(x if re.match(r"^[\w./:,=+@%!-]+$", x) else f'"{x}"' for x in a)
        return {"raw": f"iptables -A {self.hook} {text}"}


def convert(host: str, sections: dict[str, str]) -> Export:
    """sections: "save" (iptables-save), "legacy" (iptables-legacy-save, when both kinds are in use),
    "nft" (JSON), "info" (one line per finding)."""
    x = Export(host)
    have_ip, active = False, 0      # active: firewalls that do something
    nft = sections.get("nft", "").strip()
    for key in ("save", "legacy"):
        chains, policy, bad = parse_save(sections.get(key, ""))
        have_ip = have_ip or bool(policy)
        if not any(chains.values()) and "DROP" not in policy.values() and nft:
            continue        # an empty iptables next to nftables
        active += bool(policy)
        for hook in HOOKS:
            if hook in policy:
                x.walk_hook(hook, hook, chains)
                _default(x, hook, policy[hook])
        if bad:
            x.note("ATTENTION: left out: line of iptables-save that could not be read", len(bad))
    if nft:
        try:
            tables = parse_nft(nft, have_ip)
        except (ValueError, KeyError, TypeError, AttributeError):
            tables = []
            x.note("ATTENTION: the host's nftables rules could not be read")
        for name, chains, hooks, policy, bad in tables:
            x.note(f"nftables table {name}: read")
            active += 1
            for hook, starts in hooks.items():
                for s in starts:
                    x.walk_hook(hook, s, chains)
                _default(x, hook, policy[hook])
            for b in bad:
                x.note(b)
        if active > 1 and x.rows:
            x.note("ATTENTION: more than one firewall was active; a packet had to pass all of them, check the order")
    for line in sections.get("info", "").splitlines():
        if line.strip():
            x.note(line.strip())
    return x


def _default(x: Export, hook: str, policy: str):
    if hook == "INPUT" and policy == "ACCEPT" and not x.closed:
        x.note("ATTENTION: INPUT was open by default (ACCEPT); the portal's baseline drops what no rule accepts")
    elif hook != "INPUT" and policy == "DROP":
        x.note(f"{hook} default DROP (a chain default is not part of a policy)")


# ------------------------------------------------------------------ files
def chain_id(name: str) -> str:
    """The portal's short name of a policy's chains (rules.make_slug); two policies cannot share one."""
    return re.sub(r"[^A-Z0-9]+", "_", name.upper()).strip("_")[:18].rstrip("_")


def policy_names(hosts: list[tuple[str, str]]) -> dict[str, str]:
    """{host: policy name}: "For-<host>", or "For-<end of the IP>-<host>" when the short chain name would be the
    same for two hosts."""
    plain = {h: "For-" + re.sub(r"[^A-Za-z0-9 ._-]+", "-", h) for h, _ in hosts}
    count = Counter(chain_id(p) for p in plain.values())
    out, used = {}, set()
    for h, ip in hosts:
        name = plain[h]
        if count[chain_id(name)] > 1:
            name = f"For-{'-'.join(re.split(r'[.:]', ip)[-2:])}-{name[4:]}"
        base, n = name, 1
        while chain_id(name) in used:
            n += 1
            name = f"For-{n}-{base[4:]}"
        used.add(chain_id(name))
        out[h] = name[:64]
    return out


def write_files(folder: str, exports: list[tuple[str, str, Export]]) -> int:
    """exports = [(host, ip, Export)] -> For-<host>.csv, _ALL-policies-in-one.csv, _REPORT.csv; number of policies."""
    os.makedirs(folder, exist_ok=True)
    today = dt.date.today().isoformat()
    names = policy_names([(h, ip) for h, ip, _ in exports])
    everything, report = [], []

    def save(name, header, rows):
        with open(os.path.join(folder, name), "w", newline="", encoding="utf-8-sig") as fh:   # BOM: Excel reads UTF-8
            w = csv.writer(fh, lineterminator="\r\n")
            w.writerow(header)
            w.writerows(rows)

    files = 0
    for host, ip, x in exports:
        name = names[host]
        rows = [[name, f"Firewall of {host} ({ip}) before the agent was installed, {today}", "yes"]
                + [r.get(c, "") for c in HEADER[3:14]] + [today, r["reference"], r.get("raw", ""), "iptables"]
                for r in x.rows]
        file = ""
        if rows:
            file = name + ".csv"
            save(file, HEADER, rows)
            everything += rows
            files += 1
        acts = Counter(r.get("action") or r["raw"].split(" -j ")[1].split()[0] for r in x.rows)
        report.append([host, ip, file or "NO FILE", len(rows), ", ".join(f"{n} {a}" for a, n in acts.most_common()),
                       sum(1 for r in x.rows if r.get("raw")),
                       "; ".join(k if n == 1 else f"{n} x {k}" for k, n in
                                 sorted(x.notes.items(), key=lambda kv: not kv[0].startswith("ATTENTION")))])
    if everything:
        save("_ALL-policies-in-one.csv", HEADER, everything)
    save("_REPORT.csv", ["host", "ip", "file", "rules", "actions", "raw_rules", "notes"], report)
    return files
