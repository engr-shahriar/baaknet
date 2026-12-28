"""Raw iptables rules (3.48.0): a rule typed as an iptables command, for matches the rule form does not have
(owner, conntrack, limit, string, "!" negation, LOG, ...).

    iptables -I OUTPUT 1 ! -o lo ! -d 203.0.113.7 -p tcp -m owner --uid-owner asterisk -j DROP

parse() takes the command apart: table (-t), chain and position (-A / -I [n]) are read from it, and only the match and
target part is stored (canonical text, one space between arguments, values with spaces in double quotes). The rule
itself always lives in a managed BR_* chain, so -D, -F, -P, -N ... are refused: a raw rule adds one rule and can do
nothing else. The agent (1.22.0+) checks the text again with the same rules (raw_args) and tries it on the host.

Keep FORBIDDEN / SHORT / MODULE_OPTIONS here and RAW_* in agent/nirbaak-agent.py the same.
"""
from __future__ import annotations

import ipaddress
import re
import shlex

from .rules import IFACE_RE, IN_CHAINS, OUT_CHAINS, TABLE_CHAINS, CHAIN_ABBR, RuleError

RAW_AGENT_MIN = (1, 22, 0)   # first agent that knows raw rules
RAW_MAX = 1000               # characters of one rule
MAX_LINES = 50               # commands in one go

# long names of the options a rule may use -> the short form that is stored
LONG = {"--protocol": "-p", "--proto": "-p", "--source": "-s", "--src": "-s", "--destination": "-d", "--dst": "-d",
        "--in-interface": "-i", "--out-interface": "-o", "--match": "-m", "--jump": "-j", "--goto": "-g",
        "--fragment": "-f", "--append": "-A", "--insert": "-I", "--table": "-t"}
SHORT = ("-p", "-s", "-d", "-i", "-o", "-m", "-j", "-g", "-f")   # -f has no value
# iptables' own long options: iptables also takes any unique beginning of them ("--flu"), so beginnings are refused too
FORBIDDEN = ("append", "delete", "check", "insert", "replace", "list", "list-rules", "flush", "zero", "new-chain",
             "delete-chain", "rename-chain", "policy", "source", "destination", "protocol", "in-interface", "jump",
             "table", "match", "numeric", "out-interface", "verbose", "wait", "wait-interval", "exact", "fragments",
             "version", "help", "line-numbers", "modprobe", "goto", "ipv4", "ipv6", "set-counters")
# ... except options of a match module that look like one: allowed when that module is loaded before it
MODULE_OPTIONS = {"--set": "recent", "--pol": "policy", "--proto": "policy"}
BAD_CHARS = re.compile(r"[^\x20-\x7e]|[\"'\\`$]")
NAME_RE = re.compile(r"^[A-Za-z0-9][A-Za-z0-9_-]{0,27}$")        # match module, protocol, target / chain
BUILTIN = {c for v in TABLE_CHAINS.values() for c in v}
PROGRAMS = ("iptables", "iptables-legacy", "iptables-nft")
ABBR_CHAIN = {v: k for k, v in CHAIN_ABBR.items()}


def split(text: str) -> list[str]:
    try:
        return shlex.split(text, comments=True)
    except ValueError as exc:
        raise RuleError(f"Cannot read the command ({exc}): check the quotes.") from exc


def join(args: list[str]) -> str:
    return " ".join(a if re.match(r"^[\w./:,=+@%!-]+$", a) else f'"{a}"' for a in args)


def check(args: list[str], table: str, chain: str) -> tuple[list[str], dict]:
    """The match / target part of one rule -> (canonical arguments, what it uses). Raises RuleError."""
    out: list[str] = []
    info: dict = {"p": "", "s": "", "d": "", "i": "", "o": "", "target": "", "modules": [], "comment": "", "opts": {}}
    i, neg = 0, False
    while i < len(args):
        a = args[i]
        if not a or BAD_CHARS.search(a):
            raise RuleError(f"'{a}': quotes inside a value, \\, $, ` and non-English characters are not allowed "
                            "(shell variables do not work here: write the value).")
        if a in ("&&", "||", ";", "|", "&", ">", ">>", "<") or (a.endswith(";") and args[i + 1:i + 2] in ([], ["iptables"], ["sudo"])):
            raise RuleError("Shell operators are not allowed: write one iptables command per line.")
        if a == "!":
            if neg:
                raise RuleError("Two '!' in a row.")
            neg = True
            i += 1
            continue
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            module = MODULE_OPTIONS.get(name)
            if not (module and module in info["modules"]):
                if name in LONG:
                    a = LONG[name]
                    if eq:
                        args = args[:i] + [a, val] + args[i + 1:]
                elif len(name) < 3 or any(f.startswith(name[2:]) for f in FORBIDDEN):
                    raise RuleError(f"{name} is not allowed in a raw rule (or needs its -m module written before it).")
        if a.startswith("-") and not a.startswith("--"):
            if a not in SHORT:
                raise RuleError(f"{a} is not allowed here: a raw rule only adds one rule (-A or -I at the start, then "
                                f"{' '.join(SHORT)} and the options of -m / -j). Put a space between an option and its value.")
            if neg:
                out.append("!")
            out.append(a)
            if a == "-f":
                neg = False
                i += 1
                continue
            val = args[i + 1] if i + 1 < len(args) else ""
            if val == "!":
                raise RuleError(f"Write '! {a} value' ('!' before the option), not '{a} ! value'.")
            if not val or BAD_CHARS.search(val) or val.startswith("-"):
                raise RuleError(f"{a} needs a value.")
            _value(a, val, neg, table, chain, info)
            out.append(val)
            neg = False
            i += 2
            continue
        if neg:
            if not a.startswith("--"):
                raise RuleError("'!' must stand before an option, e.g. ! -d 203.0.113.7.")
            out.append("!")
            neg = False
        out.append(a)
        if a.startswith("--"):
            name, eq, val = a.partition("=")
            info["opts"][name] = val if eq else (args[i + 1] if i + 1 < len(args) else "")
        i += 1
    if neg:
        raise RuleError("'!' at the end has nothing to negate.")
    if not info["target"]:
        raise RuleError("The rule has no action: end it with -j ACCEPT, -j DROP, -j REJECT, -j RETURN, -j LOG ...")
    opts, mods = info["opts"], info["modules"]
    ports = {"--dport", "--sport", "--destination-port", "--source-port", "--dports", "--sports", "--syn", "--tcp-flags"}
    if ports & set(opts) and not info["p"]:
        raise RuleError(f"{sorted(ports & set(opts))[0]} needs a protocol before it: -p tcp or -p udp.")
    if {"--dports", "--sports", "--ports"} & set(opts) and "multiport" not in mods:
        raise RuleError("--dports / --sports need -m multiport before them.")
    if "owner" in mods and chain not in ("OUTPUT", "POSTROUTING"):
        raise RuleError(f"-m owner works only in OUTPUT and POSTROUTING (packets this host sends), not in {chain}.")
    info["comment"] = opts.get("--comment", "")
    if len(join(out)) > RAW_MAX:
        raise RuleError(f"The rule is longer than {RAW_MAX} characters.")
    return out, info


def _value(opt: str, val: str, neg: bool, table: str, chain: str, info: dict) -> None:
    if opt in ("-s", "-d"):
        for part in val.split(","):
            try:
                net = ipaddress.ip_network(part, strict=False)
            except ValueError as exc:
                raise RuleError(f"{opt} '{part}' is not an IPv4 address or CIDR (host names are not allowed).") from exc
            if net.version != 4:
                raise RuleError("Only IPv4 is supported (iptables, not ip6tables).")
    elif opt in ("-i", "-o"):
        if not IFACE_RE.match(val):
            raise RuleError(f"{opt} '{val}' is not an interface name (e.g. eth0, ens192, ppp+).")
        if chain not in (IN_CHAINS if opt == "-i" else OUT_CHAINS):
            raise RuleError(f"{opt} cannot be used in {chain}: "
                            + ("-i works in INPUT, FORWARD, PREROUTING." if opt == "-i"
                               else "-o works in OUTPUT, FORWARD, POSTROUTING."))
    elif not NAME_RE.match(val):
        raise RuleError(f"{opt} '{val}' is not a valid name.")
    if neg and opt in ("-m", "-j", "-g"):
        raise RuleError(f"'!' cannot be used with {opt}.")
    if opt == "-m":
        info["modules"].append(val)
        return
    key = "target" if opt in ("-j", "-g") else opt[1]
    if info[key]:
        raise RuleError("The rule has two actions (-j / -g)." if key == "target" else f"{opt} is given twice.")
    if key == "target":
        if val.startswith("BR_") or val in BUILTIN:
            raise RuleError(f"A raw rule cannot jump to {val}.")
        if val == "REJECT" and table != "filter":
            raise RuleError("REJECT works only in the filter table.")
        if val == "DROP" and table == "nat":
            raise RuleError("DROP is not allowed in the nat table; use the filter table.")
        if val in ("DNAT", "SNAT", "MASQUERADE", "REDIRECT") and table != "nat":
            raise RuleError(f"{val} works only in the nat table: write iptables -t nat ...")
    info[key] = ("! " if neg else "") + val


def matches_some(args: list[str]) -> bool:
    """True when the rule matches only some packets (anything besides -m comment, "any" addresses and the action)."""
    i = 0
    while i < len(args):
        a = args[i]
        if a in ("-j", "-g"):
            i += 2
            while i < len(args) and args[i] == "--reject-with":
                i += 2
            continue
        if a == "-m" and args[i + 1] == "comment" or a == "--comment":
            i += 2
            continue
        if a == "!":
            return True
        if a in ("-s", "-d") and str(ipaddress.ip_network(args[i + 1].split(",")[0], strict=False)).endswith("/0"):
            i += 2
            continue
        if a == "-p" and args[i + 1] in ("all", "0", "ip"):
            i += 2
            continue
        return True
    return False


def parse(line: str, table: str = "", chain: str = "") -> dict:
    """One iptables command (or only its match part, then chain must be given).
    -> {"table", "chain", "br" (the BR_* chain it named), "insert" (True for -I), "pos" (n of -I n), "raw", "info"}"""
    args = split(line)
    if args and args[0] == "sudo":
        args = args[1:]
    if args and not args[0].startswith("-") and args[0] != "!":
        prog = args[0].rsplit("/", 1)[-1]
        if prog.startswith("ip6tables"):
            raise RuleError("Only IPv4 is supported (iptables, not ip6tables).")
        if prog not in PROGRAMS:
            raise RuleError(f"'{args[0][:40]}': the line must be an iptables command, e.g. iptables -A OUTPUT -p tcp ... -j DROP")
        args = args[1:]
    t = c = br = ""
    insert, pos, rest, i = False, None, [], 0
    while i < len(args):
        a = args[i]
        a = LONG.get(a, a) if a in ("--table", "--append", "--insert") else a
        if a in ("-w", "--wait") and not c:        # iptables -w [seconds] -I ...: the agent waits for the lock itself
            i += 2 if i + 1 < len(args) and args[i + 1].isdigit() else 1
            continue
        if a == "-t":
            if t or i + 1 >= len(args) or args[i + 1] not in TABLE_CHAINS:
                raise RuleError(f"-t needs one table: {', '.join(TABLE_CHAINS)}.")
            t = args[i + 1]
            i += 2
            continue
        if a in ("-A", "-I"):
            if c or i + 1 >= len(args):
                raise RuleError(f"{a} needs one chain, e.g. {a} OUTPUT.")
            c, insert = args[i + 1], a == "-I"
            i += 2
            if insert:
                pos = 1
                if i < len(args) and args[i].isdigit():
                    pos = max(1, int(args[i][:6]))
                    i += 1
            continue
        rest.append(args[i])
        i += 1
    if c.startswith("BR_"):     # copied from iptables -S: the managed chain's own name
        br, c = c, ABBR_CHAIN.get(c.rsplit("_", 1)[-1], "")
        if not c:
            raise RuleError(f"Unknown chain {br}.")
    t, c = t or table or "filter", c or chain
    if not c and rest and rest[0] in ("-D", "-F", "-P", "-N", "-X", "-R", "-E", "-Z", "-S", "-L", "-C", "--flush", "--delete", "--policy"):
        raise RuleError(f"{rest[0]} is not allowed: a raw command only adds a rule (-A or -I). Delete, move and edit rules "
                        "with the buttons of the list.")
    if not c:
        raise RuleError("Say which chain the rule is for, e.g. iptables -A OUTPUT ... (INPUT, OUTPUT, FORWARD ...).")
    if c not in TABLE_CHAINS.get(t, []):
        raise RuleError(f"Chain {c} does not exist in table {t} (use {', '.join(TABLE_CHAINS.get(t, []))}).")
    out, info = check(rest, t, c)
    return {"table": t, "chain": c, "br": br, "insert": insert, "pos": pos, "raw": join(out), "info": info}


def command(table: str, chain: str, raw: str, backend: str = "iptables") -> str:
    """The stored rule as a whole command (edit form, CSV: a cell starting with "-" would be a formula in Excel)."""
    if backend == "nftables":   # 3.62.0
        from .fwbackend import nft_command
        return nft_command(table, chain, raw)
    return "iptables " + (f"-t {table} " if table != "filter" else "") + f"-A {chain} {raw}"


def parse_many(text: str, table: str = "", chain: str = "", backend: str = "iptables") -> list[dict]:
    """Several commands, one per line (empty lines and # comments are skipped, a \\ at the end joins lines)."""
    from .fwbackend import NFT_EXAMPLE, parse_nft, unsupported
    if backend == "ufw":
        raise RuleError(unsupported("ufw", "filter", "", {"raw": "x"}))
    lines = [x.strip() for x in re.sub(r"\\\r?\n", " ", text or "").splitlines()]
    lines = [x for x in lines if x and not x.startswith("#")]
    if not lines:
        raise RuleError("Type a command, e.g. " + (NFT_EXAMPLE if backend == "nftables" else
                                                   "iptables -A OUTPUT -p tcp --dport 25 -j DROP"))
    if len(lines) > MAX_LINES:
        raise RuleError(f"At most {MAX_LINES} commands at once.")
    out = []
    for n, x in enumerate(lines, 1):
        try:
            out.append(parse_nft(x, table, chain) if backend == "nftables" else parse(x, table, chain))
        except RuleError as exc:
            raise RuleError((f"Line {n}: " if len(lines) > 1 else "") + str(exc)
                            + (" Nothing was saved." if len(lines) > 1 else "")) from exc
    return out


def with_comment(raw: str, comment: str) -> str:
    """The rule as it goes to iptables: the comment put before the action, unless the rule has its own."""
    args = split(raw)
    if not comment or "--comment" in args:
        return raw
    i = next((k for k, a in enumerate(args) if a in ("-j", "-g")), len(args))
    return " ".join(x for x in (join(args[:i]), f'-m comment --comment "{comment}"', join(args[i:])) if x)


def view(raw: str, backend: str = "iptables") -> dict:
    """Source, destination, ports ... of a stored raw rule, for the table on the policy page."""
    if backend == "nftables":
        from .fwbackend import nft_view
        return nft_view(raw)
    args, out, neg = split(raw), {"src": "", "dst": "", "in": "", "out": "", "proto": "all", "sport": "", "dport": "", "target": ""}, ""
    keys = {"-s": "src", "-d": "dst", "-i": "in", "-o": "out", "-p": "proto", "--sport": "sport", "--sports": "sport",
            "--source-port": "sport", "--dport": "dport", "--dports": "dport", "--destination-port": "dport",
            "-j": "target", "-g": "target"}
    for i, a in enumerate(args):
        if a in keys and i + 1 < len(args) and not (i and args[i - 1] in ("--comment", "--log-prefix")):
            out[keys[a]] = neg + args[i + 1]
        neg = "! " if a == "!" else ""
    return out
