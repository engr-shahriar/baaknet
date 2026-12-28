#!/usr/bin/env python3
"""IlmAIS Fortify bulk agent installer - run on a Windows (or Linux/macOS) workstation.

Installs and enrolls the IlmAIS Fortify agent on many hosts at once over SSH, using the hosts' own sudo login.
The workstation is the only machine that needs to reach both the hosts (SSH) and the portal (HTTPS).

  1. Portal: IlmAIS Fortify > Target hosts > Bulk enrollment > tick the hosts (default: all awaiting agent)
     > Download enrollment CSV  (name, ip, token, expires_utc; tokens valid 24 h, one per host)
  2. Workstation:  python baak-bulk-agent.py --portal https://portal:14135 --tokens enrollment.csv
                   --user myuser --ports 78,22
     (any missing value is asked for; the SSH password is always asked for, never stored)

Per host: SSH (first port that answers) > sudo > install python3/iptables/auditd > copy the agent files
(downloaded once from the portal by this workstation) > test whether the host can reach the portal >
enroll > start the systemd service > remove the temp folder.

Enrollment ("--enroll"):
  auto         (default) the host enrolls itself when it can reach the portal, otherwise this workstation
               enrolls it with the token and writes /etc/nirbaak/agent.conf on the host
  host         always let the host enroll itself (exactly like the one-line command)
  workstation  always enroll from this workstation
A host that cannot reach the portal is still installed, but shows "offline" until its route to the portal is
open; "--open-route" adds a temporary iptables ACCEPT for the portal on such hosts (see README).

Existing firewall (1.2.0): before anything is installed the host's own firewall is read, and for every host where the
agent was deployed its accept / drop rules are saved as a policy CSV for the portal, in the folder policies-<time>
next to the enrollment CSV (fwexport.py; --no-firewall-export turns it off).

Fallback scripts (1.1.0): scripts that run on a host, as root, only when its normal enrollment fails. Attach them in
fallback/fallback.ini (or --fallback "my.sh;on=packages;os=centos 7"), each with its conditions. The script gets
the portal address and the host's token at run time (BAAK_PORTAL_URL, BAAK_TOKEN, ...). When it ends with exit
code 0 the normal enrollment is tried again, unless the script enrolled the host itself.

Requires Python 3.8+ and paramiko (pip install -r requirements.txt). See README section 8.5.
"""
from __future__ import annotations

import argparse
import concurrent.futures as cf
import configparser
import csv
import datetime as dt
import fnmatch
import getpass
import hashlib
import json
import logging
import os
import re
import shlex
import socket
import ssl
import sys
import threading
import time
import urllib.error
import urllib.parse
import urllib.request

try:
    import paramiko
except ImportError:  # pragma: no cover - message for the operator
    sys.exit("paramiko is missing. Install it with:  py -m pip install -r requirements.txt")

import fwexport  # noqa: E402 - next to this file

TOOL_VERSION = "1.2.1"
HERE = os.path.dirname(os.path.abspath(__file__))
AGENT_FILES = ("nirbaak-agent.py", "NirBAAK-agent.service", "uninstall.sh")
REMOTE_SCRIPT = os.path.join(HERE, "remote-setup.sh")
KNOWN_HOSTS = os.path.join(HERE, "known_hosts.baak")
FALLBACK_INI = os.path.join(HERE, "fallback", "fallback.ini")
KIT_FILE = os.path.join(HERE, "kit.json")   # written by the portal into a ready-to-run kit: portal address, CSV name
FALLBACK_TIMEOUT = 900
log = logging.getLogger("baak-bulk")


# ------------------------------------------------------------------ helpers
class Fail(Exception):
    """A host step failed; the message goes to the results CSV. stage = which step, for the fallback scripts
    ("" = SSH / sudo / the tool itself: nothing can be run on the host, so no fallback)."""

    def __init__(self, message: str, stage: str = ""):
        super().__init__(message)
        self.stage = stage


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


def read_csv(path: str) -> list[dict]:
    with open(path, newline="", encoding="utf-8-sig") as fh:
        rows = list(csv.DictReader(line for line in fh if not line.startswith("#")))
    return [{(k or "").strip().lower(): (v or "").strip() for k, v in r.items()} for r in rows]


def ask(prompt: str, default: str = "") -> str:
    val = input(f"{prompt}{f' [{default}]' if default else ''}: ").strip()
    return val or default


# ------------------------------------------------------------------ fallback scripts
# what "on" may name -> when it is true
FAIL_STAGES = {
    "packages": "python3 / iptables could not be installed (dead package repositories of an old OS)",
    "systemd": "the host has no systemd (e.g. CentOS 6)",
    "prepare": "another error while preparing the host",
    "enroll": "enrolling with the portal failed",
    "service": "enrolled, but the agent service does not run",
}
ALL_STAGES = {**FAIL_STAGES, "unreachable": "the host cannot open the portal (route, firewall, outdated CA certificates)"}


def os_words(text: str) -> set[str]:
    """'CentOS Linux 7 (Core)' -> {centos, linux, 7, core}; '18.04' also gives '18'."""
    words = set(re.findall(r"[a-z]+|\d+(?:\.\d+)*", text.lower()))
    return words | {w.split(".")[0] for w in words}


class Fallback:
    """One attached script and its conditions. Every condition given must be true."""

    def __init__(self, script: str, on: str = "", os_: str = "", hosts: str = "", timeout: str = "", name: str = ""):
        self.path = script
        self.name = name or os.path.basename(script)
        self.on = {x.strip().lower() for x in on.split(",") if x.strip()} or {"any"}
        self.os = [x.strip() for x in os_.split(",") if x.strip()]
        self.hosts = [x.strip() for x in hosts.split(",") if x.strip()]
        bad = self.on - set(ALL_STAGES) - {"any"}
        if bad:
            sys.exit(f"fallback '{self.name}': unknown condition on={', '.join(sorted(bad))} "
                     f"(use any, {', '.join(ALL_STAGES)})")
        if timeout and not (timeout.isdigit() and int(timeout) > 0):
            sys.exit(f"fallback '{self.name}': timeout must be a number of seconds")
        self.timeout = int(timeout or FALLBACK_TIMEOUT)
        try:
            with open(script, "rb") as fh:
                self.body = fh.read().replace(b"\r\n", b"\n")
        except OSError as exc:
            sys.exit(f"fallback '{self.name}': cannot read {script}: {exc.strerror}")
        if not self.body.strip():
            sys.exit(f"fallback '{self.name}': {script} is empty")

    def matches(self, stage: str, os_name: str, host: str, ip: str) -> bool:
        if stage not in self.on and not ("any" in self.on and stage in FAIL_STAGES):
            return False
        if self.os and not any(os_words(want) <= os_words(os_name) for want in self.os):
            return False
        return not self.hosts or any(fnmatch.fnmatch(v.lower(), pat.lower()) for pat in self.hosts for v in (host, ip))

    def __str__(self):
        return (f"{self.name}: on {', '.join(sorted(self.on))}" + (f"; OS {' / '.join(self.os)}" if self.os else "")
                + (f"; hosts {', '.join(self.hosts)}" if self.hosts else ""))


def load_fallbacks(specs: list[str], ini: str) -> list[Fallback]:
    """--fallback options first (in their order), then the sections of fallback.ini."""
    out = []
    for spec in specs:
        path, *conds = [x.strip() for x in spec.split(";")]
        kw = {}
        for c in filter(None, conds):
            key, eq, val = c.partition("=")
            key = key.strip().lower()
            if not eq or key not in ("on", "os", "hosts", "timeout"):
                sys.exit(f'--fallback "{spec}": conditions are on=, os=, hosts=, timeout=  separated by ;')
            kw["os_" if key == "os" else key] = val.strip()
        out.append(Fallback(path, **kw))
    if os.path.isfile(ini):
        cp = configparser.ConfigParser(interpolation=None)
        try:
            cp.read(ini, encoding="utf-8-sig")
            for sec in cp.sections():
                s = cp[sec]
                if not s.getboolean("enabled", True):
                    continue
                if not s.get("script"):
                    sys.exit(f"{ini}: [{sec}] has no script =")
                out.append(Fallback(os.path.join(os.path.dirname(ini), s["script"]), s.get("on", ""), s.get("os", ""),
                                    s.get("hosts", ""), s.get("timeout", ""), sec))
        except (configparser.Error, ValueError) as exc:
            sys.exit(f"{ini}: {exc}")
    return out


# ------------------------------------------------------------------ portal (HTTPS from this workstation)
class Portal:
    def __init__(self, url: str, ca: str = "", insecure: bool = False):
        self.url = url.rstrip("/")
        self.ctx = None
        if self.url.startswith("https"):
            if insecure:
                self.ctx = ssl._create_unverified_context()  # noqa: S323 - explicit opt-in
            elif ca:
                self.ctx = ssl.create_default_context(cafile=ca)
            else:
                self.ctx = ssl.create_default_context()

    def _req(self, path: str, data: dict | None = None, timeout: int = 30) -> bytes:
        body = json.dumps(data).encode() if data is not None else None
        req = urllib.request.Request(self.url + path, data=body, method="POST" if body else "GET",
                                     headers={"User-Agent": f"baak-bulk-installer/{TOOL_VERSION}",
                                              "Content-Type": "application/json"})
        try:
            with urllib.request.urlopen(req, timeout=timeout, context=self.ctx) as resp:
                return resp.read()
        except urllib.error.HTTPError as exc:
            detail = exc.read()[:300].decode(errors="replace")
            raise Fail(f"portal {path.split('?')[0]}: HTTP {exc.code} {detail}") from exc
        except (urllib.error.URLError, ssl.SSLError, socket.timeout, OSError) as exc:
            reason = getattr(exc, "reason", exc)
            if "CERTIFICATE_VERIFY_FAILED" in str(reason):
                raise Fail(f"portal certificate is not trusted ({reason}). Download it from "
                           f"{self.url}/portal-cert.crt and pass --portal-ca that-file, or answer 'y' when "
                           "the tool offers to trust it") from exc
            raise Fail(f"cannot reach the portal {self.url}: {reason}") from exc

    def get(self, path: str) -> bytes:
        return self._req(path)

    def post(self, path: str, data: dict) -> dict:
        return json.loads(self._req(path, data).decode())


def trust_on_first_use(url: str) -> str:
    """Fetch the portal's certificate, show its fingerprint and save it next to the tool if the operator
    accepts it. Returns the saved file or ''."""
    p = urllib.parse.urlsplit(url)
    try:
        pem = ssl.get_server_certificate((p.hostname, p.port or 443))
    except OSError as exc:
        print(f"Could not read the portal certificate: {exc}")
        return ""
    der = ssl.PEM_cert_to_DER_cert(pem)
    fp = hashlib.sha256(der).hexdigest().upper()
    print("\nThe portal uses a certificate this computer does not trust (normal for the self-signed one).")
    print("SHA-256 fingerprint: " + ":".join(fp[i:i + 2] for i in range(0, len(fp), 2)))
    print("Compare it with: sudo openssl x509 -in /opt/baaknet/certs/portal.crt -noout -fingerprint -sha256")
    if ask("Trust this certificate? (y/N)", "N").lower() != "y":
        return ""
    path = os.path.join(HERE, "portal-ca.crt")
    with open(path, "w", encoding="ascii") as fh:
        fh.write(pem)
    print(f"Saved to {path} (used automatically next time).")
    return path


# ------------------------------------------------------------------ SSH host keys (trust on first use)
class HostKeyBook(paramiko.MissingHostKeyPolicy):
    """Accepts a host's key the first time and remembers it in known_hosts.baak; refuses a changed key."""

    def __init__(self):
        self.lock = threading.Lock()
        self.mine = paramiko.HostKeys()
        if os.path.isfile(KNOWN_HOSTS):
            self.mine.load(KNOWN_HOSTS)
        self.user = paramiko.HostKeys()
        user_file = os.path.expanduser("~/.ssh/known_hosts")
        if os.path.isfile(user_file):
            try:
                self.user.load(user_file)
            except (OSError, paramiko.SSHException):
                pass
        self.added = 0

    def missing_host_key(self, client, hostname, key):
        with self.lock:
            for book in (self.mine, self.user):
                known = book.lookup(hostname)
                if known and key.get_name() in known:
                    if known[key.get_name()] != key:
                        raise Fail(f"SSH host key of {hostname} CHANGED (possible man-in-the-middle). If the host "
                                   f"was reinstalled, delete its line from {KNOWN_HOSTS} or ~/.ssh/known_hosts")
                    return
            self.mine.add(hostname, key.get_name(), key)
            self.added += 1

    def save(self):
        with self.lock:
            if self.added:
                self.mine.save(KNOWN_HOSTS)


# ------------------------------------------------------------------ one host
class Job:
    def __init__(self, row: dict, opts, shared):
        self.name, self.ip = row["name"], row["ip"]
        self.token = row.get("token", "")
        self.row = row
        self.o = opts
        self.s = shared
        self.client: paramiko.SSHClient | None = None
        self.port = ""
        self.user = row.get("ssh_user") or opts.user
        self.facts: dict = {}
        self.result = {"name": self.name, "ip": self.ip, "ssh_port": "", "status": "", "enrolled_by": "",
                       "portal_reachable": "", "agent_service": "", "hostname": "", "os": "", "fallback": "",
                       "detail": ""}
        self.enrolled = False           # this run enrolled the host: a repeat must not use the token again
        self.tried: list[Fallback] = []  # fallback scripts already run here (each runs once per host)
        self.out: list[str] = []
        self.firewall: fwexport.Export | None = None   # the host's rules before the agent

    def info(self, msg: str):
        log.info("%-20s %s", self.name, msg)

    # ---- SSH
    def connect(self):
        ports = [self.row["ssh_port"]] if self.row.get("ssh_port") else self.o.ports
        errors = []
        for port in ports:
            c = paramiko.SSHClient()
            c.set_missing_host_key_policy(self.s["hostkeys"])
            try:
                c.connect(self.ip, port=int(port), username=self.user, password=self.s["password"] or None,
                          key_filename=self.o.key or None, timeout=self.o.timeout, banner_timeout=self.o.timeout,
                          auth_timeout=self.o.timeout, look_for_keys=not self.s["password"], allow_agent=False)
                self.client, self.port = c, str(port)
                self.result["ssh_port"] = self.port
                self.info(f"SSH ok on port {port} as {self.user}")
                return
            except Fail:
                c.close()
                raise
            except paramiko.AuthenticationException:
                c.close()
                errors.append(f"{port}: login refused for {self.user}")
            except (OSError, paramiko.SSHException, EOFError) as exc:
                c.close()
                errors.append(f"{port}: {exc.__class__.__name__} {exc}".strip())
        raise Fail("SSH failed (" + "; ".join(errors) + ")")

    def run(self, command: str, stdin: bytes | None = None, timeout: int = 900, pty: bool = False):
        chan = self.client.get_transport().open_session()
        chan.settimeout(timeout)
        if pty:
            chan.get_pty(width=200)
        chan.set_combine_stderr(True)
        chan.exec_command(command)
        if stdin is not None:
            chan.sendall(stdin)
        chan.shutdown_write()
        buf = b""
        while True:
            data = chan.recv(65536)
            if not data:
                break
            buf += data
        code = chan.recv_exit_status()
        chan.close()
        return code, buf.decode(errors="replace")

    def put(self, path: str, data: bytes, mode: str = "600"):
        code, out = self.run(f"umask 077; cat > {shlex.quote(path)} && chmod {mode} {shlex.quote(path)}", data, 120)
        if code != 0:
            raise Fail(f"upload of {os.path.basename(path)} failed: {out.strip()[:200]}")

    def sudo(self, *args: str, timeout: int = 900) -> dict:
        """Run remote-setup.sh <args> as root; returns the @@ markers it printed."""
        script = f"bash {shlex.quote(self.dir + '/remote-setup.sh')} " + " ".join(shlex.quote(a) for a in args)
        if self.user == "root":
            code, out = self.run(script, timeout=timeout)
        else:
            pw = (self.s["sudo_password"] + "\n").encode()
            code, out = self.run("sudo -S -p '' " + script, pw, timeout)
            if "must have a tty" in out or "terminal is required" in out:
                code, out = self.run("sudo -S -p '' " + script, pw, timeout, pty=True)
            low = out.lower()
            if "incorrect password" in low or "sorry, try again" in low or "is not in the sudoers" in low \
                    or "not allowed to execute" in low:
                raise Fail("sudo refused: " + next((ln for ln in out.splitlines() if "sudo" in ln.lower()
                                                     or "sorry" in ln.lower()), out.strip()[:200]).strip())
        if self.token:
            out = out.replace(self.token, "<token>")   # a script may print it; keep it out of the log
        marks: dict = {}
        for line in out.splitlines():
            line = line.rstrip("\r")
            if line.startswith("@@"):
                key, _, val = line[2:].partition(" ")
                marks[key] = val.strip()
            elif line.strip():
                self.out.append(line)
                log.debug("%-20s | %s", self.name, line)
        for key, field in (("HOSTNAME", "hostname"), ("OS", "os")):
            if marks.get(key):
                self.result[field] = marks[key]
        default = {"prepare": "prepare", "enroll": "enroll", "conf": "enroll", "start": "service"}.get(args[0], "")
        if "ERROR" in marks:
            raise Fail(marks["ERROR"], marks.get("STAGE") or default)
        if code != 0 or "OK" not in marks:
            tail = " / ".join(x for x in out.strip().splitlines()[-3:])
            raise Fail(f"'{args[0]}' step failed (exit {code}): {tail[:300]}", default)
        return marks

    # ---- the steps
    def main(self):
        try:
            self.connect()
            code, out = self.run("mktemp -d /tmp/baak-bulk.XXXXXX", timeout=30)
            self.dir = out.strip().splitlines()[-1] if out.strip() else ""
            if code != 0 or not self.dir.startswith("/tmp/baak-bulk."):
                raise Fail(f"could not create a temp folder: {out.strip()[:200]}")
            try:
                if not self.o.check and not self.o.no_firewall_export:
                    self.read_firewall()
                self.install()
            finally:
                try:
                    self.sudo("cleanup", self.dir, timeout=60)
                except Fail:
                    self.run(f"rm -rf {shlex.quote(self.dir)}", timeout=30)
        except Fail as exc:
            self.result["status"] = "failed"
            self.result["detail"] = str(exc)
            log.error("%-20s FAILED: %s", self.name, exc)
        except Exception as exc:  # noqa: BLE001 - one host must not stop the others
            self.result["status"] = "failed"
            self.result["detail"] = f"{exc.__class__.__name__}: {exc}"
            log.exception("%-20s FAILED", self.name)
        finally:
            if self.client:
                self.client.close()
        return self.result

    def read_firewall(self):
        """The firewall as it is now, for the policy CSV. A problem here never stops the install."""
        try:
            self.put(self.dir + "/remote-setup.sh", self.s["remote_script"], "700")
            self.sudo("fwread", self.dir, timeout=90)
            got = {}
            for name in ("save", "legacy", "nft", "info"):
                path = shlex.quote(f"{self.dir}/fw/{name}")
                code, out = self.run(f"[ ! -f {path} ] || cat {path}", timeout=90)
                if code != 0:
                    raise Fail(f"could not read fw/{name}")
                got[name] = out
            self.firewall = fwexport.convert(self.name, got)
            self.info(f"existing firewall read: {len(self.firewall.rows)} rule(s) for the policy CSV")
        except Exception as exc:  # noqa: BLE001 - see above
            log.warning("%-20s existing firewall not read: %s", self.name, exc)
            log.debug("%-20s", self.name, exc_info=True)

    def install(self):
        """The normal steps; when one fails, the fallback scripts whose conditions fit, then the steps again."""
        while True:
            try:
                self.steps()
                return
            except Fail as exc:
                if self.o.check or not self.fallback(exc.stage, str(exc)):
                    raise
                if self.result["status"]:   # the script enrolled the host itself
                    return
                self.info("trying the normal enrollment again")

    def pending(self, stage: str) -> list[Fallback]:
        r = self.result
        return [f for f in self.s["fallbacks"] if f not in self.tried and f.matches(stage, r["os"], self.name, self.ip)]

    def fallback(self, stage: str, reason: str) -> bool:
        """Run the scripts attached for this problem, one after the other, until one ends with exit code 0.
        True = one did (result["status"] is set when it also enrolled the host)."""
        r = self.result
        if self.s["fallbacks"] and not self.tried and not self.pending(stage):
            self.info(f"no fallback script fits (on: {stage}; os: {r['os'] or 'unknown'})")
        for f in self.pending(stage):
            self.tried.append(f)
            self.info(f"{stage}: {reason[:200]}  ->  running fallback script '{f.name}'")
            url = self.s["agent_url"]
            env = {"BAAK_PORTAL_URL": url, "BAAK_TOKEN": "" if self.enrolled else self.token,
                   "BAAK_INSTALL_URL": "" if self.enrolled or not self.token else
                   f"{url}/agent/install.sh?token={urllib.parse.quote(self.token)}",
                   "BAAK_CA_FILE": self.dir + "/portal-ca.crt" if self.s["ca_pem"] else "",
                   "BAAK_FILES": self.dir, "BAAK_HOST_NAME": self.name, "BAAK_HOST_IP": self.ip,
                   "BAAK_OS": r["os"], "BAAK_FAILED": stage, "BAAK_ERROR": reason}
            text = f.body
            for mark, key in ((b"__PORTAL_URL__", "BAAK_PORTAL_URL"), (b"__TOKEN__", "BAAK_TOKEN")):
                text = text.replace(mark, env[key].encode())
            self.put(self.dir + "/fallback.env",
                     "".join(f"{k}={shlex.quote(v)}\n" for k, v in env.items()).encode())
            self.put(self.dir + "/fallback.sh", text, "700")
            try:
                m = self.sudo("fallback", self.dir, str(f.timeout), timeout=f.timeout + 60)
            except Fail as exc:
                m = {"EXIT": f"? ({exc})"}
            except socket.timeout:
                m = {"EXIT": "? (no output any more)"}
            ok = m.get("EXIT") == "0"
            r["fallback"] = "; ".join(x for x in (r["fallback"], f"{f.name}: " + ("ok" if ok else f"exit {m.get('EXIT')}"))
                                      if x)
            if m.get("ENROLLED"):
                self.s["save_state"](self.name, None)
                self.enrolled = True
                r["enrolled_by"], r["agent_service"] = "fallback", m.get("SERVICE", "")
                r["status"] = "installed" if r["agent_service"] == "active" else "installed, service not running"
                r["detail"] = f"enrolled by the fallback script '{f.name}' after: {reason}"[:300]
                self.info(f"the fallback script enrolled the host  ->  {r['status']}")
                return True
            if ok:
                self.info(f"fallback script '{f.name}' finished")
                return True
            log.warning("%-20s fallback script '%s' failed (exit %s): %s", self.name, f.name, m.get("EXIT"),
                        " / ".join(self.out[-3:])[:300])
        return False

    def steps(self):
        o, s, r = self.o, self.s, self.result
        self.put(self.dir + "/remote-setup.sh", s["remote_script"], "700")
        for name, data in s["files"].items():
            self.put(f"{self.dir}/{name}", data, "644")
        if s["ca_pem"]:
            self.put(self.dir + "/portal-ca.crt", s["ca_pem"].encode(), "644")
        self.info("preparing (packages, agent files)" + (" [check only]" if o.check else ""))
        if o.check:
            # check mode: sudo + reachability only, nothing is installed
            m = self.sudo_check()
        else:
            m = self.sudo("prepare", self.dir, s["agent_url"], "1" if o.open_route else "0")
        reach = m.get("REACH", "")
        if not o.check and reach != "ok" and self.fallback("unreachable", reach[5:]):
            if r["status"]:
                return
            m = self.sudo("prepare", self.dir, s["agent_url"], "1" if o.open_route else "0")
            reach = m.get("REACH", "")
        reachable = reach == "ok"
        r["portal_reachable"] = "yes" if reachable else "no"
        if m.get("ROUTE_OPENED"):
            self.info(f"opened iptables for the portal ({m['ROUTE_OPENED']})")
        self.info("host can reach the portal" if reachable else f"host CANNOT reach the portal: {reach[5:]}")
        if o.check:
            r["status"] = "checked"
            names = [f.name for f in s["fallbacks"] if any(f.matches(st, r["os"], self.name, self.ip) for st in ALL_STAGES)]
            r["fallback"] = "would run if needed: " + ", ".join(names) if names else ""
            r["detail"] = "; ".join(x for x in (self.row.get("skip", ""), "" if reachable else reach[5:]) if x)
            return

        mode = o.enroll if o.enroll != "auto" else ("host" if reachable else "workstation")
        saved = s["state"].get(self.name)
        if saved and saved.get("ip") == self.ip:
            mode = "workstation"  # finished an earlier, interrupted run: reuse the key already issued
        if self.enrolled:
            mode = r["enrolled_by"]     # repeat after a fallback script: only the service was missing
        elif mode == "host":
            if not self.token:
                raise Fail("no enrollment token for this host (download a fresh enrollment CSV)")
            self.put(self.dir + "/token", self.token.encode())
            self.sudo("enroll", self.dir, s["agent_url"], timeout=120)
        else:
            if saved and saved.get("ip") == self.ip:
                agent_id, agent_key = saved["agent_id"], saved["agent_key"]
                self.info("using the agent key issued in an earlier run")
            else:
                if not self.token:
                    raise Fail("no enrollment token for this host (download a fresh enrollment CSV)")
                resp = s["portal"].post("/api/agent/enroll", {
                    "token": self.token, "hostname": r["hostname"], "os": r["os"],
                    "agent_version": s["agent_version"]})
                agent_id, agent_key = resp["agent_id"], resp["agent_key"]
                s["save_state"](self.name, {"ip": self.ip, "agent_id": agent_id, "agent_key": agent_key,
                                            "at": utcnow().isoformat(timespec="seconds")})
            conf = {"url": s["agent_url"], "ca_file": "/etc/nirbaak/portal-ca.crt" if s["ca_pem"] else "",
                    "insecure": False, "agent_id": agent_id, "agent_key": agent_key}
            self.put(self.dir + "/agent.conf", json.dumps(conf, indent=1).encode())
            self.sudo("conf", self.dir, timeout=60)
        r["enrolled_by"], self.enrolled = mode, True
        self.info(f"enrolled (by the {mode})")
        m = self.sudo("start", self.dir, timeout=120)
        r["agent_service"] = m.get("SERVICE", "")
        s["save_state"](self.name, None)
        if r["agent_service"] != "active" and self.pending("service") and self.fallback("service",
                                                                                         " / ".join(self.out[-3:])):
            m = self.sudo("start", self.dir, timeout=120)
            r["agent_service"] = m.get("SERVICE", "")
        if r["agent_service"] != "active":
            r["status"] = "installed, service not running"
            r["detail"] = " / ".join(self.out[-3:])[:300]
        elif reachable:
            r["status"] = "installed"
        else:
            r["status"] = "installed, offline"
            r["detail"] = ("agent runs but this host cannot reach the portal at "
                           f"{s['agent_url']}: open the route (see README 8.5): {reach[5:]}")
        self.info(f"agent service: {r['agent_service']}  ->  {r['status']}")

    def sudo_check(self) -> dict:
        """--check: run only the read-only part (facts + reachability)."""
        probe = r"""
echo "@@HOSTNAME $(hostname -f 2>/dev/null || hostname)"
echo "@@OS $(os_name)"
command -v systemctl >/dev/null || echo "@@ERROR systemd is required"
if command -v python3 >/dev/null; then
  python3 - "$1" "$2" <<'PY'
import os, ssl, sys, urllib.request
url, ca = sys.argv[1].rstrip("/"), sys.argv[2]
ctx = (ssl.create_default_context(cafile=ca) if os.path.isfile(ca) else ssl.create_default_context()) if url.startswith("https") else None
try:
    urllib.request.urlopen(url + "/agent/files/uninstall.sh", timeout=8, context=ctx).read(64); print("@@REACH ok")
except Exception as exc:
    print("@@REACH fail %s" % str(exc).replace("\n", " ")[:300])
PY
else echo "@@REACH fail python3 not installed yet (the install adds it); cannot test"; fi
echo "@@OK check"
"""
        os_name = re.search(rb"^os_name\(\) \{.*?^\}\n", self.s["remote_script"], re.S | re.M).group(0)
        self.put(self.dir + "/check.sh", os_name + probe.encode(), "700")
        ca = (self.dir + "/portal-ca.crt") if self.s["ca_pem"] else (self.dir + "/none")
        script = f"bash {shlex.quote(self.dir + '/check.sh')} {shlex.quote(self.s['agent_url'])} {shlex.quote(ca)}"
        # sudo is tested too, so a bad sudo password shows up before the real run
        if self.user != "root":
            code, out = self.run("sudo -S -p '' true", (self.s["sudo_password"] + "\n").encode(), 60)
            if code != 0:
                if "must have a tty" in out or "terminal is required" in out:
                    code, out = self.run("sudo -S -p '' true", (self.s["sudo_password"] + "\n").encode(), 60, True)
                if code != 0:
                    raise Fail("sudo refused: " + (out.strip().splitlines() or ["?"])[-1][:200])
        code, out = self.run(script, timeout=60)
        marks = {}
        for line in out.splitlines():
            if line.startswith("@@"):
                k, _, v = line[2:].partition(" ")
                marks[k] = v.strip()
        self.result["hostname"], self.result["os"] = marks.get("HOSTNAME", ""), marks.get("OS", "")
        if "ERROR" in marks:
            raise Fail(marks["ERROR"])
        return marks


# ------------------------------------------------------------------ main
def load_hosts(o) -> list[dict]:
    tokens = read_csv(o.tokens)
    if not tokens or "token" not in tokens[0] or "ip" not in tokens[0]:
        sys.exit(f"{o.tokens}: not a IlmAIS Fortify enrollment CSV (needs columns name, ip, token). Download it from "
                 "Target hosts > Bulk enrollment on the portal.")
    rows = {t["name"]: t for t in tokens if t.get("name")}
    if o.hosts:
        wanted = read_csv(o.hosts)
        picked = {}
        by_ip = {t["ip"]: t for t in rows.values()}
        for w in wanted:
            t = rows.get(w.get("name", "")) or by_ip.get(w.get("ip", ""))
            if t is None:
                if w.get("name") or w.get("ip"):
                    log.warning("%-20s in %s but not in the enrollment CSV: skipped", w.get("name") or w.get("ip"),
                                os.path.basename(o.hosts))
                continue
            t = dict(t)
            for k in ("ssh_port", "ssh_user"):
                if w.get(k):
                    t[k] = w[k]
            picked[t["name"]] = t
        rows = picked
    if o.only:
        names = {n.strip() for n in o.only.split(",") if n.strip()}
        rows = {k: v for k, v in rows.items() if k in names or v["ip"] in names}
    now = utcnow()
    out = []
    for t in rows.values():
        exp = t.get("expires_utc", "")
        try:
            if exp and dt.datetime.fromisoformat(exp.replace("Z", "")) < now:
                t["token"] = ""
                t["expired"] = "1"
        except ValueError:
            pass
        out.append(t)
    return out


def main():
    ap = argparse.ArgumentParser(description="Install the IlmAIS Fortify agent on many hosts over SSH.",
                                 formatter_class=argparse.RawDescriptionHelpFormatter, epilog=__doc__.split("\n\n", 1)[1])
    ap.add_argument("--portal", help="portal address as THIS computer reaches it, e.g. https://voicecloud.bol-online.com:14135")
    ap.add_argument("--agent-url", default="", help="portal address the HOSTS' agents use (default: the portal's "
                    "public address, as in its one-line enrollment command)")
    ap.add_argument("--tokens", help="enrollment CSV downloaded from Target hosts > Bulk enrollment")
    ap.add_argument("--hosts", default="", help="optional: your host CSV (the one imported into IlmAIS Fortify) to "
                    "limit the run to its hosts; may carry ssh_port / ssh_user columns")
    ap.add_argument("--only", default="", help="optional: comma-separated host names or IPs")
    ap.add_argument("--user", help="SSH user on the hosts (a sudoer)")
    ap.add_argument("--ports", default="", help="SSH ports to try in order, e.g. 78,22")
    ap.add_argument("--key", default="", help="SSH private key file instead of a password")
    ap.add_argument("--ask-sudo", action="store_true", help="ask for a separate sudo password (default: the SSH one)")
    ap.add_argument("--enroll", choices=("auto", "host", "workstation"), default="auto")
    ap.add_argument("--open-route", action="store_true", help="when a host cannot reach the portal, insert a "
                    "temporary iptables ACCEPT for the portal address on it")
    ap.add_argument("--fallback", action="append", default=[], metavar="FILE[;on=..][;os=..][;hosts=..][;timeout=..]",
                    help="script to run on a host, as root, when its normal enrollment fails (repeat for more). "
                    "on = any (default), " + ", ".join(ALL_STAGES) + "; os = e.g. centos 7; hosts = names or IPs, * allowed")
    ap.add_argument("--fallback-file", default=FALLBACK_INI, help="list of fallback scripts (default fallback/fallback.ini)")
    ap.add_argument("--no-fallback", action="store_true", help="run no fallback script")
    ap.add_argument("--no-firewall-export", action="store_true", help="do not read the hosts' existing firewall and "
                    "write no policy CSV files")
    ap.add_argument("--check", action="store_true", help="only test SSH, sudo and host->portal reachability; "
                    "installs nothing and uses no token")
    ap.add_argument("--workers", type=int, default=8, help="hosts in parallel (default 8)")
    ap.add_argument("--timeout", type=int, default=10, help="SSH connect timeout in seconds (default 10)")
    ap.add_argument("--portal-ca", default="", help="portal certificate file (download from /portal-cert.crt)")
    ap.add_argument("--portal-insecure", action="store_true", help="do not verify the portal certificate "
                    "(this workstation only; agents still pin it)")
    ap.add_argument("--yes", "-y", action="store_true", help="do not ask for confirmation")
    ap.add_argument("--verbose", "-v", action="store_true", help="show every line the hosts print")
    ap.add_argument("--version", action="version", version=TOOL_VERSION)
    o = ap.parse_args()

    print(f"IlmAIS Fortify bulk agent installer {TOOL_VERSION}\n")
    kit = {}
    if os.path.isfile(KIT_FILE):   # downloaded as a ready-to-run kit: Enter accepts the portal and the CSV in it
        try:
            with open(KIT_FILE, encoding="utf-8") as f:
                kit = json.load(f)
        except (OSError, ValueError):
            print(f"{KIT_FILE} is not readable, ignored")
    kit_csv = os.path.join(HERE, os.path.basename(kit.get("tokens") or "")) if kit.get("tokens") else ""
    o.portal = (o.portal or ask("Portal address (as this computer reaches it)", kit.get("portal") or "https://")).rstrip("/")
    o.tokens = o.tokens or ask("Enrollment CSV from the portal", kit_csv if os.path.isfile(kit_csv) else "")
    o.user = o.user or ask("SSH user on the hosts", getpass.getuser())
    o.ports = [p.strip() for p in (o.ports or ask("SSH ports to try, in order", "22")).split(",") if p.strip()]
    if not all(p.isdigit() and 0 < int(p) < 65536 for p in o.ports):
        sys.exit("--ports: numbers separated by commas, e.g. 78,22")
    for f in (o.tokens, o.hosts):
        if f and not os.path.isfile(f):
            sys.exit(f"file not found: {f}")

    if o.fallback_file != FALLBACK_INI and not os.path.isfile(o.fallback_file):
        sys.exit(f"file not found: {o.fallback_file}")
    fallbacks = [] if o.no_fallback else load_fallbacks(o.fallback, o.fallback_file)

    stamp = dt.datetime.now().strftime("%Y%m%d-%H%M%S")
    out_dir = os.path.dirname(os.path.abspath(o.tokens))
    log_file = os.path.join(out_dir, f"baak-bulk-agent-{stamp}.log")
    res_file = os.path.join(out_dir, f"baak-bulk-agent-{stamp}-results.csv")
    state_file = os.path.join(out_dir, "baak-bulk-agent-state.json")
    fh = logging.FileHandler(log_file, encoding="utf-8")
    fh.setLevel(logging.DEBUG)
    fh.setFormatter(logging.Formatter("%(asctime)s %(levelname)-7s %(message)s"))
    ch = logging.StreamHandler(sys.stdout)
    ch.setLevel(logging.DEBUG if o.verbose else logging.INFO)
    ch.setFormatter(logging.Formatter("%(asctime)s %(message)s", "%H:%M:%S"))
    log.setLevel(logging.DEBUG)
    log.addHandler(fh)
    log.addHandler(ch)
    logging.getLogger("paramiko").setLevel(logging.WARNING)

    hosts = load_hosts(o)
    if not hosts:
        sys.exit("No hosts to do.")

    # ---- portal: certificate, agent files, CA to pin, default agent URL
    ca = o.portal_ca or (os.path.join(HERE, "portal-ca.crt") if os.path.isfile(os.path.join(HERE, "portal-ca.crt")) else "")
    portal = Portal(o.portal, ca, o.portal_insecure)
    try:
        files = {f: portal.get(f"/agent/files/{f}") for f in AGENT_FILES}
    except Fail as exc:
        if "not trusted" in str(exc) and not o.portal_ca and sys.stdin.isatty():
            ca = trust_on_first_use(o.portal)
            if not ca:
                sys.exit(str(exc))
            portal = Portal(o.portal, ca)
            files = {f: portal.get(f"/agent/files/{f}") for f in AGENT_FILES}
        else:
            sys.exit(str(exc))
    m = re.search(rb'^VERSION = "([^"]+)"', files["nirbaak-agent.py"], re.M)
    agent_version = m.group(1).decode() if m else ""
    ca_pem, public_url, script = "", "", ""
    for h in hosts:  # check every token (read-only: it is used up only by enrolling)
        if not h.get("token"):
            h["skip"] = "enrollment token expired: download a fresh enrollment CSV" if h.get("expired") \
                else "no enrollment token in the CSV"
            continue
        try:
            got = portal.get("/agent/install.sh?token=" + urllib.parse.quote(h["token"])).decode()
            script = script or got
        except Fail as exc:
            if "HTTP 403" not in str(exc):
                sys.exit(str(exc))
            h["skip"] = "token invalid, expired or already used (host already enrolled?): download a fresh CSV"
    if script:  # the portal's own installer tells which certificate agents pin and its public address
        pm = re.search(r"CA_PEM=\$\(cat <<'PEM'\n(.*?)\nPEM\n\)", script, re.S)
        ca_pem = pm.group(1).strip() if pm else ""
        um = re.search(r'^PORTAL_URL="([^"]+)"', script, re.M)
        public_url = um.group(1) if um else ""
    skipped = [h for h in hosts if h.get("skip")]
    for h in skipped:
        log.warning("%-20s skipped: %s", h["name"], h["skip"])
    if not o.check:
        hosts = [h for h in hosts if not h.get("skip")]
        if not hosts:
            sys.exit("No host has a usable enrollment token. Download a fresh enrollment CSV from the portal.")
    agent_url = (o.agent_url or public_url or o.portal).rstrip("/")
    with open(REMOTE_SCRIPT, "rb") as f:
        remote_script = f.read().replace(b"\r\n", b"\n")

    state_lock = threading.Lock()
    try:
        with open(state_file, encoding="utf-8") as f:
            state = json.load(f)
    except (OSError, ValueError):
        state = {}

    def save_state(name, value):
        with state_lock:
            if value is None:
                if state.pop(name, None) is None:
                    return
            else:
                state[name] = value
            if state:
                with open(state_file, "w", encoding="utf-8") as f:
                    json.dump(state, f, indent=1)
            elif os.path.exists(state_file):
                os.remove(state_file)

    print(f"Portal (this computer) : {o.portal}")
    print(f"Portal (agents use)    : {agent_url}" + ("" if agent_url == o.portal else "   <- differs; hosts must reach this"))
    print(f"Certificate agents pin : {'portal self-signed certificate' if ca_pem else 'none (system CA store)'}")
    print(f"Agent version          : {agent_version}")
    print(f"Hosts                  : {len(hosts)}" + (f"  ({len(skipped)} skipped, no usable token)" if skipped else ""))
    print(f"SSH                    : user {o.user}, ports {', '.join(o.ports)}, {o.workers} in parallel")
    print(f"Mode                   : {'CHECK ONLY (nothing installed)' if o.check else 'install + enroll (' + o.enroll + ')'}"
          + (", open route if needed" if o.open_route else ""))
    for i, f in enumerate(fallbacks):
        print(f"{'If it fails, run' if not i else '':<23}: {f}")
    print(f"Log                    : {log_file}\n")

    password, sudo_password = "", ""
    try:
        if not o.key:
            password = os.environ.get("BAAK_SSH_PASSWORD") or getpass.getpass(f"SSH password for {o.user}: ")
        sudo_password = os.environ.get("BAAK_SUDO_PASSWORD", "")
        if not sudo_password and o.user != "root":
            sudo_password = (getpass.getpass(f"sudo password for {o.user} (Enter if none): ")
                             if (o.key or o.ask_sudo) else password)
    except EOFError:
        sys.exit("No password given (set BAAK_SSH_PASSWORD / BAAK_SUDO_PASSWORD when running without a console).")
    if not o.yes and ask(f"{'Check' if o.check else 'Install the agent on'} {len(hosts)} host(s)? (y/N)", "N").lower() != "y":
        sys.exit("Cancelled.")

    shared = {"portal": portal, "files": files, "ca_pem": ca_pem, "agent_url": agent_url, "agent_version": agent_version,
              "remote_script": remote_script, "password": password,
              "sudo_password": sudo_password, "hostkeys": HostKeyBook(), "state": state, "save_state": save_state,
              "fallbacks": fallbacks}
    log.info("start: %d host(s), portal %s, agent url %s, tool %s", len(hosts), o.portal, agent_url, TOOL_VERSION)
    t0 = time.time()
    results = []
    with cf.ThreadPoolExecutor(max_workers=max(1, o.workers)) as pool:
        jobs = [Job(h, o, shared) for h in hosts]
        for res in pool.map(lambda j: j.main(), jobs):
            results.append(res)
    shared["hostkeys"].save()

    if not o.check:
        results += [{"name": h["name"], "ip": h["ip"], "status": "skipped", "detail": h["skip"]} for h in skipped]
    fields = ["name", "ip", "ssh_port", "status", "enrolled_by", "portal_reachable", "agent_service", "hostname", "os", "fallback", "detail"]
    with open(res_file, "w", newline="", encoding="utf-8") as f:
        w = csv.DictWriter(f, fieldnames=fields, restval="")
        w.writeheader()
        w.writerows(results)
    # policy CSVs of the firewalls found, only where the agent is deployed and running
    policies = ""
    exports = [(j.name, j.ip, j.firewall) for j in jobs if j.firewall is not None
               and j.result["status"] in ("installed", "installed, offline")]
    if exports:
        folder = os.path.join(out_dir, f"policies-{stamp}")
        try:
            n = fwexport.write_files(folder, exports)
            policies = f"{folder}  ({n} policy file(s) for {len(exports)} deployed host(s), see _REPORT.csv)"
        except OSError as exc:
            policies = f"could not be written: {exc}"
    counts: dict = {}
    for r in results:
        counts[r["status"]] = counts.get(r["status"], 0) + 1
    print("\n" + "=" * 70)
    for k, v in sorted(counts.items()):
        print(f"  {k:<32} {v}")
    print(f"  {'time':<32} {int(time.time() - t0)} s")
    print(f"Results: {res_file}\nLog:     {log_file}")
    if policies:
        print(f"Policies: {policies}")
        log.debug("policies: %s", policies)
    if state:
        print(f"NOTE: {len(state)} host(s) were enrolled but not finished; run again to finish them "
              f"(keys kept in {state_file}, delete it once done).")
    log.info("done: %s", counts)
    return 0 if all(r["status"] in ("installed", "checked") for r in results) else 2


if __name__ == "__main__":
    try:
        sys.exit(main())
    except KeyboardInterrupt:
        sys.exit("\nInterrupted.")
