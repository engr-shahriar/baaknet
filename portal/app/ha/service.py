"""The "ha" container: role of this server, link to the other server, automatic takeover.

  /ha/link/*   for the other server only (nginx forwards it; every call needs the pair's link key, join a one-time code)
  /local/*     for this server's portal and ha.sh only (docker network, token made from this server's DB password)
  port 3307    tunnel: a connection to it ends at the other server's MariaDB, carried as a WebSocket through its web port

State machine. One thread (Node.run) makes every role change; everybody else puts a job in its queue.
  term      goes up by one at each takeover. A server that sees a higher term than its own becomes the standby.
  active    this server may work. role=primary with active=False waits, "hold" says why:
              boot    just started: asks the other server first whether it took over
              yield   handed over to the other server and waits until that is done
              fenced  lost the standby and most agents: the other one may take over
Votes (automatic takeover, 3 agents or more). An agent counts for the primary while its last good answer from it is younger
than W (window) when it calls, and for the standby once that answer is older than S = 2*W + 15. One agent can never count
for both at the same time, and each side needs more than half of the same list, so there is never a second primary.
All ages are measured with monotonic clocks; the two servers' time of day does not matter.
"""
from __future__ import annotations

import asyncio
import base64
import datetime as dt
import hashlib
import hmac
import json
import logging
import os
import queue
import secrets
import ssl
import threading
import time
from concurrent.futures import Future
from contextlib import asynccontextmanager
from urllib.parse import urlsplit

import httpx
from fastapi import Depends, FastAPI, HTTPException, Request, WebSocket
from fastapi.responses import FileResponse, JSONResponse
from websockets.asyncio.client import connect as ws_connect

from . import HA_AGENT_MIN, HA_DIR, LIVE_FILE, STATE_FILE, dbctl, write_json
from .service_token import local_token
from ..config import config

logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s ha: %(message)s")
logging.getLogger("httpx").setLevel(logging.WARNING)
log = logging.getLogger("baaknet.ha")

PORTAL_URL = os.environ.get("BAAKNET_HA_PORTAL_URL", "http://portal:8000")
TICK = float(os.environ.get("BAAKNET_HA_TICK", "3"))
LINK_STALE = 15            # no answer from the other server for this long: the link counts as down
MIN_VOTERS = 3
WINDOW = int(os.environ.get("BAAKNET_HA_WINDOW", "60"))   # smallest W in seconds (tests use less)
JOIN_MINUTES = 30
BOOT_GRACE = 120           # button-only pairs: a starting primary that cannot ask the standby opens after this
FILE_DIRS = {"backups": os.environ.get("BAAKNET_BACKUP_DIR", "/backups"),
             "sutra-logs": os.environ.get("BAAKNET_SUTRA_LOG_DIR", "/sutra-logs")}
FILES_EVERY = 60
CHUNK = 4 * 1024 ** 2
# .env settings that must be the same on both servers. Everything else (address, port, certificate, DB passwords) is per server
SHARED_ENV = ("BAAKNET_SECRET_KEY", "BAAKNET_SUPERADMIN_EMAILS", "BAAKNET_BUILTIN_SUPERADMIN", "GOOGLE_CLIENT_ID", "GOOGLE_CLIENT_SECRET",
              "BAAKNET_LOCAL_ADMIN_ENABLED", "BAAKNET_LOCAL_ADMIN_USER", "BAAKNET_LOCAL_ADMIN_PASSWORD", "BAAKNET_SESSION_HOURS",
              "SMTP_HOST", "SMTP_PORT", "SMTP_TLS", "SMTP_USER", "SMTP_PASSWORD", "SMTP_FROM", "BAAKNET_MODULES", "COMPOSE_PROFILES",
              "BAAKNET_WINBOX", "BAAKNET_WINBOX_TOKEN", "WINBOX_URL", "WINBOX_MAX_SESSIONS")


def now_iso() -> str:
    return dt.datetime.now(dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ")


def shared_env() -> dict:
    return {k: os.environ[k] for k in SHARED_ENV if k in os.environ}


def env_hash() -> str:
    return hashlib.sha256(json.dumps({k: v for k, v in shared_env().items() if v}, sort_keys=True).encode()).hexdigest()


def own_cert() -> str:
    """This server's certificate when it is self-signed (the other server pins it); "" when a public CA issued it."""
    path = config.agent_ca_file
    try:
        info = ssl._ssl._test_decode_cert(path)  # noqa: SLF001 - as in agent_api
        if info.get("issuer") == info.get("subject"):
            with open(path, encoding="ascii") as fh:
                return fh.read().strip()
    except (OSError, ValueError, ssl.SSLError):
        pass
    return ""


def major(version: str) -> str:
    return ".".join((version or "").split("-")[0].split(".")[:2])


def clean_url(url: str) -> str:
    u = urlsplit((url or "").strip())
    if u.scheme != "https" or not u.hostname or u.username or u.query or u.fragment or u.path not in ("", "/"):
        raise ValueError("the address must look like https://name-or-ip:port")
    return f"https://{u.netloc}"


class Refused(Exception):
    """Shown to the person who pressed the button."""


class Node:
    def __init__(self) -> None:
        try:
            with open(STATE_FILE, encoding="utf-8") as fh:
                self.st = json.load(fh)
        except FileNotFoundError:
            self.st = {}
        self.st.setdefault("node", 1)
        self.jobs: queue.Queue = queue.Queue()
        self.save_lock = threading.Lock()
        self.db: dict = {"ok": False, "error": "starting"}
        self.portal_ok = False
        self.portal_ok_at = time.monotonic()
        self.peer: dict = {}
        self.peer_at = 0.0          # last word from the other server, either direction
        self.out_error = "not tried yet"
        self.unhealthy_since = 0.0  # the primary answers, but its portal or database does not work
        self.contacts: dict[str, tuple] = {}   # agent id -> (monotonic time, since_ok, term, peer, agent version)
        self.busy = ""
        self.boot_at = time.monotonic()
        self.hold_at = time.monotonic()
        self.inactive_at = time.monotonic()
        self.active_at = time.monotonic()
        self.reopen_since = 0.0     # since when most agents say that the other server is down
        self.last_repair = -1e9
        self.step_mono = -1e9       # last moment the copy was in step
        self.warned: dict[str, float] = {}
        self.env_ok_at = time.monotonic()
        self.files_at = 0.0
        self.files_note = ""
        self.last_uptime = 0
        self.code: dict = {}
        if self.st.get("paired"):
            if self.st.get("role") == "primary":   # never trust the past: ask first
                self.st["active"], self.st["hold"] = False, "boot"
            self.save()

    # ---------------------------------------------------------------- small helpers
    @property
    def paired(self) -> bool:
        return bool(self.st.get("paired"))

    @property
    def role(self) -> str:
        return self.st.get("role", "primary")

    @property
    def term(self) -> int:
        return int(self.st.get("term", 0))

    def save(self) -> None:
        with self.save_lock:
            write_json(STATE_FILE, self.st)

    def note(self, text: str, who: str = "ha") -> None:
        log.info("%s", text)
        self.st["log"] = (self.st.get("log") or [])[-60:] + [{"at": now_iso(), "text": text, "who": who, "new": True}]

    def repl_pw(self) -> str:
        return hmac.new(self.st["link_key"].encode(), b"replication", hashlib.sha256).hexdigest()

    def link_age(self) -> float:
        return time.monotonic() - self.peer_at

    def fresh(self) -> bool:
        return self.link_age() < LINK_STALE

    def write_conf(self) -> None:
        d = os.path.join(HA_DIR, "db")
        os.makedirs(d, exist_ok=True)
        with open(os.path.join(d, "ha.cnf"), "w", encoding="ascii") as fh:
            fh.write(dbctl.conf_text(int(self.st["node"]), self.paired))
        os.chmod(os.path.join(d, "ha.cnf"), 0o644)

    def ssl_ctx(self) -> ssl.SSLContext:
        ca = (self.st.get("peer") or {}).get("ca")
        return ssl.create_default_context(cadata=ca) if ca else ssl.create_default_context()

    def call(self, method: str, path: str, body: dict | None = None, timeout: float = 5) -> dict:
        """Call the other server. Raises httpx.HTTPError / Refused."""
        with httpx.Client(verify=self.ssl_ctx(), timeout=timeout, trust_env=False) as c:
            r = c.request(method, self.st["peer"]["url"] + "/ha/link/" + path, json=body,
                          headers={"Authorization": "Bearer " + self.st["link_key"]})
        if r.status_code == 409:
            raise Refused(r.json().get("detail", "refused"))
        r.raise_for_status()
        return r.json()

    # ---------------------------------------------------------------- what the other server is told
    def status(self) -> dict:
        return {"node": self.st.get("node"), "term": self.term, "role": self.role, "active": bool(self.st.get("active")),
                "hold": self.st.get("hold", ""), "version": config.version, "db_version": self.db.get("version", ""), "url": config.public_url,
                "ca": own_cert(), "pos": self.db.get("pos", ""), "io_pos": (self.db.get("slave") or {}).get("io_pos", ""),
                "db_ok": bool(self.db.get("ok")), "portal_ok": self.portal_ok, "semisync": bool(self.db.get("semisync")),
                "auto": bool(self.st.get("auto")), "voters": self.st.get("voters") or [], "window": self.window(), "env": env_hash(),
                "busy": self.busy, "seeded": bool(self.st.get("seeded")), "in_step": bool(self.st.get("in_step")),
                "diverged": bool(self.st.get("diverged")), "pause": max(0, float(self.st.get("pause_until", 0)) - time.time()),
                "reach": not self.out_error}

    def window(self) -> int:
        return int(self.st.get("window") or WINDOW)

    def heard(self, p: dict) -> None:
        """A status of the other server, from our call or from its call."""
        self.peer, self.peer_at = p, time.monotonic()
        peer = self.st.setdefault("peer", {})
        change = False
        try:
            url = clean_url(p.get("url", ""))
        except ValueError:
            url = peer.get("url")
        for k, v in (("url", url), ("ca", p.get("ca", "")), ("version", p.get("version", "")), ("node", p.get("node"))):
            if peer.get(k) != v:
                peer[k], change = v, True
        if self.role == "standby" and p.get("role") == "primary" and int(p.get("term", 0)) >= self.term:
            for k in ("auto", "voters", "window"):   # the primary decides these
                if self.st.get(k) != p.get(k):
                    self.st[k], change = p.get(k), True
            self.st["pause_until"] = time.time() + float(p.get("pause") or 0)
        if change:
            self.save()

    # ---------------------------------------------------------------- votes
    def _votes(self, test) -> tuple[int, int]:
        voters = set(self.st.get("voters") or [])
        now = time.monotonic()
        n = sum(1 for a in voters if (c := self.contacts.get(a)) and now - c[0] < self.window() and test(*c[1:4]))
        return n, len(voters)

    def votes_primary(self) -> tuple[int, int]:
        return self._votes(lambda ok, term, peer: 0 <= ok < self.window() and term <= self.term)

    def votes_standby(self) -> tuple[int, int]:
        return self._votes(lambda ok, term, peer: ok >= self.takeover_after() and term <= self.term)

    def reopen_by_votes(self) -> bool:
        """A waiting primary may work again when most agents had a good answer from it so recently that they cannot have
        counted for the standby yet; or when, for as long as a takeover takes, most of them say that the other server is
        down for them (a standby that took over without agents has closed itself again by then)."""
        limit = self.takeover_after() - self.window()
        n, total = self._votes(lambda ok, term, peer: term <= self.term and 0 <= ok < limit)
        if n * 2 > total:
            return True
        n, total = self._votes(lambda ok, term, peer: term <= self.term and (0 <= ok < limit or peer == "down"))
        if n * 2 <= total:
            self.reopen_since = 0.0
            return False
        self.reopen_since = self.reopen_since or time.monotonic()
        return time.monotonic() - self.reopen_since > self.takeover_after()

    def takeover_after(self) -> int:
        return 2 * self.window() + 15

    def can_vote(self) -> bool:
        return bool(self.st.get("auto")) and len(self.st.get("voters") or []) >= MIN_VOTERS

    def higher_term(self) -> int:
        """The term agents know, when it is higher than ours. Only asked while the other server is silent, and one host in
        a bigger group is not believed (a broken or taken-over host must not be able to stop the primary)."""
        if self.fresh():
            return 0
        now = time.monotonic()
        said = [c[2] for c in self.contacts.values() if now - c[0] < 300 and c[2] > self.term]
        return min(said) if said and len(said) * 4 > len(self.st.get("voters") or []) else 0

    # ---------------------------------------------------------------- main loop
    def run(self) -> None:
        while True:
            try:
                job, fut = self.jobs.get(timeout=TICK)
            except queue.Empty:
                job, fut = None, None
            if job is not None:
                try:
                    fut.set_result(job())
                except BaseException as exc:  # noqa: BLE001 - handed to the caller
                    if not isinstance(exc, Refused):
                        log.exception("job failed")
                    fut.set_exception(exc)
            try:
                self.tick()
            except Exception:  # noqa: BLE001
                log.exception("cycle failed")

    def submit(self, fn, timeout: float = 900):
        fut: Future = Future()
        self.jobs.put((fn, fut))
        return fut.result(timeout)

    def tick(self) -> None:
        self.db = dbctl.probe()
        self.check_portal()
        if not self.paired:
            self.write_live()
            return
        if self.busy != "copying":
            self.st.setdefault("in_step", False)
        self.talk()
        if self.role == "primary":
            self.tick_primary()
        else:
            self.tick_standby()
        self.flush_log()
        self.write_live()

    def check_portal(self) -> None:
        try:
            r = httpx.get(PORTAL_URL + "/healthz", timeout=4, trust_env=False)
            self.portal_ok = r.status_code == 200
        except httpx.HTTPError:
            self.portal_ok = False
        if self.portal_ok:
            self.portal_ok_at = time.monotonic()

    def write_live(self) -> None:
        p = self.peer
        write_json(LIVE_FILE, {"link": self.paired and self.fresh(), "peer_active": bool(p.get("active")) and p.get("role") == "primary" and self.fresh(),
                               "peer_url": (self.st.get("peer") or {}).get("url", ""), "peer_ca": (self.st.get("peer") or {}).get("ca", ""),
                               "term": self.term})

    def talk(self) -> None:
        try:
            self.heard(self.call("POST", "status", self.status()))
            self.out_error = ""
        except (httpx.HTTPError, Refused, ValueError, OSError) as exc:
            self.out_error = str(exc)[:300] or exc.__class__.__name__

    # ---------------------------------------------------------------- primary
    def tick_primary(self) -> None:
        p, fresh = self.peer, self.fresh()
        if fresh and int(p.get("term", 0)) > self.term:
            return self.step_down(int(p["term"]), "the other server took over")
        if self.higher_term() > self.term:
            return self.step_down(self.higher_term(), "agents report that the other server took over")
        if not self.db.get("ok"):
            return
        if self.st.get("active"):
            if self.db["read_only"]:   # MariaDB was restarted: same questions as after a start
                self.set_hold("boot")
            elif self.can_vote() and self.link_age() > self.window() and time.monotonic() - self.active_at > self.window():
                # (after a takeover the agents need a poll or two to arrive here)
                n, total = self.votes_primary()
                if n * 2 <= total:
                    self.set_hold("fenced")
                    self.close()
                    self.note(f"Stopped working: the standby and most agents cannot be reached ({n} of {total} agents). The standby may take over.")
                    self.save()
                    self.alert("critical", "primary cut off, now read-only",
                               f"This server cannot reach the standby, and only {n} of {total} agents reach this server. It stopped accepting "
                               "changes so that the standby can take over safely. It opens again by itself when the connection is back.")
                    return
        if not self.st.get("active"):
            if self.st.get("hold") == "yield":
                if fresh and p.get("role") == "standby" and not p.get("busy") and time.monotonic() - self.hold_at > 60:
                    self.note("The other server did not take over; working again")
                    self.activate(asked=True)
                elif not fresh and time.monotonic() - self.hold_at > 60:
                    self.set_hold("fenced")   # nobody knows how it ended: agents or a person decide
                return
            how = self.may_open()
            if how:
                self.activate(asked=how == "asked")
            elif time.monotonic() - self.hold_at > 300:
                self.warn_once("waiting", "critical", "primary is waiting",
                               "This server cannot find out whether the other server took over, so it does not work. If you know that the "
                               "other server is off, open this server's address, sign in and press \"Work as primary\", or run: sudo ./ha.sh promote")
            return
        self.st["seeded"] = True
        if fresh:
            self.update_voters()
            if p.get("env") == env_hash() or p.get("role") != "standby":
                self.env_ok_at = time.monotonic()
            elif time.monotonic() - self.env_ok_at > 600:   # not while the second server is still joining
                self.warn_once("env", "warning", "sign-in settings differ between the two servers",
                               "Some settings in /opt/baaknet/.env (portal secret, Google, SMTP, modules) differ. Run on the standby: sudo ./ha.sh sync-env")
        elif time.monotonic() - max(self.peer_at, self.boot_at) > 300:
            self.warn_once("nolink", "warning", "the standby cannot be reached",
                           f"No contact for more than 5 minutes. Changes are kept on this server only. Last error: {self.out_error or '-'}")

    def set_hold(self, why: str) -> None:
        if self.st.get("active"):
            self.inactive_at = time.monotonic()
        self.st["active"], self.st["hold"] = False, why
        self.hold_at, self.reopen_since = time.monotonic(), 0.0
        self.save()

    def close(self) -> str:
        try:
            return dbctl.close_for_writes()
        except Exception as exc:  # noqa: BLE001 - the database may be the thing that is broken
            log.warning("could not close the database: %s", exc)
            return ""

    def may_open(self) -> str:
        p = self.peer
        if self.fresh():
            if p.get("role") != "standby" or int(p.get("term", 0)) > self.term or p.get("busy") == "taking over":
                return ""
            if dbctl.seq(p.get("io_pos") or p.get("pos", "")) > dbctl.seq(self.db.get("pos", "")) and p.get("seeded") and not p.get("diverged"):
                self.fetch_missing(p)
            return "asked"
        if self.can_vote():
            return "votes" if self.reopen_by_votes() else ""
        return "alone" if time.monotonic() - max(self.hold_at, self.boot_at) > BOOT_GRACE else ""

    def fetch_missing(self, p: dict) -> None:
        """After a crash the standby may hold confirmed changes that this server's own recovery rolled back."""
        self.note("The standby has changes this server lost in a crash: fetching them")
        dbctl.follow(self.repl_pw())
        if not dbctl.wait_for(p.get("io_pos") or p["pos"], 60):
            s = dbctl.slave_status()
            self.note("Could not fetch them: " + (s.get("Last_IO_Error") or s.get("Last_SQL_Error") or "no answer in 60 seconds")[:300])

    def activate(self, asked: bool) -> None:
        away = time.monotonic() - self.inactive_at
        dbctl.open_as_primary(self.term, jump=not asked, touch=away > 30)
        self.st.update(active=True, hold="", role="primary", pure=False, in_step=False)
        self.active_at, self.reopen_since = time.monotonic(), 0.0
        self.st["since"] = now_iso()
        self.warned.pop("waiting", None)
        self.note("This server works as primary")
        self.save()
        self.db = dbctl.probe()

    def update_voters(self) -> None:
        rows = dbctl.q(f"SELECT agent_id, agent_version FROM {dbctl.DB}.br_hosts WHERE status='online' AND agent_id IS NOT NULL")
        voters = sorted(a for a, v in rows if self.vtuple(v) >= HA_AGENT_MIN)
        r = dbctl.q(f"SELECT value FROM {dbctl.DB}.settings WHERE `key`='agent_poll_seconds'")
        try:
            poll = max(5, int(r[0][0])) if r else 15
        except ValueError:
            poll = 15
        window = max(WINDOW, 4 * poll)
        if voters != self.st.get("voters") or window != self.st.get("window"):
            self.st["voters"], self.st["window"] = voters, window
            self.save()

    @staticmethod
    def vtuple(v: str) -> tuple:
        out = []
        for part in (v or "0").split(".")[:3]:
            digits = "".join(ch for ch in part if ch.isdigit())
            out.append(int(digits or 0))
        return tuple(out)

    def step_down(self, term: int, why: str) -> None:
        """The other server is the primary now: become its standby."""
        self.st.update(role="standby", active=False, hold="", term=term, since=now_iso(), in_step=False)
        self.save()
        self.close()
        self.note(f"This server is the standby now: {why}")
        self.save()
        self.last_repair = -1e9

    # ---------------------------------------------------------------- standby
    def tick_standby(self) -> None:
        p, fresh = self.peer, self.fresh()
        if fresh and int(p.get("term", 0)) > self.term:
            self.st["term"] = int(p["term"])
            self.save()
        if self.busy or not self.db.get("ok"):
            return
        if not self.db["read_only"]:
            dbctl.read_only(True)
        if self.st.get("removed"):   # keeps its data, does nothing until "ha.sh leave"
            return
        primary = fresh and p.get("role") == "primary" and int(p.get("term", 0)) == self.term
        s = self.db.get("slave") or {}
        if primary:
            if not self.st.get("seeded"):
                if time.monotonic() - self.last_repair > 60:
                    self.start_copy("first copy" if not self.st.get("ever_seeded") else "the last copy was not finished")
                return
            self.keep_replicating(s)
            step = (s.get("io") == "Yes" and s.get("sql") == "Yes"
                    and (bool(p.get("semisync")) or dbctl.seq(s.get("io_pos", "")) >= dbctl.seq(p.get("pos", ""))))
            if step != self.st.get("in_step") or (step and not self.st.get("pure")):
                self.st["in_step"] = step
                if step:
                    self.st.update(pure=True, diverged=None)   # everything here came from the primary
                self.save()
            if step:
                self.st["step_at"], self.step_mono = now_iso(), time.monotonic()
            if major(self.db.get("version", "")) != major(p.get("db_version", "")) and p.get("db_version"):
                self.warn_once("dbver", "warning", "different MariaDB versions",
                               f"Standby {self.db['version']}, primary {p['db_version']}. Run sudo ./install.sh of the same release on both servers.")
        self.maybe_take_over(primary)

    def keep_replicating(self, s: dict) -> None:
        if self.st.get("diverged"):
            if self.last_repair < 0:   # this container was restarted in the middle of saving them
                self.start_copy("this server had changes of its own", save_first=True)
            return
        if not s:
            dbctl.follow(self.repl_pw())
            return
        if s["io_errno"] == 1236 or (s["sql"] != "Yes" and s["sql_errno"]):
            err = s["io_error"] or s["sql_error"]
            if self.st.get("pure"):
                if time.monotonic() - self.last_repair > 1800:
                    self.start_copy("the live copy broke: " + err[:200])
                return
            self.st["diverged"] = {"at": now_iso(), "error": err, "pos": self.db.get("pos", "")}
            self.note("This server was primary and has changes that the new primary never received: saving them, then copying the new primary")
            self.start_copy("this server had changes of its own", save_first=True)
        elif s["io"] != "Yes" and s["io"] != "Connecting" or s["sql"] != "Yes":
            dbctl.restart_slave()

    def maybe_take_over(self, primary_seen: bool) -> None:
        p = self.peer
        sick = primary_seen and p.get("active") and not (p.get("portal_ok") and p.get("db_ok"))
        if sick:
            self.unhealthy_since = self.unhealthy_since or time.monotonic()
        elif primary_seen:
            self.unhealthy_since = 0.0
        if not self.can_vote() or not self.st.get("seeded") or self.st.get("diverged") or time.time() < float(self.st.get("pause_until", 0)):
            return
        gone = self.link_age() >= self.takeover_after()
        ill = primary_seen and self.unhealthy_since and time.monotonic() - self.unhealthy_since >= self.takeover_after()
        if not gone and not ill:
            return
        if primary_seen and not ill:
            return
        n, total = self.votes_standby()
        if n * 2 <= total:
            if self.link_age() >= self.takeover_after() + 2 * self.window():   # agents may need two polls to notice
                self.warn_once("novotes", "critical", "primary not reachable from the standby",
                               f"The standby cannot reach the primary, but only {n} of {total} agents report the same, so it does not take over. "
                               "If the primary is really down, open the standby's address, sign in and press Promote.")
            return
        lost_at = self.unhealthy_since if ill else self.peer_at
        if not self.st.get("in_step") and self.step_mono < lost_at - 30:   # the copy breaks seconds before the link counts as down
            self.warn_once("notstep", "critical", "primary down, standby is not up to date",
                           "The primary cannot be reached and the copy on this server was not complete, so it did not take over by itself. Last time in "
                           f"step: {self.st.get('step_at', 'never')}. Open this server's address and press Promote to take over anyway.")
            return
        why = "the primary's portal or database does not work" if ill else "the primary cannot be reached"
        self.take_over(f"{why}, confirmed by {n} of {total} agents", who="automatic")

    def take_over(self, why: str, who: str, force: bool = False) -> str:
        """Standby -> primary. Runs in the main loop."""
        if self.role == "primary":
            if self.st.get("active"):
                return "This server already is the primary."
            if not force:
                raise Refused("This server waits because it cannot find out whether the other one took over.")
            self.st["term"] = self.term + 1
            self.note(f"Opened by {who}", who)
            self.activate(asked=False)
            return "This server works as primary now."
        if self.busy:
            raise Refused(f"This server is busy: {self.busy}.")
        if self.st.get("removed"):
            raise Refused("The primary removed this server from the pair. To use it alone run on it: sudo ./ha.sh leave")
        if not self.st.get("seeded"):
            raise Refused("The first copy of the primary is not finished, there is nothing to take over with.")
        if self.st.get("diverged") and not force:
            raise Refused("This server has changes of its own that the primary does not have.")
        self.busy = "taking over"
        old = self.term
        try:
            asked = False
            if self.fresh() or not self.out_error:
                try:
                    pos = self.call("POST", "yield", {"term": old}, timeout=100).get("pos", "")
                    asked = True
                    if pos and not self.st.get("diverged") and not dbctl.wait_for(pos, 60):
                        if not force:
                            self.call("POST", "resume", {}, timeout=30)
                            raise Refused("The standby could not get the last changes within 60 seconds, so the roles stay as they are.")
                except httpx.HTTPError as exc:
                    if not force and who != "automatic":
                        raise Refused(f"The primary did not hand over: {exc}. If it is broken, use Promote.") from exc
            if not self.st.get("diverged"):
                try:
                    dbctl.drain()
                except RuntimeError as exc:
                    if not force:
                        dbctl.restart_slave()
                        if asked:
                            self.call("POST", "resume", {}, timeout=30)
                        raise Refused(str(exc)) from exc
                    self.note(f"Took over although {exc}")
            if not asked and self.fresh():   # it came back in the meantime
                try:
                    self.call("POST", "yield", {"term": old}, timeout=100)
                    asked = True
                except (httpx.HTTPError, Refused):
                    pass
            self.st.update(term=max(old, self.higher_term()) + 1, role="primary", active=False, hold="boot", diverged=None)
            self.save()   # first the new term on disk, then the first write
            self.inactive_at = min(self.inactive_at, time.monotonic() - 31)
            self.note(f"Took over as primary: {why}", who)
            self.activate(asked=asked)
        finally:
            self.busy = ""
        self.unhealthy_since = 0.0
        self.write_live()
        self.alert("warning" if asked else "critical", "roles switched" if asked else "the standby took over",
                   f"{config.public_url} is the primary now. Reason: {why}. Started by: {who}. Agents move to it by themselves within about a minute; "
                   f"people use {config.public_url} from now on." + ("" if asked else " Changes saved on the old primary after it was cut off are kept there "
                                                                      "and are reported when it comes back."), bell=True)
        return "This server is the primary now."

    # ---------------------------------------------------------------- copy
    def start_copy(self, why: str, save_first: bool = False, who: str = "ha") -> None:
        self.last_repair = time.monotonic()
        self.busy = "copying"
        self.st["in_step"] = False
        self.note(f"Copying the primary's database ({why})", who)
        self.save()
        threading.Thread(target=self._copy, args=(save_first,), name="copy", daemon=True).start()

    def _copy(self, save_first: bool) -> None:
        def progress(text):
            self.st["copy_note"] = text
        try:
            if save_first:
                stamp = time.strftime("%Y%m%d-%H%M%S")
                base = os.path.join(FILE_DIRS["backups"], f"ha-own-changes-{stamp}")
                progress("saving this server's own database")
                dbctl.dump(base + ".sql.gz")
                progress("listing the differences")
                found = dbctl.compare(self.repl_pw(), base + ".csv")
                if found:
                    self.st["saved"] = {"at": now_iso(), "file": os.path.basename(base), "tables": found}
                    self.note(f"Saved this server's own database and the list of differences as backups/ha-own-changes-{stamp}.sql.gz and .csv")
                    self.alert("warning", "changes made on the old primary only",
                               "This server was primary, was cut off, and had changes that the server which took over never received. They are not in the "
                               f"portal now. Saved on this server in /opt/baaknet/backups: ha-own-changes-{stamp}.csv (list of the differences) and "
                               f"ha-own-changes-{stamp}.sql.gz (the whole database). Tables: " + ", ".join(f"{t} ({n})" for t, n in sorted(found.items()))
                               + ". Enter again what is missing.")
                else:
                    for ext in (".sql.gz", ".csv"):
                        os.unlink(base + ext)
                    self.note("Only automatic entries (last contact of hosts and the like) differed, nothing to save")
            self.st["seeded"] = False
            self.save()
            pos = dbctl.copy_from_peer(self.repl_pw(), progress)
            dbctl.follow(self.repl_pw(), pos)
            self.st.update(seeded=True, ever_seeded=True, pure=True, diverged=None, copy_note="")
            self.note("The copy is complete, live changes follow")
        except Exception as exc:  # noqa: BLE001
            log.exception("copy failed")
            self.st["copy_note"] = f"failed: {exc}"[:400]
            self.note(f"Copying failed: {exc}"[:400])
            if self.st.get("diverged"):   # its own changes could not be saved (e.g. disk full): do not touch them
                self.alert("critical", "old primary has changes of its own",
                           "This server was primary and has changes that never reached the server that took over. They could not be saved "
                           f"({str(exc)[:200]}), so its live copy stays off. Repair that, then press \"Save them and copy the primary\" in Settings -> "
                           "High availability on the primary.")
        finally:
            self.last_repair = time.monotonic()
            self.busy = ""
            self.save()

    # ---------------------------------------------------------------- telling people
    def warn_once(self, key: str, sev: str, title: str, text: str, every: float = 86400) -> None:
        if time.monotonic() - self.warned.get(key, -1e9) < every:
            return
        self.warned[key] = time.monotonic()
        self.note(f"{title}: {text}")
        self.save()
        self.alert(sev, title, text, bell=True)

    def alert(self, sev: str, title: str, text: str, bell: bool = False) -> None:
        threading.Thread(target=self._alert, args=(sev, title, text, bell and bool(self.st.get("active"))), daemon=True).start()

    def _alert(self, sev: str, title: str, text: str, bell: bool) -> None:
        """Straight to the mail server: a standby cannot use the outbox (its database is read-only)."""
        from ..core import alert_recipients, mail_from, notify_perm, smtp_configured, smtp_send
        from ..db import SessionLocal
        body = (f"EVENT    : High availability: {title}\nWHO      : {config.public_url}\nACTION   : {text}\n"
                f"LINK     : {config.public_url}/admin/settings/ha\nSeverity : {sev}\n")
        try:
            with SessionLocal() as db:
                if smtp_configured(db):
                    to = sorted(set(alert_recipients(db)) | {e for e in config.superadmin_emails if "@" in e})
                    if to:
                        smtp_send(db, to, f"[{config.app_name}] {sev}: high availability, {title}", body, sender=mail_from(db, "core"))
                if bell:
                    notify_perm(db, "system.view", sev, f"High availability: {title}", text, "/admin/settings/ha")
                    db.commit()
        except Exception as exc:  # noqa: BLE001
            log.warning("could not send the alert %r: %s", title, exc)

    def flush_log(self) -> None:
        """The primary writes the HA log into the audit log."""
        new = [e for e in self.st.get("log") or [] if e.get("new")]
        if not new or not self.st.get("active"):
            return
        from ..core import audit
        from ..db import SessionLocal
        try:
            with SessionLocal() as db:
                for e in new:
                    audit(db, e["who"], "ha", config.public_url, f"{e['at']} {e['text']}")
                db.commit()
            for e in new:
                e.pop("new", None)
            self.save()
        except Exception as exc:  # noqa: BLE001
            log.warning("audit log not written: %s", exc)

    # ---------------------------------------------------------------- pairing
    def make_code(self, url: str, who: str) -> str:
        if not config.public_url.startswith("https://"):
            raise Refused("High availability needs HTTPS on both servers (this one runs with BAAKNET_TLS_MODE=http).")
        if self.paired:
            raise Refused("A second server is already connected. Remove it first.")
        if not self.db.get("ok") or not self.db.get("binlog"):
            raise Refused("The database is not ready for a live copy. Run sudo ./install.sh of this release once.")
        try:
            url = clean_url(url)
        except ValueError as exc:
            raise Refused(f"Second server: {exc}.") from exc
        if url == config.public_url:
            raise Refused("That is this server's own address.")
        cert = own_cert()
        pin = hashlib.sha256(ssl.PEM_cert_to_DER_cert(cert)).hexdigest() if cert else ""
        secret = secrets.token_urlsafe(32)
        self.code = {"hash": hashlib.sha256(secret.encode()).hexdigest(), "until": time.time() + JOIN_MINUTES * 60, "url": url, "who": who, "tries": 0}
        self.note(f"Join code made for {url}", who)
        self.save()
        return base64.urlsafe_b64encode(json.dumps({"u": config.public_url, "p": pin, "k": secret}).encode()).decode().rstrip("=")

    def accept_join(self, data: dict) -> dict:
        """Primary: the second server shows the code."""
        c = self.code
        if self.paired or not c or time.time() > c["until"] or c["tries"] >= 10:
            raise Refused("There is no valid join code. Make a new one on the primary.")
        if not hmac.compare_digest(c["hash"], hashlib.sha256(str(data.get("k", "")).encode()).hexdigest()):
            c["tries"] += 1
            raise Refused("Wrong join code.")
        try:
            url = clean_url(data.get("url", ""))
        except ValueError as exc:
            raise Refused(f"The second server's own address is not usable: {exc}.") from exc
        if url != c["url"]:
            raise Refused(f"The code was made for {c['url']}, but this server's address (BAAKNET_PUBLIC_URL) is {url}.")
        if data.get("version") != config.version:
            raise Refused(f"Both servers need the same portal version: primary {config.version}, second server {data.get('version')}.")
        if major(data.get("db_version", "")) != major(self.db.get("version", "")):
            raise Refused(f"Both servers need the same MariaDB version: primary {major(self.db.get('version', ''))}, second server "
                          f"{major(data.get('db_version', ''))}. Run on the second server: sudo ./ha.sh db-version {major(self.db.get('version', ''))} and then join again "
                          "with the same code.")
        key = secrets.token_urlsafe(48)
        node = int(self.st["node"])
        self.st.update(link_key=key, peer={"url": url, "ca": data.get("ca", ""), "version": data["version"]})
        dbctl.prepare(node, self.repl_pw())
        self.code = {}
        self.st.update(paired=True, role="primary", active=True, hold="", term=self.term + 1, auto=self.st.get("auto", True), seeded=True, since=now_iso())
        self.write_conf()
        self.note(f"Second server {url} connected", c["who"])
        self.save()
        self.peer_at = time.monotonic()
        return {"key": key, "node": 3 - node, "term": self.term, "env": shared_env(), "auto": self.st["auto"]}

    def join(self, code: str) -> dict:
        """Second server: use the code. Its database is replaced by a copy of the primary's."""
        if self.paired:
            raise Refused("This server is already part of a pair. Run ha.sh leave first.")
        if not self.db.get("ok") or not self.db.get("binlog"):
            raise Refused("The database is not ready: " + self.db.get("error", "run sudo ./install.sh of this release once") + ".")
        try:
            d = json.loads(base64.urlsafe_b64decode(code.strip() + "=" * (-len(code.strip()) % 4)))
            url, pin, k = clean_url(d["u"]), d["p"], d["k"]
        except (ValueError, KeyError, TypeError) as exc:
            raise Refused("That is not a join code. Copy the whole code.") from exc
        ca = ""
        try:
            if pin:   # self-signed: take the certificate only when it is the one the code names
                u = urlsplit(url)
                ca = ssl.get_server_certificate((u.hostname, u.port or 443), timeout=10)
                if not hmac.compare_digest(hashlib.sha256(ssl.PEM_cert_to_DER_cert(ca)).hexdigest(), pin):
                    raise Refused(f"{url} shows another certificate than the one in the code. Something between the two servers changes the connection.")
            ctx = ssl.create_default_context(cadata=ca) if ca else ssl.create_default_context()
            r = httpx.post(url + "/ha/link/join", timeout=60, verify=ctx, trust_env=False, json={
                "k": k, "url": config.public_url, "ca": own_cert(), "version": config.version, "db_version": self.db.get("version", "")})
        except (httpx.HTTPError, OSError) as exc:
            raise Refused(f"The primary {url} cannot be reached from here: {exc}") from exc
        if r.status_code != 200:
            raise Refused(r.json().get("detail", f"HTTP {r.status_code}") if "json" in r.headers.get("content-type", "") else f"HTTP {r.status_code}")
        a = r.json()
        self.st = {"node": a["node"], "paired": True, "role": "standby", "active": False, "hold": "", "term": a["term"], "link_key": a["key"],
                   "auto": a["auto"], "peer": {"url": url, "ca": ca}, "seeded": False, "since": now_iso(), "log": []}
        self.note(f"Joined {url} as its second server")
        self.save()
        self.write_conf()
        dbctl.prepare(int(a["node"]), self.repl_pw())
        dbctl.read_only(True)
        return a["env"]

    def unpair(self, who: str, told: bool = False) -> str:
        """Primary: go on alone. The other server is told to stop when it can be reached."""
        if not self.paired:
            return "There is no second server."
        if self.role != "primary":
            raise Refused("Remove the second server on the primary.")
        if not self.st.get("active"):
            raise Refused("This server is not working as primary right now.")
        out = "The second server is removed."
        try:
            self.call("POST", "removed", {}, timeout=10)
        except (httpx.HTTPError, Refused, OSError):
            out += " It could not be told: switch it off or run sudo ./ha.sh leave there, so that nobody uses it by mistake."
        self.st = {"node": self.st["node"], "term": self.term, "auto": self.st.get("auto", True), "log": self.st.get("log")}
        self.note("Second server removed", who)
        self.save()
        self.write_conf()
        dbctl.single()
        dbctl.run(f"DROP USER IF EXISTS {dbctl.REPL_USER}@'%'")
        self.peer, self.peer_at = {}, 0.0
        return out

    def leave(self) -> str:
        """This server becomes an independent portal with the data it has."""
        self.st = {"node": self.st["node"], "term": self.term, "log": self.st.get("log")}
        self.note("Left the pair: this server is independent now")
        self.save()
        self.write_conf()
        dbctl.single()
        dbctl.run("SET SESSION sql_log_bin=0", f"DROP USER IF EXISTS {dbctl.REPL_USER}@'%'")
        self.peer, self.peer_at = {}, 0.0
        return "This server is an independent portal now."

    def info(self) -> dict:
        """For the settings page, the standby page and ha.sh."""
        n, total = self.votes_primary() if self.role == "primary" else self.votes_standby()
        s = self.db.get("slave") or {}
        p = self.peer
        return {"paired": self.paired, "role": self.role, "active": bool(self.st.get("active")) if self.paired else True, "hold": self.st.get("hold", ""),
                "term": self.term, "node": self.st.get("node"), "url": config.public_url, "since": self.st.get("since", ""),
                "auto": bool(self.st.get("auto", True)), "link": self.paired and self.fresh(), "link_age": round(self.link_age()) if self.peer_at else None,
                "out_error": self.out_error if self.paired else "", "peer": {k: v for k, v in (self.st.get("peer") or {}).items() if k != "ca"},
                "peer_status": {k: p.get(k) for k in ("role", "active", "hold", "version", "db_version", "portal_ok", "db_ok", "semisync", "busy", "seeded",
                                                      "in_step", "diverged", "term", "reach")} if p else {},
                "env_same": p.get("env") == env_hash() if p else None,
                "db": {k: self.db.get(k) for k in ("ok", "error", "version", "semisync", "pos", "binlog", "read_only")}, "slave": s,
                "portal_ok": self.portal_ok, "busy": self.busy, "copy_note": self.st.get("copy_note", ""), "removed": bool(self.st.get("removed")), "seeded": bool(self.st.get("seeded")),
                "in_step": bool(self.st.get("in_step")), "step_at": self.st.get("step_at", ""), "diverged": self.st.get("diverged"),
                "saved": self.st.get("saved"), "votes": n, "voters": total, "min_voters": MIN_VOTERS, "takeover_after": self.takeover_after(),
                "pause": max(0, round(float(self.st.get("pause_until", 0)) - time.time())), "files": self.files_note,
                "code_until": self.code.get("until") if self.code else None, "code_url": self.code.get("url") if self.code else None,
                "log": list(reversed(self.st.get("log") or []))[:25], "version": config.version, "https": config.public_url.startswith("https://")}

    # ---------------------------------------------------------------- files (portal backups, session logs)
    def files_loop(self) -> None:
        while True:
            time.sleep(5)
            if not (self.paired and self.role == "standby" and self.fresh() and self.st.get("seeded") and self.peer.get("role") == "primary"):
                continue
            if time.monotonic() - self.files_at < FILES_EVERY:
                continue
            self.files_at = time.monotonic()
            try:
                n = self.pull_files()
                self.files_note = f"checked {now_iso()}" + (f", {n} new or changed" if n else "")
            except Exception as exc:  # noqa: BLE001
                self.files_note = f"failed {now_iso()}: {exc}"[:200]
                log.warning("file copy: %s", exc)

    def pull_files(self) -> int:
        n = 0
        with httpx.Client(verify=self.ssl_ctx(), timeout=60, trust_env=False, headers={"Authorization": "Bearer " + self.st["link_key"]}) as c:
            base = self.st["peer"]["url"] + "/ha/link/"
            r = c.get(base + "files")
            r.raise_for_status()
            for area, path, size, mtime in r.json()["files"]:
                dst = safe_path(area, path)
                if dst is None:
                    continue
                try:
                    st = os.stat(dst)
                    if st.st_size == size and abs(st.st_mtime - mtime) < 2:
                        continue
                    if st.st_mtime > mtime + 2:   # newer here (this server was primary): keep it
                        continue
                except FileNotFoundError:
                    pass
                os.makedirs(os.path.dirname(dst), exist_ok=True)
                tmp = dst + ".ha-part"
                with c.stream("GET", base + "file", params={"area": area, "path": path}) as f:
                    if f.status_code != 200:
                        continue
                    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600), "wb") as out:
                        for chunk in f.iter_bytes(CHUNK):
                            out.write(chunk)
                os.utime(tmp, (mtime, mtime))
                os.replace(tmp, dst)
                n += 1
        return n


def safe_path(area: str, path: str) -> str | None:
    root = FILE_DIRS.get(area)
    if not root or not isinstance(path, str) or path.endswith(".ha-part"):
        return None
    full = os.path.realpath(os.path.join(root, path))
    return full if full.startswith(os.path.realpath(root) + os.sep) else None


node: Node = None  # type: ignore[assignment]


# ==================================================================== tunnel
async def _pump_in(reader: asyncio.StreamReader, send) -> None:
    while data := await reader.read(65536):
        await send(data)


async def tunnel_client(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    """Someone on this server connected to port 3307: carry it to the other server's database."""
    try:
        if not node.paired:
            return
        url = node.st["peer"]["url"].replace("https://", "wss://", 1) + "/ha/link/db"
        async with ws_connect(url, ssl=node.ssl_ctx(), additional_headers={"Authorization": "Bearer " + node.st["link_key"]}, max_size=None,
                              compression=None, open_timeout=10, ping_interval=20, ping_timeout=40, proxy=None) as ws:
            async def back():
                async for msg in ws:
                    writer.write(msg)
                    await writer.drain()
            await _first_done(_pump_in(reader, ws.send), back())
    except Exception as exc:  # noqa: BLE001
        log.info("tunnel: %s", str(exc)[:200] or exc.__class__.__name__)
    finally:
        writer.close()


async def _first_done(*coros) -> None:
    tasks = [asyncio.create_task(c) for c in coros]
    done, rest = await asyncio.wait(tasks, return_when=asyncio.FIRST_COMPLETED)
    for t in rest:
        t.cancel()
    await asyncio.gather(*tasks, return_exceptions=True)


# ==================================================================== web
@asynccontextmanager
async def lifespan(_app):
    global node
    os.makedirs(HA_DIR, exist_ok=True)
    node = Node()
    node.write_conf()
    threading.Thread(target=node.run, name="main", daemon=True).start()
    threading.Thread(target=node.files_loop, name="files", daemon=True).start()
    server = await asyncio.start_server(tunnel_client, "0.0.0.0", dbctl.TUNNEL_PORT)  # noqa: S104 - docker network only
    log.info("started: %s", f"{node.role}, term {node.term}" if node.paired else "no second server")
    yield
    server.close()


app = FastAPI(docs_url=None, redoc_url=None, openapi_url=None, lifespan=lifespan)


@app.exception_handler(Refused)
async def _refused(_request, exc: Refused):
    return JSONResponse({"detail": str(exc)}, 409)


def _link_ok(header: str) -> bool:
    return bool(node.paired and node.st.get("link_key") and hmac.compare_digest(header.encode(), ("Bearer " + node.st["link_key"]).encode()))


def link(request: Request) -> None:
    if not _link_ok(request.headers.get("authorization", "")):
        raise HTTPException(401, "not the paired server")


def local(request: Request) -> None:
    if not hmac.compare_digest(request.headers.get("x-ha-local", "").encode(), local_token().encode()):
        raise HTTPException(401, "local use only")


@app.get("/healthz")
def healthz():
    return {"ok": True}


# ---- the other server
@app.post("/ha/link/join")
def link_join(data: dict):
    return node.submit(lambda: node.accept_join(data), 120)


@app.post("/ha/link/status", dependencies=[Depends(link)])
def link_status(data: dict):
    node.heard(data)
    return node.status()


@app.post("/ha/link/yield", dependencies=[Depends(link)])
def link_yield(data: dict):
    def job():
        if node.role != "primary":
            raise Refused("this server is not the primary")
        node.set_hold("yield")
        node.write_live()
        time.sleep(0.3)   # requests that already passed the portal's check finish first
        pos = node.close()
        node.note("Handing over to the other server")
        node.save()
        return {"pos": pos}
    return node.submit(job, 100)


@app.post("/ha/link/resume", dependencies=[Depends(link)])
def link_resume():
    def job():
        if node.role == "primary" and node.st.get("hold") == "yield":
            node.note("The other server did not take over; working again")
            node.activate(asked=True)
        return {"ok": True}
    return node.submit(job, 60)


@app.post("/ha/link/take", dependencies=[Depends(link)])
def link_take(data: dict):
    who = str(data.get("who", "?"))[:255]
    return {"message": node.submit(lambda: node.take_over("roles switched", who))}


@app.post("/ha/link/recopy", dependencies=[Depends(link)])
def link_recopy(data: dict):
    return {"message": node.submit(lambda: _recopy(str(data.get("who", "?"))[:255]), 60)}


@app.post("/ha/link/removed", dependencies=[Depends(link)])
def link_removed():
    def job():
        node.st.update(auto=False, removed=True, in_step=False)
        node.note("The primary removed this server from the pair")
        node.save()
        try:
            dbctl.run("STOP ALL SLAVES")
        except Exception as exc:  # noqa: BLE001
            log.warning("%s", exc)
        return {"ok": True}
    return node.submit(job, 30)


@app.get("/ha/link/env", dependencies=[Depends(link)])
def link_env():
    return shared_env()


@app.get("/ha/link/files", dependencies=[Depends(link)])
def link_files():
    out = []
    for area, root in FILE_DIRS.items():
        for d, _dirs, names in os.walk(root):
            for n in names:
                full = os.path.join(d, n)
                if n.endswith((".ha-part", ".tmp")) or os.path.islink(full):
                    continue
                try:
                    st = os.stat(full)
                    out.append([area, os.path.relpath(full, root), st.st_size, st.st_mtime])
                except OSError:
                    continue
    return {"files": out}


@app.get("/ha/link/file", dependencies=[Depends(link)])
def link_file(area: str, path: str):
    full = safe_path(area, path)
    if full is None or not os.path.isfile(full):
        raise HTTPException(404)
    return FileResponse(full)


@app.websocket("/ha/link/db")
async def link_db(ws: WebSocket):
    if not _link_ok(ws.headers.get("authorization", "")):
        await ws.close(4401)
        return
    try:
        reader, writer = await asyncio.wait_for(asyncio.open_connection(dbctl.HOST, dbctl.PORT), 10)
    except (OSError, asyncio.TimeoutError):
        await ws.close(4502)
        return
    await ws.accept()

    async def forward():
        while True:
            msg = await ws.receive()
            if msg["type"] == "websocket.disconnect":
                return
            if msg.get("bytes"):
                writer.write(msg["bytes"])
                await writer.drain()
    try:
        await _first_done(forward(), _pump_in(reader, ws.send_bytes))
    finally:
        writer.close()
        try:
            await ws.close()
        except RuntimeError:
            pass


# ---- this server's portal and ha.sh
@app.get("/local/info", dependencies=[Depends(local)])
def local_info():
    return node.info()


@app.post("/local/contacts", dependencies=[Depends(local)])
def local_contacts(data: dict):
    now = time.monotonic()
    for c in data.get("contacts") or []:
        node.contacts[str(c["id"])] = (now - float(c["age"]), float(c["since_ok"]), int(c["term"]), str(c.get("peer", ""))[:16], str(c.get("v", "")))
    return {"term": node.term}


@app.post("/local/code", dependencies=[Depends(local)])
def local_code(data: dict):
    return {"code": node.submit(lambda: node.make_code(str(data.get("url", "")), str(data.get("who", "?"))), 30)}


@app.post("/local/join", dependencies=[Depends(local)])
def local_join(data: dict):
    return node.submit(lambda: node.join(str(data.get("code", ""))), 120)


@app.post("/local/env", dependencies=[Depends(local)])
def local_env():
    try:
        return node.call("GET", "env", timeout=15)
    except httpx.HTTPError as exc:
        raise Refused(f"The other server cannot be reached: {exc}") from exc


@app.post("/local/switch", dependencies=[Depends(local)])
def local_switch(data: dict):
    """Swap the roles while both servers work (from either side)."""
    who = str(data.get("who", "?"))[:255]
    if not node.paired:
        raise Refused("There is no second server.")
    if not node.fresh():
        raise Refused("The other server cannot be reached.")
    if node.role == "standby":
        return {"message": node.submit(lambda: node.take_over("roles switched", who))}
    p = node.peer
    if not p.get("in_step"):
        raise Refused("The standby is not up to date yet. Wait until the page shows \"in step\".")
    if not p.get("portal_ok"):
        raise Refused("The standby's portal does not work right now.")
    try:
        # not in the main loop: the standby calls back with "yield", which needs it
        return {"message": node.call("POST", "take", {"who": who}, timeout=900).get("message")}
    except httpx.HTTPError as exc:
        raise Refused(f"The standby did not answer: {exc}") from exc


@app.post("/local/promote", dependencies=[Depends(local)])
def local_promote(data: dict):
    """Take over although the primary is away (or open a waiting primary)."""
    who = str(data.get("who", "?"))[:255]
    if not node.paired:
        raise Refused("There is no second server.")
    return {"message": node.submit(lambda: node.take_over("promoted by a person", who, force=bool(data.get("force"))))}


@app.post("/local/auto", dependencies=[Depends(local)])
def local_auto(data: dict):
    def job():
        if node.paired and node.role != "primary":
            raise Refused("Change this on the primary.")
        node.st["auto"] = bool(data.get("on"))
        node.note("Automatic takeover switched " + ("on" if node.st["auto"] else "off"), str(data.get("who", "?")))
        node.save()
        return {"message": "Saved."}
    return node.submit(job, 60)


@app.post("/local/pause", dependencies=[Depends(local)])
def local_pause(data: dict):
    """No automatic takeover for some minutes (install.sh does this around an upgrade)."""
    node.st["pause_until"] = time.time() + min(120, max(0, float(data.get("minutes", 0)))) * 60
    node.save()
    if node.paired and node.role == "primary":
        node.talk()
    return {"message": "ok"}


def _recopy(who: str) -> str:
    if node.role != "standby":
        raise Refused("Only the standby can be copied over.")
    if node.busy:
        raise Refused(f"This server is busy: {node.busy}.")
    if not node.fresh() or node.peer.get("role") != "primary":
        raise Refused("The primary cannot be reached.")
    node.start_copy(f"asked by {who}", save_first=not node.st.get("pure") and bool(node.st.get("ever_seeded") or node.st.get("diverged")), who=who)
    return "Copying started."


@app.post("/local/recopy", dependencies=[Depends(local)])
def local_recopy(data: dict):
    who = str(data.get("who", "?"))[:255]
    if node.role == "standby":
        return {"message": node.submit(lambda: _recopy(who), 60)}
    try:
        return node.call("POST", "recopy", {"who": who}, timeout=60)
    except httpx.HTTPError as exc:
        raise Refused(f"The standby did not answer: {exc}") from exc


@app.post("/local/unpair", dependencies=[Depends(local)])
def local_unpair(data: dict):
    return {"message": node.submit(lambda: node.unpair(str(data.get("who", "?"))), 120)}


@app.post("/local/leave", dependencies=[Depends(local)])
def local_leave():
    return {"message": node.submit(node.leave, 120)}
