"""MariaDB side of high availability: replication by GTID, read-only, first copy, comparison.

One writer at a time. The standby replicates with semi-synchronous replication (a commit returns after the standby has
received it; without an answer in 2 s the primary goes on alone). Rules that must not be broken (each one was found by
killing servers in tests, see README §17):
  * promotion first applies everything that was received (drain), only then RESET SLAVE
  * a server of a pair always starts read-only and with init_rpl_role=SLAVE; the ha container opens it
  * a server that becomes writable without having spoken to the other one jumps ahead in the GTID sequence, so a
    transaction only the other one has can never be mistaken for a new one
"""
from __future__ import annotations

import csv
import gzip
import os
import time

import pymysql
from pymysql.cursors import SSCursor

DB = "baaknet"
HOST = os.environ.get("BAAKNET_HA_DB_HOST", "db")
PORT = int(os.environ.get("BAAKNET_HA_DB_PORT", "3306"))
ROOT_PW = os.environ.get("DB_ROOT_PASSWORD", "")
REPL_USER = "ha_repl"
# how this server's MariaDB reaches the tunnel of its own ha container
TUNNEL_HOST = os.environ.get("BAAKNET_HA_TUNNEL_HOST", "ha")
TUNNEL_PORT = int(os.environ.get("BAAKNET_HA_TUNNEL_PORT", "3307"))
SEMI_SYNC_MS = 2000
# columns that change by themselves all the time: not worth showing in a comparison
NOISY = {"br_hosts": {"last_seen", "status", "last_status_json", "last_ruleset", "applied_revision", "listing_text", "listing_at", "diag_json"},
         "users": {"last_login"}}
NOISY_TABLES = {"br_geo_lists"}
# written by the portal itself while it is cut off (hosts marked offline ...): listed, but no reason to tell anybody
AUTOMATIC = {"br_host_events", "notifications", "email_outbox"}


# column values stay as the server sends them (bytes / text), only what we send is converted
RAW = {k: v for k, v in pymysql.converters.conversions.items() if not isinstance(k, int)}


def connect(db: str | None = None, timeout: int = 5, read_timeout: int | None = 60, **kw):
    return pymysql.connect(host=HOST, port=PORT, user="root", password=ROOT_PW, database=db, charset="utf8mb4", autocommit=True,
                           connect_timeout=timeout, read_timeout=read_timeout, write_timeout=read_timeout, max_allowed_packet=512 * 1024 ** 2, **kw)


def connect_peer(password: str, **kw):
    """The other server's database, through this container's own tunnel listener."""
    return pymysql.connect(host="127.0.0.1", port=TUNNEL_PORT, user=REPL_USER, password=password, database=DB, charset="utf8mb4",
                           autocommit=True, connect_timeout=15, max_allowed_packet=512 * 1024 ** 2, **kw)


def _one(cur, sql, args=None):
    cur.execute(sql, args)
    r = cur.fetchone()
    return r[0] if r else None


def seq(gtid: str) -> int:
    """'0-1-123' -> 123 (one replication domain; the highest if there were several)"""
    return max([int(g.rsplit("-", 1)[1]) for g in (gtid or "").split(",") if g.count("-") == 2] or [0])


def q(sql, args=None, read_timeout: int | None = 60):
    c = connect(read_timeout=read_timeout)
    try:
        with c.cursor() as cur:
            cur.execute(sql, args)
            return cur.fetchall()
    finally:
        c.close()


def run(*sqls, read_timeout: int | None = 60) -> None:
    c = connect(read_timeout=read_timeout)
    try:
        with c.cursor() as cur:
            for s in sqls:
                cur.execute(s)
    finally:
        c.close()


def slave_status(c=None) -> dict:
    own = c is None
    c = c or connect()
    try:
        with c.cursor(pymysql.cursors.DictCursor) as cur:
            cur.execute("SHOW SLAVE STATUS")
            return cur.fetchone() or {}
    finally:
        if own:
            c.close()


def probe() -> dict:
    """State of this server's database, or {"ok": False, "error"}."""
    try:
        c = connect(timeout=3, read_timeout=10)
    except pymysql.MySQLError as exc:
        return {"ok": False, "error": str(exc)[:300]}
    try:
        with c.cursor() as cur:
            cur.execute("SELECT @@version, @@read_only, @@gtid_binlog_pos, @@log_bin, @@server_id")
            ver, ro, pos, binlog, sid = cur.fetchone()
            cur.execute("SHOW GLOBAL STATUS WHERE Variable_name IN ('Rpl_semi_sync_master_status','Rpl_semi_sync_master_clients','Uptime')")
            st = dict(cur.fetchall())
            tables = _one(cur, "SELECT COUNT(*) FROM information_schema.tables WHERE table_schema=%s", (DB,))
        s = slave_status(c)
        out = {"ok": True, "version": ver, "read_only": bool(int(ro)) if str(ro).isdigit() else str(ro).upper() not in ("OFF", ""), "pos": pos or "",
               "binlog": bool(binlog), "server_id": int(sid), "uptime": int(st.get("Uptime", 0)), "tables": int(tables or 0),
               "semisync": st.get("Rpl_semi_sync_master_status") == "ON" and int(st.get("Rpl_semi_sync_master_clients") or 0) > 0}
        if s:
            out["slave"] = {"io": s.get("Slave_IO_Running"), "sql": s.get("Slave_SQL_Running"), "io_errno": int(s.get("Last_IO_Errno") or 0),
                            "io_error": (s.get("Last_IO_Error") or "")[:600], "sql_errno": int(s.get("Last_SQL_Errno") or 0),
                            "sql_error": (s.get("Last_SQL_Error") or "")[:600], "behind": s.get("Seconds_Behind_Master"),
                            "io_pos": s.get("Gtid_IO_Pos") or ""}
        return out
    except (pymysql.MySQLError, ValueError) as exc:
        return {"ok": False, "error": str(exc)[:300]}
    finally:
        c.close()


# ------------------------------------------------------------------ set-up
def prepare(server_id: int, repl_pw: str) -> None:
    """Both servers: server id, replication account, durable binary log, semi-sync on."""
    c = connect()
    try:
        with c.cursor() as cur:
            if not int(_one(cur, "SELECT @@log_bin") or 0):
                raise RuntimeError("the database runs without its binary log: run sudo ./install.sh of this release first")
            cur.execute("SET SESSION sql_log_bin=0")
            cur.execute(f"CREATE OR REPLACE USER {REPL_USER}@'%%' IDENTIFIED BY %s", (repl_pw,))
            cur.execute(f"GRANT REPLICATION SLAVE, REPLICATION CLIENT ON *.* TO {REPL_USER}@'%'")
            cur.execute(f"GRANT SELECT, SHOW VIEW ON {DB}.* TO {REPL_USER}@'%'")
            cur.execute(f"SET GLOBAL server_id={int(server_id)}")
            tune(cur)
    finally:
        c.close()


def tune(cur) -> None:
    for s in (f"SET GLOBAL rpl_semi_sync_master_timeout={SEMI_SYNC_MS}", "SET GLOBAL rpl_semi_sync_master_wait_point='AFTER_SYNC'",
              "SET GLOBAL rpl_semi_sync_master_enabled=1", "SET GLOBAL rpl_semi_sync_slave_enabled=1", "SET GLOBAL sync_binlog=1",
              "SET GLOBAL binlog_expire_logs_seconds=259200"):
        cur.execute(s)


def conf_text(server_id: int, paired: bool) -> str:
    """./ha/db/ha.cnf, read by MariaDB when it starts."""
    out = ["# written by the ha container, do not edit", "[mariadbd]", f"server_id={server_id}"]
    if paired:   # both start closed; the ha container opens the primary after asking the other server
        out += ["read_only=1", "loose_init_rpl_role=SLAVE", "sync_binlog=1", "rpl_semi_sync_master_enabled=1", "rpl_semi_sync_slave_enabled=1",
                f"rpl_semi_sync_master_timeout={SEMI_SYNC_MS}", "rpl_semi_sync_master_wait_point=AFTER_SYNC", "binlog_expire_logs_seconds=259200"]
    else:
        out += ["binlog_expire_logs_seconds=3600"]
    return "\n".join(out) + "\n"


def read_only(on: bool) -> None:
    run(f"SET GLOBAL read_only={1 if on else 0}", read_timeout=90)


def close_for_writes() -> str:
    """Primary -> closed. Waits for running commits; returns the final position."""
    read_only(True)
    return q("SELECT @@gtid_binlog_pos")[0][0] or ""


def single() -> None:
    """No second server any more."""
    run("STOP ALL SLAVES", "RESET SLAVE ALL", "SET GLOBAL rpl_semi_sync_master_enabled=0", "SET GLOBAL rpl_semi_sync_slave_enabled=0",
        "SET GLOBAL binlog_expire_logs_seconds=3600", "SET GLOBAL read_only=0")


# ------------------------------------------------------------------ replication
def follow(repl_pw: str, pos: str | None = None) -> None:
    """Replicate from the other server. pos None = from this server's own last transaction (rejoin)."""
    c = connect()
    try:
        with c.cursor() as cur:
            cur.execute("STOP ALL SLAVES")
            cur.execute("SET GLOBAL read_only=1")
            if pos is None:
                pos = _one(cur, "SELECT @@gtid_binlog_pos") or ""
            cur.execute("RESET SLAVE ALL")
            cur.execute("SET GLOBAL gtid_slave_pos=%s", (pos,))
            tune(cur)
            cur.execute("CHANGE MASTER TO MASTER_HOST=%s, MASTER_PORT=%s, MASTER_USER=%s, MASTER_PASSWORD=%s, MASTER_USE_GTID=slave_pos, "
                        "MASTER_CONNECT_RETRY=5, MASTER_HEARTBEAT_PERIOD=5, MASTER_SSL=0", (TUNNEL_HOST, TUNNEL_PORT, REPL_USER, repl_pw))
            cur.execute("START SLAVE")
    finally:
        c.close()


def restart_slave() -> None:
    run("STOP SLAVE", "START SLAVE")


def wait_for(pos: str, seconds: int) -> bool:
    if not pos:
        return True
    return q("SELECT MASTER_GTID_WAIT(%s, %s)", (pos, seconds), read_timeout=seconds + 30)[0][0] == 0


def drain(seconds: int = 600) -> None:
    """Stop receiving, then apply everything received. Raises when it cannot."""
    run("STOP SLAVE IO_THREAD")
    got = slave_status().get("Gtid_IO_Pos") or ""
    end = time.time() + seconds
    while got:
        if wait_for(got, 5):
            return
        s = slave_status()
        if s.get("Slave_SQL_Running") != "Yes":
            raise RuntimeError("the received changes cannot be applied: " + (s.get("Last_SQL_Error") or "the SQL thread is stopped"))
        if time.time() > end:
            raise RuntimeError("applying the received changes takes too long")


def open_as_primary(term: int, jump: bool, touch: bool) -> None:
    """Forget the replication source and become writable. jump: the other server was not asked (see the module docstring).
    touch: this portal was away, so hosts get a fresh "last seen" instead of an offline alert each."""
    c = connect()
    try:
        with c.cursor() as cur:
            cur.execute("STOP ALL SLAVES")
            cur.execute("RESET SLAVE ALL")
            tune(cur)
            here = seq(_one(cur, "SELECT @@gtid_current_pos") or "")
            cur.execute("SET GLOBAL read_only=0")
            cur.execute(f"USE {DB}")
            if jump:
                cur.execute(f"SET SESSION gtid_seq_no={here + 1000}")
            cur.execute("REPLACE INTO settings (`key`, `value`) VALUES ('ha_term', %s)", (str(term),))
            if touch:
                cur.execute("UPDATE br_hosts SET last_seen=UTC_TIMESTAMP() WHERE status='online'")
    finally:
        c.close()


# ------------------------------------------------------------------ first copy
def _tables(cur) -> list[str]:
    cur.execute("SELECT table_name FROM information_schema.tables WHERE table_schema=%s AND table_type='BASE TABLE' ORDER BY table_name", (DB,))
    return [r[0] for r in cur.fetchall()]


def _rows(conn, table: str, size: int = 4 * 1024 ** 2):
    """Batches of rows of about `size` bytes; values as the server sent them (text or bytes)."""
    with conn.cursor(SSCursor) as cur:
        cur.execute(f"SELECT * FROM `{table}`")
        batch, n = [], 0
        while True:
            r = cur.fetchone()
            if r is None:
                break
            batch.append(r)
            n += sum(len(x) if x is not None else 1 for x in r)
            if n >= size or len(batch) >= 2000:
                yield batch
                batch, n = [], 0
        if batch:
            yield batch


def copy_from_peer(repl_pw: str, progress) -> str:
    """Replace this server's database with a consistent copy of the other one's; returns the position to follow from."""
    src = connect_peer(repl_pw, conv=RAW, read_timeout=600)
    dst = connect(read_timeout=600)
    try:
        s, d = src.cursor(), dst.cursor()
        s.execute("SET SESSION net_write_timeout=600")
        s.execute("SET SESSION TRANSACTION ISOLATION LEVEL REPEATABLE READ")
        s.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
        s.execute("SHOW STATUS LIKE 'binlog_snapshot_%'")
        snap = {str(k).lower(): v for k, v in s.fetchall()}
        pos = _one(s, "SELECT BINLOG_GTID_POS(%s, %s)", (snap["binlog_snapshot_file"], int(snap["binlog_snapshot_position"])))
        if pos is None:
            raise RuntimeError("the primary could not tell the position of its copy")
        tables = _tables(s)
        d.execute("STOP ALL SLAVES")
        d.execute("RESET SLAVE ALL")
        d.execute("SET SESSION sql_log_bin=0, foreign_key_checks=0, unique_checks=0, sql_mode='NO_AUTO_VALUE_ON_ZERO', time_zone='+00:00'")
        s.execute("SET time_zone='+00:00'")
        d.execute(f"DROP DATABASE IF EXISTS {DB}")
        d.execute(f"CREATE DATABASE {DB} CHARACTER SET utf8mb4")
        d.execute(f"USE {DB}")
        for i, t in enumerate(tables):
            progress(f"copying table {i + 1} of {len(tables)}: {t}")
            d.execute(_create_sql(s, t))
            dst.begin()
            for batch in _rows(src, t):
                marks = "(" + ",".join(["%s"] * len(batch[0])) + ")"
                d.execute(f"INSERT INTO `{t}` VALUES " + ",".join([marks] * len(batch)), [x for r in batch for x in r])
            dst.commit()
        d.execute("RESET MASTER")
        return pos
    finally:
        src.close()
        dst.close()


def _create_sql(cur, table: str) -> str:
    cur.execute(f"SHOW CREATE TABLE `{table}`")
    v = cur.fetchone()[1]
    return v.decode() if isinstance(v, bytes) else v


# ------------------------------------------------------------------ an old primary with changes of its own
def dump(path: str) -> None:
    """This server's database as a .sql.gz that the mariadb client can load."""
    c = connect(DB, read_timeout=600, conv=RAW)
    try:
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "wb") as raw, gzip.open(raw, "wb", 6) as out:
            cur = c.cursor()
            cur.execute("START TRANSACTION WITH CONSISTENT SNAPSHOT")
            out.write(b"SET NAMES utf8mb4;\nSET FOREIGN_KEY_CHECKS=0;\nSET SQL_MODE='NO_AUTO_VALUE_ON_ZERO';\n")
            for t in _tables(cur):
                out.write(f"DROP TABLE IF EXISTS `{t}`;\n{_create_sql(cur, t)};\n".encode())
                for batch in _rows(c, t, 512 * 1024):
                    out.write(f"INSERT INTO `{t}` VALUES ".encode()
                              + b",\n".join(b"(" + b",".join(_lit(c, x) for x in r) + b")" for r in batch) + b";\n")
            out.write(b"SET FOREIGN_KEY_CHECKS=1;\n")
    finally:
        c.close()


def _lit(conn, v) -> bytes:
    if v is None:
        return b"NULL"
    if isinstance(v, (bytes, bytearray)):
        return b"0x" + v.hex().encode() if v else b"''"
    return b"'" + conn.escape_string(v).encode("utf-8", "surrogateescape") + b"'"


def _hashes(conn, table: str, keys: list[str], cols: list[str]) -> dict:
    k = ",".join(f"`{x}`" for x in keys)
    h = ",".join(f"COALESCE(CAST(`{x}` AS BINARY),'\\0')" for x in cols)
    out = {}
    with conn.cursor(SSCursor) as cur:
        cur.execute(f"SELECT {k}, MD5(CONCAT_WS('|',{h})) FROM `{table}`")
        for r in cur:
            out[tuple(str(x) for x in r[:-1])] = r[-1]
            if len(out) > 1_000_000:
                raise RuntimeError("too many rows")
    return out


def compare(repl_pw: str, path: str, limit: int = 2000) -> dict:
    """Records of this server that the other one does not have, or has differently -> CSV. {table: count}"""
    mine, theirs = connect(DB, read_timeout=600), connect_peer(repl_pw, read_timeout=600)
    found: dict[str, int] = {}
    try:
        cur = mine.cursor()
        fd = os.open(path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8", newline="") as fh:
            w = csv.writer(fh)
            w.writerow(["table", "key", "difference", "values here"])
            for t in _tables(cur):
                if t in NOISY_TABLES:
                    continue
                cur.execute("SELECT column_name, column_key FROM information_schema.columns WHERE table_schema=%s AND table_name=%s "
                            "ORDER BY ordinal_position", (DB, t))
                info = cur.fetchall()
                keys = [c for c, k in info if k == "PRI"]
                cols = [c for c, _ in info if c not in NOISY.get(t, set())]
                if not keys:
                    continue
                try:
                    a, b = _hashes(mine, t, keys, cols), _hashes(theirs, t, keys, cols)
                except (pymysql.MySQLError, RuntimeError) as exc:
                    w.writerow([t, "", f"not compared: {exc}", ""])
                    continue
                diff = [(k, "only here" if k not in b else "different") for k, h in a.items() if b.get(k) != h and k != ("ha_term",)]
                if diff and t not in AUTOMATIC:
                    found[t] = len(diff)
                where = " AND ".join(f"`{x}`=%s" for x in keys)
                for k, what in diff[:limit]:
                    cur.execute("SELECT " + ",".join(f"LEFT(CAST(`{c}` AS CHAR),200)" for c in cols) + f" FROM `{t}` WHERE {where}", k)
                    row = cur.fetchone() or ()
                    w.writerow([t, " / ".join(k), what, "; ".join(f"{c}={v}" for c, v in zip(cols, row) if v not in (None, "")
                                                                  and not _secret(c, k))[:3000]])
    finally:
        mine.close()
        theirs.close()
    return found


def _secret(col: str, key: tuple) -> bool:
    return any(x in col.lower() for x in ("hash", "password", "secret", "passphrase", "sealed", "_enc")) or (
        col.lower() == "value" and any(x in key[0].lower() for x in ("password", "token", "secret", "device", "cred", "unlock")))
