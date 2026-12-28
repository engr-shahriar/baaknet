"""Tiny forward-only schema migration: add columns that newer versions introduced.

create_all() creates missing tables but never alters existing ones, so columns added
after the first install are added here.
"""
from sqlalchemy import inspect, text

from .db import Base, engine

ADDED_COLUMNS = {
    # table: {column: DDL type + default}
    "access_rules": {   # 3.37.0: group on first login, optional role
        "default_group_id": "INTEGER NULL",
        "no_role": "BOOLEAN NOT NULL DEFAULT 0",
    },
    "email_outbox": {
        "html": "MEDIUMTEXT NULL",            # 3.22.0: an email's own HTML part
        "cc_addrs": "TEXT NULL",              # 3.23.0
        "bcc_addrs": "TEXT NULL",             # 3.23.0
        "module": "VARCHAR(16) NOT NULL DEFAULT 'core'",   # 3.24.3: per module From + subject prefix
        "attach_name": "VARCHAR(255) NULL",   # 3.43.0: one text attachment (host report CSV)
        "attach_data": "MEDIUMTEXT NULL",
        "attach_files": "MEDIUMTEXT NULL",    # 3.52.0: JSON list of binary files (Shutro update files)
    },
    "br_script_runs": {
        "email_mode": "VARCHAR(16) NOT NULL DEFAULT 'all'",   # 3.22.0: all | host | compare
    },
    "br_host_commands": {
        "script_name": "VARCHAR(64) NOT NULL DEFAULT ''",
        "run_id": "INTEGER NULL",   # 3.19.0: part of a run on several hosts (br_script_runs)
    },
    "users": {
        "superadmin_granted": "BOOLEAN NOT NULL DEFAULT 0",
        "password_hash": "VARCHAR(255) NULL",
        "created_by": "VARCHAR(255) NOT NULL DEFAULT ''",
        "theme": "VARCHAR(16) NOT NULL DEFAULT 'system'",
        "dashboard_json": "TEXT NULL",
        "prefs_json": "TEXT NULL",
    },
    "br_profiles": {
        "backend": "VARCHAR(16) NOT NULL DEFAULT 'iptables'",   # 3.62.0
        "enabled": "BOOLEAN NOT NULL DEFAULT 1",
    },
    "br_host_profiles": {
        "enabled": "BOOLEAN NOT NULL DEFAULT 1",
    },
    "roles": {
        "approvers_json": "TEXT NULL",
    },
    "br_profile_rules": {
        "in_iface": "VARCHAR(16) NOT NULL DEFAULT ''",
        "out_iface": "VARCHAR(16) NOT NULL DEFAULT ''",
        "src_geo": "VARCHAR(120) NOT NULL DEFAULT ''",   # 3.21.0 GeoIP
        "target": "VARCHAR(8) NOT NULL DEFAULT 'ACCEPT'",   # 3.24.0 rule action
        "raw": "VARCHAR(1000) NOT NULL DEFAULT ''",   # 3.48.0 raw iptables rule
    },
    "br_host_events": {
        "actor": "VARCHAR(255) NOT NULL DEFAULT ''",
        "alert_ref": "VARCHAR(32) NOT NULL DEFAULT ''",      # 3.40.0: alerted issue, waiting for its fix
        "resolved_at": "DATETIME NULL",                       # 3.40.0
        "resolved_by": "VARCHAR(255) NOT NULL DEFAULT ''",    # 3.40.0: the event that fixed it
    },
    "notifications": {
        "ref": "VARCHAR(32) NOT NULL DEFAULT ''",             # 3.40.0: alert_ref of the host alert it reports
    },
    "sutra_hosts": {
        "telnet_port": "INTEGER NOT NULL DEFAULT 23",   # 3.35.0: telnet
        "winbox_port": "INTEGER NOT NULL DEFAULT 0",
    },
    "br_hosts": {
        "baseline_drop": "VARCHAR(8) NOT NULL DEFAULT 'auto'",
        "base_established": "BOOLEAN NOT NULL DEFAULT 1",
        "base_loopback": "BOOLEAN NOT NULL DEFAULT 1",
        "base_icmp": "BOOLEAN NOT NULL DEFAULT 0",
        "base_portal": "BOOLEAN NOT NULL DEFAULT 1",
        "base_top": "BOOLEAN NOT NULL DEFAULT 1",
        "fw_backend": "VARCHAR(16) NOT NULL DEFAULT 'iptables'",  # 3.62.0
        "base_docker": "BOOLEAN NOT NULL DEFAULT 0",          # 3.25.0
        "base_docker_open": "VARCHAR(255) NOT NULL DEFAULT ''",  # 3.25.0
        "base_rules_json": "TEXT NULL",
        "held_desired_json": "MEDIUMTEXT NULL",
        "listing_text": "MEDIUMTEXT NULL",
        "listing_at": "DATETIME NULL",
        "listing_wanted_at": "DATETIME NULL",
        "diag_json": "MEDIUMTEXT NULL",
        "diag_wanted_json": "TEXT NULL",
        "security_json": "MEDIUMTEXT NULL",                   # 3.53.0 hardening report
        "security_at": "DATETIME NULL",
        "security_wanted_at": "DATETIME NULL",
    },
    "br_host_reports": {   # 3.53.0 hardening report
        "kind": "VARCHAR(16) NOT NULL DEFAULT 'host'",
        "options_json": "TEXT NULL",
        "files_json": "MEDIUMTEXT NULL",
        "summary": "VARCHAR(255) NOT NULL DEFAULT ''",
    },
    "boraddo_requests": {
        "awaiting": "VARCHAR(16) NOT NULL DEFAULT ''",        # 3.31.0
    },
    "sh_stakeholders": {
        "description2": "VARCHAR(255) NOT NULL DEFAULT ''",   # 3.28.0
        "description3": "VARCHAR(255) NOT NULL DEFAULT ''",   # 3.28.0
        "description4": "VARCHAR(255) NOT NULL DEFAULT ''",   # 3.58.0
    },
    "sh_tasks": {
        "additional_info": "TEXT NULL",                      # 3.28.0
        "lead_only": "BOOLEAN NOT NULL DEFAULT 0",           # 3.57.0
    },
    "boraddo_numbers": {
        "channel": "VARCHAR(32) NOT NULL DEFAULT ''",
        "shortcode": "VARCHAR(32) NOT NULL DEFAULT ''",
        "cdr_name": "VARCHAR(128) NOT NULL DEFAULT ''",
        "rate": "VARCHAR(32) NOT NULL DEFAULT ''",
        "rec_date": "DATE NULL",
        "address": "VARCHAR(255) NOT NULL DEFAULT ''",
        "credit_limit": "VARCHAR(32) NOT NULL DEFAULT ''",
        "history": "TEXT NULL",
        "category": "VARCHAR(32) NOT NULL DEFAULT 'Generic'",   # 3.41.0
    },
}


def migrate() -> None:
    Base.metadata.create_all(bind=engine)
    insp = inspect(engine)
    with engine.begin() as conn:
        for table, cols in ADDED_COLUMNS.items():
            have = {c["name"] for c in insp.get_columns(table)}
            for name, ddl in cols.items():
                if name not in have:
                    conn.execute(text(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}"))
