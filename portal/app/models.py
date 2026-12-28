"""Database models. Core (users/RBAC/settings/audit/email) + module 1 (IlmAIS Fortify)."""
from __future__ import annotations

import datetime as dt
import json

from sqlalchemy import (Boolean, Column, Date, DateTime, ForeignKey, Integer, LargeBinary, String, Table, Text, UniqueConstraint)
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

LongBlob = LargeBinary().with_variant(mysql.LONGBLOB(), "mysql").with_variant(mysql.LONGBLOB(), "mariadb")
LongText = Text().with_variant(mysql.MEDIUMTEXT(), "mysql").with_variant(mysql.MEDIUMTEXT(), "mariadb")


def utcnow() -> dt.datetime:
    return dt.datetime.now(dt.timezone.utc).replace(tzinfo=None)


# --------------------------------------------------------------------------- core
class Role(Base):
    __tablename__ = "roles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    permissions_json: Mapped[str] = mapped_column(Text, default="[]")
    is_system: Mapped[bool] = mapped_column(Boolean, default=False)
    # Who must approve firewall changes made by members of this role: [{"kind": role|email|domain, "value": ...}]
    # Empty = changes apply without approval.
    approvers_json: Mapped[str] = mapped_column(Text, default="[]")

    @property
    def approvers(self) -> list[dict]:
        try:
            return [a for a in json.loads(self.approvers_json or "[]") if isinstance(a, dict)]
        except ValueError:
            return []

    @property
    def permissions(self) -> set[str]:
        try:
            perms = set(json.loads(self.permissions_json or "[]"))
        except ValueError:
            return set()
        from .rbac import LEGACY_SETTINGS, LEGACY_SETTINGS_PERMS
        if LEGACY_SETTINGS in perms:   # 3.64.0: written out as one permission per page when the role is saved
            perms = (perms - {LEGACY_SETTINGS}) | LEGACY_SETTINGS_PERMS
        return perms

    @permissions.setter
    def permissions(self, perms) -> None:
        self.permissions_json = json.dumps(sorted(set(perms)))


class User(Base):
    __tablename__ = "users"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    email: Mapped[str] = mapped_column(String(255), unique=True, index=True)
    name: Mapped[str] = mapped_column(String(255), default="")
    picture: Mapped[str] = mapped_column(String(512), default="")
    is_superadmin: Mapped[bool] = mapped_column(Boolean, default=False)  # effective, refreshed at login
    superadmin_granted: Mapped[bool] = mapped_column(Boolean, default=False)  # set in the portal / CLI
    password_hash: Mapped[str | None] = mapped_column(String(255), nullable=True)  # local password login
    created_by: Mapped[str] = mapped_column(String(255), default="")
    theme: Mapped[str] = mapped_column(String(16), default="system")  # system | light | dark | midnight
    dashboard_json: Mapped[str] = mapped_column(Text, default="")  # widget layout, see dashboard.py
    prefs_json: Mapped[str | None] = mapped_column(Text, nullable=True)  # per-user page settings (3.9.0), see prefs.py
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    role_id: Mapped[int | None] = mapped_column(ForeignKey("roles.id", ondelete="SET NULL"), nullable=True)
    role: Mapped[Role | None] = relationship(lazy="joined")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_login: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

    # user groups (v1.10): a group can carry a role; members get its permissions too
    groups: Mapped[list["UserGroup"]] = relationship(secondary="user_group_members", back_populates="members",
                                                     lazy="selectin", order_by="UserGroup.name")
    # 3.19.0: more roles besides role_id (a user may have several roles; permissions add up)
    extra_roles: Mapped[list[Role]] = relationship(secondary="user_roles", lazy="selectin", order_by="Role.name")

    @property
    def roles(self) -> list[Role]:
        """Own role(s) first, then the roles of the user's groups (no duplicates)."""
        out = [self.role] if self.role else []
        for r in self.extra_roles:
            if all(r.id != x.id for x in out):
                out.append(r)
        for g in self.groups:
            for gr in g.roles:
                if all(gr.id != r.id for r in out):
                    out.append(gr)
        return out

    @property
    def role_names(self) -> set[str]:
        return {r.name for r in self.roles}

    @property
    def group_names(self) -> set[str]:
        return {g.name for g in self.groups}

    @property
    def username(self) -> str:
        """Email without domain, used in iptables comments."""
        return self.email.split("@", 1)[0]


user_roles = Table(
    "user_roles", Base.metadata,
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
)


@property
def _own_roles(self) -> list[Role]:
    """Roles given to the user directly (role_id + extra roles), not through groups."""
    out = [self.role] if self.role else []
    return out + [r for r in self.extra_roles if all(r.id != x.id for x in out)]


User.own_roles = _own_roles

user_group_members = Table(
    "user_group_members", Base.metadata,
    Column("group_id", ForeignKey("user_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
)


user_group_roles = Table(   # 3.37.0: a user group may carry several roles
    "user_group_roles", Base.metadata,
    Column("group_id", ForeignKey("user_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("role_id", ForeignKey("roles.id", ondelete="CASCADE"), primary_key=True),
)


class UserGroup(Base):
    """A named set of users. Grants, approvers and profile editors can name a group (kind "group"), and a
    group can carry a role whose permissions every member gets on top of their own role."""
    __tablename__ = "user_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    role_id: Mapped[int | None] = mapped_column(ForeignKey("roles.id", ondelete="SET NULL"), nullable=True)
    role: Mapped[Role | None] = relationship(lazy="joined")
    extra_roles: Mapped[list[Role]] = relationship(secondary=user_group_roles, lazy="selectin", order_by="Role.name")
    members: Mapped[list[User]] = relationship(secondary=user_group_members, back_populates="groups",
                                               order_by="User.email")

    @property
    def roles(self) -> list[Role]:
        """All roles the group gives its members: role_id first, then the extra roles (3.37.0)."""
        out = [self.role] if self.role else []
        return out + [r for r in self.extra_roles if all(r.id != x.id for x in out)]


class AccessRule(Base):
    """Login allowlist: an exact email or a whole domain (example.com / *.example.com)."""
    __tablename__ = "access_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # email | domain
    value: Mapped[str] = mapped_column(String(255))
    default_role_id: Mapped[int | None] = mapped_column(ForeignKey("roles.id", ondelete="SET NULL"), nullable=True)
    default_role: Mapped[Role | None] = relationship(lazy="joined")
    # 3.37.0: new users join this user group on first login (required for new entries); the role is optional
    # (no_role = no own role, only the group's roles; otherwise NULL role = the Settings default role)
    default_group_id: Mapped[int | None] = mapped_column(ForeignKey("user_groups.id", ondelete="SET NULL"), nullable=True)
    default_group: Mapped["UserGroup | None"] = relationship(lazy="joined")
    no_role: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (UniqueConstraint("kind", "value"),)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


class BrandAsset(Base):
    """3.61.0: uploaded logo / favicon (branding.ASSETS key)."""
    __tablename__ = "brand_assets"
    key: Mapped[str] = mapped_column(String(16), primary_key=True)
    mime: Mapped[str] = mapped_column(String(64), default="")
    sha: Mapped[str] = mapped_column(String(64), default="")
    data: Mapped[bytes] = mapped_column(LongBlob, default=b"", deferred=True)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(255), default="")


class AuditLog(Base):
    __tablename__ = "audit_log"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    ts: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    actor: Mapped[str] = mapped_column(String(255))
    module: Mapped[str] = mapped_column(String(32), default="core")
    action: Mapped[str] = mapped_column(String(64))
    target: Mapped[str] = mapped_column(String(255), default="")
    details: Mapped[str] = mapped_column(Text, default="")
    ip: Mapped[str] = mapped_column(String(64), default="")


class Notification(Base):
    """Bell in the top bar: one row per user and event. severity: critical | approval | warning | info | success."""
    __tablename__ = "notifications"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    severity: Mapped[str] = mapped_column(String(16), default="info")
    module: Mapped[str] = mapped_column(String(16), default="core")
    title: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(Text, default="")
    link: Mapped[str] = mapped_column(String(255), default="")
    read_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    ref: Mapped[str] = mapped_column(String(32), default="")   # 3.40.0: host alert, turns green when fixed


class NotifyRule(Base):
    """Who gets which host notifications (3.19.0): a user / role / user group / email, the severities, the hosts
    (all, some host groups, or some hosts) and the channel (bell, email or both). Adds to the older settings
    (extra emails + alerts.receive holders)."""
    __tablename__ = "notify_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_kind: Mapped[str] = mapped_column(String(16))       # role | group | email | domain
    subject_value: Mapped[str] = mapped_column(String(255))
    severities: Mapped[str] = mapped_column(String(128), default="critical,warning")
    host_scope: Mapped[str] = mapped_column(String(8), default="all")   # all | groups | hosts
    group_ids: Mapped[str] = mapped_column(Text, default="")    # host group ids, "," between
    host_ids: Mapped[str] = mapped_column(Text, default="")
    channel: Mapped[str] = mapped_column(String(8), default="both")     # bell | email | both
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)

    def ids(self, field: str) -> set[int]:
        return {int(x) for x in (getattr(self, field) or "").split(",") if x.strip().isdigit()}


class EmailOutbox(Base):
    __tablename__ = "email_outbox"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    to_addrs: Mapped[str] = mapped_column(Text)
    subject: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(LongText)
    html: Mapped[str | None] = mapped_column(LongText, nullable=True)   # 3.22.0: own HTML part (else made from body)
    cc_addrs: Mapped[str | None] = mapped_column(Text, nullable=True)    # 3.23.0
    bcc_addrs: Mapped[str | None] = mapped_column(Text, nullable=True)   # 3.23.0: envelope only, no header
    module: Mapped[str] = mapped_column(String(16), default="core")     # 3.24.3: picks From + subject prefix
    attach_name: Mapped[str | None] = mapped_column(String(255), nullable=True)   # 3.43.0: one text attachment (CSV)
    attach_data: Mapped[str | None] = mapped_column(LongText, nullable=True)
    attach_files: Mapped[str | None] = mapped_column(LongText, nullable=True)   # 3.52.0: JSON [{name, mime, b64}] binary files
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)  # pending|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str] = mapped_column(Text, default="")
    sent_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)


# ------------------------------------------------------------- module: IlmAIS Fortify
host_group_members = Table(
    "br_host_group_members", Base.metadata,
    Column("group_id", ForeignKey("br_host_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("host_id", ForeignKey("br_hosts.id", ondelete="CASCADE"), primary_key=True),
)


class HostGroup(Base):
    __tablename__ = "br_host_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    hosts: Mapped[list["Host"]] = relationship(secondary=host_group_members, back_populates="groups",
                                               order_by="Host.name")


# 3.31.0: policy groups (like host groups, for whitelist policies), used by access grants (profile_scope "group")
policy_group_members = Table(
    "br_policy_group_members", Base.metadata,
    Column("group_id", ForeignKey("br_policy_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("profile_id", ForeignKey("br_profiles.id", ondelete="CASCADE"), primary_key=True),
)


class PolicyGroup(Base):
    __tablename__ = "br_policy_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    profiles: Mapped[list["Profile"]] = relationship(secondary=policy_group_members, back_populates="groups",
                                                     order_by="Profile.name")


class AccessGrant(Base):
    """Scoped IlmAIS Fortify access: WHO (role/email/domain) may do WHAT (level) on WHICH hosts x profiles.

    level: view  = see the hosts/profiles in scope
           apply = view + apply / remove / enable / disable / reorder / push the profiles in scope on the hosts in scope
           edit  = apply + edit the rules of the profiles in scope
    manage_host: also edit host settings, baseline, re-apply, enrollment for hosts in scope.
    """
    __tablename__ = "br_access_grants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_kind: Mapped[str] = mapped_column(String(16))       # role | email | domain
    subject_value: Mapped[str] = mapped_column(String(255))
    host_scope: Mapped[str] = mapped_column(String(8), default="all")     # all | group | host | none (3.37.0)
    host_ref: Mapped[int | None] = mapped_column(Integer, nullable=True)
    profile_scope: Mapped[str] = mapped_column(String(8), default="all")  # all | profile | group (3.31.0: policy group) | none (3.37.0)
    profile_ref: Mapped[int | None] = mapped_column(Integer, nullable=True)
    level: Mapped[str] = mapped_column(String(8), default="view")         # view | apply | edit
    manage_host: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class GrantRequest(Base):
    """3.37.0: a change of a IlmAIS Fortify access grant (add / edit / delete) waiting for approval.
    values_json = the grant as requested (AccessGrant columns), before_json = the grant before (edit / delete)."""
    __tablename__ = "br_grant_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    action: Mapped[str] = mapped_column(String(8), default="add")          # add | edit | delete
    grant_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    values_json: Mapped[str] = mapped_column(Text, default="{}")
    before_json: Mapped[str] = mapped_column(Text, default="{}")
    what: Mapped[str] = mapped_column(String(255), default="")              # readable summary
    return_to: Mapped[str] = mapped_column(String(255), default="/ruddho/access")
    status: Mapped[str] = mapped_column(String(12), default="pending", index=True)   # pending | approved | rejected | cancelled
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    approvers_json: Mapped[str] = mapped_column(Text, default="[]")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[str] = mapped_column(String(255), default="")
    decision_note: Mapped[str] = mapped_column(Text, default="")

    @property
    def values(self) -> dict:
        try:
            return json.loads(self.values_json or "{}")
        except ValueError:
            return {}

    @property
    def before(self) -> dict:
        try:
            return json.loads(self.before_json or "{}")
        except ValueError:
            return {}

    @property
    def approvers(self) -> list[dict]:
        try:
            return json.loads(self.approvers_json or "[]")
        except ValueError:
            return []


class Host(Base):
    __tablename__ = "br_hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    ip: Mapped[str] = mapped_column(String(64))
    description: Mapped[str] = mapped_column(String(255), default="")
    agent_id: Mapped[str | None] = mapped_column(String(64), unique=True, nullable=True)
    agent_key_hash: Mapped[str | None] = mapped_column(String(128), nullable=True)
    enroll_token_hash: Mapped[str | None] = mapped_column(String(128), nullable=True, index=True)
    enroll_expires: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    enrolled_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(16), default="pending")  # pending|online|offline
    last_seen: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    desired_revision: Mapped[int] = mapped_column(Integer, default=1)
    applied_revision: Mapped[int] = mapped_column(Integer, default=0)
    last_status_json: Mapped[str] = mapped_column(Text, default="{}")
    last_ruleset: Mapped[str] = mapped_column(LongText, default="")
    hostname: Mapped[str] = mapped_column(String(255), default="")
    os_info: Mapped[str] = mapped_column(String(255), default="")
    agent_version: Mapped[str] = mapped_column(String(32), default="")
    last_change_by: Mapped[str] = mapped_column(String(255), default="")
    # While a change request is open, the agent keeps getting this (last approved) desired state.
    held_desired_json: Mapped[str | None] = mapped_column(LongText, nullable=True)
    # "iptables -nvL" view (agent 1.10.0+): asked for on demand, sent on the agent's next sync
    listing_text: Mapped[str | None] = mapped_column(LongText, nullable=True)
    listing_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    listing_wanted_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    # network views on demand (agent 1.11.0+): {"ifconfig": {"text", "at"}, "route": {...}} and {"ifconfig": "<wanted at>"}
    diag_json: Mapped[str | None] = mapped_column(LongText, nullable=True)
    diag_wanted_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    # 3.53.0 hardening report (agent 1.23.0+): the newest facts, asked for by a report (modules/ruddho/hardening.py)
    security_json: Mapped[str | None] = mapped_column(LongText, nullable=True, deferred=True)
    security_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    security_wanted_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    # Managed INPUT baseline (see agent BR_BASE_TOP_IN / BR_BASE_END_IN)
    baseline_drop: Mapped[str] = mapped_column(String(8), default="auto")  # auto | always | off
    base_established: Mapped[bool] = mapped_column(Boolean, default=True)
    base_loopback: Mapped[bool] = mapped_column(Boolean, default=True)
    base_icmp: Mapped[bool] = mapped_column(Boolean, default=False)
    base_portal: Mapped[bool] = mapped_column(Boolean, default=True)  # always allow the ilmGRID portal IP
    base_top: Mapped[bool] = mapped_column(Boolean, default=True)  # 3.23.1: BR_BASE_TOP_IN on / off (agent 1.18.0+)
    fw_backend: Mapped[str] = mapped_column(String(16), default="iptables")   # 3.62.0: iptables | nftables | ufw (fwbackend.py)
    base_docker: Mapped[bool] = mapped_column(Boolean, default=False)   # 3.25.0: BR_BASE_DOCKER guard (agent 1.21.0+)
    base_docker_open: Mapped[str] = mapped_column(String(255), default="")   # "14135/tcp, 5060/udp": open to all
    # 3.23.2: order, on / off and custom rules of BR_BASE_TOP_IN / BR_BASE_END_IN (modules/ruddho/baseline.py)
    base_rules_json: Mapped[str | None] = mapped_column(Text, nullable=True)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    assignments: Mapped[list["HostProfile"]] = relationship(
        back_populates="host", cascade="all, delete-orphan", order_by="HostProfile.position"
    )
    groups: Mapped[list[HostGroup]] = relationship(secondary=host_group_members, back_populates="hosts",
                                                   order_by="HostGroup.name")

    @property
    def last_status(self) -> dict:
        try:
            return json.loads(self.last_status_json or "{}")
        except ValueError:
            return {}


class HostReport(Base):
    """3.43.0 host report: a CSV (one host per line, chosen columns) built by the worker and emailed.
    3.53.0 kind "hardening": columns_json = the parts (checks, users, logins), files_json = {part: CSV text}."""
    __tablename__ = "br_host_reports"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    kind: Mapped[str] = mapped_column(String(16), default="host", index=True)   # host | hardening (3.53.0)
    status: Mapped[str] = mapped_column(String(16), default="queued", index=True)   # queued | done | failed
    scope_text: Mapped[str] = mapped_column(String(1000), default="")   # what was picked, in words
    host_ids_json: Mapped[str] = mapped_column(LongText, default="[]")  # hosts the requester may see, fixed at request
    statuses: Mapped[str] = mapped_column(String(64), default="online,offline,pending")
    columns_json: Mapped[str] = mapped_column(Text, default="[]")
    emails: Mapped[str] = mapped_column(Text, default="")
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    csv_text: Mapped[str | None] = mapped_column(LongText, nullable=True)
    options_json: Mapped[str | None] = mapped_column(Text, nullable=True)      # 3.53.0
    files_json: Mapped[str | None] = mapped_column(LongText, nullable=True, deferred=True)   # 3.53.0
    summary: Mapped[str] = mapped_column(String(255), default="")               # 3.53.0
    error: Mapped[str] = mapped_column(Text, default="")
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)


class Profile(Base):
    __tablename__ = "br_profiles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    slug: Mapped[str] = mapped_column(String(32), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[int] = mapped_column(Integer, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)  # disabled = removed from every host, kept here
    backend: Mapped[str] = mapped_column(String(16), default="iptables")   # 3.62.0: firewall type it is made for, never changes
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    rules: Mapped[list["ProfileRule"]] = relationship(
        back_populates="profile", cascade="all, delete-orphan", order_by="ProfileRule.position"
    )
    editors: Mapped[list["ProfileEditor"]] = relationship(back_populates="profile", cascade="all, delete-orphan")
    assignments: Mapped[list["HostProfile"]] = relationship(back_populates="profile", cascade="all, delete-orphan")
    groups: Mapped[list[PolicyGroup]] = relationship(secondary=policy_group_members, back_populates="profiles",
                                                     order_by="PolicyGroup.name")   # 3.31.0


class ProfileRule(Base):
    __tablename__ = "br_profile_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("br_profiles.id", ondelete="CASCADE"), index=True)
    profile: Mapped[Profile] = relationship(back_populates="rules")
    position: Mapped[int] = mapped_column(Integer, default=0)
    table_name: Mapped[str] = mapped_column(String(16), default="filter")
    chain: Mapped[str] = mapped_column(String(16), default="INPUT")
    src: Mapped[str] = mapped_column(String(64))
    sport: Mapped[str] = mapped_column(String(128), default="")
    dst: Mapped[str] = mapped_column(String(64), default="")
    protocol: Mapped[str] = mapped_column(String(8), default="tcp")
    dport: Mapped[str] = mapped_column(String(128), default="")
    in_iface: Mapped[str] = mapped_column(String(16), default="")   # -i, empty = any interface
    out_iface: Mapped[str] = mapped_column(String(16), default="")  # -o, empty = any interface
    rule_date: Mapped[dt.date] = mapped_column(Date)
    reference: Mapped[str] = mapped_column(String(160), default="")
    src_geo: Mapped[str] = mapped_column(String(120), default="")   # 3.21.0 GeoIP: source countries "BD,SG"
    target: Mapped[str] = mapped_column(String(8), default="ACCEPT")   # 3.24.0: ACCEPT | DROP | REJECT | RETURN; RAW = see raw
    raw: Mapped[str] = mapped_column(String(1000), default="")   # 3.48.0: a raw iptables rule (rawrule.py)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class GeoList(Base):
    """GeoIP (3.21.0): the IPv4 networks of one country, downloaded by the portal (or uploaded) and handed to the
    agents of hosts whose rules use it; the agent loads them into ipset brgeo_<cc>."""
    __tablename__ = "br_geo_lists"
    cc: Mapped[str] = mapped_column(String(2), primary_key=True)
    cidrs: Mapped[str] = mapped_column(LongText, default="")      # one network per line
    count: Mapped[int] = mapped_column(Integer, default=0)
    sha: Mapped[str] = mapped_column(String(64), default="")
    source: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    error: Mapped[str] = mapped_column(String(500), default="")   # last download problem


class ProfileEditor(Base):
    """Extra principals allowed to edit a profile: a role, an email or a domain."""
    __tablename__ = "br_profile_editors"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("br_profiles.id", ondelete="CASCADE"), index=True)
    profile: Mapped[Profile] = relationship(back_populates="editors")
    kind: Mapped[str] = mapped_column(String(16))  # role | email | domain
    value: Mapped[str] = mapped_column(String(255))


class HostMute(Base):
    """3.34.0: host notifications (email + bell) muted for one person (user_email) or everyone (user_email None),
    until a time (UTC) or until someone switches it off (until None). Host events are still recorded."""
    __tablename__ = "br_host_mutes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("br_hosts.id", ondelete="CASCADE"), index=True)
    user_email: Mapped[str | None] = mapped_column(String(255), nullable=True)
    until: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    reason: Mapped[str] = mapped_column(String(255), default="")
    by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class HostProfile(Base):
    """A profile applied to a host. `snapshot` freezes the rules as they were when applied/pushed."""
    __tablename__ = "br_host_profiles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("br_hosts.id", ondelete="CASCADE"), index=True)
    host: Mapped[Host] = relationship(back_populates="assignments")
    profile_id: Mapped[int] = mapped_column(ForeignKey("br_profiles.id", ondelete="CASCADE"), index=True)
    profile: Mapped[Profile] = relationship(back_populates="assignments", lazy="joined")
    position: Mapped[int] = mapped_column(Integer, default=0)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)  # disabled on this host, assignment kept
    applied_version: Mapped[int] = mapped_column(Integer, default=0)
    snapshot_json: Mapped[str] = mapped_column(LongText, default="[]")
    applied_by: Mapped[str] = mapped_column(String(255), default="")
    applied_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (UniqueConstraint("host_id", "profile_id"),)

    @property
    def active(self) -> bool:
        return bool(self.enabled) and self.profile is not None and bool(self.profile.enabled)

    @property
    def out_of_date(self) -> bool:
        return self.profile is not None and self.applied_version != self.profile.version


class HostEvent(Base):
    __tablename__ = "br_host_events"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("br_hosts.id", ondelete="CASCADE"), index=True)
    host: Mapped[Host] = relationship(lazy="joined")
    ts: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    type: Mapped[str] = mapped_column(String(48))
    severity: Mapped[str] = mapped_column(String(16), default="info")  # info|warning|critical
    message: Mapped[str] = mapped_column(String(512), default="")
    details: Mapped[str] = mapped_column(LongText, default="")
    actor: Mapped[str] = mapped_column(String(255), default="")  # who did it (agent: audit/sudo/logins)
    # 3.40.0: an alerted problem (alert_ref = "a<first event id>", shared by the events of one alert email) and
    # when / by which event it was fixed (modules/ruddho/resolve.py)
    alert_ref: Mapped[str] = mapped_column(String(32), default="")
    resolved_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    resolved_by: Mapped[str] = mapped_column(String(255), default="")


class HostCommand(Base):
    """A shell command a user pushed to a host from its page (3.10.0); the agent runs it as root and sends the output."""
    __tablename__ = "br_host_commands"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("br_hosts.id", ondelete="CASCADE"), index=True)
    command: Mapped[str] = mapped_column(Text)
    timeout: Mapped[int] = mapped_column(Integer, default=30)
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    requested_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    sent_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)   # handed to the agent (never twice)
    done_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    exit_code: Mapped[int | None] = mapped_column(Integer, nullable=True)
    output: Mapped[str] = mapped_column(LongText, default="")
    script_name: Mapped[str] = mapped_column(String(64), default="")   # 3.13.0: run from a preset script
    run_id: Mapped[int | None] = mapped_column(Integer, nullable=True, index=True)   # 3.19.0: ScriptRun.id
    host: Mapped["Host"] = relationship(lazy="joined")


class ScriptRun(Base):
    """Preset scripts run on several hosts at once from the Preset scripts page (3.19.0). Each host x script is a
    HostCommand with run_id = this id; when every one has finished (or timed out) the results can be emailed."""
    __tablename__ = "br_script_runs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    scripts: Mapped[str] = mapped_column(String(1024), default="")       # names, ", " between
    targets: Mapped[str] = mapped_column(Text, default="")               # what was picked (hosts / host groups)
    host_count: Mapped[int] = mapped_column(Integer, default=0)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    email_to: Mapped[str] = mapped_column(String(1024), default="")      # empty = no email
    per_host: Mapped[bool] = mapped_column(Boolean, default=False)       # one email per host instead of one for all
    email_mode: Mapped[str] = mapped_column(String(16), default="all")   # 3.22.0: all | host | compare
    finished_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)


class RuddhoScript(Base):
    """A preset script (3.13.0): written once by ruddho.scripts.manage, run on hosts by ruddho.scripts.run."""
    __tablename__ = "br_scripts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    body: Mapped[str] = mapped_column(Text)
    timeout: Mapped[int] = mapped_column(Integer, default=60)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class ChangeRequest(Base):
    """Firewall changes on one host by a user whose role needs approval.

    draft    -> changes are being made (held: the agent keeps the last approved rules)
    pending  -> submitted, approvers emailed
    approved -> the agent gets the new rules
    rejected / cancelled -> the host is put back to before_json
    """
    __tablename__ = "br_change_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    host_id: Mapped[int] = mapped_column(ForeignKey("br_hosts.id", ondelete="CASCADE"), index=True)
    host: Mapped[Host] = relationship()
    status: Mapped[str] = mapped_column(String(12), default="draft", index=True)
    requested_by: Mapped[str] = mapped_column(String(255), default="")
    approvers_json: Mapped[str] = mapped_column(Text, default="[]")
    before_json: Mapped[str] = mapped_column(LongText, default="{}")
    actions_json: Mapped[str] = mapped_column(LongText, default="[]")
    submitted_hash: Mapped[str] = mapped_column(String(64), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    submitted_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    decided_by: Mapped[str] = mapped_column(String(255), default="")
    decision_note: Mapped[str] = mapped_column(Text, default="")

    @property
    def actions(self) -> list[dict]:
        try:
            return json.loads(self.actions_json or "[]")
        except ValueError:
            return []

    @property
    def approvers(self) -> list[dict]:
        try:
            return json.loads(self.approvers_json or "[]")
        except ValueError:
            return []

    @property
    def is_open(self) -> bool:
        return self.status in ("draft", "pending")


# --------------------------------------------------------------------------- module 2: IlmAIS AccessHub
sutra_group_members = Table(
    "sutra_host_group_members", Base.metadata,
    Column("group_id", ForeignKey("sutra_host_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("host_id", ForeignKey("sutra_hosts.id", ondelete="CASCADE"), primary_key=True),
)


class SutraHost(Base):
    """A machine users open remote sessions to (SSH / RDP / VNC)."""
    __tablename__ = "sutra_hosts"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    address: Mapped[str] = mapped_column(String(255))                  # IP or DNS name
    protocol: Mapped[str] = mapped_column(String(8), default="ssh")     # default protocol: ssh | rdp | vnc | winbox | telnet
    ssh_port: Mapped[int] = mapped_column(Integer, default=22)
    rdp_port: Mapped[int] = mapped_column(Integer, default=3389)
    vnc_port: Mapped[int] = mapped_column(Integer, default=5900)
    winbox_port: Mapped[int] = mapped_column(Integer, default=0)       # MikroTik WinBox (8291); 0 = not a MikroTik
    telnet_port: Mapped[int] = mapped_column(Integer, default=23)      # 3.35.0: telnet
    rdp_security: Mapped[str] = mapped_column(String(8), default="any")  # any | nla | tls | rdp
    rdp_ignore_cert: Mapped[bool] = mapped_column(Boolean, default=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    ssh_host_key: Mapped[str] = mapped_column(Text, default="")        # trusted on first use, checked afterwards
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    groups: Mapped[list["SutraHostGroup"]] = relationship(secondary=sutra_group_members, back_populates="hosts",
                                                          order_by="SutraHostGroup.name")

    def port_for(self, protocol: str) -> int:
        return {"ssh": self.ssh_port, "rdp": self.rdp_port, "vnc": self.vnc_port,
                "winbox": self.winbox_port or 8291, "telnet": self.telnet_port or 23}.get(protocol, self.ssh_port)


class SutraHostGroup(Base):
    __tablename__ = "sutra_host_groups"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    hosts: Mapped[list[SutraHost]] = relationship(secondary=sutra_group_members, back_populates="groups",
                                                  order_by="SutraHost.name")


class SutraGrant(Base):
    """WHO (role / user group / email / domain) may do WHAT (view | connect | manage) on WHICH hosts."""
    __tablename__ = "sutra_access_grants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_kind: Mapped[str] = mapped_column(String(16))
    subject_value: Mapped[str] = mapped_column(String(255))
    host_scope: Mapped[str] = mapped_column(String(8), default="all")    # all | group | host
    host_ref: Mapped[int | None] = mapped_column(Integer, nullable=True)
    level: Mapped[str] = mapped_column(String(8), default="connect")     # view | connect | manage
    protocols: Mapped[str] = mapped_column(String(32), default="ssh,rdp,vnc")
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class SutraCredential(Base):
    """A user's own saved login. The secret is encrypted with a key derived for that user only and is never
    shown, listed or usable for anybody else (admins and superadmins included)."""
    __tablename__ = "sutra_credentials"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    owner_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    name: Mapped[str] = mapped_column(String(64))
    username: Mapped[str] = mapped_column(String(128), default="")
    kind: Mapped[str] = mapped_column(String(8), default="password")    # password | key
    secret_enc: Mapped[str] = mapped_column(Text, default="")          # AES-GCM, base64
    passphrase_enc: Mapped[str] = mapped_column(Text, default="")      # for an encrypted private key
    domain: Mapped[str] = mapped_column(String(128), default="")       # RDP domain (optional)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (UniqueConstraint("owner_id", "name"),)


class SutraSession(Base):
    """One remote session (open or finished). Live sessions also live in memory in the portal process."""
    __tablename__ = "sutra_sessions"
    id: Mapped[str] = mapped_column(String(36), primary_key=True)
    user_email: Mapped[str] = mapped_column(String(255), index=True)
    host_id: Mapped[int | None] = mapped_column(Integer, nullable=True)
    host_name: Mapped[str] = mapped_column(String(64), default="")
    address: Mapped[str] = mapped_column(String(255), default="")
    protocol: Mapped[str] = mapped_column(String(8), default="ssh")
    login: Mapped[str] = mapped_column(String(128), default="")
    client_ip: Mapped[str] = mapped_column(String(64), default="")
    started_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    last_activity: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    ended_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    status: Mapped[str] = mapped_column(String(12), default="active")   # active | ended | idle | killed | failed
    end_reason: Mapped[str] = mapped_column(String(255), default="")
    log_file: Mapped[str] = mapped_column(String(255), default="")      # file name in the session log folder
    log_bytes: Mapped[int] = mapped_column(Integer, default=0)


# --------------------------------------------------------------------------- module 3: IlmAIS TelcoCore
def number_category(var: str) -> str:
    """3.41.0: "Prime" for the variable part (digits after the prefix) made of two halves that are equal (XYZXYZ) or each
    one repeated digit (XXXYYY); "Special" for repeated pairs (XXYYZZ); also Prime: XXXXYY and YYXXXX (3.41.1); otherwise "Generic". Needs an even length >= 4."""
    n = len(var)
    if not var.isdigit() or n < 4 or n % 2:
        return "Generic"
    h = n // 2
    a, b = var[:h], var[h:]
    if h >= 3 and (a == b or (len(set(a)) == 1 and len(set(b)) == 1)):
        return "Prime"
    if n >= 6 and ((len(set(var[:-2])) == 1 and var[-2] == var[-1]) or (var[0] == var[1] and len(set(var[2:])) == 1)):
        return "Prime"      # 3.41.1: a quad plus a pair, XXXXYY or YYXXXX
    if all(var[i] == var[i + 1] for i in range(0, n, 2)):
        return "Special"
    return "Generic"


def _default_category(ctx) -> str:
    p = ctx.get_current_parameters()
    num, pre = str(p.get("number") or ""), str(p.get("prefix") or "")
    return number_category(num[len(pre):] if pre and num.startswith(pre) else num[5:])


class BoraddoNumber(Base):
    """A subscriber number someone has set at least once. Numbers without a row are plainly Free."""
    __tablename__ = "boraddo_numbers"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    number: Mapped[str] = mapped_column(String(24), unique=True, index=True)
    prefix: Mapped[str] = mapped_column(String(16), index=True)
    status: Mapped[str] = mapped_column(String(16), default="free", index=True)  # free|prebooked|allotted|discontinued
    client: Mapped[str] = mapped_column(String(255), default="")
    category: Mapped[str] = mapped_column(String(32), default=_default_category)  # Generic|Special|Prime or own text, v3.41
    status_by: Mapped[str] = mapped_column(String(128), default="")     # "by": user name of the status change
    status_on: Mapped[dt.date | None] = mapped_column(Date, nullable=True)  # "on": date of the status
    channel: Mapped[str] = mapped_column(String(32), default="")      # channel number (digits), v3.1
    shortcode: Mapped[str] = mapped_column(String(32), default="")    # shortcode (digits), v3.2
    cdr_name: Mapped[str] = mapped_column(String(128), default="")    # v3.7
    rate: Mapped[str] = mapped_column(String(32), default="")         # decimal as text, v3.7
    rec_date: Mapped[dt.date | None] = mapped_column(Date, nullable=True)  # the "Date" field, v3.7
    address: Mapped[str] = mapped_column(String(255), default="")     # v3.7
    credit_limit: Mapped[str] = mapped_column(String(32), default="")  # decimal as text, v3.7
    history: Mapped[str] = mapped_column(Text, default="")            # free text, v3.7
    remarks: Mapped[str] = mapped_column(Text, default="")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(255), default="")   # "<requester> (approved by <approver>)"


class BoraddoRequest(Base):
    """A change of one or many numbers, waiting for an approver (pending) or decided."""
    __tablename__ = "boraddo_requests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow, index=True)
    requested_by: Mapped[str] = mapped_column(String(255), index=True)
    source: Mapped[str] = mapped_column(String(16), default="change")    # change | import
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)  # pending|approved|rejected|cancelled
    # Values for every number of the request: {"status": .., "client": .., "status_by": .., "status_on": .., "remarks": ..}
    # (only the fields being changed). Import requests also carry per-number values in their items.
    fields_json: Mapped[str] = mapped_column(Text, default="{}")
    requested_fields_json: Mapped[str] = mapped_column(Text, default="{}")  # as the requester sent them
    note: Mapped[str] = mapped_column(Text, default="")
    count: Mapped[int] = mapped_column(Integer, default=0)
    first_number: Mapped[str] = mapped_column(String(24), default="")
    last_number: Mapped[str] = mapped_column(String(24), default="")
    decided_by: Mapped[str | None] = mapped_column(String(255), nullable=True)
    decided_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    decision_note: Mapped[str] = mapped_column(Text, default="")
    awaiting: Mapped[str] = mapped_column(String(16), default="")   # 3.31.0: "" | requester (approver asked a question)
    items = relationship("BoraddoRequestItem", back_populates="request", cascade="all, delete-orphan",
                         order_by="BoraddoRequestItem.number")

    @property
    def fields(self) -> dict:
        try:
            return json.loads(self.fields_json or "{}")
        except ValueError:
            return {}

    @property
    def requested_fields(self) -> dict:
        try:
            return json.loads(self.requested_fields_json or "{}")
        except ValueError:
            return {}


class BoraddoRequestMessage(Base):
    """3.31.0: conversation on a pending request: approver query, requester reply, requester edit (with what changed)."""
    __tablename__ = "boraddo_request_msgs"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("boraddo_requests.id", ondelete="CASCADE"), index=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    by: Mapped[str] = mapped_column(String(255), default="")
    kind: Mapped[str] = mapped_column(String(16), default="query")   # query | reply | edit
    body: Mapped[str] = mapped_column(Text, default="")


class BoraddoRequestItem(Base):
    """One number of a request: its own values (import), the state before and the state after approval."""
    __tablename__ = "boraddo_request_items"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    request_id: Mapped[int] = mapped_column(ForeignKey("boraddo_requests.id", ondelete="CASCADE"), index=True)
    number: Mapped[str] = mapped_column(String(24), index=True)
    values_json: Mapped[str] = mapped_column(Text, default="{}")   # per-number values (import rows)
    before_json: Mapped[str] = mapped_column(Text, default="{}")
    after_json: Mapped[str] = mapped_column(Text, default="")      # set when approved
    request = relationship("BoraddoRequest", back_populates="items")


# --------------------------------------------------------------------------- module 4: IlmAIS TeamFlow (3.23.0)
class ShStakeholder(Base):
    """Stakeholder of tasks: typed in, imported from CSV or pulled from an API source (source = manual | csv | api:<id>)."""
    __tablename__ = "sh_stakeholders"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(128), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    description2: Mapped[str] = mapped_column(String(255), default="")   # 3.28.0
    description3: Mapped[str] = mapped_column(String(255), default="")   # 3.28.0
    description4: Mapped[str] = mapped_column(String(255), default="")   # 3.58.0
    source: Mapped[str] = mapped_column(String(48), default="manual")
    active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


sh_task_coleads = Table(   # 3.38.0: Co-Leads of a task (optional, several users)
    "sh_task_coleads", Base.metadata,
    Column("task_id", ForeignKey("sh_tasks.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
)


class ShTask(Base):
    """A task / ticket. Taskid = 'T-' + id (5 digits). Times are UTC; start / deadline are dates + time."""
    __tablename__ = "sh_tasks"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    stakeholder: Mapped[str] = mapped_column(String(128), default="", index=True)
    agenda: Mapped[str] = mapped_column(String(255), default="")
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)   # pending|progress|hold|completed
    matrix: Mapped[int] = mapped_column(Integer, default=1, index=True)   # 1 urgent+important .. 4 neither
    weight: Mapped[int | None] = mapped_column(Integer, nullable=True)    # 1..5
    lead_id: Mapped[int | None] = mapped_column(ForeignKey("users.id", ondelete="SET NULL"), nullable=True, index=True)
    lead: Mapped[User | None] = relationship(lazy="joined", foreign_keys=[lead_id])
    coleads: Mapped[list[User]] = relationship(secondary="sh_task_coleads", lazy="selectin", order_by="User.email")
    details: Mapped[str] = mapped_column(LongText, default="")
    additional_info: Mapped[str] = mapped_column(Text, default="")   # 3.28.0: prefilled from the stakeholder's descriptions
    reference: Mapped[str] = mapped_column(String(255), default="")
    start_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    deadline: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    reminder_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True, index=True)
    reminder_state: Mapped[str] = mapped_column(String(8), default="")   # "" waiting | open (shown) | done
    lead_only: Mapped[bool] = mapped_column(Boolean, default=False)   # 3.57.0: personal task, emails / bell only to the Lead
    position: Mapped[float] = mapped_column(default=0.0)   # order inside a board column (drag and drop)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(255), default="")
    completed_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

    @property
    def taskid(self) -> str:
        return "T-%05d" % (self.id or 0)


class ShUpdate(Base):
    """Progress update on a task (any number, by any allowed user). Edits keep who / when edited last."""
    __tablename__ = "sh_updates"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_id: Mapped[int] = mapped_column(ForeignKey("sh_tasks.id", ondelete="CASCADE"), index=True)
    body: Mapped[str] = mapped_column(LongText, default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    edited_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    edited_by: Mapped[str] = mapped_column(String(255), default="")


class ShAttachment(Base):
    """File attached to a task update (3.50.0): document, image or screenshot kept in the database (so backups and
    restores carry it). Deleted together with its update / task."""
    __tablename__ = "sh_attachments"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_id: Mapped[int] = mapped_column(ForeignKey("sh_tasks.id", ondelete="CASCADE"), index=True)
    update_id: Mapped[int | None] = mapped_column(ForeignKey("sh_updates.id", ondelete="CASCADE"), nullable=True, index=True)
    filename: Mapped[str] = mapped_column(String(255), default="")
    mime: Mapped[str] = mapped_column(String(100), default="")
    size: Mapped[int] = mapped_column(Integer, default=0)
    data: Mapped[bytes] = mapped_column(LongBlob, default=b"", deferred=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    created_by: Mapped[str] = mapped_column(String(255), default="")


class ShChange(Base):
    """History of a task: created, field changes (old -> new), updates added / edited / deleted."""
    __tablename__ = "sh_changes"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    task_id: Mapped[int] = mapped_column(ForeignKey("sh_tasks.id", ondelete="CASCADE"), index=True)
    at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    by: Mapped[str] = mapped_column(String(255), default="")
    kind: Mapped[str] = mapped_column(String(16), default="field")   # created | field | update_add | update_edit | update_del
    field: Mapped[str] = mapped_column(String(32), default="")
    old: Mapped[str] = mapped_column(Text, default="")
    new: Mapped[str] = mapped_column(Text, default="")


class ShWidget(Base):
    """A board widget on a user's IlmAIS TeamFlow dashboard: tasks in columns by priority / lead / status / stakeholder."""
    __tablename__ = "sh_widgets"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True)
    title: Mapped[str] = mapped_column(String(64), default="")
    group_by: Mapped[str] = mapped_column(String(16), default="matrix")   # matrix | lead | status | stakeholder
    scope: Mapped[str] = mapped_column(String(8), default="all")          # all | mine
    show_done: Mapped[bool] = mapped_column(Boolean, default=False)
    sort: Mapped[str] = mapped_column(String(24), default="deadline")
    width: Mapped[int] = mapped_column(Integer, default=12)    # bootstrap columns 3..12
    height: Mapped[int] = mapped_column(Integer, default=420)  # px
    position: Mapped[int] = mapped_column(Integer, default=0)


class ShDigest(Base):
    """Scheduled email with a task list (3.23.0): who, which tasks, when (local time on chosen weekdays)."""
    __tablename__ = "sh_digests"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), default="")
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    to_addrs: Mapped[str] = mapped_column(Text, default="")
    cc_addrs: Mapped[str] = mapped_column(Text, default="")
    bcc_addrs: Mapped[str] = mapped_column(Text, default="")
    statuses: Mapped[str] = mapped_column(String(64), default="pending,progress,hold")
    matrices: Mapped[str] = mapped_column(String(16), default="1,2,3,4")
    lead_ids: Mapped[str] = mapped_column(Text, default="")        # empty = everyone
    stakeholders: Mapped[str] = mapped_column(Text, default="")    # empty = all; names separated by ;
    days: Mapped[str] = mapped_column(String(32), default="0,1,2,3,4,5,6")   # Monday = 0
    at_time: Mapped[str] = mapped_column(String(5), default="09:00")
    last_sent: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)
    created_by: Mapped[str] = mapped_column(String(255), default="")
