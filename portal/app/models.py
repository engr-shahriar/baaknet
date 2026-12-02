"""Database models. Core (users/RBAC/settings/audit/email) + module 1 (Baak Ruddho)."""
from __future__ import annotations

import datetime as dt
import json

from sqlalchemy import (Boolean, Column, Date, DateTime, ForeignKey, Integer, String, Table, Text, UniqueConstraint)
from sqlalchemy.dialects import mysql
from sqlalchemy.orm import Mapped, mapped_column, relationship

from .db import Base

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
            return set(json.loads(self.permissions_json or "[]"))
        except ValueError:
            return set()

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
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    role_id: Mapped[int | None] = mapped_column(ForeignKey("roles.id", ondelete="SET NULL"), nullable=True)
    role: Mapped[Role | None] = relationship(lazy="joined")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    last_login: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)

    # user groups (v1.10): a group can carry a role; members get its permissions too
    groups: Mapped[list["UserGroup"]] = relationship(secondary="user_group_members", back_populates="members",
                                                     lazy="selectin", order_by="UserGroup.name")

    @property
    def roles(self) -> list[Role]:
        """Own role first, then the roles of the user's groups (no duplicates)."""
        out = [self.role] if self.role else []
        for g in self.groups:
            if g.role is not None and all(g.role.id != r.id for r in out):
                out.append(g.role)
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


user_group_members = Table(
    "user_group_members", Base.metadata,
    Column("group_id", ForeignKey("user_groups.id", ondelete="CASCADE"), primary_key=True),
    Column("user_id", ForeignKey("users.id", ondelete="CASCADE"), primary_key=True),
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
    members: Mapped[list[User]] = relationship(secondary=user_group_members, back_populates="groups",
                                               order_by="User.email")


class AccessRule(Base):
    """Login allowlist: an exact email or a whole domain (example.com / *.example.com)."""
    __tablename__ = "access_rules"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    kind: Mapped[str] = mapped_column(String(16))  # email | domain
    value: Mapped[str] = mapped_column(String(255))
    default_role_id: Mapped[int | None] = mapped_column(ForeignKey("roles.id", ondelete="SET NULL"), nullable=True)
    default_role: Mapped[Role | None] = relationship(lazy="joined")
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    __table_args__ = (UniqueConstraint("kind", "value"),)


class Setting(Base):
    __tablename__ = "settings"
    key: Mapped[str] = mapped_column(String(64), primary_key=True)
    value: Mapped[str] = mapped_column(Text, default="")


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


class EmailOutbox(Base):
    __tablename__ = "email_outbox"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    to_addrs: Mapped[str] = mapped_column(Text)
    subject: Mapped[str] = mapped_column(String(255))
    body: Mapped[str] = mapped_column(LongText)
    status: Mapped[str] = mapped_column(String(16), default="pending", index=True)  # pending|sent|failed
    attempts: Mapped[int] = mapped_column(Integer, default=0)
    last_error: Mapped[str] = mapped_column(Text, default="")
    sent_at: Mapped[dt.datetime | None] = mapped_column(DateTime, nullable=True)


# ------------------------------------------------------------- module: Baak Ruddho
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


class AccessGrant(Base):
    """Scoped Baak Ruddho access: WHO (role/email/domain) may do WHAT (level) on WHICH hosts x profiles.

    level: view  = see the hosts/profiles in scope
           apply = view + apply / remove / enable / disable / reorder / push the profiles in scope on the hosts in scope
           edit  = apply + edit the rules of the profiles in scope
    manage_host: also edit host settings, baseline, re-apply, enrollment for hosts in scope.
    """
    __tablename__ = "br_access_grants"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    subject_kind: Mapped[str] = mapped_column(String(16))       # role | email | domain
    subject_value: Mapped[str] = mapped_column(String(255))
    host_scope: Mapped[str] = mapped_column(String(8), default="all")     # all | group | host
    host_ref: Mapped[int | None] = mapped_column(Integer, nullable=True)
    profile_scope: Mapped[str] = mapped_column(String(8), default="all")  # all | profile
    profile_ref: Mapped[int | None] = mapped_column(Integer, nullable=True)
    level: Mapped[str] = mapped_column(String(8), default="view")         # view | apply | edit
    manage_host: Mapped[bool] = mapped_column(Boolean, default=False)
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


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
    # Managed INPUT baseline (see agent BR_BASE_TOP_IN / BR_BASE_END_IN)
    baseline_drop: Mapped[str] = mapped_column(String(8), default="auto")  # auto | always | off
    base_established: Mapped[bool] = mapped_column(Boolean, default=True)
    base_loopback: Mapped[bool] = mapped_column(Boolean, default=True)
    base_icmp: Mapped[bool] = mapped_column(Boolean, default=False)
    base_portal: Mapped[bool] = mapped_column(Boolean, default=True)  # always allow the Baak SAL portal IP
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


class Profile(Base):
    __tablename__ = "br_profiles"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    name: Mapped[str] = mapped_column(String(64), unique=True)
    slug: Mapped[str] = mapped_column(String(32), unique=True)
    description: Mapped[str] = mapped_column(String(255), default="")
    version: Mapped[int] = mapped_column(Integer, default=1)
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)  # disabled = removed from every host, kept here
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    updated_by: Mapped[str] = mapped_column(String(255), default="")
    updated_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)
    rules: Mapped[list["ProfileRule"]] = relationship(
        back_populates="profile", cascade="all, delete-orphan", order_by="ProfileRule.position"
    )
    editors: Mapped[list["ProfileEditor"]] = relationship(back_populates="profile", cascade="all, delete-orphan")
    assignments: Mapped[list["HostProfile"]] = relationship(back_populates="profile", cascade="all, delete-orphan")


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
    created_by: Mapped[str] = mapped_column(String(255), default="")
    created_at: Mapped[dt.datetime] = mapped_column(DateTime, default=utcnow)


class ProfileEditor(Base):
    """Extra principals allowed to edit a profile: a role, an email or a domain."""
    __tablename__ = "br_profile_editors"
    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    profile_id: Mapped[int] = mapped_column(ForeignKey("br_profiles.id", ondelete="CASCADE"), index=True)
    profile: Mapped[Profile] = relationship(back_populates="editors")
    kind: Mapped[str] = mapped_column(String(16))  # role | email | domain
    value: Mapped[str] = mapped_column(String(255))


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
