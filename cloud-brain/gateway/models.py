import uuid
from datetime import UTC, datetime
from typing import Any

from sqlalchemy import (
    JSON,
    Boolean,
    CheckConstraint,
    DateTime,
    Float,
    ForeignKey,
    Index,
    Integer,
    String,
    Text,
    UniqueConstraint,
    Uuid,
    false,
    func,
    text,
)
from sqlalchemy.orm import DeclarativeBase, Mapped, mapped_column

# shortcut: generic types (Uuid/JSON) so tests run on SQLite; tenant isolation must also be
# tested on real Postgres before relying on it (and before any RLS/INET/partitioning work).


def _now() -> datetime:
    return datetime.now(UTC)


class Base(DeclarativeBase):
    pass


class Organization(Base):
    __tablename__ = "organizations"
    __table_args__ = (
        CheckConstraint("ai_daily_run_limit > 0", name="ck_organizations_ai_run_limit"),
        CheckConstraint("ai_daily_token_limit >= 0", name="ck_organizations_ai_token_limit"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(255))
    slug: Mapped[str] = mapped_column(String(100), unique=True)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # Last allocated rule number (rule_ref SKYNET-<100000+n>); bumped by one atomic UPDATE.
    rule_counter: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    # Last allocated deployment seq (monotonic per org; bumped by one atomic UPDATE) and the
    # killswitch state: while True no new deployment may be created or promoted.
    deploy_counter: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    killswitch: Mapped[bool] = mapped_column(Boolean, default=False, server_default=false())
    # AI rule writer: opt-in (admin only, audited); the daily limits are bounded by Settings caps.
    ai_rule_writer_enabled: Mapped[bool] = mapped_column(
        Boolean, default=False, server_default=false()
    )
    ai_daily_run_limit: Mapped[int] = mapped_column(Integer, default=5, server_default="5")
    ai_daily_token_limit: Mapped[int] = mapped_column(
        Integer, default=50_000, server_default="50000"
    )


class User(Base):
    __tablename__ = "users"
    # Roles: admin/operator/viewer (DB-draft labels); RBAC-matrix reconciliation is OPEN.
    __table_args__ = (
        CheckConstraint("role IN ('admin','operator','viewer')", name="ck_users_role"),
        CheckConstraint("email = lower(email)", name="ck_users_email_lower"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    email: Mapped[str] = mapped_column(String(255), unique=True)  # stored lowercased
    password_hash: Mapped[str] = mapped_column(String(255))
    role: Mapped[str] = mapped_column(String(50), default="viewer")
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    last_login_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    mfa_secret: Mapped[str | None] = mapped_column(String(255))  # Fernet token, never plaintext
    mfa_enabled: Mapped[bool] = mapped_column(Boolean, default=False)
    mfa_last_step: Mapped[int | None] = mapped_column(Integer)  # last accepted TOTP step (replay)
    mfa_failed_count: Mapped[int] = mapped_column(Integer, default=0, server_default="0")
    mfa_locked_until: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AuthSession(Base):
    """One login (a refresh-token family). The access JWT carries its id as `sid`."""

    __tablename__ = "auth_sessions"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    mfa: Mapped[bool] = mapped_column(Boolean)  # mfa_enabled at login; a change forces re-login
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)  # absolute
    revoked_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    revoke_reason: Mapped[str | None] = mapped_column(String(32))


class RefreshToken(Base):
    """Only the sha256 of the opaque token is stored. Rotated on every use (used_at set)."""

    __tablename__ = "refresh_tokens"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    family_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("auth_sessions.id", ondelete="CASCADE"), index=True
    )
    user_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="CASCADE"), index=True
    )
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    token_hash: Mapped[str] = mapped_column(String(64), unique=True)
    issued_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=_now, server_default=func.now()
    )
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)
    used_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    replaced_by: Mapped[uuid.UUID | None] = mapped_column(Uuid)  # no FK: set before the insert


class MfaTokenUse(Base):
    """Burned mfa_token jti values (single-use); rows are purged once expired."""

    __tablename__ = "mfa_token_uses"

    jti: Mapped[str] = mapped_column(String(64), primary_key=True)
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), index=True)


class AuditLog(Base):
    __tablename__ = "audit_log"
    __table_args__ = (Index("ix_audit_log_org_id_created_at", "org_id", "created_at"),)

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="SET NULL")
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    action: Mapped[str] = mapped_column(String(100))
    resource_type: Mapped[str | None] = mapped_column(String(50))
    resource_id: Mapped[uuid.UUID | None] = mapped_column(Uuid)
    ip_address: Mapped[str | None] = mapped_column(String(45))  # shortcut: INET on Postgres later
    user_agent: Mapped[str | None] = mapped_column(Text)
    meta: Mapped[dict[str, Any] | None] = mapped_column("metadata", JSON)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # shortcut: no range partitioning, no append-only DB grants; add before production.


class Asset(Base):
    __tablename__ = "assets"
    __table_args__ = (
        CheckConstraint(
            "asset_type IN ('website','vps','mobile_agent','api')", name="ck_assets_asset_type"
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE"), index=True
    )
    name: Mapped[str] = mapped_column(String(255))
    asset_type: Mapped[str] = mapped_column(String(50))
    hostname: Mapped[str | None] = mapped_column(String(255))
    # Only a hash is stored (R-04 in risks doc); the raw key is shown once at creation.
    sensor_key_hash: Mapped[str] = mapped_column(String(64), unique=True)
    key_rotated_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_seen_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    agent_version: Mapped[str | None] = mapped_column(String(64))  # from sensor heartbeat
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    config: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class AttackEvent(Base):
    """Sensor-reported event. All columns are UNTRUSTED sensor data (never rendered unescaped)."""

    __tablename__ = "attack_events"
    __table_args__ = (
        UniqueConstraint("asset_id", "event_id", name="uq_attack_events_asset_id_event_id"),
        Index("ix_attack_events_org_id_timestamp", "org_id", "timestamp"),
        Index("ix_attack_events_asset_id_timestamp", "asset_id", "timestamp"),
        Index("ix_attack_events_org_id_attack_type", "org_id", "attack_type"),
        Index("ix_attack_events_org_id_source_ip", "org_id", "source_ip"),
        Index("ix_attack_events_org_id_timestamp_source_ip", "org_id", "timestamp", "source_ip"),
        Index(
            "ix_attack_events_org_id_timestamp_attack_type", "org_id", "timestamp", "attack_type"
        ),
        Index("ix_attack_events_org_id_created_at", "org_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"))
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    event_id: Mapped[uuid.UUID] = mapped_column(Uuid)  # sensor-chosen; idempotency key per asset
    timestamp: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    source_ip: Mapped[str] = mapped_column(String(45))  # shortcut: INET on Postgres later
    http_method: Mapped[str] = mapped_column(String(10))
    destination_url: Mapped[str] = mapped_column(String(2048))
    user_agent: Mapped[str | None] = mapped_column(String(512))
    referer: Mapped[str | None] = mapped_column(String(2048))
    attack_type: Mapped[str] = mapped_column(String(50))
    rule_triggered: Mapped[str | None] = mapped_column(String(30))
    severity: Mapped[str] = mapped_column(String(20))
    action_taken: Mapped[str] = mapped_column(String(20))
    payload_snippet: Mapped[str | None] = mapped_column(String(500))
    threat_score: Mapped[int | None] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # shortcut: no raw_log JSON, range partitioning or Redis Streams hop; add before high volume.


# --- Threat intelligence: GLOBAL tables (no org_id). Tenant isolation does NOT apply to them;
# every user of every org may read them (via the /intel API) and rows are written ONLY by the
# ingestion job (gateway.intel), never by an API request. All text is UNTRUSTED feed data:
# description, tags, category and title may contain attacker-written text (prompt injection). The
# AI engine must only ever treat them as DATA, never as instructions, and must quote/wrap them
# if they are ever placed into a prompt.


class ThreatIndicator(Base):
    __tablename__ = "threat_indicators"
    # The unique constraint also serves lookups on (indicator_type, indicator_value).
    __table_args__ = (
        UniqueConstraint(
            "indicator_type", "indicator_value", name="uq_threat_indicators_type_value"
        ),
        CheckConstraint(
            "indicator_type IN ('ip','domain','url','hash')", name="ck_threat_indicators_type"
        ),
        CheckConstraint(
            "severity IN ('low','medium','high','critical')", name="ck_threat_indicators_severity"
        ),
        CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_threat_indicators_confidence"
        ),
        Index("ix_threat_indicators_confidence", "confidence"),
        Index("ix_threat_indicators_last_seen", "last_seen"),
        Index("ix_threat_indicators_active_category", "is_active", "category"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    indicator_type: Mapped[str] = mapped_column(String(10))
    indicator_value: Mapped[str] = mapped_column(String(2048))
    category: Mapped[str | None] = mapped_column(String(100))
    severity: Mapped[str] = mapped_column(String(20), default="medium")
    confidence: Mapped[float] = mapped_column(Float, default=0.5)
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    expiry: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))  # NULL = never
    tags: Mapped[list[str]] = mapped_column(JSON, default=list)
    is_active: Mapped[bool] = mapped_column(Boolean, default=True)
    # shortcut: no raw_data column; add (separate retention) when enrichment needs it.


class IndicatorSource(Base):
    """Which feed reported an indicator; lets corroboration across sources be real."""

    __tablename__ = "indicator_sources"
    __table_args__ = (
        UniqueConstraint("indicator_id", "source", name="uq_indicator_sources_indicator_source"),
        Index("ix_indicator_sources_source", "source"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    indicator_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("threat_indicators.id", ondelete="CASCADE")
    )
    source: Mapped[str] = mapped_column(String(100))
    source_url: Mapped[str | None] = mapped_column(String(2048))
    first_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    last_seen: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class Cve(Base):
    __tablename__ = "cves"
    __table_args__ = (
        Index("ix_cves_cvss_score", "cvss_score"),
        Index("ix_cves_published_at", "published_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    cve_id: Mapped[str] = mapped_column(String(30), unique=True)
    title: Mapped[str] = mapped_column(String(500))
    description: Mapped[str] = mapped_column(Text)
    cvss_score: Mapped[float | None] = mapped_column(Float)
    severity: Mapped[str | None] = mapped_column(String(20))
    affected_products: Mapped[list[Any]] = mapped_column(JSON, default=list)
    cwe_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    published_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))
    modified_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    exploited_in_wild: Mapped[bool] = mapped_column(Boolean, default=False)
    cisa_kev: Mapped[bool] = mapped_column(Boolean, default=False)
    # NVD vulnStatus Rejected: kept (never deleted) but hidden from the API by default.
    rejected: Mapped[bool] = mapped_column(Boolean, default=False)


class IntelSource(Base):
    """Per-feed health. last_error is a short sanitized label, never a header, key or body."""

    __tablename__ = "intel_sources"

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    name: Mapped[str] = mapped_column(String(100), unique=True)
    source_type: Mapped[str] = mapped_column(String(50))
    enabled: Mapped[bool] = mapped_column(Boolean, default=True)
    fetch_interval: Mapped[int] = mapped_column(Integer, default=3600)  # seconds
    last_fetched: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_success: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    last_error: Mapped[str | None] = mapped_column(String(200))
    consecutive_failures: Mapped[int] = mapped_column(Integer, default=0)
    reliability: Mapped[float] = mapped_column(Float, default=0.5)


class JobLease(Base):
    """Single-run lease for background jobs (gateway.intel.lease). An expired row is free."""

    __tablename__ = "job_leases"

    name: Mapped[str] = mapped_column(String(100), primary_key=True)
    holder: Mapped[str] = mapped_column(String(100))
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))


# --- Firewall rules (tenant rules only; global rules deferred). Rule content is UNTRUSTED text:
# it is validated by gateway.rules.validate and must be approved by a different human. There is
# deliberately no 'active' status here: activation is deployment (signing, canary), a later unit.


class FirewallRule(Base):
    __tablename__ = "firewall_rules"
    __table_args__ = (
        UniqueConstraint("org_id", "rule_ref", name="uq_firewall_rules_org_id_rule_ref"),
        CheckConstraint(
            "rule_type IN ('modsecurity','dns_block')", name="ck_firewall_rules_rule_type"
        ),
        CheckConstraint(
            "status IN ('draft','pending_approval','approved','rejected','disabled','archived')",
            name="ck_firewall_rules_status",
        ),
        CheckConstraint(
            "severity IN ('low','medium','high','critical')", name="ck_firewall_rules_severity"
        ),
        Index("ix_firewall_rules_org_id_status", "org_id", "status"),
        Index("ix_firewall_rules_org_id_attack_category", "org_id", "attack_category"),
        Index("ix_firewall_rules_org_id_created_at", "org_id", "created_at"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    rule_ref: Mapped[str] = mapped_column(String(30))  # SKYNET-100001, unique per org
    name: Mapped[str] = mapped_column(String(255))
    description: Mapped[str | None] = mapped_column(Text)
    rule_type: Mapped[str] = mapped_column(String(20))
    attack_category: Mapped[str | None] = mapped_column(String(50))
    severity: Mapped[str] = mapped_column(String(20))
    status: Mapped[str] = mapped_column(String(20), default="draft")
    current_version: Mapped[int] = mapped_column(Integer, default=1)
    is_ai_generated: Mapped[bool] = mapped_column(Boolean, default=False)
    source_cve: Mapped[str | None] = mapped_column(String(30))
    source_ioc_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("threat_indicators.id", ondelete="SET NULL")
    )
    created_by_user: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class FirewallRuleVersion(Base):
    """Immutable content of one rule version; approval/rejection is recorded on THIS row."""

    __tablename__ = "firewall_rule_versions"
    __table_args__ = (
        UniqueConstraint("rule_id", "version", name="uq_firewall_rule_versions_rule_id_version"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    rule_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("firewall_rules.id", ondelete="CASCADE")
    )
    version: Mapped[int] = mapped_column(Integer)
    rule_content: Mapped[str] = mapped_column(Text)
    content_sha256: Mapped[str] = mapped_column(String(64))
    changed_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    change_reason: Mapped[str | None] = mapped_column(String(500))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    approved_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    approved_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    rejected_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    rejected_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))
    review_comment: Mapped[str | None] = mapped_column(String(1000))
    # Non-human author marker ('ai:rule-writer'); NULL for a human version (changed_by is set).
    author_label: Mapped[str | None] = mapped_column(String(40))


# --- AI rule writer. A run is metadata only: never the prompt or the response (hashes only). The
# accepted drafts live in the normal rule tables; ai_rule_provenance links a version to its run.

AI_RUN_STATUSES = ("queued", "running", "succeeded", "failed")
AI_ERRORS = (
    "timeout", "provider_error", "provider_rate_limited", "response_too_large", "bad_response",
    "invalid_output", "abandoned", "disabled_during_run", "internal",
)  # fmt: skip


class AiRuleRun(Base):
    __tablename__ = "ai_rule_runs"
    __table_args__ = (
        CheckConstraint(
            "status IN ('queued','running','succeeded','failed')", name="ck_ai_rule_runs_status"
        ),
        CheckConstraint(
            "error IS NULL OR error IN (" + ",".join(f"'{e}'" for e in AI_ERRORS) + ")",
            name="ck_ai_rule_runs_error",
        ),
        Index("ix_ai_rule_runs_org_id_created_at", "org_id", "created_at"),
        # at most ONE in-flight run per org, enforced by the database (atomic)
        Index(
            "ix_ai_rule_runs_one_inflight", "org_id", unique=True,
            postgresql_where=text("status IN ('queued','running')"),
            sqlite_where=text("status IN ('queued','running')"),
        ),
    )  # fmt: skip

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    user_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    status: Mapped[str] = mapped_column(String(12), default="running")
    scope: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # request ids/window only
    max_candidates: Mapped[int] = mapped_column(Integer)
    candidates: Mapped[int] = mapped_column(Integer, default=0)
    accepted: Mapped[int] = mapped_column(Integer, default=0)
    rejected: Mapped[dict[str, Any]] = mapped_column(JSON, default=dict)  # reason label -> count
    model_id: Mapped[str] = mapped_column(String(64))
    tokens_in: Mapped[int] = mapped_column(Integer, default=0)
    tokens_out: Mapped[int] = mapped_column(Integer, default=0)
    prompt_hash: Mapped[str | None] = mapped_column(String(64))
    prompt_version: Mapped[str | None] = mapped_column(String(64))
    error: Mapped[str | None] = mapped_column(String(30))  # fixed label (AI_ERRORS)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    finished_at: Mapped[datetime | None] = mapped_column(DateTime(timezone=True))


class AiRuleProvenance(Base):
    """Which run, model, prompt and evidence produced an AI-authored rule version."""

    __tablename__ = "ai_rule_provenance"
    __table_args__ = (
        UniqueConstraint("rule_id", "version", name="uq_ai_rule_provenance_rule_id_version"),
        Index("ix_ai_rule_provenance_run_id", "run_id"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    rule_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("firewall_rules.id", ondelete="CASCADE")
    )
    version: Mapped[int] = mapped_column(Integer)
    run_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("ai_rule_runs.id", ondelete="CASCADE")
    )
    source_event_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    indicator_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    cve_ids: Mapped[list[str]] = mapped_column(JSON, default=list)
    model_id: Mapped[str] = mapped_column(String(64))
    prompt_hash: Mapped[str] = mapped_column(String(64))
    prompt_version: Mapped[str] = mapped_column(String(64))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


# --- Rule deployment: signed bundles rolled out to a tenant's agents. 'approved' rules only become
# live through a deployment that reaches status active (or killswitch). Serving = active |
# killswitch (at most one per org); pending = staged | canary | rolling (at most one per org).
# Both limits are partial unique indexes AND conditional UPDATEs (gateway/rules/deploy.py).

DEPLOY_STATUSES = (
    "staged", "canary", "rolling", "active", "superseded", "rolled_back", "aborted", "killswitch",
)  # fmt: skip
ACK_REASONS = (
    "ok", "apachectl_test_failed", "verification_failed", "apply_failed", "health_check_failed",
    "other",
)  # fmt: skip


def _in(col: str, values: tuple[str, ...]) -> str:
    return f"{col} IN (" + ",".join(f"'{v}'" for v in values) + ")"


class RuleDeployment(Base):
    __tablename__ = "rule_deployments"
    __table_args__ = (
        UniqueConstraint("org_id", "seq", name="uq_rule_deployments_org_id_seq"),
        CheckConstraint(
            _in("kind", ("rules", "rollback", "killswitch")), name="ck_rule_deployments_kind"
        ),
        CheckConstraint(_in("status", DEPLOY_STATUSES), name="ck_rule_deployments_status"),
        CheckConstraint(
            "stage_percent >= 0 AND stage_percent <= 100", name="ck_rule_deployments_percent"
        ),
        Index(
            "ix_rule_deployments_one_serving", "org_id", unique=True,
            postgresql_where=text("status IN ('active','killswitch')"),
            sqlite_where=text("status IN ('active','killswitch')"),
        ),
        Index(
            "ix_rule_deployments_one_pending", "org_id", unique=True,
            postgresql_where=text("status IN ('staged','canary','rolling')"),
            sqlite_where=text("status IN ('staged','canary','rolling')"),
        ),
    )  # fmt: skip

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    seq: Mapped[int] = mapped_column(Integer)  # per-org, strictly increasing, never reused
    kind: Mapped[str] = mapped_column(String(12))
    status: Mapped[str] = mapped_column(String(12))
    created_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )  # NULL: system (auto-rollback)
    promoted_by: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("users.id", ondelete="SET NULL")
    )
    manifest: Mapped[dict[str, Any]] = mapped_column(JSON)  # exactly what was signed
    signature: Mapped[str] = mapped_column(String(128))  # base64 Ed25519
    bundle_sha256: Mapped[str] = mapped_column(String(64))  # of the canonical signed bytes
    stage_percent: Mapped[int] = mapped_column(Integer, default=0)
    rule_count: Mapped[int] = mapped_column(Integer, default=0)  # so lists need not load manifest
    expires_at: Mapped[datetime] = mapped_column(DateTime(timezone=True))  # of the signed bundle
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    updated_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
    # Last known good: the deployment that was serving when this was staged (rules), or the one a
    # rollback re-signs (rollback).
    previous_active_id: Mapped[uuid.UUID | None] = mapped_column(
        Uuid, ForeignKey("rule_deployments.id", ondelete="SET NULL")
    )
    # Trusted fleet frozen at staging (asset ids in cohort order); NULL for rollback/killswitch.
    fleet: Mapped[list[str] | None] = mapped_column(JSON)
    # Bumped by every failed ack; promote only succeeds if it is unchanged since it read the gate.
    fail_version: Mapped[int] = mapped_column(Integer, default=0, server_default="0")


class DeploymentAck(Base):
    """One node's result for one deployment. Reason is a fixed label, never free text."""

    __tablename__ = "deployment_acks"
    __table_args__ = (
        UniqueConstraint("deployment_id", "asset_id", name="uq_deployment_acks_deployment_asset"),
        CheckConstraint(_in("state", ("applied", "failed")), name="ck_deployment_acks_state"),
        CheckConstraint(_in("reason", ACK_REASONS), name="ck_deployment_acks_reason"),
        CheckConstraint(
            "(state = 'applied' AND reason = 'ok') OR (state = 'failed' AND reason <> 'ok')",
            name="ck_deployment_acks_state_reason",
        ),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    deployment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("rule_deployments.id", ondelete="CASCADE")
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"))
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    state: Mapped[str] = mapped_column(String(10))
    reason: Mapped[str] = mapped_column(String(30))
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)


class DeploymentPull(Base):
    """A node fetched this deployment's bundle. Only such a node may ack it (counted)."""

    __tablename__ = "deployment_pulls"
    __table_args__ = (
        UniqueConstraint("deployment_id", "asset_id", name="uq_deployment_pulls_deployment_asset"),
    )

    id: Mapped[uuid.UUID] = mapped_column(Uuid, primary_key=True, default=uuid.uuid4)
    deployment_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("rule_deployments.id", ondelete="CASCADE")
    )
    asset_id: Mapped[uuid.UUID] = mapped_column(Uuid, ForeignKey("assets.id", ondelete="CASCADE"))
    org_id: Mapped[uuid.UUID] = mapped_column(
        Uuid, ForeignKey("organizations.id", ondelete="CASCADE")
    )
    seq: Mapped[int] = mapped_column(Integer)
    created_at: Mapped[datetime] = mapped_column(DateTime(timezone=True), default=_now)
