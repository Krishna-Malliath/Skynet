"""AI rule writer: org opt-in + limits, author marker, ai_rule_runs, ai_rule_provenance

Revision ID: 0010
Revises: 0009
"""
import sqlalchemy as sa
from alembic import op

revision = "0010"
down_revision = "0009"

_ERRORS = (
    "'timeout','provider_error','provider_rate_limited','response_too_large','bad_response',"
    "'invalid_output','abandoned','disabled_during_run','internal'"
)


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column(
            "ai_rule_writer_enabled", sa.Boolean(), nullable=False, server_default=sa.false()
        ),
    )
    op.add_column(
        "organizations",
        sa.Column(
            "ai_daily_run_limit", sa.Integer(),
            sa.CheckConstraint("ai_daily_run_limit > 0", name="ck_organizations_ai_run_limit"),
            nullable=False, server_default="5",
        ),  # fmt: skip
    )
    op.add_column(
        "organizations",
        sa.Column(
            "ai_daily_token_limit", sa.Integer(),
            sa.CheckConstraint("ai_daily_token_limit >= 0", name="ck_organizations_ai_token_limit"),
            nullable=False, server_default="50000",
        ),  # fmt: skip
    )
    op.add_column("firewall_rule_versions", sa.Column("author_label", sa.String(40)))
    op.create_table(
        "ai_rule_runs",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("user_id", sa.Uuid(), sa.ForeignKey("users.id", ondelete="SET NULL")),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("scope", sa.JSON(), nullable=False),
        sa.Column("max_candidates", sa.Integer(), nullable=False),
        sa.Column("candidates", sa.Integer(), nullable=False),
        sa.Column("accepted", sa.Integer(), nullable=False),
        sa.Column("rejected", sa.JSON(), nullable=False),
        sa.Column("model_id", sa.String(64), nullable=False),
        sa.Column("tokens_in", sa.Integer(), nullable=False),
        sa.Column("tokens_out", sa.Integer(), nullable=False),
        sa.Column("prompt_hash", sa.String(64)),
        sa.Column("prompt_version", sa.String(64)),
        sa.Column("error", sa.String(30)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("finished_at", sa.DateTime(timezone=True)),
        sa.CheckConstraint(
            "status IN ('queued','running','succeeded','failed')", name="ck_ai_rule_runs_status"
        ),
        sa.CheckConstraint(f"error IS NULL OR error IN ({_ERRORS})", name="ck_ai_rule_runs_error"),
    )
    op.create_index("ix_ai_rule_runs_org_id_created_at", "ai_rule_runs", ["org_id", "created_at"])
    where = sa.text("status IN ('queued','running')")
    op.create_index(
        "ix_ai_rule_runs_one_inflight", "ai_rule_runs", ["org_id"], unique=True,
        postgresql_where=where, sqlite_where=where,
    )  # fmt: skip
    op.create_table(
        "ai_rule_provenance",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "rule_id",
            sa.Uuid(),
            sa.ForeignKey("firewall_rules.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column(
            "run_id",
            sa.Uuid(),
            sa.ForeignKey("ai_rule_runs.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source_event_ids", sa.JSON(), nullable=False),
        sa.Column("indicator_ids", sa.JSON(), nullable=False),
        sa.Column("cve_ids", sa.JSON(), nullable=False),
        sa.Column("model_id", sa.String(64), nullable=False),
        sa.Column("prompt_hash", sa.String(64), nullable=False),
        sa.Column("prompt_version", sa.String(64), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("rule_id", "version", name="uq_ai_rule_provenance_rule_id_version"),
    )
    op.create_index("ix_ai_rule_provenance_run_id", "ai_rule_provenance", ["run_id"])


def downgrade() -> None:
    op.drop_table("ai_rule_provenance")
    op.drop_index("ix_ai_rule_runs_one_inflight", "ai_rule_runs")
    op.drop_table("ai_rule_runs")
    op.drop_column("firewall_rule_versions", "author_label")
    op.drop_column("organizations", "ai_daily_token_limit")
    op.drop_column("organizations", "ai_daily_run_limit")
    op.drop_column("organizations", "ai_rule_writer_enabled")
