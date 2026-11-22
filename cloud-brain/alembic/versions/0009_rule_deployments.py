"""rule_deployments, deployment_acks, organizations.deploy_counter / killswitch

Revision ID: 0009
Revises: 0008
"""
import sqlalchemy as sa
from alembic import op

revision = "0009"
down_revision = "0008"

_STATUSES = (
    "'staged','canary','rolling','active','superseded','rolled_back','aborted','killswitch'"
)
_REASONS = (
    "'ok','apachectl_test_failed','verification_failed','apply_failed','health_check_failed',"
    "'other'"
)


def _user_fk() -> sa.ForeignKey:
    return sa.ForeignKey("users.id", ondelete="SET NULL")


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column("deploy_counter", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column(
        "organizations",
        sa.Column("killswitch", sa.Boolean(), nullable=False, server_default=sa.false()),
    )
    op.create_table(
        "rule_deployments",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("kind", sa.String(12), nullable=False),
        sa.Column("status", sa.String(12), nullable=False),
        sa.Column("created_by", sa.Uuid(), _user_fk()),
        sa.Column("promoted_by", sa.Uuid(), _user_fk()),
        sa.Column("manifest", sa.JSON(), nullable=False),
        sa.Column("signature", sa.String(128), nullable=False),
        sa.Column("bundle_sha256", sa.String(64), nullable=False),
        sa.Column("stage_percent", sa.Integer(), nullable=False),
        sa.Column("rule_count", sa.Integer(), nullable=False),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column(
            "previous_active_id",
            sa.Uuid(),
            sa.ForeignKey("rule_deployments.id", ondelete="SET NULL"),
        ),
        sa.UniqueConstraint("org_id", "seq", name="uq_rule_deployments_org_id_seq"),
        sa.CheckConstraint(
            "kind IN ('rules','rollback','killswitch')", name="ck_rule_deployments_kind"
        ),
        sa.CheckConstraint(f"status IN ({_STATUSES})", name="ck_rule_deployments_status"),
        sa.CheckConstraint(
            "stage_percent >= 0 AND stage_percent <= 100", name="ck_rule_deployments_percent"
        ),
    )
    for name, states in (
        ("ix_rule_deployments_one_serving", "'active','killswitch'"),
        ("ix_rule_deployments_one_pending", "'staged','canary','rolling'"),
    ):
        where = sa.text(f"status IN ({states})")
        op.create_index(
            name, "rule_deployments", ["org_id"], unique=True,
            postgresql_where=where, sqlite_where=where,
        )  # fmt: skip
    op.create_table(
        "deployment_pulls",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "deployment_id",
            sa.Uuid(),
            sa.ForeignKey("rule_deployments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("seq", sa.Integer(), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "deployment_id", "asset_id", name="uq_deployment_pulls_deployment_asset"
        ),
    )
    op.create_table(
        "deployment_acks",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "deployment_id",
            sa.Uuid(),
            sa.ForeignKey("rule_deployments.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column(
            "asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("state", sa.String(10), nullable=False),
        sa.Column("reason", sa.String(30), nullable=False),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint(
            "deployment_id", "asset_id", name="uq_deployment_acks_deployment_asset"
        ),
        sa.CheckConstraint("state IN ('applied','failed')", name="ck_deployment_acks_state"),
        sa.CheckConstraint(f"reason IN ({_REASONS})", name="ck_deployment_acks_reason"),
        sa.CheckConstraint(
            "(state = 'applied' AND reason = 'ok') OR (state = 'failed' AND reason <> 'ok')",
            name="ck_deployment_acks_state_reason",
        ),
    )


def downgrade() -> None:
    op.drop_table("deployment_acks")
    op.drop_table("deployment_pulls")
    op.drop_index("ix_rule_deployments_one_pending", "rule_deployments")
    op.drop_index("ix_rule_deployments_one_serving", "rule_deployments")
    op.drop_table("rule_deployments")
    op.drop_column("organizations", "killswitch")
    op.drop_column("organizations", "deploy_counter")
