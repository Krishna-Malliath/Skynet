"""Rollout trust: assets.key_rotated_at, rule_deployments.fleet snapshot and fail_version

Revision ID: 0012
Revises: 0011
"""
import sqlalchemy as sa
from alembic import op

revision = "0012"
down_revision = "0011"


def upgrade() -> None:
    op.add_column("assets", sa.Column("key_rotated_at", sa.DateTime(timezone=True), nullable=True))
    op.add_column("rule_deployments", sa.Column("fleet", sa.JSON(), nullable=True))
    op.add_column(
        "rule_deployments",
        sa.Column("fail_version", sa.Integer(), nullable=False, server_default="0"),
    )


def downgrade() -> None:
    op.drop_column("rule_deployments", "fail_version")
    op.drop_column("rule_deployments", "fleet")
    op.drop_column("assets", "key_rotated_at")
