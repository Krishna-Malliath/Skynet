"""MFA lockout counters, single-use mfa_token ledger

Revision ID: 0003
Revises: 0002
"""
import sqlalchemy as sa
from alembic import op

revision = "0003"
down_revision = "0002"


def upgrade() -> None:
    op.add_column(
        "users",
        sa.Column("mfa_failed_count", sa.Integer(), nullable=False, server_default="0"),
    )
    op.add_column("users", sa.Column("mfa_locked_until", sa.DateTime(timezone=True)))
    op.create_table(
        "mfa_token_uses",
        sa.Column("jti", sa.String(64), primary_key=True),
        sa.Column("expires_at", sa.DateTime(timezone=True), nullable=False),
    )


def downgrade() -> None:
    op.drop_table("mfa_token_uses")
    op.drop_column("users", "mfa_locked_until")
    op.drop_column("users", "mfa_failed_count")
