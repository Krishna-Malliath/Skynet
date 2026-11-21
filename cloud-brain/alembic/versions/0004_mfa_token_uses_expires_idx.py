"""Index mfa_token_uses.expires_at (expired-row purge)

Revision ID: 0004
Revises: 0003
"""
from alembic import op

revision = "0004"
down_revision = "0003"


def upgrade() -> None:
    op.create_index("ix_mfa_token_uses_expires_at", "mfa_token_uses", ["expires_at"])


def downgrade() -> None:
    op.drop_index("ix_mfa_token_uses_expires_at", table_name="mfa_token_uses")
