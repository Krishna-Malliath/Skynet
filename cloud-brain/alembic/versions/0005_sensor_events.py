"""assets.agent_version, attack_events

Revision ID: 0005
Revises: 0004
"""
import sqlalchemy as sa
from alembic import op

revision = "0005"
down_revision = "0004"


def upgrade() -> None:
    op.add_column("assets", sa.Column("agent_version", sa.String(64)))
    op.create_table(
        "attack_events",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "asset_id", sa.Uuid(), sa.ForeignKey("assets.id", ondelete="CASCADE"), nullable=False
        ),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("event_id", sa.Uuid(), nullable=False),
        sa.Column("timestamp", sa.DateTime(timezone=True), nullable=False),
        sa.Column("source_ip", sa.String(45), nullable=False),
        sa.Column("http_method", sa.String(10), nullable=False),
        sa.Column("destination_url", sa.String(2048), nullable=False),
        sa.Column("user_agent", sa.String(512)),
        sa.Column("referer", sa.String(2048)),
        sa.Column("attack_type", sa.String(50), nullable=False),
        sa.Column("rule_triggered", sa.String(30)),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("action_taken", sa.String(20), nullable=False),
        sa.Column("payload_snippet", sa.String(500)),
        sa.Column("threat_score", sa.Integer()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("asset_id", "event_id", name="uq_attack_events_asset_id_event_id"),
    )
    op.create_index("ix_attack_events_org_id_timestamp", "attack_events", ["org_id", "timestamp"])
    op.create_index(
        "ix_attack_events_asset_id_timestamp", "attack_events", ["asset_id", "timestamp"]
    )
    op.create_index(
        "ix_attack_events_org_id_attack_type", "attack_events", ["org_id", "attack_type"]
    )
    op.create_index("ix_attack_events_org_id_source_ip", "attack_events", ["org_id", "source_ip"])


def downgrade() -> None:
    op.drop_table("attack_events")  # drops its indexes with it
    op.drop_column("assets", "agent_version")
