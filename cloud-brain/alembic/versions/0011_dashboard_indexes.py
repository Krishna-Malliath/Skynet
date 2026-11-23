"""attack_events: composite indexes for the dashboard (top lists, live feed by ingestion time)

Revision ID: 0011
Revises: 0010
"""
from alembic import op

revision = "0011"
down_revision = "0010"

_INDEXES = (
    ("ix_attack_events_org_id_timestamp_source_ip", ["org_id", "timestamp", "source_ip"]),
    ("ix_attack_events_org_id_timestamp_attack_type", ["org_id", "timestamp", "attack_type"]),
    ("ix_attack_events_org_id_created_at", ["org_id", "created_at"]),
)


def upgrade() -> None:
    for name, cols in _INDEXES:
        op.create_index(name, "attack_events", cols)


def downgrade() -> None:
    for name, _ in reversed(_INDEXES):
        op.drop_index(name, table_name="attack_events")
