"""threat intelligence: threat_indicators, indicator_sources, cves, intel_sources (GLOBAL tables)

Revision ID: 0006
Revises: 0005
"""
import sqlalchemy as sa
from alembic import op

revision = "0006"
down_revision = "0005"


def upgrade() -> None:
    op.create_table(
        "threat_indicators",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("indicator_type", sa.String(10), nullable=False),
        sa.Column("indicator_value", sa.String(2048), nullable=False),
        sa.Column("category", sa.String(100)),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("confidence", sa.Float(), nullable=False),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("expiry", sa.DateTime(timezone=True)),
        sa.Column("tags", sa.JSON(), nullable=False),
        sa.Column("is_active", sa.Boolean(), nullable=False),
        sa.UniqueConstraint(
            "indicator_type", "indicator_value", name="uq_threat_indicators_type_value"
        ),
        sa.CheckConstraint(
            "indicator_type IN ('ip','domain','url','hash')", name="ck_threat_indicators_type"
        ),
        sa.CheckConstraint(
            "severity IN ('low','medium','high','critical')", name="ck_threat_indicators_severity"
        ),
        sa.CheckConstraint(
            "confidence >= 0 AND confidence <= 1", name="ck_threat_indicators_confidence"
        ),
    )
    op.create_index("ix_threat_indicators_confidence", "threat_indicators", ["confidence"])
    op.create_index("ix_threat_indicators_last_seen", "threat_indicators", ["last_seen"])
    op.create_index(
        "ix_threat_indicators_active_category", "threat_indicators", ["is_active", "category"]
    )
    op.create_table(
        "indicator_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "indicator_id",
            sa.Uuid(),
            sa.ForeignKey("threat_indicators.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("source", sa.String(100), nullable=False),
        sa.Column("source_url", sa.String(2048)),
        sa.Column("first_seen", sa.DateTime(timezone=True), nullable=False),
        sa.Column("last_seen", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("indicator_id", "source", name="uq_indicator_sources_indicator_source"),
    )
    op.create_index("ix_indicator_sources_source", "indicator_sources", ["source"])
    op.create_table(
        "cves",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("cve_id", sa.String(30), nullable=False, unique=True),
        sa.Column("title", sa.String(500), nullable=False),
        sa.Column("description", sa.Text(), nullable=False),
        sa.Column("cvss_score", sa.Float()),
        sa.Column("severity", sa.String(20)),
        sa.Column("affected_products", sa.JSON(), nullable=False),
        sa.Column("cwe_ids", sa.JSON(), nullable=False),
        sa.Column("published_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("modified_at", sa.DateTime(timezone=True)),
        sa.Column("exploited_in_wild", sa.Boolean(), nullable=False),
        sa.Column("cisa_kev", sa.Boolean(), nullable=False),
        sa.Column("rejected", sa.Boolean(), nullable=False),
    )
    op.create_index("ix_cves_cvss_score", "cves", ["cvss_score"])
    op.create_index("ix_cves_published_at", "cves", ["published_at"])
    op.create_table(
        "intel_sources",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column("name", sa.String(100), nullable=False, unique=True),
        sa.Column("source_type", sa.String(50), nullable=False),
        sa.Column("enabled", sa.Boolean(), nullable=False),
        sa.Column("fetch_interval", sa.Integer(), nullable=False),
        sa.Column("last_fetched", sa.DateTime(timezone=True)),
        sa.Column("last_success", sa.DateTime(timezone=True)),
        sa.Column("last_error", sa.String(200)),
        sa.Column("consecutive_failures", sa.Integer(), nullable=False),
        sa.Column("reliability", sa.Float(), nullable=False),
    )


def downgrade() -> None:
    for t in ("intel_sources", "cves", "indicator_sources", "threat_indicators"):
        op.drop_table(t)  # drops their indexes with them
