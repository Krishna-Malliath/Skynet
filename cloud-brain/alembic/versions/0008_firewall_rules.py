"""firewall_rules, firewall_rule_versions, organizations.rule_counter

Revision ID: 0008
Revises: 0007
"""
import sqlalchemy as sa
from alembic import op

revision = "0008"
down_revision = "0007"


def _user_fk() -> sa.ForeignKey:
    return sa.ForeignKey("users.id", ondelete="SET NULL")


def upgrade() -> None:
    op.add_column(
        "organizations",
        sa.Column("rule_counter", sa.Integer(), nullable=False, server_default="0"),
    )
    op.create_table(
        "firewall_rules",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "org_id",
            sa.Uuid(),
            sa.ForeignKey("organizations.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("rule_ref", sa.String(30), nullable=False),
        sa.Column("name", sa.String(255), nullable=False),
        sa.Column("description", sa.Text()),
        sa.Column("rule_type", sa.String(20), nullable=False),
        sa.Column("attack_category", sa.String(50)),
        sa.Column("severity", sa.String(20), nullable=False),
        sa.Column("status", sa.String(20), nullable=False),
        sa.Column("current_version", sa.Integer(), nullable=False),
        sa.Column("is_ai_generated", sa.Boolean(), nullable=False),
        sa.Column("source_cve", sa.String(30)),
        sa.Column(
            "source_ioc_id",
            sa.Uuid(),
            sa.ForeignKey("threat_indicators.id", ondelete="SET NULL"),
        ),
        sa.Column("created_by_user", sa.Uuid(), _user_fk()),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("updated_at", sa.DateTime(timezone=True), nullable=False),
        sa.UniqueConstraint("org_id", "rule_ref", name="uq_firewall_rules_org_id_rule_ref"),
        sa.CheckConstraint(
            "rule_type IN ('modsecurity','dns_block')", name="ck_firewall_rules_rule_type"
        ),
        sa.CheckConstraint(
            "status IN ('draft','pending_approval','approved','rejected','disabled','archived')",
            name="ck_firewall_rules_status",
        ),
        sa.CheckConstraint(
            "severity IN ('low','medium','high','critical')", name="ck_firewall_rules_severity"
        ),
    )
    op.create_index("ix_firewall_rules_org_id_status", "firewall_rules", ["org_id", "status"])
    op.create_index(
        "ix_firewall_rules_org_id_attack_category", "firewall_rules", ["org_id", "attack_category"]
    )
    op.create_index(
        "ix_firewall_rules_org_id_created_at", "firewall_rules", ["org_id", "created_at"]
    )
    op.create_table(
        "firewall_rule_versions",
        sa.Column("id", sa.Uuid(), primary_key=True),
        sa.Column(
            "rule_id",
            sa.Uuid(),
            sa.ForeignKey("firewall_rules.id", ondelete="CASCADE"),
            nullable=False,
        ),
        sa.Column("version", sa.Integer(), nullable=False),
        sa.Column("rule_content", sa.Text(), nullable=False),
        sa.Column("content_sha256", sa.String(64), nullable=False),
        sa.Column("changed_by", sa.Uuid(), _user_fk()),
        sa.Column("change_reason", sa.String(500)),
        sa.Column("created_at", sa.DateTime(timezone=True), nullable=False),
        sa.Column("approved_by", sa.Uuid(), _user_fk()),
        sa.Column("approved_at", sa.DateTime(timezone=True)),
        sa.Column("rejected_by", sa.Uuid(), _user_fk()),
        sa.Column("rejected_at", sa.DateTime(timezone=True)),
        sa.Column("review_comment", sa.String(1000)),
        sa.UniqueConstraint("rule_id", "version", name="uq_firewall_rule_versions_rule_id_version"),
    )


def downgrade() -> None:
    op.drop_table("firewall_rule_versions")
    op.drop_table("firewall_rules")
    op.drop_column("organizations", "rule_counter")
