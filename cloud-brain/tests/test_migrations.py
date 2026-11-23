import uuid
from datetime import UTC, datetime
from pathlib import Path

import pytest
import sqlalchemy as sa
from alembic import command
from alembic.autogenerate import compare_metadata
from alembic.config import Config
from alembic.runtime.migration import MigrationContext
from sqlalchemy import create_engine, inspect, text
from sqlalchemy.exc import IntegrityError

from gateway.models import Base

ROOT = Path(__file__).resolve().parents[1]


@pytest.fixture
def cfg(db_url: str) -> Config:
    c = Config(str(ROOT / "alembic.ini"))
    c.set_main_option("script_location", str(ROOT / "alembic"))
    c.attributes["url"] = db_url  # read by alembic/env.py; never printed
    return c


def test_upgrade_head_on_empty_db(cfg: Config, db_url: str) -> None:
    command.upgrade(cfg, "head")
    engine = create_engine(db_url)
    try:
        tables = set(inspect(engine).get_table_names())
    finally:
        engine.dispose()
    assert set(Base.metadata.tables) <= tables


def test_migrated_schema_matches_models(cfg: Config, db_url: str) -> None:
    command.upgrade(cfg, "head")
    engine = create_engine(db_url)
    try:
        with engine.connect() as conn:
            ctx = MigrationContext.configure(conn, opts={"compare_type": True})
            diff = compare_metadata(ctx, Base.metadata)
    finally:
        engine.dispose()
    assert diff == []


def test_downgrade_base_then_upgrade_head(cfg: Config) -> None:
    command.upgrade(cfg, "head")
    command.downgrade(cfg, "base")
    command.upgrade(cfg, "head")


def test_0010_keeps_existing_data_and_enforces_ai_constraints(cfg: Config, db_url: str) -> None:
    command.upgrade(cfg, "0009")
    engine = create_engine(db_url)
    org_id = uuid.uuid4()
    uid = sa.Uuid()
    try:
        with engine.begin() as conn:
            conn.execute(
                text(
                    "INSERT INTO organizations (id, name, slug, is_active, created_at,"
                    " rule_counter, deploy_counter, killswitch)"
                    " VALUES (:id, 'O', 'o', :t, :now, 0, 0, :f)"
                ).bindparams(sa.bindparam("id", type_=uid)),
                {"id": org_id, "t": True, "f": False, "now": datetime.now(UTC)},
            )
        command.upgrade(cfg, "0010")
        with engine.connect() as conn:
            row = conn.execute(
                text(
                    "SELECT ai_rule_writer_enabled, ai_daily_run_limit, ai_daily_token_limit"
                    " FROM organizations"
                )
            ).one()
        assert (bool(row[0]), row[1], row[2]) == (False, 5, 50000)  # opt-in: off by default
        cols = {c["name"] for c in inspect(engine).get_columns("firewall_rule_versions")}
        assert "author_label" in cols
        ins = text(
            "INSERT INTO ai_rule_runs (id, org_id, status, scope, max_candidates, candidates,"
            " accepted, rejected, model_id, tokens_in, tokens_out, error, created_at)"
            " VALUES (:id, :org, :st, '{}', 1, 0, 0, '{}', 'm', 0, 0, :err, :now)"
        ).bindparams(sa.bindparam("id", type_=uid), sa.bindparam("org", type_=uid))

        def put(status: str, err: str | None = None) -> None:
            with engine.begin() as conn:
                conn.execute(
                    ins,
                    {"id": uuid.uuid4(), "org": org_id, "st": status, "err": err,
                     "now": datetime.now(UTC)},
                )  # fmt: skip

        for col, bad in (("ai_daily_run_limit", 0), ("ai_daily_token_limit", -1)):
            with pytest.raises(IntegrityError), engine.begin() as conn:
                conn.execute(text(f"UPDATE organizations SET {col} = {bad}"))  # noqa: S608
        put("running")
        with pytest.raises(IntegrityError):
            put("queued")  # at most one in-flight run per org (partial unique index)
        put("failed", "timeout")
        put("succeeded")
        with pytest.raises(IntegrityError):
            put("bogus")  # status check
        with pytest.raises(IntegrityError):
            put("failed", "free text")  # error is a fixed label
    finally:
        engine.dispose()


def test_0011_adds_and_drops_dashboard_indexes(cfg: Config, db_url: str) -> None:
    names = {
        "ix_attack_events_org_id_timestamp_source_ip",
        "ix_attack_events_org_id_timestamp_attack_type",
        "ix_attack_events_org_id_created_at",
    }

    def index_names() -> set[str]:
        engine = create_engine(db_url)
        try:
            return {str(i["name"]) for i in inspect(engine).get_indexes("attack_events")}
        finally:
            engine.dispose()

    command.upgrade(cfg, "0010")
    assert not names & index_names()
    command.upgrade(cfg, "0011")
    assert names <= index_names()
    command.downgrade(cfg, "0010")
    assert not names & index_names()
