import os
import time
import types
import uuid
from collections.abc import Iterator
from pathlib import Path
from typing import Any

import fakeredis
import pytest
from cryptography.fernet import Fernet
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import create_engine, event, text
from sqlalchemy.engine import make_url
from sqlalchemy.orm import Session

from gateway.app import create_app
from gateway.auth import Principal, TenantScope, get_scope, require_role
from gateway.models import Base, Organization, User
from gateway.ratelimit import RateLimiter
from gateway.security import hash_password
from gateway.settings import Settings

# Synthetic test-only values; real secrets come from the environment.
TEST_SECRET = "synthetic-test-secret-not-for-real-use-0123456789"  # noqa: S105
TEST_PASSWORD = "synthetic-Passw0rd-for-tests"  # noqa: S105
TEST_MFA_KEY = Fernet.generate_key().decode()  # random per run, synthetic
os.environ.setdefault("SKYNET_ENV", "dev")  # the default is prod; tests opt in to dev
os.environ.setdefault("SKYNET_JWT_SECRET", TEST_SECRET)
os.environ.setdefault("SKYNET_MFA_ENCRYPTION_KEY", TEST_MFA_KEY)
PEER = "192.0.2.10"
# One fixed TOTP clock for every test: codes are built from FROZEN_NOW and the app verifies
# against the same instant, so a 30 s step boundary can never fall between the two.
FROZEN_NOW = (int(time.time()) // 30) * 30 + 10  # 10 s into a step: +-1 step is always safe
TEST_REDIS_URL = "redis://:synthetic-redis-pass@localhost:6379/0"  # fake; never connected
os.environ.setdefault("SKYNET_REDIS_URL", TEST_REDIS_URL)
os.environ.setdefault("SKYNET_DATABASE_URL", "sqlite:///./unused-test.db")  # lazy, never opened


# Test DB: per-test SQLite file by default. If SKYNET_TEST_DATABASE_URL is a Postgres URL, each
# test gets its own throwaway schema (selected via search_path) that is dropped afterwards, so
# tests stay independent without needing a database per test.
TEST_DB_URL = os.environ.get("SKYNET_TEST_DATABASE_URL", "")


@pytest.fixture
def db_url(tmp_path: Path) -> Iterator[str]:
    if not TEST_DB_URL.startswith("postgresql"):
        yield f"sqlite:///{tmp_path / 't.db'}"
        return
    schema = f"t_{uuid.uuid4().hex}"  # hex only, safe to inline in DDL
    admin = create_engine(TEST_DB_URL, isolation_level="AUTOCOMMIT")
    with admin.connect() as c:
        c.execute(text(f'CREATE SCHEMA "{schema}"'))
    opts = f"-csearch_path={schema} -clock_timeout=5000"  # a lock wait fails after 5 s, no hang
    url = make_url(TEST_DB_URL).update_query_dict({"options": opts})
    try:
        yield url.render_as_string(hide_password=False)
    finally:
        with admin.connect() as c:
            c.execute(text("SET lock_timeout = '15s'"))  # an unclosed test session must fail loudly
            c.execute(text(f'DROP SCHEMA "{schema}" CASCADE'))
        admin.dispose()


@pytest.fixture(autouse=True)
def frozen_totp_clock(monkeypatch: pytest.MonkeyPatch) -> None:
    import gateway.security

    clock = types.SimpleNamespace(time=lambda: float(FROZEN_NOW))
    monkeypatch.setattr(gateway.security, "time", clock)  # only verify_totp reads it


class World:
    def __init__(
        self,
        app: FastAPI,
        client: TestClient,
        settings: Settings,
        redis: "fakeredis.FakeRedis | None" = None,
        server: "fakeredis.FakeServer | None" = None,
    ) -> None:
        self.app, self.client, self.settings = app, client, settings
        self.redis, self.server = redis, server

    def db(self) -> Session:
        """A NEW session. Use it as `with w.db() as db:` or via rows(): a session left open
        keeps its transaction (and table locks) alive, which blocks DROP SCHEMA on Postgres."""
        session: Session = self.app.state.session_factory()
        return session

    def rows(self, stmt: Any) -> list[Any]:
        with self.db() as db:
            return list(db.scalars(stmt))


def _build(db_url: str, **limits: Any) -> Iterator[World]:
    settings = Settings.model_validate(
        {
            "jwt_secret": TEST_SECRET,
            "mfa_encryption_key": TEST_MFA_KEY,
            "env": "dev",
            "database_url": db_url,
            "redis_url": TEST_REDIS_URL,
            "allow_sidless_access_tokens": True,  # tests mint sid-less tokens; default is False
            **limits,
        }
    )
    server = fakeredis.FakeServer()
    redis = fakeredis.FakeRedis(server=server, decode_responses=True)
    app = create_app(settings, RateLimiter(redis, TEST_SECRET.encode()))
    if app.state.engine.dialect.name == "sqlite":  # enforce FKs like Postgres does
        event.listen(
            app.state.engine, "connect", lambda c, _r: c.execute("PRAGMA foreign_keys=ON")
        )
    app.state.ready_ttl = 0  # no readiness caching unless a test opts in
    Base.metadata.create_all(app.state.engine)

    @app.get("/t/users")
    def t_users(scope: TenantScope = Depends(get_scope)) -> list[str]:
        return [u.email for u in scope.db.scalars(scope.select(User))]

    admin_dep = Depends(require_role("admin"))

    @app.get("/t/admin-only")
    def t_admin(p: Principal = admin_dep) -> dict[str, str]:
        return {"role": p.role}

    client = TestClient(app, client=(PEER, 50000))  # a real IP, so proxy trust can be tested
    w = World(app, client, settings, redis, server)
    with w.db() as db:
        pw = hash_password(TEST_PASSWORD)
        org_a = Organization(name="Org A", slug="org-a")
        org_b = Organization(name="Org B", slug="org-b")
        db.add_all([org_a, org_b])
        db.flush()
        db.add_all(
            [
                User(org_id=org_a.id, email="admin@a.test", password_hash=pw, role="admin"),
                User(org_id=org_a.id, email="viewer@a.test", password_hash=pw, role="viewer"),
                User(org_id=org_b.id, email="admin@b.test", password_hash=pw, role="admin"),
            ]
        )
        db.commit()
    with pytest.MonkeyPatch.context() as mp:  # fakeredis does not report a Redis >= 7 by default
        mp.setattr(redis, "info", lambda *a, **k: {"redis_version": "7.2.0"})
        yield w
    app.state.engine.dispose()


@pytest.fixture
def world(db_url: str) -> Iterator[World]:
    """Permissive limits (fake Redis) so unrelated tests never trip the limiter."""
    yield from _build(
        db_url, rate_ip_per_minute=1000, rate_fail_limit=1000, rate_fail_global_limit=10_000
    )


@pytest.fixture
def rl_world(db_url: str) -> Iterator[World]:
    """Default (production) limits: 10/min/IP, 5 failed/15 min/account."""
    yield from _build(db_url)


def login(w: World, email: str, password: str = TEST_PASSWORD) -> str:
    r = w.client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    token: str = r.json()["access_token"]
    return token


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
