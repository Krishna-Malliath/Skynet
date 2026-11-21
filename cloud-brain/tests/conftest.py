import os
from collections.abc import Iterator
from pathlib import Path

import pytest
from cryptography.fernet import Fernet
from fastapi import Depends, FastAPI
from fastapi.testclient import TestClient
from pydantic import SecretStr
from sqlalchemy.orm import Session

from gateway.app import create_app
from gateway.auth import Principal, TenantScope, get_scope, require_role
from gateway.models import Base, Organization, User
from gateway.security import hash_password
from gateway.settings import Settings

# Synthetic test-only values; real secrets come from the environment.
TEST_SECRET = "synthetic-test-secret-not-for-real-use-0123456789"  # noqa: S105
TEST_PASSWORD = "synthetic-Passw0rd-for-tests"  # noqa: S105
TEST_MFA_KEY = Fernet.generate_key().decode()  # random per run, synthetic
os.environ.setdefault("SKYNET_JWT_SECRET", TEST_SECRET)
os.environ.setdefault("SKYNET_MFA_ENCRYPTION_KEY", TEST_MFA_KEY)
os.environ.setdefault("SKYNET_DATABASE_URL", "sqlite:///./unused-test.db")  # lazy, never opened


class World:
    def __init__(self, app: FastAPI, client: TestClient, settings: Settings) -> None:
        self.app, self.client, self.settings = app, client, settings

    def db(self) -> Session:
        session: Session = self.app.state.session_factory()
        return session


@pytest.fixture
def world(tmp_path: Path) -> Iterator[World]:
    settings = Settings(
        jwt_secret=SecretStr(TEST_SECRET),
        mfa_encryption_key=SecretStr(TEST_MFA_KEY),
        database_url=SecretStr(f"sqlite:///{tmp_path / 't.db'}"),
    )
    app = create_app(settings)
    Base.metadata.create_all(app.state.engine)

    @app.get("/t/users")
    def t_users(scope: TenantScope = Depends(get_scope)) -> list[str]:
        return [u.email for u in scope.db.scalars(scope.select(User))]

    admin_dep = Depends(require_role("admin"))

    @app.get("/t/admin-only")
    def t_admin(p: Principal = admin_dep) -> dict[str, str]:
        return {"role": p.role}

    w = World(app, TestClient(app), settings)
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
    yield w
    app.state.engine.dispose()


def login(w: World, email: str, password: str = TEST_PASSWORD) -> str:
    r = w.client.post("/auth/login", json={"email": email, "password": password})
    assert r.status_code == 200
    token: str = r.json()["access_token"]
    return token


def bearer(token: str) -> dict[str, str]:
    return {"Authorization": f"Bearer {token}"}
