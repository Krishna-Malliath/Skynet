import uuid
from pathlib import Path

import jwt
import pytest
from fastapi.testclient import TestClient
from pydantic import SecretStr, ValidationError
from sqlalchemy import create_engine, select

from gateway.app import create_app
from gateway.auth import TenantScope
from gateway.models import AuditLog, Organization, User
from gateway.security import create_token
from gateway.settings import Settings

from conftest import TEST_PASSWORD, TEST_SECRET, World, bearer, login


def _audit(w: World) -> list[AuditLog]:
    with w.db() as db:
        return list(db.scalars(select(AuditLog)))


def test_login_success(world: World) -> None:
    token = login(world, "admin@a.test")
    claims = jwt.decode(token, TEST_SECRET, algorithms=["HS256"])
    assert claims["role"] == "admin" and claims["sub"] and claims["org_id"]
    assert claims["exp"] - claims["iat"] == 15 * 60
    me = world.client.get("/auth/me", headers=bearer(token))
    assert me.status_code == 200 and me.json()["email"] == "admin@a.test"
    rows = _audit(world)
    assert [r.action for r in rows] == ["user.login"]
    assert token not in str(rows[0].meta) and TEST_PASSWORD not in str(rows[0].meta)


def test_wrong_password_and_unknown_email_look_identical(world: World) -> None:
    bad_pw = world.client.post(
        "/auth/login", json={"email": "admin@a.test", "password": "wrong-synthetic"}
    )
    unknown = world.client.post(
        "/auth/login", json={"email": "nobody@a.test", "password": "wrong-synthetic"}
    )
    assert bad_pw.status_code == unknown.status_code == 401
    assert bad_pw.json() == unknown.json() == {"detail": "Invalid credentials"}
    rows = _audit(world)
    assert [r.action for r in rows] == ["user.login_failed"] * 2
    assert rows[0].user_id is not None and rows[1].user_id is None


def test_me_requires_token(world: World) -> None:
    assert world.client.get("/auth/me").status_code == 401


def test_expired_token_rejected(world: World) -> None:
    with world.db() as db:
        u = db.scalars(select(User).where(User.email == "admin@a.test")).one()
        token = create_token(world.settings, u.id, u.org_id, u.role, ttl_seconds=-10)
    assert world.client.get("/auth/me", headers=bearer(token)).status_code == 401


def test_tampered_token_rejected(world: World) -> None:
    good_a = login(world, "viewer@a.test")
    good_b = login(world, "admin@b.test")
    # Wrong signing key.
    with world.db() as db:
        u = db.scalars(select(User).where(User.email == "admin@a.test")).one()
        forged = jwt.encode(
            {"sub": str(u.id), "org_id": str(u.org_id), "role": "admin", "exp": 4102444800},
            "synthetic-attacker-key-0123456789abcdef",
            algorithm="HS256",
        )
    # Payload swapped to another user's claims, original signature kept.
    h, _, sig = good_a.split(".")
    swapped = ".".join([h, good_b.split(".")[1], sig])
    for t in (forged, swapped, "not-a-jwt"):
        assert world.client.get("/auth/me", headers=bearer(t)).status_code == 401


def test_missing_secret_fails_fast(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SKYNET_JWT_SECRET", raising=False)
    with pytest.raises(ValidationError):
        Settings()


def test_tenant_isolation(world: World) -> None:
    token = login(world, "admin@a.test")
    r = world.client.get("/t/users", headers=bearer(token))
    assert sorted(r.json()) == ["admin@a.test", "viewer@a.test"]  # no org B rows
    # Direct-object-reference: org A scope cannot fetch an org B user by id.
    with world.db() as db:
        b = db.scalars(select(User).where(User.email == "admin@b.test")).one()
        a = db.scalars(select(User).where(User.email == "admin@a.test")).one()
        scope = TenantScope(db, a.org_id)
        assert db.scalars(scope.select(User).where(User.id == b.id)).first() is None


def test_role_check(world: World) -> None:
    viewer = login(world, "viewer@a.test")
    admin = login(world, "admin@a.test")
    assert world.client.get("/t/admin-only", headers=bearer(viewer)).status_code == 403
    assert world.client.get("/t/admin-only", headers=bearer(admin)).status_code == 200


def _ids(w: World, email: str) -> tuple[str, str]:
    with w.db() as db:
        u = db.scalars(select(User).where(User.email == email)).one()
        return str(u.id), str(u.org_id)


def _forge(
    w: World,
    email: str,
    *,
    key: str = TEST_SECRET,
    alg: str = "HS256",
    drop: tuple[str, ...] = (),
) -> str:
    sub, org = _ids(w, email)
    claims: dict[str, object] = {"sub": sub, "org_id": org, "role": "admin", "exp": 4102444800}
    for name in drop:
        del claims[name]
    return jwt.encode(claims, key, algorithm=alg)


def _deactivate_org(w: World, email: str) -> None:
    with w.db() as db:
        org = db.get(Organization, uuid.UUID(_ids(w, email)[1]))
        assert org is not None
        org.is_active = False
        db.commit()


def _me(w: World, token: str) -> int:
    return int(w.client.get("/auth/me", headers=bearer(token)).status_code)


def test_alg_none_rejected(world: World) -> None:
    assert _me(world, _forge(world, "admin@a.test", key="", alg="none")) == 401


def test_hs384_rejected(world: World) -> None:
    assert _me(world, _forge(world, "admin@a.test", alg="HS384")) == 401


@pytest.mark.parametrize("claim", ["exp", "sub", "org_id"])
def test_token_missing_required_claim_rejected(world: World, claim: str) -> None:
    assert _me(world, _forge(world, "admin@a.test", drop=(claim,))) == 401


def test_short_secret_rejected() -> None:
    with pytest.raises(ValidationError):
        Settings(jwt_secret=SecretStr("short"), database_url=SecretStr("sqlite://"))


def test_placeholder_secret_rejected_outside_dev() -> None:
    secret = SecretStr("CHANGE_ME_synthetic_placeholder_min_32_chars")
    with pytest.raises(ValidationError):
        Settings(env="prod", jwt_secret=secret, database_url=SecretStr("sqlite://"))
    assert Settings(env="dev", jwt_secret=secret, database_url=SecretStr("sqlite://"))


def test_deactivated_user_token_rejected(world: World) -> None:
    token = login(world, "viewer@a.test")
    assert _me(world, token) == 200
    with world.db() as db:
        db.scalars(select(User).where(User.email == "viewer@a.test")).one().is_active = False
        db.commit()
    assert _me(world, token) == 401


def test_deactivated_org_token_rejected(world: World) -> None:
    token = login(world, "viewer@a.test")
    _deactivate_org(world, "viewer@a.test")
    assert _me(world, token) == 401


def test_token_org_mismatch_rejected(world: World) -> None:
    sub, _ = _ids(world, "admin@a.test")
    _, other_org = _ids(world, "admin@b.test")
    token = jwt.encode(
        {"sub": sub, "org_id": other_org, "role": "admin", "exp": 4102444800},
        TEST_SECRET,
        algorithm="HS256",
    )
    assert _me(world, token) == 401


def test_role_demotion_enforced_from_db(world: World) -> None:
    token = login(world, "admin@a.test")
    assert world.client.get("/t/admin-only", headers=bearer(token)).status_code == 200
    with world.db() as db:
        db.scalars(select(User).where(User.email == "admin@a.test")).one().role = "viewer"
        db.commit()
    assert world.client.get("/t/admin-only", headers=bearer(token)).status_code == 403


def test_inactive_user_and_org_login_same_generic_401(world: World) -> None:
    with world.db() as db:
        db.scalars(select(User).where(User.email == "viewer@a.test")).one().is_active = False
        db.commit()
    _deactivate_org(world, "admin@b.test")
    creds = {"password": TEST_PASSWORD}
    bad = world.client.post("/auth/login", json={"email": "viewer@a.test", **creds})
    org = world.client.post("/auth/login", json={"email": "admin@b.test", **creds})
    assert bad.status_code == org.status_code == 401
    assert bad.json() == org.json() == {"detail": "Invalid credentials"}


def test_oversized_login_fields_rejected_not_500(world: World) -> None:
    long_email = world.client.post(
        "/auth/login", json={"email": "a" * 250 + "@a.test", "password": "x"}
    )
    long_pw = world.client.post(
        "/auth/login", json={"email": "admin@a.test", "password": "x" * 257}
    )
    assert long_email.status_code == long_pw.status_code == 422


def test_readyz_ok(world: World) -> None:
    r = world.client.get("/readyz")
    assert r.status_code == 200 and r.json() == {"status": "ok"}


def test_readyz_503_when_redis_down(world: World) -> None:
    assert world.server is not None
    world.server.connected = False
    r = world.client.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "unavailable"}


def test_readyz_503_when_redis_too_old(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    assert world.redis is not None
    monkeypatch.setattr(world.redis, "info", lambda *a, **k: {"redis_version": "6.2.14"})
    r = world.client.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "unavailable"}


def test_readyz_503_when_db_down(world: World, tmp_path: Path) -> None:
    world.app.state.engine = create_engine(f"sqlite:///{tmp_path / 'missing-dir' / 'x.db'}")
    r = world.client.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "unavailable"}


def test_docs_only_in_dev(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr("gateway.app.enforce", lambda *a, **k: None)  # weak test settings
    assert world.client.get("/openapi.json").status_code == 200  # env defaults to dev
    key = SecretStr("A" * 43 + "=")  # prod must be able to sign
    upd = {"env": "prod", "rule_signing_key": key, "rule_signing_key_id": "k"}
    prod = create_app(world.settings.model_copy(update=upd), world.app.state.limiter)
    c = TestClient(prod)
    assert [c.get(p).status_code for p in ("/docs", "/redoc", "/openapi.json")] == [404] * 3
    assert c.get("/healthz").status_code == 200
    prod.state.engine.dispose()
