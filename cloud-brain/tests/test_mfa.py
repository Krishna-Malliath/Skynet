from datetime import UTC, datetime, timedelta
from typing import Any
from urllib.parse import parse_qs, urlparse

import jwt
import pyotp
import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import select, update

from gateway import auth
from gateway.models import AuditLog, User
from gateway.security import create_mfa_token, create_token, decrypt_secret
from gateway.settings import Settings

from conftest import FROZEN_NOW, TEST_MFA_KEY, TEST_PASSWORD, TEST_SECRET, World, bearer, login

EMAIL = "admin@a.test"
PW = {"password": TEST_PASSWORD}


def _code(secret: str, steps_ahead: int = 0) -> str:
    return pyotp.TOTP(secret).at(FROZEN_NOW + 30 * steps_ahead)


def _wrong(secret: str) -> str:
    return str((int(_code(secret)) + 1) % 10**6).zfill(6)


def _secret_from(uri: str) -> str:
    return parse_qs(urlparse(uri).query)["secret"][0]


def _enroll(w: World, email: str = EMAIL) -> str:
    """Setup + verify with the current-step code; returns the raw TOTP secret."""
    h = bearer(login(w, email))
    r = w.client.post("/auth/mfa/setup", json=PW, headers=h)
    assert r.status_code == 200
    secret = _secret_from(r.json()["provisioning_uri"])
    v = w.client.post("/auth/mfa/verify", json={"code": _code(secret)}, headers=h)
    assert v.status_code == 200
    return secret


def _challenge(w: World, email: str = EMAIL) -> str:
    r = w.client.post("/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r.status_code == 200 and r.json()["mfa_required"] is True
    assert "access_token" not in r.json()
    token: str = r.json()["mfa_token"]
    return token


def _login_mfa(w: World, token: str, code: str) -> int:
    r = w.client.post("/auth/login/mfa", json={"mfa_token": token, "code": code})
    return int(r.status_code)


def _user(w: World, email: str = EMAIL) -> User:
    with w.db() as db:
        return db.scalars(select(User).where(User.email == email)).one()


def test_setup_requires_auth(world: World) -> None:
    assert world.client.post("/auth/mfa/setup", json=PW).status_code == 401
    assert world.client.post("/auth/mfa/verify", json={"code": "123456"}).status_code == 401


def test_setup_stores_encrypted_secret_not_enabled(world: World) -> None:
    h = bearer(login(world, EMAIL))
    uri = world.client.post("/auth/mfa/setup", json=PW, headers=h).json()["provisioning_uri"]
    secret = _secret_from(uri)
    assert uri.startswith("otpauth://totp/") and "SKYNET" in uri
    u = _user(world)
    assert u.mfa_enabled is False
    assert u.mfa_secret and u.mfa_secret != secret and secret not in u.mfa_secret
    assert decrypt_secret(world.settings, u.mfa_secret) == secret
    # Not enabled yet: login is still password-only.
    r = world.client.post("/auth/login", json={"email": EMAIL, "password": TEST_PASSWORD})
    assert "access_token" in r.json()


def test_enroll_and_login_happy_path(world: World) -> None:
    secret = _enroll(world)
    assert _user(world).mfa_enabled is True
    token = _challenge(world)
    r = world.client.post("/auth/login/mfa", json={"mfa_token": token, "code": _code(secret, 1)})
    assert r.status_code == 200
    me = world.client.get("/auth/me", headers=bearer(r.json()["access_token"]))
    assert me.status_code == 200 and me.json()["email"] == EMAIL
    with world.db() as db:
        actions = [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.created_at))]
    assert actions[-4:] == [
        "user.mfa_setup",
        "user.mfa_enabled",
        "user.login_mfa_challenge",
        "user.login",
    ]


def test_verify_wrong_code_rejected(world: World) -> None:
    h = bearer(login(world, EMAIL))
    uri = world.client.post("/auth/mfa/setup", json=PW, headers=h).json()["provisioning_uri"]
    r = world.client.post("/auth/mfa/verify", json={"code": _wrong(_secret_from(uri))}, headers=h)
    assert r.status_code == 400
    assert _user(world).mfa_enabled is False


def test_verify_without_setup_conflicts(world: World) -> None:
    h = bearer(login(world, EMAIL))
    r = world.client.post("/auth/mfa/verify", json={"code": "123456"}, headers=h)
    assert r.status_code == 409


def test_setup_after_enabled_refused(world: World) -> None:
    _enroll(world)
    u = _user(world)
    h = bearer(create_token(world.settings, u.id, u.org_id, u.role))
    assert world.client.post("/auth/mfa/setup", json=PW, headers=h).status_code == 409


def test_login_wrong_code_generic_401_and_audited(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    r = world.client.post("/auth/login/mfa", json={"mfa_token": token, "code": _wrong(secret)})
    assert r.status_code == 401 and r.json() == {"detail": "Invalid credentials"}
    with world.db() as db:
        failed = [a for a in db.scalars(select(AuditLog)) if a.action == "user.login_failed"]
    assert len(failed) == 1 and failed[0].meta == {"stage": "mfa"}


def test_replayed_code_rejected(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    # The code used to enable MFA cannot be replayed at login.
    assert _login_mfa(world, token, _code(secret)) == 401
    # A fresh next-step code works exactly once.
    assert _login_mfa(world, token, _code(secret, 1)) == 200
    assert _login_mfa(world, token, _code(secret, 1)) == 401


def test_mfa_token_not_accepted_as_bearer(world: World) -> None:
    _enroll(world)
    token = _challenge(world)
    assert world.client.get("/auth/me", headers=bearer(token)).status_code == 401


def test_access_token_not_accepted_on_login_mfa(world: World) -> None:
    secret = _enroll(world)
    access = login(world, "viewer@a.test")
    assert _login_mfa(world, access, _code(secret, 1)) == 401


def test_expired_mfa_token_rejected(world: World) -> None:
    secret = _enroll(world)
    u = _user(world)
    token = create_mfa_token(world.settings, u.id, u.org_id, ttl_seconds=-10)
    assert _login_mfa(world, token, _code(secret, 1)) == 401


def test_mfa_token_lifetime_is_five_minutes(world: World) -> None:
    _enroll(world)
    claims = jwt.decode(_challenge(world), TEST_SECRET, algorithms=["HS256"])
    assert claims["typ"] == "mfa" and claims["exp"] - claims["iat"] == 300


def test_login_without_mfa_unchanged(world: World) -> None:
    r = world.client.post("/auth/login", json={"email": "viewer@a.test", "password": TEST_PASSWORD})
    assert r.status_code == 200 and set(r.json()) == {"access_token", "refresh_token", "token_type"}


def test_secret_and_codes_never_in_audit(world: World) -> None:
    secret = _enroll(world)
    _login_mfa(world, _challenge(world), _code(secret, 1))
    with world.db() as db:
        rows = list(db.scalars(select(AuditLog)))
    dump = str([(a.action, a.meta, a.resource_type, a.user_agent) for a in rows])
    assert secret not in dump and _code(secret, 1) not in dump


def test_mfa_key_required_valid_and_not_placeholder(monkeypatch: pytest.MonkeyPatch) -> None:
    jwt_secret, db_url = SecretStr(TEST_SECRET), SecretStr("sqlite://")
    monkeypatch.delenv("SKYNET_MFA_ENCRYPTION_KEY", raising=False)
    with pytest.raises(ValidationError):
        Settings(jwt_secret=jwt_secret, database_url=db_url)
    with pytest.raises(ValidationError):
        Settings(jwt_secret=jwt_secret, database_url=db_url, mfa_encryption_key=SecretStr("x" * 44))
    placeholder = SecretStr("CHANGE_ME_synthetic_placeholder_min_32_chars")
    with pytest.raises(ValidationError, match="placeholder"):
        Settings(
            env="prod", jwt_secret=jwt_secret, database_url=db_url, mfa_encryption_key=placeholder
        )
    ok = Settings(
        jwt_secret=jwt_secret, database_url=db_url, mfa_encryption_key=SecretStr(TEST_MFA_KEY)
    )
    assert ok.env == "dev"


def _setup(w: World, h: dict[str, str], password: str = TEST_PASSWORD) -> Any:
    return w.client.post("/auth/mfa/setup", json={"password": password}, headers=h)


def _actions(w: World) -> list[str]:
    with w.db() as db:
        return [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.created_at))]


def test_lockout_after_five_wrong_codes(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    wrong = world.client.post(
        "/auth/login/mfa", json={"mfa_token": token, "code": _wrong(secret)}
    )
    for _ in range(4):
        assert _login_mfa(world, token, _wrong(secret)) == 401
    u = _user(world)
    assert u.mfa_failed_count == 5 and u.mfa_locked_until is not None
    # The correct code is refused while locked, with the same body as a wrong code.
    locked = world.client.post(
        "/auth/login/mfa", json={"mfa_token": token, "code": _code(secret, 1)}
    )
    assert locked.status_code == 401 and locked.json() == wrong.json()
    # A fresh mfa_token does not bypass the per-user lock.
    assert _login_mfa(world, _challenge(world), _code(secret, 1)) == 401


def test_verify_locks_after_five_wrong_codes(world: World) -> None:
    h = bearer(login(world, EMAIL))
    secret = _secret_from(_setup(world, h).json()["provisioning_uri"])
    for _ in range(5):
        assert (
            world.client.post("/auth/mfa/verify", json={"code": _wrong(secret)}, headers=h)
        ).status_code == 400
    assert _user(world).mfa_locked_until is not None
    ok = world.client.post("/auth/mfa/verify", json={"code": _code(secret)}, headers=h)
    assert ok.status_code == 400 and _user(world).mfa_enabled is False


def test_success_resets_failure_counter(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    assert _login_mfa(world, token, _wrong(secret)) == 401
    assert _login_mfa(world, token, _wrong(secret)) == 401
    assert _user(world).mfa_failed_count == 2
    assert _login_mfa(world, token, _code(secret, 1)) == 200
    u = _user(world)
    assert u.mfa_failed_count == 0 and u.mfa_locked_until is None


def test_mfa_token_single_use(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    assert _login_mfa(world, token, _code(secret, 1)) == 200
    # Clear the TOTP replay guard so only the burned jti can refuse the second use.
    with world.db() as db:
        db.execute(update(User).values(mfa_last_step=None))
        db.commit()
    assert _login_mfa(world, token, _code(secret, 1)) == 401


def test_setup_requires_correct_password_and_is_audited(world: World) -> None:
    h = bearer(login(world, EMAIL))
    assert world.client.post("/auth/mfa/setup", headers=h).status_code == 422
    r = _setup(world, h, "wrong-synthetic-password")
    assert r.status_code == 403 and "provisioning_uri" not in r.text
    assert _user(world).mfa_secret is None
    assert _actions(world)[-1] == "user.mfa_setup_failed"
    with world.db() as db:
        dump = str([a.meta for a in db.scalars(select(AuditLog))])
    assert "wrong-synthetic-password" not in dump and TEST_PASSWORD not in dump


def test_setup_with_password_works_and_is_no_store(world: World) -> None:
    r = _setup(world, bearer(login(world, EMAIL)))
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    assert _actions(world)[-1] == "user.mfa_setup"


def test_pending_secret_restart_requires_password(world: World) -> None:
    h = bearer(login(world, EMAIL))
    first = _setup(world, h).json()["provisioning_uri"]
    before = _user(world).mfa_secret
    assert _setup(world, h, "wrong-synthetic-password").status_code == 403
    assert _user(world).mfa_secret == before  # pending secret untouched
    second = _setup(world, h).json()["provisioning_uri"]
    assert _secret_from(second) != _secret_from(first) and _user(world).mfa_secret != before


def test_setup_does_not_reset_last_step(world: World) -> None:
    h = bearer(login(world, EMAIL))
    _setup(world, h)
    step = FROZEN_NOW // 30
    with world.db() as db:
        db.execute(update(User).values(mfa_last_step=step))
        db.commit()
    secret = _secret_from(_setup(world, h).json()["provisioning_uri"])
    assert _user(world).mfa_last_step == step
    v = world.client.post("/auth/mfa/verify", json={"code": _code(secret)}, headers=h)
    assert v.status_code == 400  # a code from an already-burned step is still a replay


def test_verify_enables_and_burns_step_together(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    h = bearer(login(world, EMAIL))
    secret = _secret_from(_setup(world, h).json()["provisioning_uri"])
    real_audit = auth.audit

    def boom(*args: Any, **kwargs: Any) -> None:
        if args[2] == "user.mfa_enabled":
            raise RuntimeError("simulated failure before commit")
        real_audit(*args, **kwargs)

    monkeypatch.setattr(auth, "audit", boom)
    with pytest.raises(RuntimeError):
        world.client.post("/auth/mfa/verify", json={"code": _code(secret)}, headers=h)
    u = _user(world)  # neither half persisted
    assert u.mfa_enabled is False and u.mfa_last_step is None
    monkeypatch.setattr(auth, "audit", real_audit)
    ok = world.client.post("/auth/mfa/verify", json={"code": _code(secret)}, headers=h)
    u = _user(world)
    assert ok.status_code == 200 and u.mfa_enabled is True and u.mfa_last_step is not None


def _set_lock(w: World, count: int, minutes: int) -> None:
    with w.db() as db:
        until = datetime.now(UTC) + timedelta(minutes=minutes)
        db.execute(update(User).values(mfa_failed_count=count, mfa_locked_until=until))
        db.commit()


def test_reservations_cap_at_five_without_evaluating_code(world: World) -> None:
    # Parallel requests are simulated by N reservations before any outcome is recorded; the
    # atomic UPDATE is what a real race hits (SQLite serialises writers, so true threads add
    # nothing here; Postgres row-lock behaviour is not exercised).
    secret = _enroll(world)
    uid = _user(world).id
    results = []
    for _ in range(8):
        with world.db() as db:
            results.append(auth._mfa_reserve(db, db.get(User, uid)))  # type: ignore[arg-type]
    assert results == [(True, False)] * 4 + [(True, True)] + [(False, False)] * 3
    u = _user(world)
    assert u.mfa_failed_count == 5 and u.mfa_locked_until is not None
    # Even the correct code is refused without evaluation: step is not burned, count not bumped.
    step = u.mfa_last_step
    assert _login_mfa(world, _challenge(world), _code(secret, 1)) == 401
    u = _user(world)
    assert u.mfa_failed_count == 5 and u.mfa_last_step == step


def test_lock_expiry_decays_counter(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    _set_lock(world, 5, -1)  # lock already expired
    assert _login_mfa(world, token, _wrong(secret)) == 401
    u = _user(world)
    assert u.mfa_failed_count == 1 and u.mfa_locked_until is None  # not relocked
    assert "user.mfa_locked" not in _actions(world)


def test_correct_code_after_lock_expiry_succeeds(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    _set_lock(world, 5, -1)
    assert _login_mfa(world, token, _code(secret, 1)) == 200
    u = _user(world)
    assert u.mfa_failed_count == 0 and u.mfa_locked_until is None


def test_lock_audit_actions(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    for _ in range(5):
        assert _login_mfa(world, token, _wrong(secret)) == 401
    assert _login_mfa(world, token, _wrong(secret)) == 401  # rejected by the lock
    actions = _actions(world)
    assert actions.count("user.mfa_locked") == 1
    assert actions.count("user.mfa_attempt_while_locked") == 1
    assert actions.count("user.login_failed") == 5
    with world.db() as db:
        dump = str([a.meta for a in db.scalars(select(AuditLog))])
    assert _wrong(secret) not in dump and secret not in dump


def test_locked_response_identical_to_wrong_code(world: World) -> None:
    secret = _enroll(world)
    token = _challenge(world)
    wrong = world.client.post("/auth/login/mfa", json={"mfa_token": token, "code": _wrong(secret)})
    _set_lock(world, 5, 15)
    locked = world.client.post("/auth/login/mfa", json={"mfa_token": token, "code": _wrong(secret)})
    assert (locked.status_code, locked.json()) == (wrong.status_code, wrong.json())


def test_verify_does_not_count_while_locked(world: World) -> None:
    h = bearer(login(world, EMAIL))
    secret = _secret_from(_setup(world, h).json()["provisioning_uri"])
    _set_lock(world, 5, 15)
    for code in (_wrong(secret), _code(secret)):
        r = world.client.post("/auth/mfa/verify", json={"code": code}, headers=h)
        assert r.status_code == 400
    u = _user(world)
    assert u.mfa_failed_count == 5 and u.mfa_enabled is False
    assert _actions(world).count("user.mfa_attempt_while_locked") == 2
