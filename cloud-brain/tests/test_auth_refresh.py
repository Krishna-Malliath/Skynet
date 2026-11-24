import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pytest
from alembic import command
from alembic.config import Config
from pydantic import SecretStr
from sqlalchemy import create_engine, inspect, select, update
from sqlalchemy.exc import OperationalError

import gateway.auth as auth
from gateway.app import create_app
from gateway.auth import purge_expired_refresh_tokens
from gateway.models import AuditLog, AuthSession, RefreshToken, User
from gateway.security import create_token
from gateway.settings import Settings

from conftest import TEST_PASSWORD, TEST_SECRET, World, _build, bearer


def _login(w: World, email: str = "admin@a.test") -> dict[str, Any]:
    r = w.client.post("/auth/login", json={"email": email, "password": TEST_PASSWORD})
    assert r.status_code == 200
    body: dict[str, Any] = r.json()
    return body


def _refresh(w: World, token: str) -> Any:
    return w.client.post("/auth/refresh", json={"refresh_token": token})


def _me(w: World, access: str) -> int:
    return int(w.client.get("/auth/me", headers=bearer(access)).status_code)


def _actions(w: World) -> list[str]:
    return [a.action for a in w.rows(select(AuditLog))]


def _age_used(w: World, seconds: float) -> None:
    """Pretend every used token was used `seconds` ago (grace window tests)."""
    with w.db() as db:
        db.execute(
            update(RefreshToken)
            .where(RefreshToken.used_at.is_not(None))
            .values(used_at=datetime.now(UTC) - timedelta(seconds=seconds))
        )
        db.commit()


def test_login_returns_refresh_token_and_sid_no_store(world: World) -> None:
    r = world.client.post(
        "/auth/login", json={"email": "admin@a.test", "password": TEST_PASSWORD}
    )
    assert r.headers["cache-control"] == "no-store"
    body = r.json()
    claims = jwt.decode(body["access_token"], TEST_SECRET, algorithms=["HS256"])
    sess = world.rows(select(AuthSession))
    assert len(sess) == 1 and claims["sid"] == str(sess[0].id)
    assert body["refresh_token"].startswith("rt_") and len(body["refresh_token"]) < 128


def test_rotation_old_token_dies_new_works(world: World) -> None:
    first = _login(world)
    r = _refresh(world, first["refresh_token"])
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    second = r.json()
    assert second["refresh_token"] != first["refresh_token"]
    assert _me(world, second["access_token"]) == 200
    assert _refresh(world, second["refresh_token"]).status_code == 200  # chain continues
    assert _refresh(world, first["refresh_token"]).status_code == 401  # old one is dead


def test_reuse_revokes_family_and_audits(world: World) -> None:
    first = _login(world)
    second = _refresh(world, first["refresh_token"]).json()
    _age_used(world, 60)  # outside the grace window: strict
    bad = _refresh(world, first["refresh_token"])  # replay of the rotated-away token
    assert bad.status_code == 401 and bad.json() == {"detail": "Invalid credentials"}
    assert _refresh(world, second["refresh_token"]).status_code == 401  # newest is dead too
    assert _me(world, second["access_token"]) == 401  # and so is its access token
    rows = [a for a in world.rows(select(AuditLog)) if a.action.startswith("auth.refresh_")]
    # a used token = reuse; the later replay of a dead family is only informational
    assert [(r.action, (r.meta or {})["reason"]) for r in rows] == [
        ("auth.refresh_reuse", "reuse"), ("auth.refresh_denied", "revoked")
    ]
    assert first["refresh_token"] not in str(rows[0].meta)


def test_unknown_malformed_and_oversized_tokens_generic(world: World) -> None:
    for t in ("rt_nope", "x" * 100):
        r = _refresh(world, t)
        assert r.status_code == 401 and r.json() == {"detail": "Invalid credentials"}
    assert _refresh(world, "x" * 129).status_code == 422
    assert _refresh(world, "").status_code == 422


def test_concurrent_double_refresh_only_one_wins(world: World) -> None:
    tok = _login(world)["refresh_token"]
    codes: list[int] = []
    gate = threading.Barrier(2)

    def go() -> None:
        gate.wait()
        try:
            codes.append(_refresh(world, tok).status_code)
        except Exception:  # noqa: BLE001 - SQLite "database is locked" under real threads
            codes.append(-1)

    ts = [threading.Thread(target=go) for _ in range(2)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    if -1 in codes:
        pytest.skip("SQLite lock contention; the deterministic interleave covers the claim")
    assert sorted(codes) == [200, 401]  # smoke test; deterministic interleave tests below


def test_lost_claim_race_is_treated_as_reuse(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """Deterministic interleave: a rival consumes the token after the handler loaded it."""
    tok = _login(world)["refresh_token"]
    lim = world.app.state.limiter
    real = lim.subject

    fired = {"done": False}

    def subject(value: str) -> str:  # first call: between the token lookup and the claim UPDATE
        if not fired["done"]:
            fired["done"] = True
            with world.db() as db:
                db.execute(update(RefreshToken).values(used_at=datetime.now(UTC)))
                db.commit()
        return str(real(value))

    monkeypatch.setattr(lim, "subject", subject)
    assert _refresh(world, tok).status_code == 401
    assert all(s.revoked_at is not None for s in world.rows(select(AuthSession)))
    assert "auth.refresh_reuse" in _actions(world)


def test_expired_refresh_token_and_session(world: World) -> None:
    a, b = _login(world)["refresh_token"], _login(world, "viewer@a.test")["refresh_token"]
    past = datetime.now(UTC) - timedelta(seconds=5)
    with world.db() as db:
        rt = db.scalars(select(RefreshToken).join(User, User.id == RefreshToken.user_id)
                        .where(User.email == "admin@a.test")).one()
        rt.expires_at = past  # idle timeout
        sess = db.scalars(select(AuthSession).where(AuthSession.user_id != rt.user_id)).one()
        sess.expires_at = past  # absolute lifetime
        db.commit()
    assert _refresh(world, a).status_code == 401
    assert _refresh(world, b).status_code == 401


def test_idle_and_absolute_lifetimes_follow_settings(world: World) -> None:
    _login(world)
    sess = world.rows(select(AuthSession))[0]
    tok = world.rows(select(RefreshToken))[0]
    day = timedelta(days=1)
    assert abs((tok.expires_at.replace(tzinfo=UTC) - tok.issued_at.replace(tzinfo=UTC)) - day) < (
        timedelta(seconds=5)
    )
    life = sess.expires_at.replace(tzinfo=UTC) - sess.created_at.replace(tzinfo=UTC)
    assert abs(life - timedelta(days=7)) < timedelta(seconds=5)


def test_logout_revokes_family_and_access_token(world: World) -> None:
    tok = _login(world)
    h = bearer(tok["access_token"])
    assert world.client.post("/auth/logout", headers=h).json() == {"logged_out": True}
    assert _me(world, tok["access_token"]) == 401  # sid check denies the live access token
    assert _refresh(world, tok["refresh_token"]).status_code == 401
    assert "auth.logout" in _actions(world)


def test_logout_all_revokes_every_session_of_user_only(world: World) -> None:
    s1, s2 = _login(world), _login(world)
    other = _login(world, "viewer@a.test")
    r = world.client.post("/auth/logout-all", headers=bearer(s1["access_token"]))
    assert r.json() == {"revoked": 2}
    for s in (s1, s2):
        assert _me(world, s["access_token"]) == 401
        assert _refresh(world, s["refresh_token"]).status_code == 401
    assert _me(world, other["access_token"]) == 200
    assert _refresh(world, other["refresh_token"]).status_code == 200


def test_logout_requires_bearer(world: World) -> None:
    assert world.client.post("/auth/logout").status_code == 401
    assert world.client.post("/auth/logout-all").status_code == 401


def test_inactive_user_refused_and_family_revoked(world: World) -> None:
    tok = _login(world, "viewer@a.test")
    with world.db() as db:
        db.scalars(select(User).where(User.email == "viewer@a.test")).one().is_active = False
        db.commit()
    assert _refresh(world, tok["refresh_token"]).status_code == 401
    assert all(s.revoked_at is not None for s in world.rows(select(AuthSession)))


def test_role_change_reflected_in_new_access_token(world: World) -> None:
    tok = _login(world, "admin@a.test")
    with world.db() as db:
        db.scalars(select(User).where(User.email == "admin@a.test")).one().role = "viewer"
        db.commit()
    new = _refresh(world, tok["refresh_token"]).json()
    claims = jwt.decode(new["access_token"], TEST_SECRET, algorithms=["HS256"])
    assert claims["role"] == "viewer"
    assert world.client.get("/t/admin-only", headers=bearer(new["access_token"])).status_code == 403


def test_mfa_state_change_forces_relogin(world: World) -> None:
    tok = _login(world)
    with world.db() as db:
        db.scalars(select(User).where(User.email == "admin@a.test")).one().mfa_enabled = True
        db.commit()
    assert _refresh(world, tok["refresh_token"]).status_code == 401


def test_org_isolation_tokens_bound_to_their_user(world: World) -> None:
    a, b = _login(world, "admin@a.test"), _login(world, "admin@b.test")
    ra = jwt.decode(_refresh(world, a["refresh_token"]).json()["access_token"], TEST_SECRET,
                    algorithms=["HS256"])
    rb = jwt.decode(_refresh(world, b["refresh_token"]).json()["access_token"], TEST_SECRET,
                    algorithms=["HS256"])
    assert ra["org_id"] != rb["org_id"] and ra["sub"] != rb["sub"]
    # An access token of org B paired with a session id of org A is refused.
    sess_a = world.rows(select(AuthSession).where(AuthSession.org_id == uuid.UUID(ra["org_id"])))[0]
    with world.db() as db:
        ub = db.get(User, uuid.UUID(rb["sub"]))
        assert ub is not None
        forged = create_token(world.settings, ub.id, ub.org_id, ub.role, sid=sess_a.id)
    assert _me(world, forged) == 401


def test_only_hashes_stored_no_plaintext_anywhere(world: World) -> None:
    tok = _login(world)
    new = _refresh(world, tok["refresh_token"]).json()
    _age_used(world, 60)
    _refresh(world, tok["refresh_token"])  # reuse -> audit row
    dump = str([(r.token_hash, r.id, r.replaced_by) for r in world.rows(select(RefreshToken))])
    dump += str([(a.action, a.meta, a.user_agent) for a in world.rows(select(AuditLog))])
    for raw in (tok["refresh_token"], new["refresh_token"]):
        assert raw not in dump and raw[3:] not in dump
    assert all(len(r.token_hash) == 64 for r in world.rows(select(RefreshToken)))


def test_sidless_default_off_and_logout_400_when_allowed(world: World) -> None:
    assert Settings.model_fields["allow_sidless_access_tokens"].default is False
    with world.db() as db:
        u = db.scalars(select(User).where(User.email == "admin@a.test")).one()
        old = create_token(world.settings, u.id, u.org_id, u.role)
    r = world.client.post("/auth/logout", headers=bearer(old))  # allowed in the fixture
    assert r.status_code == 400 and r.json() == {"detail": "No session to revoke"}


def test_pre_deploy_sidless_token_accepted_until_disabled(world: World) -> None:
    with world.db() as db:
        u = db.scalars(select(User).where(User.email == "admin@a.test")).one()
        old = create_token(world.settings, u.id, u.org_id, u.role)  # no sid, like pre-0013
    assert _me(world, old) == 200
    world.app.state.settings = world.settings.model_copy(
        update={"allow_sidless_access_tokens": False}
    )
    assert _me(world, old) == 401


def test_refresh_ip_rate_limit_429_and_redis_down_503(db_url: str) -> None:
    for w in _build(db_url, rate_refresh_ip_per_minute=2, rate_ip_per_minute=1000,
                    rate_fail_limit=1000, rate_fail_global_limit=10_000):
        assert [_refresh(w, "rt_x").status_code for _ in range(3)] == [401, 401, 429]
        assert w.server is not None
        w.server.connected = False
        r = _refresh(w, "rt_x")
        assert r.status_code == 503 and r.json() == {"detail": "Service unavailable"}


def test_refresh_family_rate_limit(db_url: str) -> None:
    for w in _build(db_url, rate_refresh_family_per_minute=2, rate_ip_per_minute=1000,
                    rate_fail_limit=1000, rate_fail_global_limit=10_000):
        tok = _login(w)["refresh_token"]
        codes = []
        for _ in range(3):
            r = _refresh(w, tok)
            codes.append(r.status_code)
            if r.status_code == 200:
                tok = r.json()["refresh_token"]
        assert codes == [200, 200, 429]
        assert "Retry-After" in r.headers


def test_purge_expired(world: World) -> None:
    _login(world)
    _login(world, "viewer@a.test")
    now = datetime.now(UTC)
    with world.db() as db:
        s = db.scalars(select(AuthSession)).first()
        assert s is not None
        s.expires_at = now - timedelta(minutes=1)
        for t in db.scalars(select(RefreshToken).where(RefreshToken.family_id == s.id)):
            t.expires_at = now - timedelta(minutes=1)
        db.commit()
    with world.db() as db:
        assert purge_expired_refresh_tokens(db, now) == 2
    assert len(world.rows(select(AuthSession))) == 1
    assert len(world.rows(select(RefreshToken))) == 1


def test_migration_0013(db_url: str) -> None:
    root = __import__("pathlib").Path(__file__).resolve().parents[1]
    cfg = Config(str(root / "alembic.ini"))
    cfg.set_main_option("script_location", str(root / "alembic"))
    cfg.attributes["url"] = db_url
    command.upgrade(cfg, "0012")
    command.upgrade(cfg, "0013")
    engine = create_engine(db_url)
    try:
        names = set(inspect(engine).get_table_names())
        assert {"auth_sessions", "refresh_tokens"} <= names
        for table, col in (("refresh_tokens", "user_id"), ("refresh_tokens", "org_id"),
                           ("auth_sessions", "user_id"), ("auth_sessions", "org_id")):
            assert any(i["column_names"] == [col] for i in inspect(engine).get_indexes(table))
        uniq = inspect(engine).get_unique_constraints("refresh_tokens")
        idx = inspect(engine).get_indexes("refresh_tokens")
        assert any(c["column_names"] == ["token_hash"] for c in uniq) or any(
            i["column_names"] == ["token_hash"] and i["unique"] for i in idx
        )
    finally:
        engine.dispose()
    command.downgrade(cfg, "0012")


def test_no_store_on_every_auth_response(db_url: str) -> None:
    for w in _build(db_url, rate_refresh_ip_per_minute=1, rate_ip_per_minute=1000,
                    rate_fail_limit=1000, rate_fail_global_limit=10_000):
        bad = _refresh(w, "rt_nope")
        assert bad.status_code == 401
        invalid = w.client.post("/auth/refresh", json={"refresh_token": ""})
        assert invalid.status_code == 422
        throttled = _refresh(w, "rt_nope")
        assert throttled.status_code == 429
        no_creds = w.client.get("/auth/me")
        assert no_creds.status_code == 401
        for r in (bad, invalid, throttled, no_creds):
            assert r.headers["cache-control"] == "no-store"
        assert w.client.get("/healthz").headers.get("cache-control") != "no-store"


def test_replay_of_dead_token_audited_once(world: World) -> None:
    tok = _login(world)
    world.client.post("/auth/logout", headers=bearer(tok["access_token"]))
    codes = [_refresh(world, tok["refresh_token"]).status_code for _ in range(4)]
    assert codes == [401] * 4
    denied = [a for a in world.rows(select(AuditLog)) if a.action == "auth.refresh_denied"]
    assert len(denied) == 1 and (denied[0].meta or {})["reason"] == "revoked"


def test_family_limit_applies_before_revoked_branch(db_url: str) -> None:
    for w in _build(db_url, rate_refresh_family_per_minute=2, rate_ip_per_minute=1000,
                    rate_fail_limit=1000, rate_fail_global_limit=10_000):
        tok = _login(w)
        w.client.post("/auth/logout", headers=bearer(tok["access_token"]))
        codes = [_refresh(w, tok["refresh_token"]).status_code for _ in range(3)]
        assert codes == [401, 401, 429]


def test_grace_window_lost_response_keeps_family(world: World) -> None:
    first = _login(world)
    second = _refresh(world, first["refresh_token"]).json()
    r = _refresh(world, first["refresh_token"])  # client never got `second`: retries
    assert r.status_code == 401 and r.json() == {"detail": "Invalid credentials"}
    assert _me(world, second["access_token"]) == 200  # family alive
    assert _refresh(world, second["refresh_token"]).status_code == 200
    acts = _actions(world)
    assert "auth.refresh_reuse" not in acts and "auth.refresh_denied" in acts
    rows = [a for a in world.rows(select(AuditLog)) if a.action == "auth.refresh_denied"]
    assert (rows[0].meta or {})["reason"] == "grace"


def test_grace_boundary(world: World) -> None:
    g = world.settings.refresh_grace_seconds
    first = _login(world)
    _refresh(world, first["refresh_token"])
    _age_used(world, g - 1)  # just inside
    assert _refresh(world, first["refresh_token"]).status_code == 401
    assert all(s.revoked_at is None for s in world.rows(select(AuthSession)))
    _age_used(world, g + 1)  # just outside: strict
    assert _refresh(world, first["refresh_token"]).status_code == 401
    assert all(s.revoked_at is not None for s in world.rows(select(AuthSession)))


def test_grace_not_applied_when_child_already_used(world: World) -> None:
    first = _login(world)
    second = _refresh(world, first["refresh_token"]).json()
    _refresh(world, second["refresh_token"])  # the child is used: first is a real replay
    assert _refresh(world, first["refresh_token"]).status_code == 401
    assert "auth.refresh_reuse" in _actions(world)
    assert all(s.revoked_at is not None for s in world.rows(select(AuthSession)))


def test_grace_zero_disables(db_url: str) -> None:
    for w in _build(db_url, refresh_grace_seconds=0, rate_ip_per_minute=1000,
                    rate_fail_limit=1000, rate_fail_global_limit=10_000):
        first = _login(w)
        _refresh(w, first["refresh_token"])
        _refresh(w, first["refresh_token"])
        assert "auth.refresh_reuse" in _actions(w)


def test_logout_racing_refresh_cannot_mint(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    """A logout lands after refresh passed its checks but before the claim UPDATE."""
    tok = _login(world)
    real = auth._aware
    fired = {"done": False}

    def hook(dt: datetime) -> datetime:  # first call = the expiry check, after the revoked check
        if not fired["done"]:
            fired["done"] = True
            with world.db() as db:
                db.execute(update(AuthSession).values(revoked_at=datetime.now(UTC)))
                db.commit()
        return real(dt)

    monkeypatch.setattr(auth, "_aware", hook)
    assert _refresh(world, tok["refresh_token"]).status_code == 401
    rows = world.rows(select(RefreshToken))
    assert len(rows) == 1 and rows[0].used_at is None  # nothing minted, token not consumed


def test_access_token_refused_after_session_absolute_expiry(world: World) -> None:
    tok = _login(world)
    assert _me(world, tok["access_token"]) == 200
    with world.db() as db:
        db.execute(update(AuthSession).values(expires_at=datetime.now(UTC) - timedelta(seconds=1)))
        db.commit()
    assert _me(world, tok["access_token"]) == 401


def test_session_cap_revokes_oldest(db_url: str) -> None:
    for w in _build(db_url, max_sessions_per_user=2, rate_ip_per_minute=1000,
                    rate_fail_limit=1000, rate_fail_global_limit=10_000):
        a, b, c = _login(w), _login(w), _login(w)
        assert _me(w, a["access_token"]) == 401
        assert _refresh(w, a["refresh_token"]).status_code == 401
        assert _me(w, b["access_token"]) == 200 and _me(w, c["access_token"]) == 200


def test_purge_in_chunks_and_non_fatal(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    for _ in range(3):
        _login(world)
    past = datetime.now(UTC) - timedelta(minutes=1)
    with world.db() as db:
        db.execute(update(RefreshToken).values(expires_at=past))
        db.execute(update(AuthSession).values(expires_at=past))
        db.commit()
    with world.db() as db:
        assert purge_expired_refresh_tokens(db, datetime.now(UTC), chunk=1) == 6
    assert not world.rows(select(AuthSession)) and not world.rows(select(RefreshToken))
    with world.db() as db:
        def boom(*a: Any, **k: Any) -> Any:
            raise OperationalError("x", None, Exception("db down"))

        monkeypatch.setattr(db, "scalars", boom)
        assert purge_expired_refresh_tokens(db, datetime.now(UTC)) == 0  # logged, not raised


def test_startup_warning_when_sidless_allowed_outside_dev(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    monkeypatch.setattr("gateway.app.enforce", lambda *a, **k: None)
    upd = {"env": "prod", "allow_sidless_access_tokens": True,
           "rule_signing_key": SecretStr("A" * 43 + "="), "rule_signing_key_id": "k"}
    with caplog.at_level("WARNING", logger="gateway.auth"):
        prod = create_app(world.settings.model_copy(update=upd), world.app.state.limiter)
    prod.state.engine.dispose()
    assert "SIDLESS" in caplog.text


def test_session_mfa_mismatch_refused_on_access_token(world: World) -> None:
    tok = _login(world)
    assert _me(world, tok["access_token"]) == 200
    with world.db() as db:
        db.scalars(select(User).where(User.email == "admin@a.test")).one().mfa_enabled = True
        db.commit()
    assert _me(world, tok["access_token"]) == 401


def test_enabling_mfa_revokes_other_sessions_keeps_current(world: World) -> None:
    from urllib.parse import parse_qs, urlparse

    import pyotp

    from conftest import FROZEN_NOW

    cur, other = _login(world), _login(world)  # two password-only sessions
    h = bearer(cur["access_token"])
    uri = world.client.post("/auth/mfa/setup", json={"password": TEST_PASSWORD}, headers=h)
    secret = parse_qs(urlparse(uri.json()["provisioning_uri"]).query)["secret"][0]
    code = pyotp.TOTP(secret).at(FROZEN_NOW)
    assert world.client.post("/auth/mfa/verify", json={"code": code}, headers=h).status_code == 200
    assert _me(world, other["access_token"]) == 401  # stolen/old password-only session is dead
    assert _refresh(world, other["refresh_token"]).status_code == 401
    assert _me(world, cur["access_token"]) == 200  # the proving session is upgraded and kept
    assert _refresh(world, cur["refresh_token"]).status_code == 200
    reasons = {s.revoke_reason for s in world.rows(select(AuthSession)) if s.revoked_at}
    assert reasons == {"mfa_enabled"}
