import time
from collections.abc import Sequence
from typing import Any
from urllib.parse import parse_qs, urlparse

import pyotp
import pytest
from pydantic import SecretStr, ValidationError
from sqlalchemy import select
from starlette.requests import Request

from gateway.models import AuditLog
from gateway.ratelimit import client_ip, source_bucket
from gateway.settings import Settings

from conftest import (
    FROZEN_NOW,
    PEER,
    TEST_MFA_KEY,
    TEST_PASSWORD,
    TEST_SECRET,
    World,
    bearer,
    login,
)

EMAIL = "admin@a.test"
GENERIC_429 = {"detail": "Too many requests"}


def _hops(w: World, n: int) -> None:
    proxies = ["192.0.2.0/24"] if n else []  # the test client's peer is 192.0.2.10
    w.app.state.settings = w.settings.model_copy(
        update={"trusted_proxy_hops": n, "trusted_proxies": proxies}
    )


def _login(w: World, email: str, pw: str = TEST_PASSWORD, xff: str | None = None) -> Any:
    headers = {"X-Forwarded-For": xff} if xff else {}
    return w.client.post("/auth/login", json={"email": email, "password": pw}, headers=headers)


def _fail_in_bucket(w: World, email: str, n: int, net: str = "203.0.113") -> None:
    """n wrong passwords from distinct IPs inside one /24 (hops=1): one bucket, under the IP cap."""
    _hops(w, 1)
    for i in range(n):
        assert _login(w, email, "wrong", xff=f"{net}.{i + 1}").status_code == 401


def _fail_in_buckets(w: World, email: str, n: int, first: int = 10) -> None:
    """n wrong passwords, each from its own /24 (10.<first>.<i>.1): spread guessing."""
    _hops(w, 1)
    for i in range(n):
        assert _login(w, email, "wrong", xff=f"{first}.0.{i}.1").status_code == 401


def _keys(w: World, pattern: str = "*") -> list[str]:
    assert w.redis is not None
    raw: Any = w.redis.keys(pattern)
    return [str(k) for k in raw]


def _actions(w: World) -> list[str]:
    with w.db() as db:
        return [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.created_at))]


def _enroll(w: World) -> str:
    h = bearer(login(w, EMAIL))
    r = w.client.post("/auth/mfa/setup", json={"password": TEST_PASSWORD}, headers=h)
    secret = parse_qs(urlparse(r.json()["provisioning_uri"]).query)["secret"][0]
    code = pyotp.TOTP(secret).at(FROZEN_NOW)
    assert w.client.post("/auth/mfa/verify", json={"code": code}, headers=h).status_code == 200
    return str(secret)


def test_per_ip_limit_returns_429_with_retry_after(rl_world: World) -> None:
    w = rl_world
    for i in range(10):
        assert _login(w, f"nobody{i}@a.test", "wrong").status_code == 401
    r = _login(w, "nobody99@a.test", "wrong")
    assert r.status_code == 429 and r.json() == GENERIC_429
    assert 1 <= int(r.headers["Retry-After"]) <= 60


def test_per_ip_limit_counts_successes_too(rl_world: World) -> None:
    for _ in range(10):
        assert _login(rl_world, EMAIL).status_code == 200
    assert _login(rl_world, EMAIL).status_code == 429


def test_bucket_cap_blocks_own_bucket_but_not_another(rl_world: World) -> None:
    w = rl_world
    _fail_in_bucket(w, EMAIL, 5)  # bucket 203.0.113.0/24, distinct IPs below the per-IP limit
    r = _login(w, EMAIL, "wrong", xff="203.0.113.99")  # sixth failure, same /24
    assert r.status_code == 429 and r.json() == GENERIC_429
    assert 1 <= int(r.headers["Retry-After"]) <= 900
    # even the correct password is refused inside the blocked bucket (documented tradeoff)
    assert _login(w, EMAIL, xff="203.0.113.100").status_code == 429
    # a legitimate user in a different /24 is unaffected (global cap not reached)
    assert _login(w, EMAIL, xff="198.51.100.7").status_code == 200


def test_ipv6_failure_bucket_is_slash_48(rl_world: World) -> None:
    w = rl_world
    _hops(w, 1)
    for i in range(5):  # five different /64s, all inside 2001:db8:0::/48
        assert _login(w, EMAIL, "wrong", xff=f"2001:db8:0:{i + 1}::1").status_code == 401
    assert _login(w, EMAIL, xff="2001:db8:0:ffff::9").status_code == 429  # same /48, new /64
    assert _login(w, EMAIL, xff="2001:db8:1:1::1").status_code == 200  # other /48


def test_source_bucket_ipv4_slash_24_and_ipv6_slash_48() -> None:
    assert source_bucket("203.0.113.5") == source_bucket("203.0.113.250") == "203.0.113.0/24"
    assert source_bucket("203.0.114.5") != source_bucket("203.0.113.5")
    assert source_bucket(_ip(PEER, "::ffff:203.0.113.5")) == "203.0.113.0/24"  # unmapped first
    same = source_bucket(_ip(PEER, "2001:db8:0:1::5"))
    assert same == source_bucket(_ip(PEER, "2001:db8:0:2::5")) == "2001:db8::/48"  # /64s differ
    assert source_bucket(_ip(PEER, "2001:db8:1:1::5")) != same  # different /48
    assert source_bucket("unknown") == "unknown"


def test_global_cap_blocks_every_bucket(rl_world: World) -> None:
    w = rl_world
    _fail_in_buckets(w, EMAIL, 15)  # 15 failures over 15 /24s: no bucket is near its cap
    for xff in ("198.51.100.1", "10.0.0.9", "172.16.5.5"):  # fresh and previously used buckets
        r = _login(w, EMAIL, xff=xff)  # even with the correct password
        assert r.status_code == 429 and r.json() == GENERIC_429
        assert 1 <= int(r.headers["Retry-After"]) <= 900


def test_limited_response_identical_for_known_and_unknown_email_both_tiers(
    rl_world: World,
) -> None:
    w = rl_world
    _fail_in_bucket(w, EMAIL, 5, "203.0.113")
    _fail_in_bucket(w, "ghost@a.test", 5, "198.51.100")
    known = _login(w, EMAIL, "wrong", xff="203.0.113.200")
    unknown = _login(w, "ghost@a.test", "wrong", xff="198.51.100.200")
    _fail_in_buckets(w, EMAIL, 10, first=11)  # 5 + 10 = 15 failures per account
    _fail_in_buckets(w, "ghost@a.test", 10, first=12)
    known_g = _login(w, EMAIL, "wrong", xff="192.0.2.77")
    unknown_g = _login(w, "ghost@a.test", "wrong", xff="192.0.2.78")
    for a, b in ((known, unknown), (known_g, unknown_g)):
        assert a.status_code == b.status_code == 429
        assert a.json() == b.json() == GENERIC_429
        assert abs(int(a.headers["Retry-After"]) - int(b.headers["Retry-After"])) <= 2
        assert set(a.headers) == set(b.headers)


def test_success_releases_both_tiers(rl_world: World) -> None:
    w = rl_world
    assert _login(w, EMAIL).status_code == 200
    assert _keys(w, "rl:fail:*") == []  # reserved in both tiers, then given back and deleted
    _fail_in_bucket(w, EMAIL, 1)
    assert _login(w, EMAIL, xff="203.0.113.50").status_code == 200
    assert w.redis is not None
    counts = [w.redis.get(k) for k in _keys(w, "rl:fail:login:*")]
    assert sorted(str(c) for c in counts) == ["1", "1"]  # one real failure remains, per tier


def test_success_not_counted_and_not_blocked_below_cap(rl_world: World) -> None:
    w = rl_world
    _fail_in_bucket(w, EMAIL, 4)
    ok = _login(w, EMAIL, xff="203.0.113.5")  # correct password, 4 failures on record
    assert ok.status_code == 200
    assert _login(w, EMAIL, "wrong", xff="203.0.113.6").status_code == 401  # 5th failure
    assert _login(w, EMAIL, xff="203.0.113.7").status_code == 429  # bucket cap reached


def test_global_rejection_does_not_leak_bucket_slot(rl_world: World) -> None:
    w = rl_world
    _fail_in_buckets(w, EMAIL, 15)
    before = sorted(_keys(w, "rl:fail:login:b:*"))
    assert len(before) == 15
    assert _login(w, EMAIL, "wrong", xff="198.51.100.1").status_code == 429
    assert sorted(_keys(w, "rl:fail:login:b:*")) == before  # fresh bucket left no slot behind
    assert w.redis is not None
    (gkey,) = _keys(w, "rl:fail:login:g:*")
    assert w.redis.get(gkey) == "15"  # rejected hits are given back too
    assert all(w.redis.get(k) == "1" for k in before)


def test_account_under_attack_audited_once_per_window(rl_world: World) -> None:
    w = rl_world
    _fail_in_buckets(w, EMAIL, 15)
    for i in range(3):
        assert _login(w, EMAIL, "wrong", xff=f"198.51.100.{i + 1}").status_code == 429
    assert _actions(w).count("auth.account_under_attack") == 1
    with w.db() as db:
        row = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.account_under_attack")
        ).one()
    assert row.user_id is None and row.org_id is None and row.meta == {"scope": "login"}
    # an unknown email produces the identical row shape
    _fail_in_buckets(w, "ghost@a.test", 15, first=11)
    assert _login(w, "ghost@a.test", "wrong", xff="198.51.100.9").status_code == 429
    with w.db() as db:
        rows = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.account_under_attack")
        ).all()
    assert len(rows) == 2
    assert all(r.user_id is None and r.meta == {"scope": "login"} for r in rows)


def test_many_successes_never_trip_account_cap(rl_world: World) -> None:
    _hops(rl_world, 1)
    for i in range(9):  # more than the 5-failure cap, all successful, distinct IPs
        assert _login(rl_world, EMAIL, xff=f"203.0.113.{i + 1}").status_code == 200


def test_account_limit_audited_once_per_engagement(rl_world: World) -> None:
    w = rl_world
    _fail_in_bucket(w, EMAIL, 5)
    for i in range(4):
        assert _login(w, EMAIL, "wrong", xff=f"203.0.113.{i + 100}").status_code == 429
    assert _actions(w).count("auth.rate_limited") == 1
    assert "auth.account_under_attack" not in _actions(w)


def test_ip_limit_audited_once_per_engagement(rl_world: World) -> None:
    w = rl_world
    for i in range(14):
        _login(w, f"nobody{i}@a.test", "wrong")
    assert _actions(w).count("auth.rate_limited") == 1
    with w.db() as db:
        row = db.scalars(select(AuditLog).where(AuditLog.action == "auth.rate_limited")).one()
    assert row.meta == {"scope": "login", "by": "ip"} and row.user_id is None


def test_redis_down_fails_closed_with_generic_503(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))
    assert w.server is not None
    w.server.connected = False
    r = _login(w, EMAIL)
    assert r.status_code == 503 and r.json() == {"detail": "Service unavailable"}
    body = {"mfa_token": "x", "code": "123456"}
    assert w.client.post("/auth/login/mfa", json=body).status_code == 503
    s = w.client.post("/auth/mfa/setup", json={"password": TEST_PASSWORD}, headers=h)
    assert s.status_code == 503
    assert _actions(w) == ["user.login"]  # only the pre-outage login; nothing audited after
    w.server.connected = True
    assert _login(w, EMAIL).status_code == 200  # recovers without restart


def test_xff_ignored_when_hops_zero(rl_world: World) -> None:
    w = rl_world
    for i in range(10):
        _login(w, f"nobody{i}@a.test", "wrong", xff=f"203.0.113.{i + 1}")
    r = _login(w, "nobody50@a.test", "wrong", xff="198.51.100.200")
    assert r.status_code == 429  # rotating the header did not evade the per-IP limit
    assert _keys(w, "rl:ip:login:*") == [f"rl:ip:login:{PEER}"]


def test_xff_rightmost_honored_and_spoofed_leftmost_ignored(rl_world: World) -> None:
    w = rl_world
    _hops(w, 1)
    for i in range(10):  # attacker rotates the leftmost entry; proxy appended the same real IP
        _login(w, f"nobody{i}@a.test", "wrong", xff=f"10.9.8.{i + 1}, 192.0.2.50")
    assert _login(w, "nobody50@a.test", "wrong", xff="10.9.8.99, 192.0.2.50").status_code == 429
    # a different real client (rightmost) is unaffected
    assert _login(w, "nobody51@a.test", "wrong", xff="10.9.8.1, 192.0.2.51").status_code == 401


def test_xff_nth_from_right(rl_world: World) -> None:
    w = rl_world
    _hops(w, 2)
    _login(w, "n@a.test", "wrong", xff="1.1.1.1, 2.2.2.2, 3.3.3.3")
    assert _keys(w, "rl:ip:login:*") == ["rl:ip:login:2.2.2.2"]
    _login(w, "n@a.test", "wrong", xff="9.9.9.9")  # fewer entries than hops: use the peer
    assert f"rl:ip:login:{PEER}" in _keys(w, "rl:ip:login:*")


def test_setup_password_guessing_limited_per_user(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))
    for _ in range(5):
        r = w.client.post("/auth/mfa/setup", json={"password": "wrong"}, headers=h)
        assert r.status_code == 403
    r = w.client.post("/auth/mfa/setup", json={"password": TEST_PASSWORD}, headers=h)
    assert r.status_code == 429 and r.json() == GENERIC_429 and "Retry-After" in r.headers
    assert _actions(rl_world).count("auth.rate_limited") == 1


def _setup(w: World, h: dict[str, str], pw: str, xff: str) -> Any:
    return w.client.post(
        "/auth/mfa/setup", json={"password": pw}, headers={**h, "X-Forwarded-For": xff}
    )


def test_setup_bucket_cap_does_not_block_other_bucket(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))
    _hops(w, 1)
    for i in range(5):
        assert _setup(w, h, "wrong", f"203.0.113.{i + 1}").status_code == 403
    blocked = _setup(w, h, TEST_PASSWORD, "203.0.113.99")  # same /24: correct password refused
    assert blocked.status_code == 429 and blocked.json() == GENERIC_429
    assert _setup(w, h, TEST_PASSWORD, "198.51.100.7").status_code == 200  # other /24 unaffected
    assert "auth.account_under_attack" not in _actions(w)


def test_setup_global_cap_blocks_all_buckets_and_audits_once(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))
    _hops(w, 1)
    for i in range(15):
        assert _setup(w, h, "wrong", f"10.0.{i}.1").status_code == 403
    for xff in ("198.51.100.1", "198.51.101.1"):
        r = _setup(w, h, TEST_PASSWORD, xff)
        assert r.status_code == 429 and r.json() == GENERIC_429
    assert len(_keys(w, "rl:fail:setup:b:*")) == 15 # the rejected fresh buckets left no slot
    with w.db() as db:
        row = db.scalars(
            select(AuditLog).where(AuditLog.action == "auth.account_under_attack")
        ).one()
    assert row.user_id is None and row.meta == {"scope": "setup"}


def test_setup_limited_per_ip(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))
    for _ in range(10):
        assert w.client.post("/auth/mfa/setup", json=_pw(), headers=h).status_code == 200
    assert w.client.post("/auth/mfa/setup", json=_pw(), headers=h).status_code == 429


def _pw() -> dict[str, str]:
    return {"password": TEST_PASSWORD}


def test_mfa_verify_limited_per_user(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))
    w.client.post("/auth/mfa/setup", json=_pw(), headers=h)
    for _ in range(5):
        r = w.client.post("/auth/mfa/verify", json={"code": "000000"}, headers=h)
        assert r.status_code == 400
    r = w.client.post("/auth/mfa/verify", json={"code": "000000"}, headers=h)
    assert r.status_code == 429 and "Retry-After" in r.headers


def test_login_mfa_limited_per_user(rl_world: World) -> None:
    w = rl_world
    _enroll(w)
    ch = _login(w, EMAIL).json()["mfa_token"]
    for _ in range(5):
        r = w.client.post("/auth/login/mfa", json={"mfa_token": ch, "code": "000000"})
        assert r.status_code == 401
    r = w.client.post("/auth/login/mfa", json={"mfa_token": ch, "code": "000000"})
    assert r.status_code == 429 and r.json() == GENERIC_429


def test_login_mfa_limited_per_ip(rl_world: World) -> None:
    w = rl_world
    for _ in range(10):
        r = w.client.post("/auth/login/mfa", json={"mfa_token": "junk", "code": "000000"})
        assert r.status_code == 401
    r = w.client.post("/auth/login/mfa", json={"mfa_token": "junk", "code": "000000"})
    assert r.status_code == 429


def test_no_raw_email_password_or_code_in_redis(rl_world: World) -> None:
    w = rl_world
    _login(w, "Victim.Person@Secret-Corp.test", "hunter2-wrong")
    _login(w, EMAIL, "wrong")
    for i in range(10):  # force an audit-dedupe key too
        _login(w, f"x{i}@a.test", "wrong")
    assert w.redis is not None
    keys = _keys(w)
    assert any(k.startswith("rl:fail:login:b:") for k in keys)
    assert any(k.startswith("rl:fail:login:g:") for k in keys)
    dump = " ".join(keys + [str(w.redis.get(k)) for k in keys]).lower()
    for needle in ("victim", "secret-corp", "a.test", "hunter2", "wrong", TEST_PASSWORD.lower()):
        assert needle not in dump
    # case/whitespace-insensitive: same subject key for the same email
    assert w.app.state.limiter.subject(" ADMIN@a.test ") == w.app.state.limiter.subject(EMAIL)


def test_window_reset_allows_retry(rl_world: World) -> None:
    w = rl_world
    _fail_in_bucket(w, EMAIL, 5)
    assert _login(w, EMAIL, xff="203.0.113.9").status_code == 429
    assert w.redis is not None
    for k in _keys(w, "rl:*"):
        w.redis.pexpire(k, 1)  # simulate the window elapsing
    time.sleep(0.05)
    assert _login(w, EMAIL, xff="203.0.113.9").status_code == 200


def test_redis_url_required_and_validated(monkeypatch: pytest.MonkeyPatch) -> None:
    base: dict[str, Any] = {
        "jwt_secret": SecretStr(TEST_SECRET),
        "mfa_encryption_key": SecretStr(TEST_MFA_KEY),
        "database_url": SecretStr("sqlite://"),
    }
    monkeypatch.delenv("SKYNET_REDIS_URL", raising=False)
    with pytest.raises(ValidationError):
        Settings(**base)
    with pytest.raises(ValidationError, match="redis://"):
        Settings(**base, redis_url=SecretStr("http://localhost:6379"))
    with pytest.raises(ValidationError, match="password"):
        Settings(**base, env="prod", redis_url=SecretStr("redis://localhost:6379/0"))
    with pytest.raises(ValidationError, match="password"):
        Settings(**base, env="prod", redis_url=SecretStr("redis://:CHANGE_ME_x@localhost:6379/0"))
    good = SecretStr("redis://:s3cr3t-synthetic@redis:6379/0")
    ok = Settings(**base, env="prod", redis_url=good)
    assert "s3cr3t" not in repr(ok)
    assert ok.trusted_proxy_hops == 0 and ok.rate_ip_per_minute == 10 and ok.rate_fail_limit == 5
    assert ok.trusted_proxies == []


def test_reserve_admits_only_limit_before_any_release(rl_world: World) -> None:
    lim = rl_world.app.state.limiter
    key = "rl:fail:login:concurrency"
    allowed = [lim.hit(key, 5, 900).allowed for _ in range(20)]  # 20 in flight, none released
    assert allowed.count(True) == 5 and allowed[:5] == [True] * 5
    lim.release(key)  # a success gives its slot back
    assert lim.hit(key, 5, 900).allowed is False  # still over: the other 15 stay counted


def test_release_never_leaves_key_without_ttl(rl_world: World) -> None:
    lim, r = rl_world.app.state.limiter, rl_world.redis
    assert r is not None
    lim.hit("rl:fail:x", 5, 900)
    lim.release("rl:fail:x")
    assert r.exists("rl:fail:x") == 0
    lim.release("rl:fail:x")  # expired/absent key: DECR gives -1, must be deleted
    assert r.exists("rl:fail:x") == 0


def _req(peer: str, xff: str | None = None) -> Request:
    headers = [(b"x-forwarded-for", xff.encode())] if xff else []
    return Request({"type": "http", "headers": headers, "client": (peer, 1234)})


def _ip(
    peer: str, xff: str | None, hops: int = 1, proxies: Sequence[str] = ("192.0.2.0/24",)
) -> str:
    return client_ip(_req(peer, xff), hops, proxies)


def test_xff_from_untrusted_peer_ignored(rl_world: World) -> None:
    assert _ip("198.51.100.7", "203.0.113.9") == "198.51.100.7"  # peer outside trusted_proxies
    assert _ip(PEER, "203.0.113.9") == "203.0.113.9"  # trusted peer: honored
    assert _ip(PEER, "203.0.113.9", proxies=()) == PEER  # empty list = never trust
    w = rl_world  # end to end: a spoofed single-entry XFF must not change the rate-limit key
    w.app.state.settings = w.settings.model_copy(
        update={"trusted_proxy_hops": 1, "trusted_proxies": ["198.51.100.0/24"]}
    )
    _login(w, "n@a.test", "wrong", xff="203.0.113.9")
    assert _keys(w, "rl:ip:login:*") == [f"rl:ip:login:{PEER}"]


def test_ipv6_zone_ids_collapse_to_one_key() -> None:
    keys = {_ip(PEER, f"fe80::1%{z}") for z in ("eth0", "2", "wlan0")}
    assert keys == {_ip(PEER, "fe80::1")} and len(keys) == 1
    assert _ip("fe80::1%eth0", None, hops=0) == _ip("fe80::1%eth1", None, hops=0)


def test_ipv4_mapped_ipv6_equals_ipv4() -> None:
    assert _ip(PEER, "::ffff:203.0.113.5") == _ip(PEER, "203.0.113.5") == "203.0.113.5"
    assert _ip("::ffff:192.0.2.10", "203.0.113.5") == "203.0.113.5"  # mapped peer still trusted


def test_ipv6_keyed_on_slash_64() -> None:
    assert _ip(PEER, "2001:db8:0:1::1") == _ip(PEER, "2001:db8:0:1:ffff::9") == "2001:db8:0:1::/64"
    assert _ip(PEER, "2001:db8:0:2::1") != _ip(PEER, "2001:db8:0:1::1")


def test_hops_without_trusted_proxies_is_a_settings_error() -> None:
    base = {
        "jwt_secret": TEST_SECRET,
        "mfa_encryption_key": TEST_MFA_KEY,
        "database_url": "sqlite://",
        "redis_url": "redis://:pw@localhost:6379/0",
    }
    with pytest.raises(ValidationError, match="trusted_proxies"):
        Settings.model_validate({**base, "trusted_proxy_hops": 1})
    with pytest.raises(ValidationError, match="CIDR"):
        Settings.model_validate({**base, "trusted_proxies": ["nope"]})
    with pytest.raises(ValidationError):
        Settings.model_validate({**base, "rate_ip_per_minute": 1001})
    proxies = "10.0.0.0/8, ::1/128"
    ok = Settings.model_validate({**base, "trusted_proxy_hops": 1, "trusted_proxies": proxies})
    assert ok.trusted_proxies == ["10.0.0.0/8", "::1/128"]


def test_trusted_proxies_env_comma_separated(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKYNET_TRUSTED_PROXIES", "10.0.0.0/8,192.0.2.0/24")
    monkeypatch.setenv("SKYNET_TRUSTED_PROXY_HOPS", "1")
    s = Settings()
    assert s.trusted_proxies == ["10.0.0.0/8", "192.0.2.0/24"] and s.trusted_proxy_hops == 1


def test_audit_records_resolved_client_ip(rl_world: World) -> None:
    w = rl_world
    _hops(w, 1)
    _login(w, EMAIL, "wrong", xff="203.0.113.77")
    _hops(w, 0)
    _login(w, EMAIL, "wrong", xff="203.0.113.78")  # untrusted: the peer is recorded
    with w.db() as db:
        ips = [a.ip_address for a in db.scalars(select(AuditLog).order_by(AuditLog.created_at))]
    assert ips == ["203.0.113.77", PEER]


def test_mfa_verify_409_does_not_consume_login_mfa_slots(rl_world: World) -> None:
    w = rl_world
    h = bearer(login(w, EMAIL))  # before enrolling: a login afterwards is an MFA challenge
    r = w.client.post("/auth/mfa/setup", json={"password": TEST_PASSWORD}, headers=h)
    secret = parse_qs(urlparse(r.json()["provisioning_uri"]).query)["secret"][0]
    code = pyotp.TOTP(secret).at(FROZEN_NOW)
    assert w.client.post("/auth/mfa/verify", json={"code": code}, headers=h).status_code == 200
    for _ in range(5):  # MFA already enabled: 409 must not reserve the shared per-user slot
        r = w.client.post("/auth/mfa/verify", json={"code": "000000"}, headers=h)
        assert r.status_code == 409
    ch = _login(w, EMAIL).json()["mfa_token"]
    # Next step's code: this step's code was already consumed by /auth/mfa/verify (replay guard).
    nxt = pyotp.TOTP(secret).at(FROZEN_NOW + 30)
    r = w.client.post("/auth/login/mfa", json={"mfa_token": ch, "code": nxt})
    assert r.status_code == 200


@pytest.mark.parametrize(
    "xff",
    ["203.0.113.9:8080", "[203.0.113.9]:8080", "  203.0.113.9  "],
)
def test_xff_entry_with_port_or_brackets(xff: str) -> None:
    assert _ip(PEER, xff) == "203.0.113.9"


def test_xff_ipv6_brackets_and_port() -> None:
    assert _ip(PEER, "[2001:db8:0:1::1]:443") == "2001:db8:0:1::/64"
    assert _ip(PEER, "[2001:db8:0:1::1]") == "2001:db8:0:1::/64"
    assert _ip(PEER, "[::1]") == "::/64"


def test_xff_empty_entries_ignored_and_multiple_headers() -> None:
    assert _ip(PEER, "203.0.113.9, ") == "203.0.113.9"  # trailing empty entry
    assert _ip(PEER, ",203.0.113.9,,") == "203.0.113.9"
    req = Request(
        {
            "type": "http",
            "headers": [
                (b"x-forwarded-for", b"198.51.100.1"),
                (b"x-forwarded-for", b"203.0.113.9"),
            ],
            "client": (PEER, 1234),
        }
    )
    assert client_ip(req, 1, ["192.0.2.0/24"]) == "203.0.113.9"  # last header's entry is rightmost
    assert client_ip(req, 2, ["192.0.2.0/24"]) == "198.51.100.1"


def test_xff_hops_beyond_entries_uses_peer() -> None:
    assert _ip(PEER, "203.0.113.9", hops=2) == PEER
    assert _ip(PEER, "203.0.113.9, ,", hops=2) == PEER  # empty entries do not count


def test_trusted_proxies_reject_prefix_zero() -> None:
    base = {
        "jwt_secret": TEST_SECRET,
        "mfa_encryption_key": TEST_MFA_KEY,
        "database_url": "sqlite://",
        "redis_url": "redis://:pw@localhost:6379/0",
        "trusted_proxy_hops": 1,
    }
    for bad in ("0.0.0.0/0", "::/0", "10.0.0.0/8, 0.0.0.0/0"):
        with pytest.raises(ValidationError, match="every address"):
            Settings.model_validate({**base, "trusted_proxies": bad})


def test_global_fail_limit_bounds() -> None:
    base = {
        "jwt_secret": TEST_SECRET,
        "mfa_encryption_key": TEST_MFA_KEY,
        "database_url": "sqlite://",
        "redis_url": "redis://:pw@localhost:6379/0",
    }
    assert Settings.model_validate(base).rate_fail_global_limit == 15
    with pytest.raises(ValidationError, match="rate_fail_global_limit"):
        Settings.model_validate({**base, "rate_fail_limit": 20})  # default global 15 < 20
    with pytest.raises(ValidationError):
        Settings.model_validate({**base, "rate_fail_global_limit": 10_001})
