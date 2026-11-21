"""Lease, scheduler, AbuseIPDB feed and feed-health fields. MockTransport + injected clocks only:
no real network, no real sleeping."""

import json
import logging
import os
import signal
import threading
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from typing import Any

import httpx
import pytest
from pydantic import SecretStr
from sqlalchemy import func, select

from gateway.intel import __main__ as cli
from gateway.intel import api as intel_api
from gateway.intel import ingest, lease, scheduler
from gateway.intel.confidence import (
    CORROBORATION_BONUS,
    FRESH_BONUS,
    SOURCE_WEIGHTS,
    calculate_confidence,
    confidence_from_sightings,
)
from gateway.intel.feeds import FEEDS, AbuseIpDb, Parsed, UrlHaus
from gateway.intel.fetch import make_client
from gateway.intel.ingest import RunResult, recompute_stale, run_feed
from gateway.intel.normalize import NormalizedThreat
from gateway.intel.schedule import JITTER_MAX, MAX_BACKOFF, backoff_interval, next_run_at
from gateway.models import IndicatorSource, IntelSource, JobLease, ThreatIndicator
from gateway.settings import Settings

from conftest import TEST_MFA_KEY, TEST_SECRET, World, bearer, login

KEY = "synthetic-abuseipdb-key-0123456789"
T0 = datetime(2026, 6, 1, 12, 0, tzinfo=UTC)
Handler = Callable[[httpx.Request], httpx.Response]


def _nosleep(seconds: float) -> None:
    return None


def _factory(w: World) -> Any:
    return w.app.state.session_factory


def _keyed(w: World) -> Settings:
    return w.settings.model_copy(update={"abuseipdb_api_key": SecretStr(KEY)})


def _abuse_doc(*records: Any) -> bytes:
    return json.dumps({"data": list(records)}).encode()


def _rec(
    ip: Any = "5.6.7.8", score: Any = 100, last: Any = "recent", **extra: Any
) -> dict[str, Any]:
    if last == "recent":
        last = (datetime.now(UTC) - timedelta(hours=2)).isoformat()
    return {
        "ipAddress": ip, "abuseConfidenceScore": score, "lastReportedAt": last,
        "countryCode": "XX", **extra,
    }  # fmt: skip


def _urlhaus_csv() -> bytes:
    added = (datetime.now(UTC) - timedelta(days=1)).strftime("%Y-%m-%d %H:%M:%S")
    return (
        f'"1","{added}","http://host1.example.net/p","online","{added}",'
        f'"malware_download","elf","https://urlhaus.abuse.ch/url/1/","r"'
    ).encode()


def _route(**by_host: Handler) -> httpx.MockTransport:
    def h(req: httpx.Request) -> httpx.Response:
        return by_host[req.url.host](req)

    return httpx.MockTransport(h)


def _resp(status: int, body: bytes = b"{}") -> Handler:
    return lambda req: httpx.Response(status, content=body)


def _all_ok(seen: list[str] | None = None) -> httpx.MockTransport:
    def rec(body: bytes) -> Handler:
        def h(req: httpx.Request) -> httpx.Response:
            if seen is not None:
                seen.append(req.url.host)
            return httpx.Response(200, content=body)

        return h

    return _route(**{
        "www.cisa.gov": rec(b"{}"), "services.nvd.nist.gov": rec(b"{}"),
        "urlhaus.abuse.ch": rec(_urlhaus_csv()), "api.abuseipdb.com": rec(_abuse_doc(_rec())),
    })  # fmt: skip


def _t(items: list[Parsed]) -> list[NormalizedThreat]:
    out = [i for i in items if isinstance(i, NormalizedThreat)]
    assert len(out) == len(items)
    return out


def _dt(v: str) -> datetime:
    d = datetime.fromisoformat(v)
    return d if d.tzinfo else d.replace(tzinfo=UTC)  # SQLite returns naive datetimes


def _status(code: int) -> httpx.MockTransport:
    return httpx.MockTransport(lambda r: httpx.Response(code, content=r.headers["Key"].encode()))


def _at(t: datetime) -> Callable[[], datetime]:
    return lambda: t


def _leases(w: World) -> dict[str, JobLease]:
    with w.db() as db:
        return {j.name: j for j in db.scalars(select(JobLease))}


# ---------- lease ----------


def test_lease_acquire_contention_renew_release(world: World) -> None:
    with world.db() as db:
        assert lease.acquire(db, "job", "a", 60, T0)
        assert not lease.acquire(db, "job", "b", 60, T0 + timedelta(seconds=30))  # contention
        assert lease.acquire(db, "job", "a", 60, T0 + timedelta(seconds=30))  # re-entrant for owner
        assert not lease.renew(db, "job", "b", 60, T0)  # a non-holder cannot renew
        assert lease.renew(db, "job", "a", 600, T0 + timedelta(seconds=40))
        assert not lease.acquire(db, "job", "b", 600, T0 + timedelta(seconds=500))  # renewed
        lease.release(db, "job", "b")  # a non-holder cannot release
        assert not lease.acquire(db, "job", "b", 600, T0 + timedelta(seconds=500))
        lease.release(db, "job", "a")
        assert lease.acquire(db, "job", "b", 60, T0 + timedelta(seconds=500))


def test_expired_lease_is_taken_over_and_old_holder_cannot_renew(world: World) -> None:
    with world.db() as db:
        assert lease.acquire(db, "job", "crashed", 60, T0)
        late = T0 + timedelta(seconds=61)
        assert lease.acquire(db, "job", "b", 60, late)
        assert not lease.renew(db, "job", "crashed", 60, late)
        assert not lease.acquire(db, "job", "crashed", 60, late)
    assert _leases(world)["job"].holder == "b"


def test_locked_run_is_skipped_and_is_not_a_failure(world: World) -> None:
    calls: list[int] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, content=_urlhaus_csv())

    with world.db() as db:
        assert lease.acquire(db, "intel:urlhaus", "other-process", 600)
    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        r = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=_nosleep)
        assert r.ok and r.error == "locked" and r.rows == 0 and calls == []
        with world.db() as db:  # nothing recorded against the feed
            assert db.scalar(select(func.count()).select_from(ThreatIndicator)) == 0
            src = db.scalars(select(IntelSource)).all()
            assert all(s.consecutive_failures == 0 and s.last_error is None for s in src)
        with world.db() as db:
            lease.release(db, "intel:urlhaus", "other-process")
        r2 = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=_nosleep)
    assert r2.ok and r2.rows == 1 and calls == [1]
    assert "intel:urlhaus" not in _leases(world)  # released after the run


def test_crashed_holders_lease_expires_on_its_own(world: World) -> None:
    with world.db() as db:  # a holder that died an hour ago
        gone = datetime.now(UTC) - timedelta(hours=1)
        assert lease.acquire(db, "intel:urlhaus", "dead", 60, gone)
    with make_client(world.settings, transport=_all_ok()) as c:
        r = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=_nosleep)
    assert r.ok and r.error is None and r.rows == 1


def test_run_stops_when_lease_is_lost(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(lease, "renew", lambda *a, **k: False)
    with make_client(world.settings, transport=_all_ok()) as c:
        r = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=_nosleep)
    assert not r.ok and r.error == "lease lost"
    with world.db() as db:
        assert db.scalar(select(func.count()).select_from(ThreatIndicator)) == 0


# ---------- due time, backoff, jitter ----------


def test_backoff_doubles_and_is_capped_at_24h() -> None:
    assert [backoff_interval(3600, f) for f in range(4)] == [3600, 7200, 14400, 28800]
    assert backoff_interval(3600, 5) == MAX_BACKOFF == 86_400
    assert backoff_interval(300, 10_000) == MAX_BACKOFF  # no overflow either


def test_is_due_with_fake_clock_backoff_and_jitter(world: World) -> None:
    f, feed = _factory(world), UrlHaus()
    s = world.settings
    assert scheduler.is_due(f, feed, s, T0)  # never fetched: due at once
    with world.db() as db:
        src = db.scalars(select(IntelSource)).one()
        assert src.fetch_interval == s.intel_interval_urlhaus == 3600
        src.last_fetched = T0
        db.commit()
        due = next_run_at(src)
    assert due is not None
    assert timedelta(seconds=3600) <= due - T0 <= timedelta(seconds=3600 + JITTER_MAX)  # jitter
    assert not scheduler.is_due(f, feed, s, T0 + timedelta(seconds=3599))
    assert scheduler.is_due(f, feed, s, T0 + timedelta(seconds=3600 + JITTER_MAX))
    for fails, secs in [(1, 7200), (2, 14400), (6, 86_400), (9, 86_400)]:
        with world.db() as db:
            db.scalars(select(IntelSource)).one().consecutive_failures = fails
            db.commit()
        assert not scheduler.is_due(f, feed, s, T0 + timedelta(seconds=secs - 1))
        assert scheduler.is_due(f, feed, s, T0 + timedelta(seconds=secs + JITTER_MAX))


def test_disabled_feed_is_never_due_and_interval_follows_settings(world: World) -> None:
    f, feed = _factory(world), UrlHaus()
    assert scheduler.is_due(f, feed, world.settings, T0)
    with world.db() as db:
        db.scalars(select(IntelSource)).one().enabled = False
        db.commit()
    assert not scheduler.is_due(f, feed, world.settings, T0 + timedelta(days=9))
    fast = world.settings.model_copy(update={"intel_interval_urlhaus": 300})
    scheduler.is_due(f, feed, fast, T0)
    with world.db() as db:
        assert db.scalars(select(IntelSource)).one().fetch_interval == 300


def test_failure_counts_then_success_resets_backoff(world: World) -> None:
    f = _factory(world)
    bad = _route(**{"urlhaus.abuse.ch": _resp(500)})
    good = _route(**{"urlhaus.abuse.ch": _resp(200, _urlhaus_csv())})
    for n in (1, 2):
        with make_client(world.settings, transport=bad) as c:
            r = run_feed(f, c, UrlHaus(), world.settings, sleep=_nosleep)
        assert not r.ok
        with world.db() as db:
            assert db.scalars(select(IntelSource)).one().consecutive_failures == n
    with make_client(world.settings, transport=good) as c:
        assert run_feed(f, c, UrlHaus(), world.settings, sleep=_nosleep).ok
    with world.db() as db:
        s = db.scalars(select(IntelSource)).one()
        assert s.consecutive_failures == 0 and s.last_error is None


def test_settings_bounds() -> None:
    base = {"jwt_secret": TEST_SECRET, "mfa_encryption_key": TEST_MFA_KEY,
            "database_url": "sqlite://", "redis_url": "redis://localhost:6379/0"}  # fmt: skip
    for field, bad in [
        ("intel_interval_nvd", 299), ("intel_interval_urlhaus", 86_401),
        ("intel_tick_seconds", 4), ("intel_lease_ttl_seconds", 59),
    ]:
        with pytest.raises(ValueError, match=field):
            Settings.model_validate({**base, field: bad})
    assert Settings.model_validate(base).abuseipdb_api_key is None
    assert Settings.model_validate({**base, "abuseipdb_api_key": " "}).abuseipdb_api_key is None


# ---------- tick / serve ----------


def test_failing_feed_does_not_stop_the_others_and_recompute_leases(world: World) -> None:
    t = _route(**{
        "www.cisa.gov": _resp(500), "services.nvd.nist.gov": _resp(200, b"{}"),
        "urlhaus.abuse.ch": _resp(200, _urlhaus_csv()), "api.abuseipdb.com": _resp(200),
    })  # fmt: skip
    with make_client(world.settings, transport=t) as c:
        res = scheduler.tick(_factory(world), world.settings, c, clock=lambda: T0, sleep=_nosleep)
    by = {r.feed: r for r in res}
    assert set(by) == {"cisa_kev", "nvd", "urlhaus"}  # abuseipdb: no key, so not run at all
    assert not by["cisa_kev"].ok and by["nvd"].ok and by["urlhaus"].ok and by["urlhaus"].rows == 1
    assert "intel:recompute_stale" in _leases(world)


def test_recompute_stale_runs_once_per_24h(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    calls: list[int] = []

    def fake(f: Any, now: Any = None) -> int:
        calls.append(1)
        return 0

    monkeypatch.setattr(scheduler, "recompute_stale", fake)
    with make_client(world.settings, transport=_all_ok()) as c:
        for hours, expect in [(0, 1), (1, 1), (23, 1), (25, 2), (26, 2)]:
            at = T0 + timedelta(hours=hours)
            scheduler.tick(
                _factory(world), world.settings, c, clock=_at(at), sleep=_nosleep
            )
            assert len(calls) == expect, hours


def test_recompute_failure_is_not_retried_in_a_hot_loop(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    def boom(f: Any, now: Any = None) -> int:
        raise RuntimeError("db-secret-password")

    monkeypatch.setattr(scheduler, "recompute_stale", boom)
    caplog.set_level(logging.DEBUG)
    with make_client(world.settings, transport=_all_ok()) as c:
        for _ in range(2):
            scheduler.tick(_factory(world), world.settings, c, clock=lambda: T0, sleep=_nosleep)
    assert caplog.text.count("recompute_stale failed") == 1 and "db-secret" not in caplog.text


def test_due_feed_is_not_rerun_on_the_next_tick(world: World) -> None:
    seen: list[str] = []
    with make_client(world.settings, transport=_all_ok(seen)) as c:
        t = datetime.now(UTC)
        scheduler.tick(_factory(world), world.settings, c, clock=lambda: t, sleep=_nosleep)
        first = len(seen)
        scheduler.tick(_factory(world), world.settings, c, clock=lambda: t, sleep=_nosleep)
    assert first == 3 and len(seen) == 3  # cisa, nvd, urlhaus once each; abuseipdb has no key


class CountingStop(threading.Event):
    """Never really waits: records the timeout, stops after `n` waits."""

    def __init__(self, n: int) -> None:
        super().__init__()
        self.n = n
        self.waits: list[float | None] = []

    def wait(self, timeout: float | None = None) -> bool:
        self.waits.append(timeout)
        if len(self.waits) >= self.n:
            self.set()
        return self.is_set()


def test_once_runs_exactly_one_tick(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    ticks: list[int] = []

    def fake(*a: Any, **k: Any) -> list[RunResult]:
        ticks.append(1)
        return [RunResult("x", ok=True)]

    monkeypatch.setattr(scheduler, "tick", fake)
    stop = CountingStop(99)
    assert scheduler.serve(_factory(world), world.settings, once=True, stop=stop) == 0
    assert ticks == [1] and stop.waits == []
    monkeypatch.setattr(scheduler, "tick", lambda *a, **k: [RunResult("x", ok=False)])
    assert scheduler.serve(_factory(world), world.settings, once=True, stop=stop) == 1


def test_serve_loops_until_stopped_then_exits_zero(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    ticks: list[int] = []
    def fake(*a: Any, **k: Any) -> list[RunResult]:
        ticks.append(1)
        return []

    monkeypatch.setattr(scheduler, "tick", fake)
    stop = CountingStop(3)
    assert scheduler.serve(_factory(world), world.settings, stop=stop) == 0
    assert len(ticks) == 3 and stop.waits == [world.settings.intel_tick_seconds] * 3


def test_serve_survives_a_crashing_tick_and_logs_no_exception_text(
    world: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    n: list[int] = []

    def flaky(*a: Any, **k: Any) -> list[RunResult]:
        n.append(1)
        if len(n) == 1:
            raise RuntimeError("secret-token-xyz")
        return []

    monkeypatch.setattr(scheduler, "tick", flaky)
    caplog.set_level(logging.DEBUG)
    assert scheduler.serve(_factory(world), world.settings, stop=CountingStop(2)) == 0
    assert len(n) == 2 and "secret-token-xyz" not in caplog.text


def test_stop_request_finishes_current_feed_then_exits(world: World) -> None:
    stop = threading.Event()
    seen: list[str] = []

    def kev(req: httpx.Request) -> httpx.Response:
        seen.append("cisa")
        stop.set()  # SIGTERM arrives while the first feed is running
        return httpx.Response(200, content=b"{}")

    t = _route(**{
        "www.cisa.gov": kev, "services.nvd.nist.gov": _resp(200), "urlhaus.abuse.ch": _resp(200),
        "api.abuseipdb.com": _resp(200),
    })  # fmt: skip
    with make_client(world.settings, transport=t) as c:
        res = scheduler.tick(
            _factory(world), world.settings, c, clock=lambda: T0, sleep=_nosleep, stop=stop
        )
    assert seen == ["cisa"] and [r.feed for r in res] == ["cisa_kev"] and res[0].ok
    assert "intel:recompute_stale" not in _leases(world)


def test_cli_serve_once_exit_code(
    world: World, monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    monkeypatch.setenv("SKYNET_DATABASE_URL", world.settings.database_url.get_secret_value())
    monkeypatch.setattr(cli, "serve", lambda f, s, once, stop: 0 if once else 99)
    assert cli.main(["serve", "--once"]) == 0
    with pytest.raises(SystemExit) as e:
        cli.main(["serve", "--bogus"])
    assert e.value.code == 2


# ---------- AbuseIPDB ----------


def test_abuseipdb_parse_valid() -> None:
    last = datetime.now(UTC).replace(microsecond=0) - timedelta(hours=3)
    iso = last.isoformat()
    out = _t(AbuseIpDb().parse(_abuse_doc(_rec("5.6.7.8", 95, iso), _rec("45.9.9.9", 94, iso))))
    assert [(t.indicator_value, t.severity) for t in out] == [
        ("5.6.7.8", "high"), ("45.9.9.9", "medium"),
    ]  # fmt: skip
    t0 = out[0]
    assert t0.indicator_type == "ip" and t0.category == "abusive_ip"
    assert t0.tags == ("abuseipdb",) and t0.first_seen == last
    assert t0.expiry == last + timedelta(days=7)


def test_abuseipdb_parse_hostile_records_are_skipped_individually() -> None:
    docs = [
        _rec("10.0.0.1"), _rec("127.0.0.1"), _rec("192.168.1.1"), _rec("::1"),
        _rec("fe80::1%eth0"), _rec("5.6.7.0/24"), _rec("1" * 3000), _rec("evil.example"),
        _rec(123), _rec(None), _rec("5.6.7.8", 101), _rec("5.6.7.8", -1), _rec("5.6.7.8", "99"),
        _rec("5.6.7.8", True), _rec("5.6.7.8", None), _rec("5.6.7.8", 99.5), "str", 7, None,
        {"ipAddress": "5.6.7.8"},
        _rec("45.9.9.9", 100),  # the only good record
    ]  # fmt: skip
    out = AbuseIpDb().parse(_abuse_doc(*docs))
    assert [t.indicator_value for t in _t(out)] == ["45.9.9.9"]
    assert getattr(out, "skipped", 0) == 20


def test_abuseipdb_control_chars_and_bad_dates_are_neutralized() -> None:
    doc = _abuse_doc(_rec("1.2.\x1b3.4\u202e"), _rec("45.9.9.9", last="9999-12-31T00:00:00+00:00"))
    out = _t(AbuseIpDb().parse(doc))
    vals = [t.indicator_value for t in out]
    assert vals == ["1.2.3.4", "45.9.9.9"] and all(v.isprintable() for v in vals)
    exp = out[1].expiry
    assert exp is not None and exp > datetime.now(UTC)  # unparseable date: now + 7 d, never NULL


@pytest.mark.parametrize("body", [b"not json", b"[]", b"\xff\xfe", b'"x"'])
def test_abuseipdb_unusable_document_raises(body: bytes) -> None:
    with pytest.raises(ValueError, match="invalid JSON|unexpected JSON shape"):
        AbuseIpDb().parse(body)


def test_abuseipdb_data_not_a_list_is_empty() -> None:
    assert AbuseIpDb().parse(b'{"data": "x"}') == []
    assert AbuseIpDb().parse(b"{}") == []


def test_abuseipdb_request_shape_and_key_only_in_header(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return httpx.Response(200, content=_abuse_doc(_rec("45.9.9.9", 96), _rec("8.8.8.8")))

    s = _keyed(world)
    caplog.set_level(logging.DEBUG)
    with make_client(s, transport=httpx.MockTransport(h)) as c:
        r = run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep)
    assert r.ok and r.rows == 2 and r.protected == 1  # the public resolver is refused
    req = seen[0]
    assert req.url.scheme == "https" and req.url.host == "api.abuseipdb.com"
    assert req.url.path == "/api/v2/blacklist" and not req.url.fragment
    assert dict(req.url.params) == {"confidenceMinimum": "90", "limit": "10000"}
    assert req.headers["Key"] == KEY and req.headers["Accept"] == "application/json"
    assert KEY not in str(req.url) and KEY not in caplog.text
    with world.db() as db:
        rows = list(db.scalars(select(ThreatIndicator)))
        dump = repr([(r.__dict__) for r in db.scalars(select(IntelSource))]) + repr(
            [r.__dict__ for r in rows]
        )
        assert [(x.indicator_value, x.severity, x.category, x.tags) for x in rows] == [
            ("45.9.9.9", "high", "abusive_ip", ["abuseipdb"])
        ]
        assert db.scalars(select(IndicatorSource.source)).all() == ["abuseipdb"]
    assert KEY not in dump
    assert KEY not in repr(s) and KEY not in str(s.model_dump())


def test_abuseipdb_key_never_in_errors_or_db_on_failure(
    world: World, caplog: pytest.LogCaptureFixture
) -> None:
    s = _keyed(world)
    caplog.set_level(logging.DEBUG)
    for status in (401, 500):
        with make_client(s, transport=_status(status)) as c:
            r = run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep)
        assert not r.ok and r.error == f"HTTP {status}"
    with world.db() as db:
        src = db.scalars(select(IntelSource)).one()
        assert KEY not in repr(src.__dict__)
    assert KEY not in caplog.text


def test_abuseipdb_without_key_is_disabled_and_never_fetched(world: World) -> None:
    calls: list[int] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, content=b"{}")

    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        r = run_feed(_factory(world), c, AbuseIpDb(), world.settings, sleep=_nosleep)
        assert r.ok and r.error == "missing_key" and calls == []
        with world.db() as db:
            src = db.scalars(select(IntelSource)).one()
            assert not src.enabled and src.last_error == "missing_key"
            assert src.consecutive_failures == 0 and src.last_fetched is None
        assert not scheduler.is_due(_factory(world), AbuseIpDb(), world.settings, T0)
        # a key appears: re-enabled automatically and the feed runs
        s = _keyed(world)
        assert scheduler.is_due(_factory(world), AbuseIpDb(), s, T0)
        assert run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep).ok
    assert calls == [1]
    with world.db() as db:
        src = db.scalars(select(IntelSource)).one()
        assert src.enabled and src.last_error is None


def test_manual_disable_is_not_overridden_by_a_key(world: World) -> None:
    s = _keyed(world)
    with make_client(s, transport=_all_ok()) as c:
        run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep)
        with world.db() as db:
            db.scalars(select(IntelSource)).one().enabled = False  # admin switched it off
            db.commit()
        r = run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep)
    assert r.error == "disabled"
    with world.db() as db:
        assert not db.scalars(select(IntelSource)).one().enabled


def test_abuseipdb_429_is_rate_limited_with_capped_wait(world: World) -> None:
    sleeps: list[float] = []
    s = _keyed(world)
    t = httpx.MockTransport(lambda r: httpx.Response(429, headers={"Retry-After": "99999"}))
    with make_client(s, transport=t) as c:
        r = run_feed(_factory(world), c, AbuseIpDb(), s, sleep=sleeps.append)
    assert not r.ok and r.error == "rate_limited" and sleeps == [30.0]


def test_abuseipdb_refuses_redirects(world: World) -> None:
    s = _keyed(world)
    t = httpx.MockTransport(
        lambda r: httpx.Response(302, headers={"Location": "https://evil.example/x"})
    )
    with make_client(s, transport=t) as c:
        r = run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep)
    assert not r.ok and r.error == "redirect refused"


def test_abuseipdb_registered_with_hardcoded_https_url_and_protected_host() -> None:
    assert FEEDS["abuseipdb"].url == "https://api.abuseipdb.com/api/v2/blacklist"


def test_single_abuseipdb_indicator_can_never_reach_block_threshold(world: World) -> None:
    best = SOURCE_WEIGHTS["abuseipdb"] + FRESH_BONUS  # max recency bonus, single source
    assert best < 0.8
    assert calculate_confidence(["abuseipdb"], T0, T0) == pytest.approx(best)
    assert best + CORROBORATION_BONUS >= 0.8  # only a second distinct source can get there
    s = _keyed(world)  # and end to end, for a "high" (score >= 95) record
    body = _abuse_doc(_rec("45.9.9.9", 100))
    t = httpx.MockTransport(lambda r: httpx.Response(200, content=body))
    with make_client(s, transport=t) as c:
        run_feed(_factory(world), c, AbuseIpDb(), s, sleep=_nosleep)
    with world.db() as db:
        row = db.scalars(select(ThreatIndicator)).one()
        assert row.severity == "high" and row.confidence < 0.8


# ---------- GET /intel/feeds health ----------


def _admin(w: World) -> dict[str, str]:
    return bearer(login(w, "admin@a.test"))


def test_feeds_health_fields_admin_only_no_secrets(world: World) -> None:
    s = world.settings  # no abuseipdb key
    with make_client(s, transport=_all_ok()) as c:
        scheduler.tick(_factory(world), s, c, sleep=_nosleep)
    viewer = bearer(login(world, "viewer@a.test"))
    assert world.client.get("/intel/feeds", headers=viewer).status_code == 403
    assert world.client.get("/intel/feeds").status_code == 401
    r = world.client.get("/intel/feeds", headers=_admin(world))
    assert r.status_code == 200
    by = {f["name"]: f for f in r.json()}
    assert set(by) == {"cisa_kev", "nvd", "urlhaus", "abuseipdb"}
    ab = by["abuseipdb"]
    assert ab["enabled"] is False and ab["disabled_reason"] == "missing_key"
    assert ab["health"] == "disabled" and ab["next_run_at"] is None and ab["indicator_count"] == 0
    uh = by["urlhaus"]
    assert uh["enabled"] is True and uh["disabled_reason"] is None and uh["indicator_count"] == 1
    assert uh["consecutive_failures"] == 0 and uh["last_error"] is None
    gap = _dt(uh["next_run_at"]) - _dt(uh["last_fetched"])
    assert timedelta(seconds=3600) <= gap <= timedelta(seconds=3600 + JITTER_MAX)
    assert set(uh) == {
        "name", "source_type", "enabled", "last_fetched", "last_success", "last_error",
        "consecutive_failures", "health", "disabled_reason", "next_run_at", "indicator_count",
    }  # fmt: skip
    assert KEY not in r.text


def test_feeds_health_shows_failure_backoff_and_manual_disable(world: World) -> None:
    f = _factory(world)
    with make_client(world.settings, transport=_route(**{"urlhaus.abuse.ch": _resp(503)})) as c:
        run_feed(f, c, UrlHaus(), world.settings, sleep=_nosleep)
        run_feed(f, c, UrlHaus(), world.settings, sleep=_nosleep)
    with world.db() as db:
        db.scalars(select(IntelSource)).one().fetch_interval = 3600
        db.commit()
    by = {x["name"]: x for x in world.client.get("/intel/feeds", headers=_admin(world)).json()}
    uh = by["urlhaus"]
    assert uh["consecutive_failures"] == 2 and uh["last_error"] == "HTTP 503"
    gap = _dt(uh["next_run_at"]) - _dt(uh["last_fetched"])
    assert timedelta(seconds=14400) <= gap <= timedelta(seconds=14400 + JITTER_MAX)  # doubled twice
    with world.db() as db:
        db.scalars(select(IntelSource)).one().enabled = False
        db.commit()
    off = world.client.get("/intel/feeds", headers=_admin(world)).json()[0]
    assert off["disabled_reason"] == "disabled" and off["next_run_at"] is None


# ---------- hardening round: TTL vs renewals, clock skew, double run, windows, signals ----------

_BASE = {
    "jwt_secret": TEST_SECRET, "mfa_encryption_key": TEST_MFA_KEY,
    "database_url": "sqlite://", "redis_url": "redis://localhost:6379/0",
}  # fmt: skip


def test_settings_lease_ttl_must_outlive_two_fetches_and_a_timeout() -> None:
    assert Settings.model_validate(_BASE).intel_lease_ttl_seconds == 900  # default is valid
    need = 2 * 60 + 20 + 30
    with pytest.raises(ValueError, match="intel_lease_ttl_seconds"):
        Settings.model_validate({**_BASE, "intel_lease_ttl_seconds": need})
    assert Settings.model_validate({**_BASE, "intel_lease_ttl_seconds": need + 1})
    big = {"intel_fetch_deadline_seconds": 600, "intel_http_timeout_seconds": 120}
    with pytest.raises(ValueError, match="intel_lease_ttl_seconds"):
        Settings.model_validate({**_BASE, **big, "intel_lease_ttl_seconds": 1000})
    assert Settings.model_validate({**_BASE, **big, "intel_lease_ttl_seconds": 3600})


def _renew_log(monkeypatch: pytest.MonkeyPatch, events: list[str], lose_at: int = 0) -> None:
    n: list[int] = []

    def renew(*a: Any, **k: Any) -> bool:
        n.append(1)
        events.append("renew")
        return len(n) != lose_at

    monkeypatch.setattr(lease, "renew", renew)


def test_lease_renewed_right_after_each_fetch_and_around_the_429_wait(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    _renew_log(monkeypatch, events)

    def h(req: httpx.Request) -> httpx.Response:
        events.append("fetch")
        if events.count("fetch") == 1:
            return httpx.Response(429, headers={"Retry-After": "5"})
        return httpx.Response(200, content=_urlhaus_csv())

    def sleep(seconds: float) -> None:
        events.append("sleep")

    with make_client(world.settings, transport=httpx.MockTransport(h)) as c:
        r = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=sleep)
    assert r.ok and r.rows == 1
    assert ",".join(events).count("fetch,renew,sleep,renew,fetch,renew") == 1


def test_lease_is_checked_right_before_each_batch_upsert(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    events: list[str] = []
    _renew_log(monkeypatch, events, lose_at=3)  # 1 before fetch, 2 after fetch, 3 before batch
    with make_client(world.settings, transport=_all_ok()) as c:
        r = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=_nosleep)
    assert not r.ok and r.error == "lease lost"
    with world.db() as db:
        assert db.scalar(select(func.count()).select_from(ThreatIndicator)) == 0


def test_lease_lost_does_not_back_off_a_healthy_feed(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setattr(lease, "renew", lambda *a, **k: False)
    with make_client(world.settings, transport=_all_ok()) as c:
        r = run_feed(_factory(world), c, UrlHaus(), world.settings, sleep=_nosleep)
    assert not r.ok and r.error == "lease lost"
    with world.db() as db:
        s = db.scalars(select(IntelSource)).one()
        assert s.consecutive_failures == 0 and s.last_error is None


def test_future_lease_expiry_beyond_ttl_is_taken_over(world: World) -> None:
    with world.db() as db:
        assert lease.acquire(db, "job", "skewed", 86_400, T0)  # holder's clock was a day ahead
        assert lease.acquire(db, "job", "b", 60, T0 + timedelta(seconds=10))
    assert _leases(world)["job"].holder == "b"


def test_legitimately_held_lease_is_not_taken_over(world: World) -> None:
    day = scheduler.RECOMPUTE_EVERY
    with world.db() as db:
        assert lease.acquire(db, "job", "a", 60, T0)
        assert not lease.acquire(db, "job", "b", 60, T0 + timedelta(seconds=10))
        assert lease.renew(db, "job", "a", 60, T0 + timedelta(seconds=50))
        assert not lease.acquire(db, "job", "b", 60, T0 + timedelta(seconds=100))
        # the 24 h recompute gate, asked again an hour later by another copy
        assert lease.acquire(db, "daily", "x", day, T0)
        assert not lease.acquire(db, "daily", "y", day, T0 + timedelta(hours=1))
        # a bad-clock daily lease (a week ahead) is taken over
        assert lease.acquire(db, "bad", "x", 7 * day, T0)
        assert lease.acquire(db, "bad", "y", day, T0 + timedelta(hours=1))


def test_future_last_fetched_does_not_stall_a_feed(world: World) -> None:
    f, feed = _factory(world), UrlHaus()
    assert scheduler.is_due(f, feed, world.settings, T0)  # creates the row
    with world.db() as db:
        src = db.scalars(select(IntelSource)).one()
        src.last_fetched = T0 + timedelta(days=365)  # a bad clock wrote this
        db.commit()
        assert next_run_at(src, T0) is None
    assert scheduler.is_due(f, feed, world.settings, T0)
    with world.db() as db:  # small skew (within slack) is still just "recently fetched"
        db.scalars(select(IntelSource)).one().last_fetched = T0 + timedelta(seconds=30)
        db.commit()
    assert not scheduler.is_due(f, feed, world.settings, T0)


def test_second_scheduler_copy_skips_a_feed_the_first_just_ran(world: World) -> None:
    calls: list[int] = []

    def h(req: httpx.Request) -> httpx.Response:
        calls.append(1)
        return httpx.Response(200, content=_urlhaus_csv())

    def now() -> datetime:
        return datetime.now(UTC)

    f, s = _factory(world), world.settings
    with make_client(s, transport=httpx.MockTransport(h)) as c:
        # both copies saw "due"; copy A wins the lease and runs it
        assert scheduler.is_due(f, UrlHaus(), s, now())
        assert run_feed(f, c, UrlHaus(), s, sleep=_nosleep).ok
        # copy B only now gets the lease: it must re-check and skip
        recheck = scheduler._recheck(f, UrlHaus(), s, now)
        r = run_feed(f, c, UrlHaus(), s, sleep=_nosleep, recheck=recheck)
    assert r.ok and r.error == "not_due" and r.rows == 0 and calls == [1]
    assert "intel:urlhaus" not in _leases(world)  # released
    with world.db() as db:
        assert db.scalars(select(IntelSource)).one().consecutive_failures == 0


def test_not_due_is_not_reported_by_tick(world: World) -> None:
    with make_client(world.settings, transport=_all_ok()) as c:
        t = datetime.now(UTC)
        scheduler.tick(_factory(world), world.settings, c, clock=_at(t), sleep=_nosleep)
        res = scheduler.tick(_factory(world), world.settings, c, clock=_at(t), sleep=_nosleep)
    assert res == []


def test_stale_abuseipdb_sighting_does_not_corroborate() -> None:
    old = T0 - timedelta(days=29)
    stale = confidence_from_sightings({"abuseipdb": old, "urlhaus": T0}, T0)
    assert stale == pytest.approx(SOURCE_WEIGHTS["abuseipdb"] + FRESH_BONUS) and stale < 0.8
    # a source with the default 30 d window still corroborates at 29 d
    assert confidence_from_sightings({"urlhaus": old, "abuseipdb": T0}, T0) >= 0.8
    edge = T0 - timedelta(days=7)  # abuseipdb: exactly at its TTL still counts, past it not
    assert confidence_from_sightings({"abuseipdb": edge, "urlhaus": T0}, T0) >= 0.8
    past = edge - timedelta(seconds=1)
    assert confidence_from_sightings({"abuseipdb": past, "urlhaus": T0}, T0) < 0.8


def test_recompute_drops_the_fresh_bonus_after_24h(world: World) -> None:
    f = _factory(world)
    with make_client(world.settings, transport=_all_ok()) as c:
        assert run_feed(f, c, UrlHaus(), world.settings, sleep=_nosleep).ok
    now = datetime.now(UTC)
    with world.db() as db:
        assert db.scalars(select(ThreatIndicator)).one().confidence == pytest.approx(0.7)
    assert recompute_stale(f, now + timedelta(hours=1)) == 0  # still fresh
    assert recompute_stale(f, now + timedelta(hours=30)) == 1
    with world.db() as db:
        assert db.scalars(select(ThreatIndicator)).one().confidence == pytest.approx(0.6)
    assert recompute_stale(f, now + timedelta(hours=31)) == 0  # idempotent


def test_wait_is_interrupted_by_stop_and_the_feed_is_not_penalized(world: World) -> None:
    stop = threading.Event()
    uh: list[int] = []

    def urlhaus(req: httpx.Request) -> httpx.Response:
        uh.append(1)
        stop.set()  # SIGTERM lands during the fetch; the Retry-After wait must not happen
        return httpx.Response(429, headers={"Retry-After": "30"})

    t = _route(**{
        "www.cisa.gov": _resp(200), "services.nvd.nist.gov": _resp(200),
        "urlhaus.abuse.ch": urlhaus, "api.abuseipdb.com": _resp(200),
    })  # fmt: skip
    with make_client(world.settings, transport=t) as c:
        res = scheduler.tick(_factory(world), world.settings, c, clock=_at(T0), stop=stop)
    assert uh == [1] and [r.feed for r in res] == ["cisa_kev", "nvd"]
    with world.db() as db:
        s = {x.name: x for x in db.scalars(select(IntelSource))}["urlhaus"]
        assert s.consecutive_failures == 0 and s.last_error is None
    assert "intel:urlhaus" not in _leases(world)


def test_second_signal_forces_exit_and_frees_held_leases(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    codes: list[int] = []

    def fake_exit(code: int) -> None:
        codes.append(code)
        raise RuntimeError("exit")

    monkeypatch.setattr(os, "_exit", fake_exit)  # same module object cli uses
    monkeypatch.setitem(ingest._HELD, "intel:x", "me")
    with world.db() as db:
        assert lease.acquire(db, "intel:x", "me", 600)
    stop = threading.Event()
    handler = cli._handler(stop, _factory(world))
    handler(15, None)
    assert stop.is_set() and codes == [] and "intel:x" in _leases(world)
    with pytest.raises(RuntimeError, match="exit"):
        handler(15, None)
    assert codes == [1] and "intel:x" not in _leases(world)


def test_cli_serve_tolerates_none_previous_handler_and_always_disposes(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    monkeypatch.setenv("SKYNET_DATABASE_URL", world.settings.database_url.get_secret_value())
    installed: list[int] = []
    disposed: list[int] = []

    def fake_signal(sig: int, handler: Any) -> None:
        installed.append(sig)  # returns None: the previous handler is unknown

    class Engine:
        def dispose(self) -> None:
            disposed.append(1)

    def boom(*a: Any, **k: Any) -> int:
        raise RuntimeError("serve crashed")

    monkeypatch.setattr(signal, "signal", fake_signal)  # same module object cli uses
    monkeypatch.setattr(cli, "create_engine", lambda *a, **k: Engine())
    monkeypatch.setattr(cli, "serve", boom)
    with pytest.raises(RuntimeError, match="serve crashed"):
        cli.main(["serve"])
    assert len(installed) == 2 and disposed == [1]  # nothing "restored" with None


def test_abuseipdb_drops_records_below_the_requested_minimum() -> None:
    doc = _abuse_doc(_rec("45.9.9.9", 89), _rec("45.9.9.10", 90), _rec("45.9.9.11", 0))
    out = AbuseIpDb().parse(doc)
    assert [t.indicator_value for t in _t(out)] == ["45.9.9.10"]
    assert getattr(out, "skipped", 0) == 2


def test_manual_disable_marker_is_never_auto_reenabled(world: World) -> None:
    f, feed = _factory(world), AbuseIpDb()
    assert not scheduler.is_due(f, feed, world.settings, T0)  # row created, missing_key
    with world.db() as db:
        src = db.scalars(select(IntelSource)).one()
        assert not src.enabled and src.last_error == "missing_key"
        src.last_error = "manual_disabled"  # what a future disable path stores
        db.commit()
    for s in (world.settings, _keyed(world), world.settings, _keyed(world)):
        assert not scheduler.is_due(f, feed, s, T0)
        with world.db() as db:
            src = db.scalars(select(IntelSource)).one()
            assert not src.enabled and src.last_error == "manual_disabled"


def test_feeds_indicator_count_is_cached_for_60_seconds(
    world: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    now = [1000.0]
    monkeypatch.setattr(intel_api, "_clock", lambda: now[0])
    f = _factory(world)

    def count() -> int:
        r = world.client.get("/intel/feeds", headers=_admin(world))
        return int({x["name"]: x for x in r.json()}["urlhaus"]["indicator_count"])

    more = httpx.MockTransport(
        lambda r: httpx.Response(200, content=_urlhaus_csv().replace(b"host1", b"host2"))
    )
    with make_client(world.settings, transport=_all_ok()) as c:
        assert run_feed(f, c, UrlHaus(), world.settings, sleep=_nosleep).ok
    assert count() == 1
    with make_client(world.settings, transport=more) as c2:
        assert run_feed(f, c2, UrlHaus(), world.settings, sleep=_nosleep).ok
    now[0] += 30
    assert count() == 1  # served from app.state
    world.app.state.intel_counts = None  # what a test (or a restart) does to clear it
    assert count() == 2
    world.app.state.intel_counts = (now[0], {"urlhaus": 1})
    now[0] += 61
    assert count() == 2  # expired: recomputed
