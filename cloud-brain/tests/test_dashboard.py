"""Dashboard API: isolation, enums, caps, empty org, pinned threat scores, headers, limiter."""

import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from sqlalchemy import select, update

import gateway.dashboard as dash
from gateway.models import (
    Asset,
    AttackEvent,
    FirewallRule,
    Organization,
    RuleDeployment,
    ThreatIndicator,
)
from gateway.ratelimit import RateLimitUnavailable

from conftest import World, bearer, login

NOW = datetime(2026, 6, 1, 12, 30, tzinfo=UTC)
NOSTORE = {"cache-control": "no-store", "x-content-type-options": "nosniff"}


@pytest.fixture(autouse=True)
def frozen(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dash, "_now", lambda: NOW)
    monkeypatch.setattr(dash, "CACHE_TTL", 0.0)  # tests that want the cache turn it on
    dash._CACHE.clear()


def _org(w: World, slug: str) -> uuid.UUID:
    oid: uuid.UUID = w.rows(select(Organization.id).where(Organization.slug == slug))[0]
    return oid


def _asset(w: World, slug: str, seen: datetime | None = None, active: bool = True) -> uuid.UUID:
    a = Asset(
        org_id=_org(w, slug), name="n", asset_type="website", sensor_key_hash=uuid.uuid4().hex,
        last_seen_at=seen, is_active=active,
    )  # fmt: skip
    with w.db() as db:
        db.add(a)
        db.commit()
    return a.id


def _events(w: World, slug: str, rows: list[dict[str, Any]]) -> None:
    oid, aid = _org(w, slug), _asset(w, slug)
    with w.db() as db:
        for r in rows:
            d: dict[str, Any] = {
                "source_ip": "198.51.100.1", "http_method": "GET", "destination_url": "/a?x=1",
                "attack_type": "sqli", "severity": "low", "action_taken": "blocked",
                "timestamp": NOW - timedelta(minutes=5), "payload_snippet": "SECRET-PAYLOAD",
                "user_agent": "SECRET-UA",
            }  # fmt: skip
            d.update(r)
            d.setdefault("created_at", d["timestamp"])  # ingestion time follows the event
            db.add(AttackEvent(org_id=oid, asset_id=aid, event_id=uuid.uuid4(), **d))
        db.commit()


def _get(w: World, path: str, who: str = "viewer@a.test") -> Any:
    return w.client.get("/dashboard" + path, headers=bearer(login(w, who)))


def _dep(w: World, slug: str, status: str = "active", hours: int = 24, seq: int = 1) -> None:
    with w.db() as db:
        db.add(
            RuleDeployment(
                org_id=_org(w, slug), seq=seq, kind="rules", status=status, manifest={},
                signature="s", bundle_sha256="h", rule_count=7,
                expires_at=NOW + timedelta(hours=hours),
            )  # fmt: skip
        )
        db.commit()


def test_requires_auth(world: World) -> None:
    for p in (
        "overview", "top-attackers", "top-targets", "threat-score", "attack-map",
        "timeseries", "live-feed",
    ):  # fmt: skip
        r = world.client.get("/dashboard/" + p)
        assert r.status_code == 401
        assert {k: r.headers[k] for k in NOSTORE} == NOSTORE


def test_empty_org_zeroes(world: World) -> None:
    j = _get(world, "/overview").json()
    assert j["total_events"] == 0 and j["blocked_percentage"] == 0.0
    assert j["top_attack_types"] == [] and j["active_rules"] == 0
    assert j["deployment"]["active_seq"] is None and j["ai_writer_enabled"] is None
    assert _get(world, "/top-attackers").json()["items"] == []
    assert _get(world, "/top-targets").json()["items"] == []
    assert _get(world, "/live-feed").json() == {"items": [], "next_cursor": None}
    m = _get(world, "/attack-map").json()
    assert m["country_unavailable"] is True and m["total_events"] == 0
    ts = _get(world, "/timeseries").json()
    assert ts["truncated"] is False and sum(p["total"] for p in ts["points"]) == 0


def test_overview_counts_window_and_isolation(world: World) -> None:
    _events(world, "org-a", [
        {"severity": "high"}, {"attack_type": "xss", "action_taken": "logged"},
        {"timestamp": NOW - timedelta(days=3)}, {"timestamp": NOW - timedelta(days=40)},
    ])  # fmt: skip
    _events(world, "org-b", [{}] * 5)
    j = _get(world, "/overview").json()
    assert j["total_events"] == 2 and j["blocked_events"] == 1 and j["blocked_percentage"] == 50.0
    assert j["by_severity"] == {"low": 1, "medium": 0, "high": 1, "critical": 0}
    assert j["top_attack_types"][0] == {"type": "sqli", "count": 1}
    assert _get(world, "/overview?window=7d").json()["total_events"] == 3
    assert _get(world, "/overview?window=30d").json()["total_events"] == 3
    assert _get(world, "/overview", "admin@b.test").json()["total_events"] == 5


def test_overview_rules_sensors_ai_flag(world: World) -> None:
    _dep(world, "org-a")
    _asset(world, "org-a", NOW - timedelta(minutes=1))
    _asset(world, "org-a", NOW - timedelta(hours=2))
    _asset(world, "org-a", None)
    _asset(world, "org-a", NOW, active=False)
    with world.db() as db:
        oid = _org(world, "org-a")
        for i, st in enumerate(("pending_approval", "pending_approval", "draft")):
            db.add(FirewallRule(
                org_id=oid, rule_ref=f"SKYNET-{i}", name="r", rule_type="modsecurity",
                severity="low", status=st,
            ))  # fmt: skip
        db.commit()
    v = _get(world, "/overview").json()
    assert v["pending_approvals"] == 2 and v["active_rules"] == 7
    assert (v["sensors_online"], v["sensors_offline"]) == (1, 2)
    assert v["deployment"]["serving_status"] == "active" and not v["deployment"]["expired"]
    assert v["ai_writer_enabled"] is None  # viewer never sees it
    assert _get(world, "/overview", "admin@a.test").json()["ai_writer_enabled"] is False
    with world.db() as db:
        db.execute(update(Organization).values(ai_rule_writer_enabled=True))
        db.commit()
    assert _get(world, "/overview", "admin@a.test").json()["ai_writer_enabled"] is True
    b = _get(world, "/overview", "admin@b.test").json()
    assert b["pending_approvals"] == 0 and b["sensors_online"] == 0


def test_enum_and_limit_validation(world: World) -> None:
    assert _get(world, "/overview?window=1y").status_code == 422
    assert _get(world, "/overview?window=2026-01-01").status_code == 422
    assert _get(world, "/timeseries?bucket=minute").status_code == 422
    assert _get(world, "/top-attackers?limit=51").status_code == 422
    assert _get(world, "/top-targets?limit=0").status_code == 422
    assert _get(world, "/live-feed?limit=101").status_code == 422
    assert _get(world, "/live-feed?after=garbage").status_code == 400
    assert "bogus" not in _get(world, "/overview").json()["by_severity"]


def test_top_attackers_and_targets(world: World) -> None:
    _events(world, "org-a", [
        {"source_ip": "198.51.100.9", "destination_url": "http://h.test/login?token=abc"},
        {"source_ip": "198.51.100.9", "destination_url": "/login?token=zzz",
         "action_taken": "logged"},
        {"source_ip": "198.51.100.2", "destination_url": "/x" + "y" * 500},
    ])  # fmt: skip
    _events(world, "org-b", [{"source_ip": "203.0.113.5"}] * 9)
    a = _get(world, "/top-attackers?limit=1").json()
    assert a["country_unavailable"] is True and len(a["items"]) == 1
    assert a["items"][0]["source_ip"] == "198.51.100.9"
    assert (a["items"][0]["count"], a["items"][0]["blocked"]) == (2, 1)
    t = _get(world, "/top-targets").json()["items"]
    assert t[0] == {"path": "/login", "count": 2}
    assert t[1]["path"] == "/:id"  # token-looking segment masked
    assert "token" not in str(t) and "h.test" not in str(t)


def test_threat_score_pinned_formula() -> None:
    f = dash.score_of
    assert f(0, 0.0, 0, False, False)[0] == 0
    assert f(8, 8.0, 0, False, False)[0] == 10  # at baseline
    assert f(4, 0.0, 0, False, False)[0] == 40  # no baseline: floor of 1 weighted/hour
    assert f(100, 0.0, 0, False, False)[0] == 60  # rate capped
    assert f(0, 0.0, 3, False, False)[0] == 15
    assert f(0, 0.0, 9, True, True)[0] == 40  # intel 20 + deployment 10 + killswitch 10
    s, c = f(100, 0.0, 9, True, True)
    assert s == 100
    assert c.model_dump() == {"rate": 60, "intel": 20, "deployment": 10, "killswitch": 10}


def test_threat_score_endpoint(world: World) -> None:
    j = _get(world, "/threat-score").json()  # empty org: no deployment -> 10
    assert j["score"] == 10 and j["level"] == "low" and j["components"]["deployment"] == 10
    _dep(world, "org-a")
    assert _get(world, "/threat-score").json()["score"] == 0
    _events(world, "org-a", [
        {"severity": "critical", "action_taken": "logged", "source_ip": "198.51.100.77"},
        {"severity": "high", "timestamp": NOW - timedelta(hours=5), "action_taken": "logged",
         "source_ip": "198.51.100.78"},
    ])  # fmt: skip
    with world.db() as db:
        db.add_all([
            ThreatIndicator(indicator_type="ip", indicator_value="198.51.100.77", confidence=0.9),
            ThreatIndicator(indicator_type="ip", indicator_value="198.51.100.78", confidence=0.5),
        ])  # fmt: skip
        db.commit()
    j = _get(world, "/threat-score").json()
    # cur = 8; base = 4/168 -> floor 1 -> rate 60 (cap); one high-confidence unblocked match = 5
    assert j["components"] == {"rate": 60, "intel": 5, "deployment": 0, "killswitch": 0}
    assert j["score"] == 65 and j["level"] == "high" and j["unprotected_intel_matches"] == 1
    assert _get(world, "/threat-score", "admin@b.test").json()["score"] == 10


def test_threat_score_expired_and_killswitch(world: World) -> None:
    _dep(world, "org-a", hours=-1)
    with world.db() as db:
        db.execute(update(Organization).where(Organization.slug == "org-a").values(killswitch=True))
        db.commit()
    j = _get(world, "/threat-score").json()
    assert j["components"]["deployment"] == 10 and j["components"]["killswitch"] == 10
    assert _get(world, "/overview").json()["deployment"]["expired"] is True


def test_timeseries_buckets_and_truncation(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    _events(world, "org-a", [
        {"timestamp": NOW - timedelta(minutes=5)},
        {"timestamp": NOW - timedelta(minutes=6), "action_taken": "logged"},
        {"timestamp": NOW - timedelta(hours=3)},
    ])  # fmt: skip
    j = _get(world, "/timeseries").json()
    assert j["truncated"] is False and len(j["points"]) == 25
    assert j["points"][-1]["total"] == 2 and j["points"][-1]["blocked"] == 1
    d = _get(world, "/timeseries?window=7d&bucket=day").json()
    assert len(d["points"]) == 8 and sum(p["total"] for p in d["points"]) == 3
    monkeypatch.setattr(dash, "SCAN_CAP", 2)
    t = _get(world, "/timeseries").json()
    assert t["truncated"] is True and sum(p["total"] for p in t["points"]) == 2


def test_live_feed_cursor_and_safe_fields(world: World) -> None:
    _events(world, "org-a", [{"timestamp": NOW - timedelta(minutes=i)} for i in range(5, 0, -1)])
    first = _get(world, "/live-feed?limit=2").json()
    assert len(first["items"]) == 2
    assert "SECRET" not in str(first) and "payload_snippet" not in str(first)
    assert first["items"][0]["timestamp"] < first["items"][1]["timestamp"]
    cur = first["next_cursor"]
    assert len(_get(world, "/live-feed?limit=100").json()["items"]) == 5
    assert _get(world, f"/live-feed?after={cur}").json()["items"] == []
    _events(world, "org-a", [{"timestamp": NOW}])
    again = _get(world, f"/live-feed?after={cur}&limit=1").json()
    assert len(again["items"]) == 1
    assert _get(world, "/live-feed", "admin@b.test").json()["items"] == []


def test_headers_on_errors(world: World) -> None:
    r = _get(world, "/overview?window=bad")
    assert r.status_code == 422
    assert {k: r.headers[k] for k in NOSTORE} == NOSTORE
    assert _get(world, "/overview").headers["cache-control"] == "no-store"


def test_rate_limit_429_and_limiter_down_503(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    h = bearer(login(world, "viewer@a.test"))
    world.app.state.settings = world.settings.model_copy(
        update={"rate_dashboard_read_per_minute": 2}
    )
    codes = [world.client.get("/dashboard/overview", headers=h).status_code for _ in range(3)]
    assert codes == [200, 200, 429]

    def boom(*a: Any, **k: Any) -> None:
        raise RateLimitUnavailable

    monkeypatch.setattr(world.app.state.limiter, "hit", boom)
    r = world.client.get("/dashboard/overview", headers=h)
    assert r.status_code == 503 and r.json() == {"detail": "Service unavailable"}
    assert r.headers["cache-control"] == "no-store"


def test_path_masking_and_host_stripping() -> None:
    f = dash._path
    assert f("http://h.test/a/b?token=1#x") == "/a/b"
    assert f("h.test/a/b?x=1") == "/a/b"  # no scheme: host dropped
    assert f("//h.test/a") == "/a"
    assert f("h.test") == "/"
    assert f("/users/0123456789abcdef0123/x") == "/users/:id/x"
    assert f("/f/123e4567-e89b-12d3-a456-426614174000") == "/f/:id"
    assert f("/t/QWxhZGRpbjpvcGVuIHNlc2FtZTEyMzQ1") == "/t/:id"
    assert f("/api/v1/login") == "/api/v1/login"
    assert len(f("/a" * 300)) == 200


def test_unknown_severity_not_exposed(world: World) -> None:
    _events(world, "org-a", [{"severity": "bogus"}, {"severity": "low"}])
    j = _get(world, "/overview").json()
    assert set(j["by_severity"]) == {"low", "medium", "high", "critical"}
    assert j["total_events"] == 1  # only whitelisted severities are counted


def test_baseline_is_median_not_mean(world: World) -> None:
    # A burst in 3 prior hours (weight 80 each) leaves the median at 0 -> baseline floor of 1.
    _events(world, "org-a", [
        {"severity": "critical", "timestamp": NOW - timedelta(hours=h, minutes=1)}
        for h in (3, 4, 5) for _ in range(10)
    ])  # fmt: skip
    j = _get(world, "/threat-score").json()
    assert j["baseline_weighted_per_hour"] == 0.0
    # Steady load: one medium (weight 2) event in each of the 168 prior hours -> median 2.
    _events(world, "org-b", [
        {"severity": "medium", "timestamp": NOW - timedelta(hours=1, minutes=1 + 60 * h)}
        for h in range(168)
    ])  # fmt: skip
    _events(world, "org-b", [{"severity": "medium"}] * 2)  # current hour: weight 4
    b = _get(world, "/threat-score", "admin@b.test").json()
    assert b["baseline_weighted_per_hour"] == 2.0
    assert b["components"]["rate"] == 20  # round(10 * 4 / 2)


def test_intel_match_beyond_old_500_cap(world: World) -> None:
    ips = [f"198.51.{i // 250}.{i % 250 + 1}" for i in range(600)]
    _events(world, "org-a", [{"source_ip": ip, "action_taken": "logged"} for ip in ips])
    last = max(ips)  # sorted last: would have fallen outside a 500-row probe
    with world.db() as db:
        db.add(ThreatIndicator(indicator_type="ip", indicator_value=last, confidence=0.95))
        db.commit()
    j = _get(world, "/threat-score").json()
    assert j["unprotected_intel_matches"] == 1 and j["components"]["intel"] == 5


def test_live_feed_uses_ingestion_time(world: World) -> None:
    _events(world, "org-a", [{"timestamp": NOW - timedelta(minutes=2)}])
    cur = _get(world, "/live-feed").json()["next_cursor"]
    # a late-arriving event: old sensor timestamp, ingested after the cursor
    _events(world, "org-a", [{
        "timestamp": NOW - timedelta(hours=5), "created_at": NOW - timedelta(minutes=1),
    }])  # fmt: skip
    got = _get(world, f"/live-feed?after={cur}").json()["items"]
    assert len(got) == 1


def test_cache_is_short_per_org_and_bounded(world: World, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setattr(dash, "CACHE_TTL", 60.0)
    _events(world, "org-a", [{}])
    assert _get(world, "/overview").json()["total_events"] == 1
    _events(world, "org-a", [{}])
    assert _get(world, "/overview").json()["total_events"] == 1  # served from cache
    assert _get(world, "/overview", "admin@b.test").json()["total_events"] == 0  # not shared
    adm = _get(world, "/overview", "admin@a.test").json()  # admin key differs from viewer key
    assert adm["total_events"] == 2 and adm["ai_writer_enabled"] is False
    assert all(k[0] in {_org(world, "org-a"), _org(world, "org-b")} for k in dash._CACHE)
    monkeypatch.setattr(dash, "CACHE_MAX", 2)
    for w in ("24h", "7d", "30d"):
        _get(world, f"/top-attackers?window={w}")
    assert len(dash._CACHE) <= 2


def test_per_org_rate_limit(world: World) -> None:
    world.app.state.settings = world.settings.model_copy(
        update={"rate_dashboard_read_per_minute": 100, "rate_dashboard_org_per_minute": 3}
    )
    ha = bearer(login(world, "viewer@a.test"))
    hb = bearer(login(world, "admin@a.test"))
    hx = bearer(login(world, "admin@b.test"))
    codes = [
        world.client.get("/dashboard/overview", headers=h).status_code for h in (ha, hb, ha, hb)
    ]
    assert codes == [200, 200, 200, 429]  # two users of one org share the org budget
    assert world.client.get("/dashboard/overview", headers=hx).status_code == 200
