import asyncio
import base64
import json
import time
import uuid
from collections.abc import AsyncIterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from fastapi import HTTPException
from sqlalchemy import inspect, select, update

from gateway.models import Asset, AttackEvent, AuditLog, Organization
from gateway.sensor import _read_capped

from conftest import World, bearer, login

HB = "/sensor/heartbeat"
EV = "/sensor/events"


def _asset(
    w: World, email: str = "admin@a.test", name: str = "Shop"
) -> tuple[str, dict[str, str]]:
    r = w.client.post(
        "/assets",
        json={"name": name, "asset_type": "website"},
        headers=bearer(login(w, email)),
    )
    assert r.status_code == 201
    return r.json()["id"], {"X-SKYNET-Sensor-Key": r.json()["sensor_key"]}


def _ts(minutes: float = 0) -> str:
    return (datetime.now(UTC) + timedelta(minutes=minutes)).isoformat()


def _ev(**over: Any) -> dict[str, Any]:
    e: dict[str, Any] = {
        "event_id": str(uuid.uuid4()),
        "timestamp": _ts(-1),
        "source_ip": "198.51.100.7",
        "http_method": "GET",
        "destination_url": "/search?q=1",
        "attack_type": "sqli",
        "severity": "high",
        "action_taken": "blocked",
    }
    e.update(over)
    return e


def _post(w: World, h: dict[str, str], *events: dict[str, Any]) -> Any:
    return w.client.post(EV, json={"events": list(events)}, headers=h)


def _rows(w: World) -> list[AttackEvent]:
    with w.db() as db:
        return list(db.scalars(select(AttackEvent)))


def test_auth_ok_and_identical_401s(world: World) -> None:
    aid, h = _asset(world)
    ok = world.client.post(HB, json={"agent_version": "1.0", "status": "ok"}, headers=h)
    assert ok.status_code == 200
    # inactive asset
    aid2, h2 = _asset(world, name="Off")
    with world.db() as db:
        db.execute(update(Asset).where(Asset.id == uuid.UUID(aid2)).values(is_active=False))
        db.commit()
    # inactive org
    _, h3 = _asset(world, "admin@b.test", name="B")
    with world.db() as db:
        db.execute(update(Organization).where(Organization.slug == "org-b").values(is_active=False))
        db.commit()
    body = {"agent_version": "1.0", "status": "ok"}
    bad = [
        {"X-SKYNET-Sensor-Key": "sk_" + "x" * 43},
        {},
        h2,
        h3,
        {"X-SKYNET-Sensor-Key": "x" * 300},
    ]
    resps = [world.client.post(HB, json=body, headers=x) for x in bad]
    assert {r.status_code for r in resps} == {401}
    assert len({r.text for r in resps}) == 1
    assert len({r.headers["www-authenticate"] for r in resps}) == 1


def test_org_comes_from_asset_not_body(world: World) -> None:
    a_id, ha = _asset(world)
    b_id, _ = _asset(world, "admin@b.test", name="B")
    with world.db() as db:
        org_a = db.scalars(select(Organization).where(Organization.slug == "org-a")).one().id
        org_b = db.scalars(select(Organization).where(Organization.slug == "org-b")).one().id
    for extra in ({"org_id": str(org_b)}, {"asset_id": b_id}):
        assert _post(world, ha, _ev(**extra)).status_code == 422
    r = world.client.post(EV, json={"events": [_ev()], "org_id": str(org_b)}, headers=ha)
    assert r.status_code == 422
    assert _rows(world) == []
    assert _post(world, ha, _ev()).status_code == 200
    row = _rows(world)[0]
    assert row.org_id == org_a and str(row.asset_id) == a_id


def test_idempotent_resend(world: World) -> None:
    _, h = _asset(world)
    e1, e2 = _ev(), _ev()
    r = _post(world, h, e1, e2)
    assert r.json() == {"accepted": 2, "duplicate": 0, "rejected": []}
    r = _post(world, h, e1, e2, _ev())
    assert r.json() == {"accepted": 1, "duplicate": 2, "rejected": []}
    same = "00000000-0000-4000-8000-000000000001"
    r = _post(world, h, _ev(event_id=same), _ev(event_id=same))
    assert (r.json()["accepted"], r.json()["duplicate"]) == (1, 1)  # repeat inside one batch
    assert len(_rows(world)) == 4


def test_same_event_id_allowed_on_different_assets(world: World) -> None:
    _, ha = _asset(world)
    _, hb = _asset(world, "admin@b.test", name="B")
    e = _ev()
    assert _post(world, ha, e).json()["accepted"] == 1
    assert _post(world, hb, e).json()["accepted"] == 1  # unique per asset, not global


def test_timestamp_window_rejected_per_event(world: World) -> None:
    _, h = _asset(world)
    ok1, ok2 = _ev(timestamp=_ts(4)), _ev(timestamp=_ts(-6 * 24 * 60))
    fut, old = _ev(timestamp=_ts(6)), _ev(timestamp=_ts(-8 * 24 * 60))
    r = _post(world, h, ok1, fut, old, ok2)
    out = r.json()
    assert r.status_code == 200 and out["accepted"] == 2
    assert out["rejected"] == [
        {"index": 1, "event_id": fut["event_id"], "reason": "timestamp_in_future"},
        {"index": 2, "event_id": old["event_id"], "reason": "timestamp_too_old"},
    ]
    assert len(_rows(world)) == 2
    # a naive timestamp (no zone) is a schema error
    assert _post(world, h, _ev(timestamp="2026-01-01T00:00:00")).status_code == 422


def test_batch_and_body_limits(world: World) -> None:
    _, h = _asset(world)
    assert world.client.post(EV, json={"events": []}, headers=h).status_code == 422
    assert _post(world, h, *[_ev() for _ in range(101)]).status_code == 422
    full = _post(world, h, *[_ev(payload_snippet="A" * 500) for _ in range(100)])
    assert full.status_code == 200 and full.json()["accepted"] == 100
    big = json.dumps({"events": [_ev(payload_snippet="A" * 1_100_000)]}).encode()
    r = world.client.post(EV, content=big, headers=h)
    assert r.status_code == 413
    assert len(_rows(world)) == 100
    # no Content-Length (chunked) is capped while streaming too
    r = world.client.post(EV, content=iter([big[:500_000], big[500_000:]]), headers=h)
    assert r.status_code == 413
    assert world.client.post(EV, content=b"{not json", headers=h).status_code == 422
    bad_len = {**h, "content-length": "abc"}
    assert world.client.post(EV, content=b"{}", headers=bad_len).status_code == 400


def test_invalid_fields_rejected_without_echo(world: World) -> None:
    _, h = _asset(world)
    bad: list[dict[str, Any]] = [
        {"source_ip": "999.1.1.1"},
        {"source_ip": "evil-<script>"},
        {"severity": "apocalyptic"},
        {"http_method": "BREW"},
        {"action_taken": "exploded"},
        {"attack_type": "SQLi"},
        {"attack_type": "a" * 51},
        {"destination_url": "/" + "a" * 2048},
        {"user_agent": "u" * 513},
        {"rule_triggered": "r" * 31},
        {"threat_score": 101},
        {"threat_score": -1},
        {"event_id": "not-a-uuid"},
    ]
    for over in bad:
        r = _post(world, h, _ev(**over))
        assert r.status_code == 422, over
        for v in over.values():
            if isinstance(v, str) and len(v) < 30:
                assert v not in r.text  # validation handler never echoes input
    assert _rows(world) == []


def test_sanitizing_and_truncation(world: World) -> None:
    _, h = _asset(world)
    r = _post(
        world,
        h,
        _ev(
            destination_url="/a\x00b\r\nc\x1b[0m",
            user_agent="ua\x07\x7f",
            payload_snippet="x\x00y\x01z" + "P" * 1000,
            source_ip="::ffff:198.51.100.7",
        ),
        _ev(source_ip="2001:0db8:0000:0000:0000:0000:0000:0001"),
    )
    assert r.status_code == 200 and r.json()["accepted"] == 2
    rows = {e.source_ip: e for e in _rows(world)}
    e = rows["198.51.100.7"]
    assert e.destination_url == "/abc[0m" and e.user_agent == "ua"
    assert e.payload_snippet is not None and len(e.payload_snippet) == 500
    assert e.payload_snippet.startswith("xyzPPP") and "\x00" not in e.payload_snippet
    assert "2001:db8::1" in rows


def test_viewer_reads_events_sensor_routes_need_sensor_key(world: World) -> None:
    aid, h = _asset(world)
    assert _post(world, h, _ev()).status_code == 200
    viewer = bearer(login(world, "viewer@a.test"))
    r = world.client.get("/events", headers=viewer)
    assert r.status_code == 200 and len(r.json()["items"]) == 1
    # user JWT is not a sensor credential, in either header
    jwt = viewer["Authorization"].split()[1]
    for hdr in (viewer, {"X-SKYNET-Sensor-Key": jwt}, {**viewer, "X-SKYNET-Sensor-Key": jwt}):
        hb = world.client.post(HB, json={"agent_version": "1", "status": "ok"}, headers=hdr)
        assert hb.status_code == 401
        assert _post(world, hdr, _ev()).status_code == 401
    # sensor key is not a user credential
    key = h["X-SKYNET-Sensor-Key"]
    assert world.client.get("/events", headers=bearer(key)).status_code == 401
    assert r.headers["x-content-type-options"] == "nosniff"
    assert world.client.get("/events").status_code == 401
    assert len(_rows(world)) == 1


def test_tenant_isolation_on_read(world: World) -> None:
    _, h = _asset(world)
    _post(world, h, _ev())
    a = bearer(login(world, "admin@a.test"))
    b = bearer(login(world, "admin@b.test"))
    eid = world.client.get("/events", headers=a).json()["items"][0]["id"]
    assert world.client.get(f"/events/{eid}", headers=a).status_code == 200
    assert world.client.get(f"/events/{eid}", headers=b).status_code == 404
    assert world.client.get(f"/events/{uuid.uuid4()}", headers=a).status_code == 404
    assert world.client.get("/events", headers=b).json() == {"items": [], "next_cursor": None}
    # asset_id filter cannot reach across tenants either
    other = _asset(world, "admin@b.test", name="B")[0]
    assert world.client.get("/events", params={"asset_id": other}, headers=a).json()["items"] == []


def _seed(w: World, h: dict[str, str]) -> list[dict[str, Any]]:
    # 9 events; timestamps tie in threes (same minute offset), mixed attributes
    base = datetime.now(UTC) - timedelta(minutes=60)  # fixed, so ties are exact
    evs = [
        _ev(
            timestamp=(base + timedelta(minutes=i // 3)).isoformat(),
            attack_type="xss" if i % 2 else "sqli",
            severity=["low", "medium", "high"][i % 3],
            action_taken="logged" if i < 3 else "blocked",
            source_ip=f"203.0.113.{i % 2 + 1}",
        )
        for i in range(9)
    ]
    assert _post(w, h, *evs).json()["accepted"] == 9
    return evs


def _page_all(w: World, hdr: dict[str, str], **params: Any) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    cursor: str | None = None
    for _ in range(20):
        p = {**params, "limit": 4, **({"cursor": cursor} if cursor else {})}
        r = w.client.get("/events", params=p, headers=hdr)
        assert r.status_code == 200
        out += r.json()["items"]
        cursor = r.json()["next_cursor"]
        if cursor is None:
            return out
    raise AssertionError("pagination did not terminate")


def test_keyset_pagination_ties_no_dupes_no_skips(world: World) -> None:
    _, h = _asset(world)
    _seed(world, h)
    hdr = bearer(login(world, "viewer@a.test"))
    items = _page_all(world, hdr)
    ids = [i["id"] for i in items]
    assert len(ids) == 9 and len(set(ids)) == 9
    assert {str(e.id) for e in _rows(world)} == set(ids)
    keys = [(i["timestamp"], i["id"]) for i in items]
    assert keys == sorted(keys, reverse=True)  # newest first, ties broken by id
    r = world.client.get("/events", params={"limit": 9}, headers=hdr)
    assert r.json()["next_cursor"] is None
    assert world.client.get("/events", params={"limit": 201}, headers=hdr).status_code == 422
    assert world.client.get("/events", params={"limit": 0}, headers=hdr).status_code == 422
    assert world.client.get("/events", params={"cursor": "@@@"}, headers=hdr).status_code == 400
    default = world.client.get("/events", headers=hdr).json()["items"]
    assert len(default) == 9


def test_filters(world: World) -> None:
    aid, h = _asset(world)
    evs = _seed(world, h)
    _, h2 = _asset(world, name="Second")
    _post(world, h2, _ev(attack_type="scanner", severity="critical"))
    hdr = bearer(login(world, "viewer@a.test"))

    def ids(**p: Any) -> int:
        return len(_page_all(world, hdr, **p))

    assert ids() == 10
    assert ids(asset_id=aid) == 9
    assert ids(attack_type="scanner") == 1
    assert ids(attack_type="xss") == 4
    assert ids(severity="critical") == 1
    assert ids(severity="low") == 3
    assert ids(action_taken="logged") == 3
    assert ids(source_ip="203.0.113.1") == 5
    assert world.client.get("/events", params={"source_ip": "nope"}, headers=hdr).status_code == 422
    assert world.client.get("/events", params={"severity": "bogus"}, headers=hdr).status_code == 422
    assert ids(attack_type="xss", severity="medium", asset_id=aid) == 2
    # since inclusive / until exclusive: evs 3..5 and 6..8 are exact-timestamp ties
    t3 = evs[3]["timestamp"]
    t6 = evs[6]["timestamp"]
    assert ids(asset_id=aid, since=t3, until=t6) == 3
    assert ids(asset_id=aid, since=t6) == 3
    assert ids(asset_id=aid, until=t3) == 3
    assert ids(asset_id=aid, since=_ts(1)) == 0


def test_event_out_has_no_key_material(world: World) -> None:
    aid, h = _asset(world)
    _post(world, h, _ev())
    hdr = bearer(login(world, "admin@a.test"))
    key = h["X-SKYNET-Sensor-Key"]
    texts = [world.client.get("/events", headers=hdr).text]
    eid = json.loads(texts[0])["items"][0]["id"]
    texts.append(world.client.get(f"/events/{eid}", headers=hdr).text)
    texts.append(world.client.get(f"/assets/{aid}", headers=hdr).text)
    for t in texts:
        assert key not in t and "sensor_key" not in t
    with world.db() as db:
        digest = db.scalars(select(Asset)).first()
        assert digest is not None
        assert digest.sensor_key_hash not in "".join(texts)
        cols = [c.key for c in inspect(AttackEvent).column_attrs]
        assert "sensor_key" not in cols and "sensor_key_hash" not in cols


def test_heartbeat_updates_asset(world: World) -> None:
    aid, h = _asset(world)
    with world.db() as db:
        a = db.get(Asset, uuid.UUID(aid))
        assert a is not None and a.last_seen_at is None and a.agent_version is None
    r = world.client.post(
        HB,
        json={"agent_version": "1.2.3\x00", "status": "degraded", "counters": {"blocked": 5}},
        headers=h,
    )
    assert r.status_code == 200
    with world.db() as db:
        a = db.get(Asset, uuid.UUID(aid))
        assert a is not None and a.agent_version == "1.2.3" and a.last_seen_at is not None
    seen = world.client.get(f"/assets/{aid}", headers=bearer(login(world, "admin@a.test")))
    assert seen.json()["last_seen_at"] is not None


def test_heartbeat_validation(world: World) -> None:
    world.settings.rate_sensor_heartbeat_per_minute = 100  # invalid requests count toward it
    _, h = _asset(world)
    ok = {"agent_version": "1.0", "status": "ok"}
    for bad in (
        {**ok, "agent_version": "v" * 65},
        {**ok, "agent_version": ""},
        {**ok, "status": "dead"},
        {**ok, "counters": {"x": -1}},
        {**ok, "counters": {"x": "many"}},
        {**ok, "counters": {f"k{i}": 1 for i in range(17)}},
        {**ok, "org_id": str(uuid.uuid4())},
        {**ok, "asset_id": str(uuid.uuid4())},
    ):
        assert world.client.post(HB, json=bad, headers=h).status_code == 422, bad
    assert world.client.post(HB, content=b"x" * 5000, headers=h).status_code == 413


def test_heartbeat_rate_limit_per_sensor(world: World) -> None:
    _, h = _asset(world)
    _, h2 = _asset(world, "admin@b.test", name="B")
    body = {"agent_version": "1.0", "status": "ok"}
    codes = [world.client.post(HB, json=body, headers=h).status_code for _ in range(7)]
    assert codes == [200] * 6 + [429]
    r = world.client.post(HB, json=body, headers=h)
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert world.client.post(HB, json=body, headers=h2).status_code == 200  # per sensor
    # throttled heartbeats do not consume the events budget, and add no audit rows
    assert _post(world, h, _ev()).status_code == 200
    with world.db() as db:
        assert not list(db.scalars(select(AuditLog).where(AuditLog.action.like("auth.%"))))


def test_events_rate_limit_per_sensor(world: World) -> None:
    _, h = _asset(world)
    codes = [_post(world, h, _ev()).status_code for _ in range(61)]
    assert codes == [200] * 60 + [429]  # 60 successful posts never trip the failure limit (20)


def test_failed_auth_rate_limited_and_audited_once(world: World) -> None:
    _, good = _asset(world)
    bad = {"X-SKYNET-Sensor-Key": "sk_" + "y" * 43}
    body = {"agent_version": "1.0", "status": "ok"}
    codes = [world.client.post(HB, json=body, headers=bad).status_code for _ in range(20)]
    assert codes == [401] * 20
    with world.db() as db:  # plain failures write no audit rows
        assert not list(db.scalars(select(AuditLog).where(AuditLog.action.like("auth.%"))))
    for _ in range(3):
        r = world.client.post(HB, json=body, headers=bad)
        assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    # a valid key is never limited by the IP's invalid-attempt budget (shared NAT / LB)
    assert world.client.post(HB, json=body, headers=good).status_code == 200
    with world.db() as db:
        rows = list(db.scalars(select(AuditLog).where(AuditLog.action == "auth.rate_limited")))
    assert len(rows) == 1  # deduped per engagement
    assert rows[0].meta == {"scope": "sensor", "by": "ip"} and rows[0].org_id is None


def test_successful_auth_does_not_burn_failure_slots(world: World) -> None:
    _, h = _asset(world)
    bad = {"X-SKYNET-Sensor-Key": "sk_" + "z" * 43}
    body = {"agent_version": "1.0", "status": "ok"}
    for _ in range(15):
        assert _post(world, h, _ev()).status_code == 200
    # 15 successes + 19 failures would exceed 20 if successes were counted
    for _ in range(19):
        assert world.client.post(HB, json=body, headers=bad).status_code == 401


def test_sensor_key_never_in_audit_or_events(world: World) -> None:
    _, h = _asset(world)
    key = h["X-SKYNET-Sensor-Key"]
    bad = {"X-SKYNET-Sensor-Key": "sk_" + "q" * 43}
    for _ in range(22):
        world.client.post(HB, json={"agent_version": "1", "status": "ok"}, headers=bad)
    with world.db() as db:
        logs = db.scalars(select(AuditLog))
        dump = str([(r.action, r.meta, r.user_agent, r.ip_address, r.resource_id) for r in logs])
    assert key not in dump and ("q" * 43) not in dump


def test_sanitizer_strips_bidi_and_zero_width(world: World) -> None:
    _, h = _asset(world)
    dirty = "/a‮b​c﻿d e⁦f⁩g‏h"
    assert _post(world, h, _ev(destination_url=dirty)).status_code == 200
    assert _rows(world)[0].destination_url == "/abcdefgh"


def test_extreme_timestamps_rejected_not_500(world: World) -> None:
    _, h = _asset(world)
    lo = _ev(timestamp="0001-01-01T00:00:00+05:00")
    hi = _ev(timestamp="9999-12-31T23:59:59-05:00")
    r = _post(world, h, lo, _ev(), hi)
    assert r.status_code == 200 and r.json()["accepted"] == 1
    assert r.json()["rejected"] == [
        {"index": 0, "event_id": lo["event_id"], "reason": "timestamp_out_of_range"},
        {"index": 2, "event_id": hi["event_id"], "reason": "timestamp_out_of_range"},
    ]
    hdr = bearer(login(world, "viewer@a.test"))
    for p in ({"since": lo["timestamp"]}, {"until": hi["timestamp"]}):
        assert world.client.get("/events", params=p, headers=hdr).status_code == 400
    cur = base64.urlsafe_b64encode(f"{lo['timestamp']}|{uuid.uuid4()}".encode()).decode()
    assert world.client.get("/events", params={"cursor": cur}, headers=hdr).status_code == 400


def test_daily_event_quota_per_asset(world: World) -> None:
    world.settings.sensor_events_per_day = 5
    aid, h = _asset(world)
    _, h2 = _asset(world, "admin@b.test", name="B")
    first = [_ev() for _ in range(3)]
    assert _post(world, h, *first).status_code == 200
    r = _post(world, h, *[_ev() for _ in range(3)])  # 3 + 3 > 5: whole batch refused
    assert r.status_code == 429 and int(r.headers["retry-after"]) >= 1
    assert len(_rows(world)) == 3
    assert _post(world, h2, *[_ev() for _ in range(3)]).status_code == 200  # per asset
    key = f"rl:quota:events:{aid}"
    assert world.redis is not None and 0 < world.redis.ttl(key) <= 86_400
    world.redis.pexpire(key, 1)  # window elapses
    time.sleep(0.05)
    assert _post(world, h, *first).status_code == 200  # counter reset (all 3 are resends)
    r = _post(world, h, *first)  # resends count toward the quota too
    assert r.status_code == 429


def test_failed_auth_does_not_block_other_valid_sensor_on_same_ip(world: World) -> None:
    _, good = _asset(world)
    bad = {"X-SKYNET-Sensor-Key": "sk_" + "w" * 43}
    for _ in range(25):
        world.client.post(HB, json={"agent_version": "1", "status": "ok"}, headers=bad)
    assert _post(world, good, _ev()).status_code == 200


async def _stalled() -> AsyncIterator[bytes]:
    yield b"x"
    await asyncio.sleep(5)
    yield b"y"


async def _chunks(*parts: bytes) -> AsyncIterator[bytes]:
    for p in parts:
        yield p


def test_body_read_timeout_and_cap() -> None:
    with pytest.raises(HTTPException) as ei:
        asyncio.run(_read_capped(_stalled(), 100, 0.05))
    assert ei.value.status_code == 408
    assert asyncio.run(_read_capped(_chunks(b"ab", b"cd"), 4, 1)) == b"abcd"
    with pytest.raises(HTTPException) as ei:
        asyncio.run(_read_capped(_chunks(b"ab", b"cde"), 4, 1))
    assert ei.value.status_code == 413
