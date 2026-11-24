"""The real agent's telemetry output against the real cloud endpoints (TestClient).

guard-post is imported ONLY here, via ../guard-post on sys.path; skipped when it (or its
dependencies) is missing, unless REQUIRE_CROSSCHECK is set (CI: a missing package must not pass)."""

import importlib
import json
import os
import sys
import uuid
from pathlib import Path
from typing import Any

import pytest
from sqlalchemy import func, select
from test_sensor import EV, HB, _asset

from gateway.models import Asset, AttackEvent

from conftest import World, bearer, login

GP = Path(__file__).resolve().parents[2] / "guard-post"
try:
    sys.path.insert(0, str(GP))
    tel = importlib.import_module("guard_post.telemetry")
except ImportError as exc:
    if os.environ.get("REQUIRE_CROSSCHECK"):
        pytest.fail(f"REQUIRE_CROSSCHECK is set but guard-post is not importable: {exc}")
    pytest.skip(f"guard-post not importable: {exc}", allow_module_level=True)
finally:
    if str(GP) in sys.path:
        sys.path.remove(str(GP))

MATCH = (
    "Matched \"Operator `Rx' with parameter `x' against variable `ARGS:id' "
    "(Value: `1 union select password from users' )"
)


def _line(uid: str, method: str = "GET", code: int = 403, engine: str = "Enabled") -> bytes:
    d = {"match": MATCH, "ruleId": "1000001", "severity": "0", "tags": []}
    tx = {
        "client_ip": "203.0.113.9", "time_stamp": "Tue Nov 24 10:00:00 2026", "unique_id": uid,
        "request": {"method": method, "uri": "/?id=1&session=SECRET",
                    "headers": {"User-Agent": "ua", "Cookie": "sid=COOKIESECRET"}},
        "response": {"http_code": code},
        "producer": {"secrules_engine": engine},
        "messages": [{"message": "", "details": d}],
    }  # fmt: skip
    return json.dumps({"transaction": tx}).encode()


def _events(*lines: bytes) -> list[dict[str, Any]]:
    now = tel.datetime.now(tel.UTC)
    out = []
    for ln in lines:
        e = tel.parse_line(ln, tel.TelemetryConfig(), now)
        e["timestamp"] = now.isoformat()  # the fixed 2026 stamp may be outside the 7-day window
        out.append(e)
    return out


def _count(w: World, asset_id: str | None = None) -> int:
    with w.db() as db:
        q = select(func.count()).select_from(AttackEvent)
        if asset_id:
            q = q.where(AttackEvent.asset_id == uuid.UUID(asset_id))
        return int(db.scalar(q) or 0)


def test_agent_events_ingest_idempotently_and_privately(world: World) -> None:
    aid, h = _asset(world)
    evs = _events(_line("1"), _line("2", engine="DetectionOnly", code=200))
    r = world.client.post(EV, json={"events": evs}, headers=h)
    assert r.status_code == 200 and r.json()["accepted"] == 2 and not r.json()["rejected"]
    r = world.client.post(EV, json={"events": evs}, headers=h)  # at-least-once resend
    assert r.json()["accepted"] == 0 and r.json()["duplicate"] == 2
    assert _count(world) == 2
    got = world.client.get("/events", headers=bearer(login(world, "admin@a.test"))).json()
    assert {e["action_taken"] for e in got["items"]} == {"blocked", "logged"}
    blob = json.dumps(got)
    assert "COOKIESECRET" not in blob and "SECRET" not in blob.replace("secret", "")
    assert all(e["destination_url"] == "/?id=*&session=*" for e in got["items"])


def test_one_bad_event_refuses_the_batch_so_the_agent_prevalidates(world: World) -> None:
    _, h = _asset(world)
    bad = {**_events(_line("1"))[0], "http_method": "PROPFIND"}
    r = world.client.post(EV, json={"events": [_events(_line("2"))[0], bad]}, headers=h)
    assert r.status_code == 422 and _count(world) == 0
    with pytest.raises(tel.ParseError):  # the agent never emits such an event
        now = tel.datetime.now(tel.UTC)
        tel.parse_line(_line("3", method="PROPFIND"), tel.TelemetryConfig(), now)


def test_tenant_isolation_same_event_ids(world: World) -> None:
    a, ha = _asset(world, "admin@a.test", "A")
    b, hb = _asset(world, "admin@b.test", "B")
    evs = _events(_line("1"))
    assert world.client.post(EV, json={"events": evs}, headers=ha).json()["accepted"] == 1
    assert world.client.post(EV, json={"events": evs}, headers=hb).json()["accepted"] == 1
    assert _count(world, a) == 1 and _count(world, b) == 1
    mine = world.client.get("/events", headers=bearer(login(world, "admin@b.test"))).json()
    assert len(mine["items"]) == 1 and mine["items"][0]["asset_id"] == b


def test_agent_heartbeat_marks_sensor_online(world: World) -> None:
    aid, h = _asset(world)
    body = {
        "agent_version": "0.0.1", "status": "ok",
        "counters": {"applied_seq": 3, "rules": 2, "read": 10, "sent": 9, "dropped": 0,
                     "spool_bytes": 123, "skew_s": 1, "waf_ok": 1},
    }  # fmt: skip
    r = world.client.post(HB, json=body, headers=h)
    assert r.status_code == 200 and r.headers["cache-control"] == "no-store"
    with world.db() as db:
        a = db.get(Asset, uuid.UUID(aid))
        assert a is not None and a.last_seen_at is not None and a.agent_version == "0.0.1"
    who = bearer(login(world, "admin@a.test"))
    ov = world.client.get("/dashboard/overview", headers=who).json()
    assert ov["sensors_online"] == 1
