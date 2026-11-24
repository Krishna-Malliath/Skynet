"""Drift guard: what the agent emits must validate against the cloud's real pydantic models.

`gateway` is imported ONLY here (via ../cloud-brain on sys.path). Same skip semantics as
test_crosscheck.py: REQUIRE_CROSSCHECK=1 turns a missing cloud-brain into a failure."""

import importlib
import json
import os
import sys
from collections.abc import Callable
from pathlib import Path
from types import ModuleType
from typing import Any

import httpx
import pytest
from conftest import NOW, Env, resp
from test_telemetry import SQLI_MATCH, TC, entry

from guard_post.fetch import Fetcher
from guard_post.telemetry import Info, Telemetry, parse_line

CLOUD = Path(__file__).resolve().parents[2] / "cloud-brain"
gw: ModuleType
try:
    if not (CLOUD / "gateway").is_dir():
        raise ImportError(f"{CLOUD} not found")
    sys.path.insert(0, str(CLOUD))
    gw = importlib.import_module("gateway.sensor")
except ImportError as exc:
    if os.environ.get("REQUIRE_CROSSCHECK"):
        pytest.fail(f"REQUIRE_CROSSCHECK is set but cloud-brain is not importable: {exc}")
    pytest.skip(f"cloud-brain gateway not importable: {exc}", allow_module_level=True)
finally:
    if str(CLOUD) in sys.path:
        sys.path.remove(str(CLOUD))

CASES: list[dict[str, Any]] = [
    {}, {"engine": "DetectionOnly", "code": 200}, {"method": "POST", "uri": "/a?b=1&c="},
    {"uri": "/caf\u00e9?\u00fc=1", "headers": {"User-Agent": "\u2603" * 300}},
    {"tags": ["attack-xss"], "sev": "CRITICAL", "rule": "941100"},
    {"msg": "x" * 5000, "rule": "9" * 80}, {"uri": "/" + "a" * 5000},
    {"match": "against variable `ARGS:q' (Value: `" + "\u00e9" * 900 + "' )"},
    {"uri": "http://h.example/p?q=v"}, {"ip": "::ffff:203.0.113.9"}, {"ip": "2001:db8::1"},
]  # fmt: skip


def test_agent_events_validate_against_cloud_model() -> None:
    events = []
    for c in CASES:
        ev = parse_line(json.dumps(entry(**c)).encode(), TC, NOW)
        assert ev is not None
        events.append(ev)
    batch = gw.EventBatch.model_validate({"events": events})
    assert len(batch.events) == len(CASES)
    e0 = batch.events[0]
    assert e0.action_taken == "blocked" and e0.attack_type == "sqli"
    assert SQLI_MATCH  # corpus shared with the parser tests


def test_agent_heartbeat_validates_against_cloud_model(make_env: Callable[..., Env]) -> None:
    sent: list[bytes] = []

    def h(req: httpx.Request) -> httpx.Response:
        sent.append(req.content)
        return resp(200, b"{}")

    e: Env = make_env(telemetry={"heartbeat_interval": 10})
    t = Telemetry(e.cfg, Fetcher(e.cfg, httpx.MockTransport(h)), lambda: NOW, lambda: 1.0)
    t.step(Info(applied_seq=9, rules=4, agent_ok=False))
    hb = gw.HeartbeatIn.model_validate_json(sent[0])
    assert hb.status == "degraded" and hb.counters["applied_seq"] == 9
