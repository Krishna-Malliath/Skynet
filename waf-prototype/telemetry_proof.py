"""M1 proof: the REAL guard-post telemetry reads the REAL ModSecurity audit log of the container,
spools and ships it to a mock cloud, and every payload is validated by the REAL cloud pydantic
models (gateway.sensor.EventBatch / HeartbeatIn). Only the HTTP transport is synthetic.
Called from run_prototype.py; no secrets are real (all markers below are synthetic strings)."""

# ruff: noqa: S404, S603, S607, E402, I001, E501
import dataclasses
import json
import tempfile
import time
from collections.abc import Callable
from datetime import UTC, datetime
from pathlib import Path
from typing import Any

import httpx

from guard_post.fetch import Fetcher
from guard_post.telemetry import Info, Telemetry, TelemetryConfig

AUDIT = "/var/log/nginx/modsec_audit.log"
ENGINE = "/etc/nginx/modsec/engine.conf"
SECRETS = ("COOKIESECRET", "BEARERSECRET", "QUERYSECRET", "BODYSECRET", "REFSECRET")
FORM = {"Content-Type": "application/x-www-form-urlencoded"}
SQLI = "1+union+select+password+from+users"


class Cloud:
    """Mock cloud: scripted statuses, dedupes by event_id like the real endpoint."""

    def __init__(self) -> None:
        self.status: list[int] = []
        self.seen: set[str] = set()
        self.batches: list[list[dict[str, Any]]] = []
        self.heartbeats: list[dict[str, Any]] = []
        self.duplicates = 0

    def __call__(self, req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        if req.url.path == "/sensor/heartbeat":
            self.heartbeats.append(body)
            return httpx.Response(200, stream=httpx.ByteStream(b'{"status":"ok"}'))
        code = self.status.pop(0) if self.status else 200
        if code != 200:
            return httpx.Response(code, stream=httpx.ByteStream(b"{}"))
        evs = body["events"]
        dup = sum(e["event_id"] in self.seen for e in evs)
        self.duplicates += dup
        self.seen |= {e["event_id"] for e in evs}
        self.batches.append(evs)
        out = {"accepted": len(evs) - dup, "duplicate": dup, "rejected": []}
        return httpx.Response(200, stream=httpx.ByteStream(json.dumps(out).encode()))

    def events(self) -> list[dict[str, Any]]:
        return [e for b in self.batches for e in b]


def _tel(cfg: Any, state: Path, log: Path, cloud: Cloud, clock: list[float]) -> Telemetry:
    tc = TelemetryConfig(audit_log=log, from_start=True, heartbeat_interval=10, step_budget=60)
    c = dataclasses.replace(cfg, state_dir=state, telemetry=tc)
    return Telemetry(c, Fetcher(c, httpx.MockTransport(cloud)), lambda: datetime.now(UTC),
                     lambda: clock[0])  # fmt: skip


def run(
    docker: str, container: str, node_cfg: Any, port: int,
    req: Callable[..., tuple[int, float]], sh: Callable[..., Any], check: Callable[..., None],
    results: dict[str, Any],
) -> None:  # fmt: skip
    from gateway.sensor import EventBatch, HeartbeatIn  # CI installs cloud-brain

    tmp = Path(tempfile.mkdtemp(prefix="skynet-tel-"))
    attacks = {
        "sqli_get": (f"/telemetry-proof/sqli?id={SQLI}&session=QUERYSECRET", "GET", {
            "Cookie": "sid=COOKIESECRET", "Authorization": "Bearer BEARERSECRET",
            "User-Agent": "proof-agent/1.0", "Referer": "http://x.example/?t=REFSECRET"}, None),
        "sqli_post": ("/telemetry-proof/post", "POST", FORM, "q=1+union+select+2&pw=BODYSECRET"),
        "path_rule": ("/admin/telemetry-proof", "GET", {}, None),
        "blocked_ip": ("/telemetry-proof/ip?q=hello", "GET", {"X-Forwarded-For": "45.33.32.156"},
                       None),
    }  # fmt: skip
    for name, (path, method, hdr, body) in attacks.items():
        st, _ = req(port, path, method, hdr, body)
        check(f"telemetry traffic: {name} -> 403", st == 403, f"got {st}")
    check("telemetry traffic: benign -> 200", req(port, "/telemetry-proof/ok?q=1")[0] == 200)

    log = tmp / "audit.log"
    cp = sh(docker, "cp", f"{container}:{AUDIT}", str(log))
    check("audit log copied out of the container", cp.returncode == 0 and log.exists(),
          cp.stderr[-200:])  # fmt: skip
    if not log.exists():
        return
    raw = log.read_text(encoding="utf-8", errors="replace")
    results["notes"]["telemetry_audit_has_secrets_in_raw_log"] = all(s in raw for s in SECRETS[:3])
    check("precondition: the RAW audit log does contain the cookie/auth (part B), so the leak "
          "test below is meaningful", "COOKIESECRET" in raw, fatal=False)  # fmt: skip

    # 1. read -> spool -> 503 -> "crash" -> restart -> delivered
    cloud, clock = Cloud(), [1000.0]
    cloud.status = [503]
    t1 = _tel(node_cfg, tmp / "state", log, cloud, clock)
    t1.step(Info(applied_seq=1, rules=4))
    check("503: nothing delivered, spool kept, counted as retryable",
          not cloud.batches and t1.spool_bytes() > 0 and t1.c["send_errors"] == 1,
          json.dumps(t1.public()))  # fmt: skip
    t1.close()  # simulated crash
    clock[0] += 1000
    t2 = _tel(node_cfg, tmp / "state", log, cloud, clock)  # restart, same state dir
    t2.step(Info(applied_seq=1, rules=4))
    evs = cloud.events()
    check("restart after crash: the spooled events are delivered", len(evs) >= 4 and
          t2.spool_bytes() == 0, f"{len(evs)} events; {json.dumps(t2.public())}")  # fmt: skip
    check("no unparseable/invalid audit entries", t2.c["bad_json"] + t2.c["invalid"] == 0,
          json.dumps(t2.public()), fatal=False)  # fmt: skip

    # 2. contract: every batch/heartbeat validates against the REAL cloud models
    try:
        for b in cloud.batches:
            EventBatch.model_validate({"events": b})
        for h in cloud.heartbeats:
            HeartbeatIn.model_validate(h)
        ok, why = True, f"{len(cloud.batches)} batches, {len(cloud.heartbeats)} heartbeats"
    except Exception as e:  # noqa: BLE001
        ok, why = False, str(e)[:500]
    check("every payload validates against gateway EventBatch/HeartbeatIn", ok and
          bool(cloud.heartbeats), why)  # fmt: skip

    # 3. classification and blocked flags on the marker requests
    def mine(prefix: str) -> list[dict[str, Any]]:
        return [e for e in evs if e["destination_url"].startswith(prefix)]

    want = {
        "/telemetry-proof/sqli": "sqli", "/telemetry-proof/post": "sqli",
        "/admin/telemetry-proof": "other", "/telemetry-proof/ip": "other",
    }  # fmt: skip
    for pre, kind in want.items():
        got = mine(pre)
        ok = len(got) == 1 and got[0]["attack_type"] == kind and got[0]["action_taken"] == "blocked"
        check(f"event {pre}: one event, attack_type={kind}, blocked", ok,
              json.dumps(got)[:300], fatal=kind == "sqli")  # fmt: skip
    sq = mine("/telemetry-proof/sqli")
    check("sqli event: query values masked, user agent kept, matched-arg snippet only",
          bool(sq) and sq[0]["destination_url"] == "/telemetry-proof/sqli?id=*&session=*"
          and sq[0]["user_agent"] == "proof-agent/1.0"
          and (sq[0]["payload_snippet"] or "").startswith("ARGS:id="), json.dumps(sq)[:300])  # fmt: skip
    ip = mine("/telemetry-proof/ip")
    check("real-ip: client address of the blocked-IP request (soft)", bool(ip) and
          ip[0]["source_ip"] == "45.33.32.156", json.dumps(ip)[:200], fatal=False)  # fmt: skip
    now = datetime.now(UTC)
    skew = max((abs((datetime.fromisoformat(e["timestamp"]) - now).total_seconds())
                for e in evs), default=0)  # fmt: skip
    check("timestamps within 10 minutes of now (log time zone assumption)", skew < 600,
          f"max {skew:.0f}s", fatal=False)  # fmt: skip

    # 4. privacy: nothing secret in anything that was sent
    blob = json.dumps([cloud.batches, cloud.heartbeats])
    leaked = [s for s in SECRETS if s in blob]
    check("no cookie/authorization/referer/query/body secret in any payload", not leaked,
          str(leaked))  # fmt: skip

    # 5. idempotent resend: a fresh agent re-reads the whole log; the cloud keeps one copy
    before, seen = cloud.duplicates, len(cloud.seen)
    clock[0] += 1000
    t3 = _tel(node_cfg, tmp / "state2", log, cloud, clock)
    t3.step(Info())
    check("idempotent resend: same ids all counted duplicate, nothing new stored",
          len(cloud.seen) == seen and cloud.duplicates - before == len(evs),
          f"seen {seen}->{len(cloud.seen)}; dup +{cloud.duplicates - before} of {len(evs)}")  # fmt: skip
    results["notes"]["telemetry"] = {
        "events_shipped": len(evs), "counters": t2.public(), "payload_batches": len(cloud.batches),
        "heartbeat_counters": cloud.heartbeats[-1]["counters"] if cloud.heartbeats else {},
    }  # fmt: skip

    # 6. detection-only: node-level switch in the installer-owned engine.conf
    def engine(mode: str) -> None:
        sh(docker, "exec", container, "sh", "-c",
           f"sed -i 's/^SecRuleEngine .*/SecRuleEngine {mode}/' {ENGINE} && nginx -s reload")  # fmt: skip

    engine("DetectionOnly")
    time.sleep(2)
    st, _ = req(port, f"/telemetry-proof/shadow?id={SQLI}")
    check("DetectionOnly: the same SQLi is let through (200), not blocked", st == 200,
          f"got {st}", fatal=False)  # fmt: skip
    time.sleep(1)
    log2 = tmp / "audit2.log"
    sh(docker, "cp", f"{container}:{AUDIT}", str(log2))
    cloud2, shadow = Cloud(), []
    if log2.exists():
        t4 = _tel(node_cfg, tmp / "state3", log2, cloud2, [1000.0])
        t4.step(Info())
        shadow = [e for e in cloud2.events() if e["destination_url"].startswith(
            "/telemetry-proof/shadow")]  # fmt: skip
    check("DetectionOnly: event shipped with action_taken=logged (would-have-blocked), not blocked",
          len(shadow) == 1 and shadow[0]["action_taken"] == "logged"
          and shadow[0]["attack_type"] == "sqli", json.dumps(shadow)[:300], fatal=False)  # fmt: skip
    results["notes"]["detection_only_event"] = shadow[:1]
    engine("On")
    time.sleep(2)
    st, _ = req(port, f"/telemetry-proof/after?id={SQLI}")
    check("engine switched back to On: the same SQLi is blocked again (403)", st == 403,
          f"got {st}")  # fmt: skip
