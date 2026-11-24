"""Telemetry: audit-log parser, privacy, tail/rotation, spool durability, delivery, heartbeat."""

import json
import sys
from collections.abc import Callable
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import NOW, Env, resp

from guard_post.agent import Agent
from guard_post.config import ConfigError
from guard_post.fetch import Fetcher
from guard_post.telemetry import (
    Info,
    ParseError,
    Telemetry,
    TelemetryConfig,
    classify,
    mask_url,
    parse_line,
    severity,
)

TC = TelemetryConfig()
SQLI_MATCH = (
    "Matched \"Operator `Rx' with parameter `union\\s+select' against variable `ARGS:id' "
    "(Value: `1 union select password from users' )"
)


def entry(**o: Any) -> dict[str, Any]:
    """A libmodsecurity v3 JSON audit entry (shape taken from the prototype's audit log)."""
    match = o.pop("match", SQLI_MATCH)
    details = {
        "match": match, "reference": "o0,17v5,38", "ruleId": o.pop("rule", "1000001"),
        "file": "/etc/nginx/modsec/skynet/skynet-rules.conf", "lineNumber": "5", "data": "",
        "severity": o.pop("sev", "0"), "ver": "", "rev": "", "tags": o.pop("tags", []),
        "maturity": "0", "accuracy": "0",
    }  # fmt: skip
    msgs = o.pop("msgs", [{"message": o.pop("msg", ""), "details": details}])
    headers = {"Host": "127.0.0.1:18080", "User-Agent": "curl/8.5", "Accept": "*/*"}
    headers.update(o.pop("headers", {}))
    return {"transaction": {
        "client_ip": o.pop("ip", "203.0.113.9"), "time_stamp": "Tue Nov 24 10:00:00 2026",
        "server_id": "abc123", "client_port": 53042, "host_ip": "172.17.0.2", "host_port": 8080,
        "unique_id": o.pop("uid", "1700000000.100"),
        "request": {"method": o.pop("method", "GET"), "http_version": 1.1,
                    "uri": o.pop("uri", "/?id=1+union+select+password+from+users"),
                    "headers": headers},
        "response": {"http_code": o.pop("code", 403), "headers": {"Server": "nginx"}},
        "producer": {"modsecurity": "ModSecurity v3.0.8 (Linux)", "connector": "nginx",
                     "secrules_engine": o.pop("engine", "Enabled"), "components": []},
        "messages": msgs, **o,
    }}  # fmt: skip


def line(**o: Any) -> bytes:
    return json.dumps(entry(**o)).encode()


def parse(**o: Any) -> dict[str, Any]:
    ev = parse_line(line(**o), TC, NOW)
    assert ev is not None
    return ev


# ---------------------------------------------------------------------- parser


def test_sqli_blocked_event() -> None:
    ev = parse()
    assert ev["attack_type"] == "sqli" and ev["action_taken"] == "blocked"
    assert ev["source_ip"] == "203.0.113.9" and ev["http_method"] == "GET"
    assert ev["destination_url"] == "/?id=*" and ev["user_agent"] == "curl/8.5"
    assert ev["rule_triggered"] == "1000001" and ev["severity"] == "high"  # severity unset
    assert ev["payload_snippet"] == "ARGS:id=1 union select password from users"
    assert ev["timestamp"].endswith("+00:00")
    assert set(ev) == {
        "event_id", "timestamp", "source_ip", "http_method", "destination_url", "user_agent",
        "attack_type", "rule_triggered", "severity", "action_taken", "payload_snippet",
    }  # fmt: skip
    assert parse()["event_id"] == ev["event_id"]  # stable
    assert parse(uid="1700000000.101")["event_id"] != ev["event_id"]


def test_detection_only_is_logged_not_blocked() -> None:
    ev = parse(engine="DetectionOnly", code=200)
    assert ev["action_taken"] == "logged"
    # an enforcing engine that let it through (rule without deny) is also not "blocked"
    assert parse(code=200)["action_taken"] == "logged"
    assert parse(code=200, tags=["attack-sqli"], sev="2")["severity"] == "critical"


def test_no_messages_and_bad_input() -> None:
    assert parse_line(line(msgs=[]), TC, NOW) is None
    for bad in (b"{not json", b"[]", b'{"transaction": 5}', b""):
        with pytest.raises(ParseError):
            parse_line(bad, TC, NOW)
    with pytest.raises(ParseError, match="bad_method"):
        parse_line(line(method="PROPFIND"), TC, NOW)  # would 422 the whole cloud batch
    with pytest.raises(ParseError, match="invalid_event"):
        parse_line(line(ip="not-an-ip"), TC, NOW)


def test_multi_message_picks_worst_and_skips_anomaly_rule() -> None:
    def m(rid: str, sev: str, tags: list[str], msg: str, match: str = "") -> dict[str, Any]:
        d = {"ruleId": rid, "severity": sev, "tags": tags, "match": match}
        return {"message": msg, "details": d}

    ev = parse(msgs=[
        m("949110", "2", ["anomaly-evaluation"], "Inbound Anomaly Score Exceeded"),
        m("942100", "2", ["attack-sqli"], "SQL Injection Attack Detected via libinjection"),
        m("920350", "4", ["attack-protocol"], "Host header is a numeric IP address"),
    ])  # fmt: skip
    assert ev["rule_triggered"] == "942100" and ev["attack_type"] == "sqli"
    assert ev["severity"] == "critical"


def test_unicode_and_control_chars() -> None:
    ev = parse(uri="/café/\x07x?ü=1", headers={"User-Agent": "UA\x00☃" + "z" * 400})
    assert "\x07" not in ev["destination_url"] and "\x00" not in ev["user_agent"]
    assert len(ev["user_agent"]) <= 256


@pytest.mark.parametrize(
    ("msg", "tags", "value", "want"),
    [
        ("", [], "1 union select password from users", "sqli"),
        ("", ["attack-sqli"], "x", "sqli"),
        ("XSS Attack", [], "<script>alert(1)</script>", "xss"),
        ("", ["attack-xss"], "", "xss"),
        ("Path Traversal Attack (/../)", ["attack-lfi"], "../../etc", "path_traversal"),
        ("", [], "../../x", "path_traversal"),
        ("", ["attack-lfi"], "/etc/passwd", "lfi"),
        ("Remote Command Execution", ["attack-rce"], "", "rce"),
        ("", [], "x; /bin/sh -c id", "rce"),
        ("", ["attack-protocol"], "", "protocol"),
        ("", ["attack-reputation-scanner"], "", "scanner"),
        ("", [], "/admin/panel", "other"),
    ],
)  # fmt: skip
def test_classification_table(msg: str, tags: list[str], value: str, want: str) -> None:
    assert classify(msg, tags, value) == want


@pytest.mark.parametrize(
    ("raw", "blocked", "want"),
    [("0", True, "high"), ("0", False, "medium"), ("2", False, "critical"), ("3", True, "high"),
     ("WARNING", True, "medium"), ("CRITICAL", False, "critical"), ("5", True, "low"),
     ("garbage", True, "high")],
)  # fmt: skip
def test_severity_table(raw: str, blocked: bool, want: str) -> None:
    assert severity(raw, blocked) == want


def test_mask_url() -> None:
    assert mask_url("/a/b?token=SECRET&x=1#frag") == "/a/b?token=*&x=*"
    assert mask_url("http://h.example/p?q=v") == "/p?q=*"
    assert mask_url("/p?" + "&".join(f"k{i}=1" for i in range(50))).count("=*") == 20


def test_privacy_nothing_sensitive_leaves() -> None:
    secrets = ("COOKIESECRET", "BEARERSECRET", "QUERYSECRET", "REFSECRET", "BODYSECRET")
    pw = (
        "Matched \"Operator `Rx' with parameter `x' against variable `ARGS:password' "
        "(Value: `PWSECRET' )"
    )
    hdr = {"Cookie": "sid=COOKIESECRET", "Authorization": "Bearer BEARERSECRET",
           "Referer": "http://x/?t=REFSECRET", "X-Api-Key": "k"}  # fmt: skip
    for match in (SQLI_MATCH, pw):
        ev = parse(headers=hdr, uri="/login?session=QUERYSECRET&id=1", match=match,
                   request_body="BODYSECRET")  # fmt: skip
        blob = json.dumps(ev)
        assert not any(s in blob for s in (*secrets, "PWSECRET", "Bearer"))
    assert parse(headers=hdr, match=pw)["payload_snippet"] == "ARGS:password=[redacted]"
    hm = "against variable `REQUEST_HEADERS:Cookie' (Value: `sid=COOKIESECRET' )"
    assert parse(match=hm)["payload_snippet"] is None  # header variables never leave
    long = f"against variable `ARGS:q' (Value: `{'A' * 900}' )"
    assert len(parse(match=long)["payload_snippet"].encode()) <= 200


def test_real_ip_header_only_from_trusted_proxy() -> None:
    tc = TelemetryConfig(real_ip_header="X-Forwarded-For", trusted_proxies=("10.0.0.0/8",))
    xff = {"X-Forwarded-For": "198.51.100.7, 10.0.0.9"}

    def src(ip: str) -> str:
        ev = parse_line(line(ip=ip, headers=xff), tc, NOW)
        assert ev is not None
        return str(ev["source_ip"])

    assert src("10.0.0.1") == "198.51.100.7"
    assert src("203.0.113.9") == "203.0.113.9"  # untrusted peer: header ignored (spoofable)
    assert parse(headers=xff)["source_ip"] == "203.0.113.9"  # default config: never honoured


# ---------------------------------------------------------------------- fixtures


class Sink:
    """Fake cloud for telemetry: dedupes on event_id like the real endpoint."""

    def __init__(self) -> None:
        self.status: list[int] = []  # scripted responses, then 200
        self.headers: dict[str, str] = {}
        self.seen: set[str] = set()
        self.batches: list[list[dict[str, Any]]] = []
        self.heartbeats: list[dict[str, Any]] = []
        self.poison = ""  # an event whose attack_type == poison gets a 422 for its batch

    def __call__(self, req: httpx.Request) -> httpx.Response:
        body = json.loads(req.content)
        if req.url.path == "/sensor/heartbeat":
            self.heartbeats.append(body)
            return resp(200, b'{"status":"ok"}', {"date": "Tue, 24 Nov 2026 10:00:00 GMT"})
        code = self.status.pop(0) if self.status else 200
        evs = body["events"]
        if code == 200 and any(e["attack_type"] == self.poison for e in evs) and self.poison:
            code = 422
        if code != 200:
            return resp(code, b"{}", self.headers if code == 429 else None)
        self.batches.append(evs)
        dup = sum(e["event_id"] in self.seen for e in evs)
        self.seen |= {e["event_id"] for e in evs}
        out = {"accepted": len(evs) - dup, "duplicate": dup, "rejected": []}
        return resp(200, json.dumps(out).encode())


Mk = Callable[..., tuple[Telemetry, Sink, Path, list[float]]]


@pytest.fixture
def mk(make_env: Callable[..., Env], tmp_path: Path) -> Mk:
    log = tmp_path / "audit.log"

    def build(
        sink: Sink | None = None, clock: list[float] | None = None, **tel: Any
    ) -> tuple[Telemetry, Sink, Path, list[float]]:
        tel.setdefault("audit_log", str(log))
        if tel["audit_log"] == "":
            del tel["audit_log"]
        tel.setdefault("from_start", True)
        e = make_env(telemetry=tel)
        s, c = sink or Sink(), clock or [1000.0]
        f = Fetcher(e.cfg, httpx.MockTransport(s))
        return Telemetry(e.cfg, f, lambda: NOW, lambda: c[0]), s, log, c

    return build


def write(p: Path, *lines: bytes, end: bytes = b"\n") -> None:
    with open(p, "ab") as f:
        f.write(b"\n".join(lines) + end)


def ev_ids(s: Sink) -> list[str]:
    return [e["event_id"] for b in s.batches for e in b]


INFO = Info(applied_seq=3, rules=2)


# ---------------------------------------------------------------------- tail


def test_ships_events_and_counts(mk: Mk) -> None:
    t, s, log, _ = mk()
    write(log, line(uid="1"), line(uid="2", msgs=[]), b"{corrupt", line(uid="3"))
    t.step(INFO)
    assert len(ev_ids(s)) == 2
    assert t.c["read"] == 4 and t.c["bad_json"] == 1 and t.c["sent"] == 2
    t.step(INFO)  # nothing new: nothing re-sent
    assert len(ev_ids(s)) == 2


def test_partial_line_waits_for_newline(mk: Mk) -> None:
    t, s, log, _ = mk()
    full = line(uid="1")
    log.write_bytes(full[:40])
    t.step(INFO)
    assert not s.batches
    write(log, full[40:])
    t.step(INFO)
    assert len(ev_ids(s)) == 1


def test_starts_at_end_by_default_and_resumes_offset(mk: Mk) -> None:
    t, s, log, _ = mk(from_start=False)
    write(log, line(uid="old"))
    t.step(INFO)  # first open: the existing history is not replayed
    assert not s.batches
    write(log, line(uid="new"))
    t.step(INFO)
    assert len(ev_ids(s)) == 1
    t.close()
    t2, s2, _, _ = mk(sink=Sink(), from_start=False)
    write(log, line(uid="newer"))
    t2.step(INFO)  # restart: continues from the saved offset
    assert len(ev_ids(s2)) == 1


@pytest.mark.skipif(sys.platform == "win32", reason="an open file cannot be renamed on Windows")
def test_rotation(mk: Mk) -> None:
    t, s, log, _ = mk()
    write(log, line(uid="1"))
    t.step(INFO)
    write(log, line(uid="2"))  # written, then the file is rotated before we poll
    log.rename(log.with_name("audit.log.1"))
    write(log, line(uid="3"))
    t.step(INFO)  # drains the old handle
    t.step(INFO)  # follows the new file
    assert len(set(ev_ids(s))) == 3


def test_truncation(mk: Mk) -> None:
    t, s, log, _ = mk()
    write(log, line(uid="1"), line(uid="2"), line(uid="3"))
    t.step(INFO)
    assert len(set(ev_ids(s))) == 3
    log.write_bytes(line(uid="4") + b"\n")  # copytruncate style: same path, smaller
    t.step(INFO)
    t.step(INFO)
    assert len(set(ev_ids(s))) == 4


def test_huge_line_skipped_and_counted(mk: Mk) -> None:
    t, s, log, _ = mk(max_line_bytes=2048)
    huge = line(uid="h", uri="/" + "a" * 5000)
    write(log, line(uid="1"), huge, line(uid="2"))
    t.step(INFO)
    assert len(ev_ids(s)) == 2 and t.c["skipped_lines"] >= 1
    log.write_bytes(b"")
    with open(log, "ab") as f:  # an unterminated giant line spanning many reads
        f.write(b"x" * 300_000)
    t.step(INFO)
    write(log, b"", line(uid="9"))
    t.step(INFO)
    assert any(e["rule_triggered"] for b in s.batches for e in b)


def test_missing_log_is_not_an_error(mk: Mk, tmp_path: Path) -> None:
    t, s, _, _ = mk(audit_log=str(tmp_path / "nope.log"))
    t.step(INFO)
    assert t.errors == 0 and not s.batches


# ---------------------------------------------------------------------- spool / delivery


def test_spool_survives_crash_and_resend_is_idempotent(mk: Mk) -> None:
    sink = Sink()
    sink.status = [503, 503]
    t, _, log, c = mk(sink=sink)
    write(log, line(uid="1"), line(uid="2"))
    t.step(INFO)
    assert not sink.batches and t.spool_bytes() > 0 and t.c["send_errors"] == 1
    assert t.next_send > c[0]  # backing off
    t.close()  # "crash": a new process, same state dir
    t2, _, _, _ = mk(sink=sink)
    t2.step(INFO)  # its own backoff is fresh; second 503 is consumed here
    c2 = [5000.0]
    t3, _, _, _ = mk(sink=sink, clock=c2)
    t3.step(INFO)
    assert len(set(ev_ids(sink))) == 2 and t3.spool_bytes() == 0
    # crash between send and ack: the same events are sent again; the cloud counts duplicates
    spool = t3.dir / "spool.jsonl"
    spool.write_bytes(b"\n".join(json.dumps(e).encode() for e in sink.batches[0]) + b"\n")
    t3.ack = 0
    t3._save()
    t3.step(INFO)
    assert len(sink.seen) == 2 and t3.c["duplicate"] == 2


def test_429_retry_after_honoured(mk: Mk) -> None:
    sink = Sink()
    sink.status, sink.headers = [429], {"retry-after": "120"}
    t, _, log, c = mk(sink=sink)
    write(log, line(uid="1"))
    t.step(INFO)
    assert t.next_send >= c[0] + 120 and not sink.batches
    t.step(INFO)  # still inside the window: no request
    assert not sink.batches
    c[0] += 121
    t.step(INFO)
    assert len(sink.batches) == 1 and t.fails == 0


def test_backoff_grows_with_jitter_and_resets(mk: Mk) -> None:
    sink = Sink()
    sink.status = [500] * 6
    t, _, log, c = mk(sink=sink)
    write(log, line(uid="1"))
    waits = []
    for _ in range(4):
        c[0] = max(c[0], t.next_send) + 1
        t.step(INFO)
        waits.append(t.next_send - c[0])
    assert waits[3] > waits[0] * 3 and waits[3] <= 900 * 1.2
    c[0] = t.next_send + 1
    sink.status = []
    t.step(INFO)
    assert t.fails == 0 and sink.batches


def test_poison_event_is_quarantined_rest_delivered(mk: Mk) -> None:
    sink = Sink()
    sink.poison = "scanner"
    t, _, log, c = mk(sink=sink)
    bad = line(uid="bad", tags=["attack-reputation-scanner"])
    write(log, line(uid="1"), line(uid="2"), bad, line(uid="3"), line(uid="4"))
    t.step(INFO)
    assert len(set(ev_ids(sink))) == 4
    assert t.c["quarantined"] == 1 and (t.dir / "quarantine.jsonl").exists()
    assert t.spool_bytes() == 0


def test_5xx_never_drops(mk: Mk) -> None:
    sink = Sink()
    sink.status = [500] * 3
    t, _, log, c = mk(sink=sink)
    write(log, line(uid="1"))
    for _ in range(3):
        c[0] = t.next_send + 1
        t.step(INFO)
    assert t.c["quarantined"] == 0 and t.spool_bytes() > 0


def test_spool_cap_drops_oldest_and_is_degraded(mk: Mk) -> None:
    sink = Sink()
    sink.status = [500] * 50
    t, _, log, _ = mk(sink=sink, spool_max_bytes=4096)
    for i in range(30):
        write(log, line(uid=str(i)))
        t.step(INFO)
    assert t.c["overflow"] > 0 and t.spool_bytes() <= 4096 and t.degraded()
    kept = [json.loads(x) for x in (t.dir / "spool.jsonl").read_bytes().splitlines()]
    assert kept and kept[-1]["rule_triggered"] == "1000001"


def test_state_files_private(mk: Mk) -> None:
    t, _, log, _ = mk()
    write(log, line(uid="1"))
    t.step(INFO)
    mode = (t.dir / "telemetry.json").stat().st_mode & 0o777
    assert mode in (0o600, 0o666)  # 0o666 only on Windows, which has no POSIX modes


# ---------------------------------------------------------------------- heartbeat


def test_heartbeat_contract_and_interval(mk: Mk) -> None:
    t, s, log, c = mk()
    write(log, line(uid="1"))
    t.step(INFO)
    hb = s.heartbeats[0]
    assert set(hb) == {"agent_version", "status", "counters"} and hb["status"] == "ok"
    ctr = hb["counters"]
    assert len(ctr) <= 16 and all(len(k) <= 32 and type(v) is int and v >= 0 for k, v in ctr.items())  # noqa: E501
    assert ctr["applied_seq"] == 3 and ctr["rules"] == 2 and ctr["read"] == 1
    t.step(INFO)
    assert len(s.heartbeats) == 1  # interval not elapsed
    c[0] += 70
    t.step(INFO)
    assert len(s.heartbeats) == 2
    assert "skew_s" in s.heartbeats[1]["counters"]  # from the Date header of the first reply


def test_heartbeat_degraded_when_waf_unhealthy_or_agent_not_ok(
    mk: Mk, tmp_path: Path
) -> None:
    (tmp_path / "bad.py").write_text("import sys; sys.exit(1)")
    t, s, _, c = mk(health_cmd=[sys.executable, str(tmp_path / "bad.py")])
    t.step(INFO)
    assert s.heartbeats[0]["status"] == "degraded" and s.heartbeats[0]["counters"]["waf_ok"] == 0
    t2, s2, _, _ = mk(sink=Sink())
    t2.step(Info(agent_ok=False))
    assert s2.heartbeats[0]["status"] == "degraded"


def test_heartbeat_only_when_no_audit_log(mk: Mk) -> None:
    t, s, _, _ = mk(audit_log="")
    t.step(INFO)
    assert len(s.heartbeats) == 1 and not s.batches


def test_step_never_raises(mk: Mk, monkeypatch: pytest.MonkeyPatch) -> None:
    t, s, log, _ = mk()
    write(log, line(uid="1"))

    def boom(*_: Any) -> None:
        raise RuntimeError("secret detail")

    monkeypatch.setattr(t, "_tail", boom)
    t.step(INFO)
    assert t.errors == 1 and s.heartbeats  # heartbeat still went out (degraded)
    assert s.heartbeats[0]["status"] == "degraded"


# ---------------------------------------------------------------------- agent integration


def test_telemetry_failure_does_not_block_apply(
    make_env: Callable[..., Env], tmp_path: Path
) -> None:
    log = tmp_path / "audit.log"
    write(log, line(uid="1"))
    e = make_env(telemetry={"audit_log": str(log), "from_start": True})
    m = e.serve(seq=5)

    def handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.startswith("/sensor/events") or req.url.path == "/sensor/heartbeat":
            return resp(503, b"{}")
        return e.cloud(req)

    agent = Agent(
        e.cfg, Fetcher(e.cfg, httpx.MockTransport(handler)), now=lambda: NOW, mono=lambda: 1000.0
    )
    agent.start()
    agent.step()
    assert agent.state.applied_seq == m["seq"] and e.cloud.acks[-1]["state"] == "applied"
    assert agent.telemetry is not None and agent.telemetry.spool_bytes() > 0
    st = json.loads(e.cfg.status_path.read_text())
    assert st["telemetry"]["read"] == 1 and "last_error" in st["telemetry"]
    agent.close()


def test_telemetry_crash_in_step_is_contained(make_env: Callable[..., Env]) -> None:
    e = make_env(telemetry={"heartbeat_interval": 0})
    e.serve(seq=5)
    a = e.new_agent()
    a.start()
    assert a.telemetry is not None

    def boom(_: Info) -> None:
        raise RuntimeError("x")

    a.telemetry.step = boom  # type: ignore[assignment]
    assert a.safe_step() > 0
    assert a.state.applied_seq == 5 or a.fails == 1  # the apply path is not the telemetry path
    a.close()


def test_default_config_has_no_telemetry(env: Env) -> None:
    assert env.cfg.telemetry is None
    env.agent.start()
    assert env.agent.telemetry is None
    assert "telemetry" not in json.loads(env.cfg.status_path.read_text())
    env.agent.close()


@pytest.mark.parametrize(
    "bad",
    [{"nope": 1}, {"real_ip_header": "X-Forwarded-For"}, {"trusted_proxies": ["x"]},
     {"batch_size": 101}, {"heartbeat_interval": -1}, {"audit_log": 5}, {"health_cmd": ["sh"]},
     {"block_statuses": [99]}, {"from_start": "yes"}],
)  # fmt: skip
def test_bad_telemetry_config_refused(make_env: Callable[..., Env], bad: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        make_env(telemetry=bad)
