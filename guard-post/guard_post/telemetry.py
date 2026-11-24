"""Telemetry: heartbeat + ModSecurity audit-log shipping. OFF unless a [telemetry] table exists.

audit log (JSON, libmodsecurity v3) -> tail -> parse -> privacy filter -> pre-validate against the
cloud's event limits -> durable spool (JSON lines) -> batch POST /sensor/events (at-least-once,
idempotent event ids). Every failure is isolated: telemetry can never block rule pulls or applies.

What leaves the server per event (nothing else): timestamp, client IP, method, URL PATH with the
query VALUES replaced by `*`, user agent (capped), one rule id, mapped attack type/severity/action,
and for the matched ARGS variable only a short snippet. Never: cookies, Authorization, other
headers, referer, request or response bodies. Counters are fixed-label numbers only.
"""

import ipaddress
import json
import logging
import os
import random
import re
import time
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime
from email.utils import parsedate_to_datetime
from pathlib import Path
from typing import Any

from guard_post import state as st
from guard_post.apply import run_cmd
from guard_post.config import Config
from guard_post.fetch import VERSION, Fetcher, FetchError, RateLimited

log = logging.getLogger("guard_post")

NS = uuid.UUID("5c1f4a52-6f0e-4d1a-9b53-5b7a2f0c9a11")  # fixed namespace for event ids
METHODS = frozenset({"GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"})
QUARANTINE_MAX = 5_000_000
POISON = frozenset({"http_400", "http_413", "http_422"})  # final: resending can never succeed
_CTRL = re.compile(r"[\x00-\x1f\x7f-\x9f]")
_VAR = re.compile(r"against variable `([^']{1,100})' \(Value: `(.*)' \)\s*$", re.S)
_SECRET_NAME = re.compile(r"pass|pwd|secret|token|key|auth|sess|cookie|sid|card|ssn", re.I)
_SNIPPET_VARS = ("ARGS", "REQUEST_FILENAME", "REQUEST_BASENAME", "REMOTE_ADDR")  # never headers

# Classification (documented in README): tags first, then keywords over the rule message and the
# matched value (capped), else "other". Types: sqli xss path_traversal lfi rce protocol scanner.
_TAGS = (
    ("attack-sqli", "sqli"), ("attack-xss", "xss"), ("attack-lfi", "lfi"),
    ("attack-rfi", "rce"), ("attack-rce", "rce"), ("attack-injection", "rce"),
    ("attack-protocol", "protocol"), ("attack-reputation-scanner", "scanner"),
)  # fmt: skip
_WORDS = (
    (re.compile(r"\.\.[/\\]|%2e%2e|path traversal", re.I), "path_traversal"),
    (re.compile(r"/etc/passwd|/proc/self|boot\.ini|win\.ini", re.I), "lfi"),
    (re.compile(r"union[\s+]+select|select[\s+].{1,200}?[\s+]from|sql injection|sleep\s*\(", re.I),
     "sqli"),
    (re.compile(r"<script|javascript:|onerror\s*=|onload\s*=|\bxss\b", re.I), "xss"),
    (re.compile(r"/bin/(?:ba)?sh|cmd\.exe|\$\(|wget\s|curl\s|command injection", re.I), "rce"),
    (re.compile(r"sqlmap|nikto|nmap|scanner", re.I), "scanner"),
    (re.compile(r"invalid http|request smuggling|protocol", re.I), "protocol"),
)  # fmt: skip
_NAMED = {
    "EMERGENCY": 0, "ALERT": 1, "CRITICAL": 2, "ERROR": 3, "WARNING": 4, "NOTICE": 5, "INFO": 6,
    "DEBUG": 7,
}  # fmt: skip


@dataclass(frozen=True)
class TelemetryConfig:
    audit_log: Path | None = None  # None: heartbeat only
    from_start: bool = False  # first run: read the existing log (else start at its end)
    real_ip_header: str = ""  # honoured only when the TCP peer is in trusted_proxies
    trusted_proxies: tuple[str, ...] = ()
    max_line_bytes: int = 262_144  # a longer audit line is skipped and counted
    snippet_bytes: int = 200
    batch_size: int = 100
    batch_bytes: int = 512_000
    spool_max_bytes: int = 52_428_800
    heartbeat_interval: float = 60.0  # 0 disables
    health_cmd: tuple[str, ...] = ()  # optional argv; exit 0 = WAF healthy
    step_budget: float = 20.0  # seconds of work per cycle
    block_statuses: tuple[int, ...] = (403,)  # response codes that mean "ModSecurity blocked"
    backoff_base: float = 5.0
    backoff_max: float = 900.0


class ParseError(Exception):
    """Fixed label only."""


def _txt(v: Any, n: int) -> str:
    return _CTRL.sub("", v)[:n] if isinstance(v, str) else ""


def _sev(raw: Any) -> int | None:
    s = str(raw).strip().upper()
    n = _NAMED.get(s, int(s) if s.isdigit() else None)
    return None if n is None or n == 0 and s == "0" else n  # "0" is also libmodsecurity's unset


def severity(raw: Any, blocked: bool) -> str:
    n = _sev(raw)
    if n is None:
        return "high" if blocked else "medium"  # unset: rule had no severity
    return "critical" if n <= 2 else "high" if n == 3 else "medium" if n == 4 else "low"


def classify(msg: str, tags: list[str], value: str) -> str:
    for want, kind in _TAGS:
        if any(t.lower().startswith(want) for t in tags):
            if kind == "lfi" and _WORDS[0][0].search(msg + " " + value[:2000]):
                return "path_traversal"
            return kind
    for rx, kind in _WORDS:
        if rx.search(msg) or rx.search(value[:2000]):
            return kind
    return "other"


def mask_url(uri: str) -> str:
    """Path only; query kept as `?key=*&key2=*` (values never leave). Fragment dropped."""
    uri = uri.split("#", 1)[0]
    if "://" in uri.split("?", 1)[0]:  # absolute-form request target
        uri = "/" + uri.split("://", 1)[1].partition("/")[2]
    path, _, q = uri.partition("?")
    keys = [k.partition("=")[0][:64] for k in q.split("&") if k][:20]
    out = _txt(path, 800) or "/"
    return out + ("?" + "&".join(f"{_txt(k, 64)}=*" for k in keys) if keys else "")


def _client_ip(tx: dict[str, Any], tc: TelemetryConfig) -> str:
    peer = str(tx.get("client_ip", ""))
    if tc.real_ip_header and tc.trusted_proxies:
        nets = [ipaddress.ip_network(n, strict=False) for n in tc.trusted_proxies]

        def trusted(ip: str) -> bool:
            try:
                return any(ipaddress.ip_address(ip) in n for n in nets)
            except ValueError:
                return False

        if trusted(peer):
            hdrs = {k.lower(): v for k, v in (tx.get("request") or {}).get("headers", {}).items()}
            chain = [x.strip() for x in str(hdrs.get(tc.real_ip_header.lower(), "")).split(",")]
            for ip in reversed([x for x in chain if x]):  # rightmost untrusted hop
                if not trusted(ip):
                    return ip
    return peer


def _when(tx: dict[str, Any], now: datetime) -> datetime:
    try:  # ctime layout, server local time (agent and nginx share the host)
        return datetime.strptime(str(tx["time_stamp"]), "%a %b %d %H:%M:%S %Y").astimezone(UTC)
    except (KeyError, ValueError):
        return now


def parse_line(line: bytes, tc: TelemetryConfig, now: datetime) -> dict[str, Any] | None:
    """One audit-log line -> cloud event dict; None = nothing to report (no rule messages) or an
    event the cloud would refuse (ParseError). Request headers are only read for User-Agent and
    the configured real-ip header; everything else is dropped here."""
    try:
        d = json.loads(line)
        tx = d["transaction"]
        req, resp = tx.get("request") or {}, tx.get("response") or {}
        msgs = [m for m in tx.get("messages") or [] if isinstance(m, dict)]
    except (ValueError, KeyError, TypeError, AttributeError, RecursionError):
        raise ParseError("bad_json") from None
    if not msgs:
        return None
    try:
        engine = str((tx.get("producer") or {}).get("secrules_engine", "")).lower()
        code = int(resp.get("http_code") or 0)
        interv = tx.get("intervention") or {}
        iv = int(interv.get("status") or 0) if isinstance(interv, dict) else 0
        shadow = engine == "detectiononly"
        blocked = not shadow and (iv > 0 or code in tc.block_statuses)

        def info(m: dict[str, Any]) -> dict[str, Any]:
            x = m.get("details")
            return x if isinstance(x, dict) else {}

        def rank(m: dict[str, Any]) -> int:
            tags = [str(t) for t in info(m).get("tags") or []]
            n = _sev(info(m).get("severity"))
            return (50 if "anomaly-evaluation" in tags else 0) + (n if n is not None else 20)

        ranked = sorted(msgs, key=rank)  # stable: log order breaks ties
        kind, prim = "other", ranked[0]
        for m in ranked:
            dt = info(m)
            val = (_VAR.search(str(dt.get("match", ""))) or [None, "", ""])[2]
            k = classify(
                str(m.get("message", "")), [str(t) for t in dt.get("tags") or []], str(val)
            )
            if k != "other":
                kind, prim = k, m
                break
        dt = info(prim)
        rid = _txt(str(dt.get("ruleId", "")), 30) or "0"
        snippet = None
        mt = _VAR.search(str(dt.get("match", "")))
        if mt and tc.snippet_bytes and mt[1].split(":")[0] in _SNIPPET_VARS:
            name, val = mt[1], _txt(mt[2], 4000)
            if _SECRET_NAME.search(name):
                val = "[redacted]"
            raw = f"{_txt(name, 100)}={val}".encode()[: tc.snippet_bytes]
            snippet = raw.decode(errors="ignore")
        method = str(req.get("method", "")).upper()
        if method not in METHODS:
            raise ParseError("bad_method")
        ip = _client_ip(tx, tc)
        ipaddress.ip_address(ip)
        ua = next(
            (v for k, v in (req.get("headers") or {}).items() if str(k).lower() == "user-agent"),
            None,
        )
        uid = f"{tx.get('unique_id', '')}|{tx.get('time_stamp', '')}|{tx.get('server_id', '')}"
        return {
            "event_id": str(uuid.uuid5(NS, f"{uid}|{rid}")),
            "timestamp": _when(tx, now).isoformat(),
            "source_ip": ip,
            "http_method": method,
            "destination_url": mask_url(str(req.get("uri", ""))),
            "user_agent": _txt(ua, 256) or None,
            "attack_type": kind,
            "rule_triggered": rid,
            "severity": severity(dt.get("severity"), blocked),
            "action_taken": "blocked" if blocked else "logged",  # logged: matched, let through
            "payload_snippet": snippet or None,
        }  # Detection-only: engine reports DetectionOnly, so never "blocked" (would-have-blocked)
    except (ValueError, TypeError, AttributeError, KeyError, ParseError) as e:
        raise ParseError(str(e) if isinstance(e, ParseError) else "invalid_event") from None


COUNTERS = (
    "read", "sent", "duplicate", "rejected", "overflow", "quarantined", "bad_json", "invalid",
    "skipped_lines", "send_errors",
)  # fmt: skip


@dataclass
class Info:
    applied_seq: int = 0
    rules: int = 0
    agent_ok: bool = True


@dataclass
class Telemetry:
    cfg: Config
    fetcher: Fetcher
    now: Callable[[], datetime] = lambda: datetime.now(UTC)
    mono: Callable[[], float] = time.monotonic
    rng: random.Random = field(default_factory=random.Random)  # noqa: S311 - jitter

    def __post_init__(self) -> None:
        self.tc: TelemetryConfig = self.cfg.telemetry or TelemetryConfig()
        self.dir = self.cfg.state_dir / "telemetry"
        self.dir.mkdir(mode=0o700, parents=True, exist_ok=True)
        self.spool, self.quar = self.dir / "spool.jsonl", self.dir / "quarantine.jsonl"
        self.meta = self.dir / "telemetry.json"
        self.c = dict.fromkeys(COUNTERS, 0)
        self.ino, self.off, self.ack, self._saved = 0, 0, 0, False
        self._load()
        self._f: Any = None
        self._base, self._buf, self._skipping = 0, b"", False
        self.fails, self.next_send, self.next_hb = 0, 0.0, 0.0
        self.batch_n, self.errors, self.last_err = self.tc.batch_size, 0, ""
        self.waf_ok: bool | None = None

    # ------------------------------------------------------------------ persistence

    def _load(self) -> None:
        try:
            d = json.loads(self.meta.read_text(encoding="utf-8"))
            self.ino, self.off, self.ack = int(d["ino"]), int(d["off"]), int(d["ack"])
            for k in COUNTERS:
                self.c[k] = max(0, int(d["c"].get(k, 0)))
            self._saved = True
        except (OSError, ValueError, KeyError, TypeError, AttributeError):
            self.ino = self.off = self.ack = 0  # unreadable: start over; ids make replays safe

    def _save(self) -> None:
        body = {"ino": self.ino, "off": self.off, "ack": self.ack, "c": self.c}
        st.atomic_write(self.meta, json.dumps(body).encode(), 0o600)

    def spool_bytes(self) -> int:
        try:
            return max(0, self.spool.stat().st_size - self.ack)
        except OSError:
            return 0

    # ------------------------------------------------------------------ tail

    def _open(self) -> bool:
        try:
            self._f = open(self.tc.audit_log, "rb")  # type: ignore[arg-type]  # noqa: SIM115
            s = os.fstat(self._f.fileno())
        except OSError:
            self._f = None
            return False
        if self._saved and self.ino == s.st_ino and self.off <= s.st_size:
            pos = self.off
        elif self._saved:
            pos = 0  # rotated or truncated while we were down
        else:
            pos = 0 if self.tc.from_start else s.st_size
        self._saved = True
        self._f.seek(pos)
        self.ino, self._base, self._buf, self._skipping = s.st_ino, pos, b"", False
        return True

    def _tail(self) -> list[bytes]:
        """Complete lines since the last call. Partial last line stays buffered; a line over the
        cap is skipped (counted); rotation (new inode) and truncation reopen from 0."""
        if self._f is None and not self._open():
            return []
        lines: list[bytes] = []
        cap, budget = self.tc.max_line_bytes, 8_388_608
        while budget > 0:
            data = self._f.read(65_536)
            if not data:
                break
            budget -= len(data)
            if self._skipping:
                i = data.find(b"\n")
                if i < 0:
                    self._base += len(data)
                    continue
                data, self._base, self._skipping = data[i + 1 :], self._base + i + 1, False
            self._buf += data
            while (i := self._buf.find(b"\n")) >= 0:
                line, self._buf = self._buf[:i], self._buf[i + 1 :]
                self._base += i + 1
                if len(line) > cap:
                    self.c["skipped_lines"] += 1
                elif line.strip():
                    lines.append(line)
            if len(self._buf) > cap:  # no newline within the cap: drop until the next one
                self.c["skipped_lines"] += 1
                self._base += len(self._buf)
                self._buf, self._skipping = b"", True
        self.off = self._base
        try:
            s = os.stat(self.tc.audit_log)  # type: ignore[arg-type]
            if (s.st_ino and s.st_ino != self.ino) or s.st_size < self._f.tell():
                self._f.close()  # rotated/truncated: everything readable was read; reopen at 0
                self._f = None
                self._saved, self.off, self.ino = True, 0, 0
        except OSError:
            pass  # log briefly missing during rotation: keep reading the old handle
        return lines

    # ------------------------------------------------------------------ spool

    def _append(self, rows: list[bytes]) -> None:
        if not rows:
            return
        cap = self.tc.spool_max_bytes
        need = sum(len(r) + 1 for r in rows)
        if self.spool_bytes() + need > cap:  # drop OLDEST, keep ~90% of the cap
            old = self.spool.read_bytes()[self.ack :].splitlines() if self.spool.exists() else []
            allr = [*old, *rows]
            total, keep = 0, 0
            for r in reversed(allr):
                if total + len(r) + 1 > cap * 0.9:
                    break
                total, keep = total + len(r) + 1, keep + 1
            self.c["overflow"] += len(allr) - keep
            self.ack = 0
            tmp = self.spool.with_suffix(".tmp")
            tmp.write_bytes(b"".join(r + b"\n" for r in allr[len(allr) - keep :]))
            with open(tmp, "rb+") as f:
                os.fsync(f.fileno())
            os.replace(tmp, self.spool)
            return
        with open(self.spool, "ab") as f:
            f.write(b"".join(r + b"\n" for r in rows))
            f.flush()
            os.fsync(f.fileno())

    def _quarantine(self, rows: list[bytes], n: int) -> None:
        self.c["quarantined"] += n
        try:
            if not self.quar.exists() or self.quar.stat().st_size < QUARANTINE_MAX:
                with open(self.quar, "ab") as f:
                    f.write(b"".join(r + b"\n" for r in rows))
        except OSError:
            pass

    # ------------------------------------------------------------------ ship

    def _ingest(self) -> None:
        if self.tc.audit_log is None:
            return
        rows: list[bytes] = []
        now = self.now()
        prev = self.off
        for line in self._tail():
            self.c["read"] += 1
            try:
                ev = parse_line(line, self.tc, now)
            except ParseError as e:
                self.c["bad_json" if str(e) == "bad_json" else "invalid"] += 1
                continue
            if ev:
                rows.append(json.dumps(ev, separators=(",", ":")).encode())
        try:
            self._append(rows)  # fsync'd BEFORE the offset moves: a crash replays, never loses
            self._save()
        except BaseException:
            self.close()  # reopen at the persisted offset: nothing between is lost
            self.off = prev
            raise

    def _batch(self) -> tuple[list[bytes], int]:
        if not self.spool.exists():
            return [], 0
        with open(self.spool, "rb") as f:
            f.seek(self.ack)
            rows: list[bytes] = []
            end, size = self.ack, 0
            while len(rows) < self.batch_n:
                ln = f.readline()
                if not ln.endswith(b"\n"):
                    break
                if rows and size + len(ln) > self.tc.batch_bytes:
                    break
                rows.append(ln[:-1])
                size += len(ln)
                end += len(ln)
        return rows, end

    def _backoff(self) -> float:
        d = float(min(self.tc.backoff_max, self.tc.backoff_base * 2 ** min(self.fails, 20)))
        return d * (1 + self.rng.uniform(-0.2, 0.2))

    def _send(self, deadline: float) -> None:
        while self.mono() < deadline and self.mono() >= self.next_send:
            rows, end = self._batch()
            if not rows:
                if self.ack and self.spool.exists() and self.ack >= self.spool.stat().st_size:
                    self.ack = 0  # persist ack=0 first; a crash then only resends
                    self._save()
                    self.spool.write_bytes(b"")
                return
            try:
                raw = self.fetcher.post("/sensor/events", {"events": [json.loads(r) for r in rows]})
                out = json.loads(raw)
                self.c["sent"] += len(rows)
                self.c["duplicate"] += int(out.get("duplicate", 0))
                self.c["rejected"] += len(out.get("rejected", []))
            except RateLimited as e:
                self.fails += 1
                self.next_send = self.mono() + max(e.retry_after, self._backoff())
                self.last_err = "rate_limited"
                return
            except FetchError as e:
                label = str(e)
                if label in POISON:
                    if len(rows) > 1:
                        self.batch_n = max(1, len(rows) // 2)  # bisect to the offending event
                        continue
                    self._quarantine(rows, 1)
                    self.ack = end
                    self._save()
                    continue
                self.fails += 1
                self.c["send_errors"] += 1
                self.last_err = label[:40]
                self.next_send = self.mono() + self._backoff()
                return
            except (ValueError, TypeError, AttributeError):  # 200 with a body we cannot read
                self.c["sent"] += len(rows)
            self.fails, self.last_err = 0, ""
            self.batch_n = min(self.tc.batch_size, self.batch_n * 2)
            self.ack = end
            self._save()

    # ------------------------------------------------------------------ heartbeat

    def degraded(self) -> bool:
        return bool(
            self.c["overflow"] or self.errors or self.waf_ok is False
            or self.spool_bytes() > self.tc.spool_max_bytes * 0.9
        )  # fmt: skip

    def _heartbeat(self, info: Info) -> None:
        iv = self.tc.heartbeat_interval
        if iv <= 0 or self.mono() < self.next_hb:
            return
        self.next_hb = self.mono() + iv * (1 + self.rng.uniform(-0.1, 0.1))
        if self.tc.health_cmd:
            self.waf_ok = run_cmd(self.tc.health_cmd, self.cfg.command_timeout)
        c: dict[str, int] = {
            "applied_seq": info.applied_seq, "rules": info.rules, "read": self.c["read"],
            "sent": self.c["sent"], "dropped": self.c["overflow"],
            "quarantined": self.c["quarantined"], "invalid": self.c["invalid"],
            "bad_json": self.c["bad_json"], "skipped_lines": self.c["skipped_lines"],
            "spool_bytes": self.spool_bytes(),
        }  # fmt: skip
        if self.waf_ok is not None:
            c["waf_ok"] = int(self.waf_ok)
        srv = self.fetcher.server_date
        if srv:
            try:
                c["skew_s"] = int(abs((self.now() - parsedate_to_datetime(srv)).total_seconds()))
            except (ValueError, TypeError):
                pass
        ok = info.agent_ok and not self.degraded()
        body = {
            "agent_version": VERSION, "status": "ok" if ok else "degraded",
            "counters": {k: max(0, min(v, 1_000_000_000)) for k, v in c.items()},
        }  # fmt: skip
        try:
            self.fetcher.post("/sensor/heartbeat", body)
        except RateLimited as e:
            self.next_hb = self.mono() + max(e.retry_after, iv)
        except FetchError:
            pass  # next interval

    # ------------------------------------------------------------------ entry point

    def step(self, info: Info) -> None:
        """Never raises. Ingest+send and heartbeat fail independently, within a time budget."""
        deadline = self.mono() + self.tc.step_budget
        self.errors = 0
        for fn in (self._ingest, lambda: self._send(deadline), lambda: self._heartbeat(info)):
            try:
                fn()
            except Exception as e:  # noqa: BLE001
                self.errors += 1
                log.error("telemetry step failed: %s", type(e).__name__)

    def public(self) -> dict[str, Any]:
        return {**self.c, "spool_bytes": self.spool_bytes(), "degraded": self.degraded(),
                "last_error": self.last_err}  # fmt: skip

    def close(self) -> None:
        if self._f is not None:
            self._f.close()
            self._f = None
