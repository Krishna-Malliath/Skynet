"""The pull loop: fetch, verify, apply, ack. Fail closed: on ANY problem the current rules stay.

Acks are queued in the state file (they survive a crash) and retried with backoff after every
pull cycle; a failing ack never delays or blocks the next pull. Logs carry fixed labels and
numbers only: never keys, URLs, response bodies or rule text.
"""

import hashlib
import json
import logging
import random
import re
import threading
import time
from collections.abc import Callable
from dataclasses import replace
from datetime import UTC, datetime
from typing import Any

from guard_post import state as st
from guard_post.apply import ApplyError, apply_rules, lkg_path, render, restore, sha256_file
from guard_post.config import Config, check_path
from guard_post.fetch import VERSION, Fetcher, FetchError, Pulled, RateLimited
from guard_post.state import State, StateError
from guard_post.telemetry import Info, Telemetry
from guard_post.verify import MAX_SKEW, BundleError, bundle_sha256, verify_bundle

log = logging.getLogger("guard_post")
_HEADER_SEQ = re.compile(r"^# seq=([0-9]{1,10}) kind=", re.M)
_TS = "%Y-%m-%dT%H:%M:%SZ"
# Labels raised only AFTER the signature checked out: those bundles are authentic, so a failed
# ack for them is true. For anything else (bad signature, unknown key, malformed) send nothing.
_AUTHENTIC = frozenset(
    {"wrong_org", "replay", "expired", "future_dated", "weak_settings", "invalid_rule",
     "hash_mismatch", "empty_bundle", "unexpected_rules", "too_many_rules"}  # fmt: skip
)


def _iso(d: datetime | None) -> str | None:
    return d.strftime("%Y-%m-%dT%H:%M:%SZ") if d else None


class Agent:
    def __init__(
        self,
        cfg: Config,
        fetcher: Fetcher,
        now: Callable[[], datetime] = lambda: datetime.now(UTC),
        mono: Callable[[], float] = time.monotonic,
        rng: random.Random | None = None,
        init: bool = False,
    ) -> None:
        self.cfg, self.fetcher, self._now, self._mono = cfg, fetcher, now, mono
        self._rng = rng or random.Random()  # noqa: S311 - jitter, not security
        self.state = State()
        self.detail = "ok"
        self.repair = False  # the rules file does not match the state and no copy could fix it
        self.fails = 0
        self.ack_fails = 0
        self.ack_next = 0.0
        self.last_pull: datetime | None = None
        self.last_apply: datetime | None = None
        self.init = init  # explicit first install: no state and an unknown rules file is fine
        self.cycles = 0
        self.dns_skipped = 0
        self._lock: Any = None
        self.telemetry: Telemetry | None = None
        self.rule_count = 0

    # ------------------------------------------------------------------ start / reconcile

    def start(self) -> None:
        """Lock, load state and make the rules file match it. StateError: refuse to run."""
        try:
            self._lock = st.acquire_lock(self.cfg.state_dir)
            check_path(self.cfg.state_dir, "state_dir")
            if self.cfg.state_path.exists():
                self.state = st.load(self.cfg.state_path)
            else:
                self.state = self._first_state()
        except StateError as e:
            self.detail = str(e)
            self._status("failed")
            self.close()
            raise
        self._audit()
        self.rule_count = self._stored_rule_count()
        if self.cfg.telemetry is not None:
            try:
                self.telemetry = Telemetry(self.cfg, self.fetcher, self._now, self._mono)
            except OSError:
                log.error("telemetry disabled: its directory is not usable")
        self._status()

    def _stored_rule_count(self) -> int:
        try:
            d = json.loads(self._bundle_path().read_text(encoding="utf-8"))
            return len(d["bundle"]["rules"]) if d["bundle"]["seq"] == self.state.applied_seq else 0
        except (OSError, ValueError, KeyError, TypeError):
            return 0

    def close(self) -> None:
        if self.telemetry is not None:
            self.telemetry.close()
        if self._lock is not None:
            self._lock.close()
            self._lock = None

    def _first_state(self) -> State:
        """No state file. An existing rules file means state was lost: never fall back to
        min_seq 0 (an old bundle could then be replayed). Floor it from our own header."""
        path = self.cfg.rules_path
        if not path.exists():
            return State()
        try:
            m = _HEADER_SEQ.search(path.read_text(encoding="ascii", errors="replace")[:512])
        except OSError:
            m = None
        if m:
            log.warning("state file missing: min_seq floored to %d from the rules file", int(m[1]))
            return State(min_seq=int(m[1]))
        if not self.init:
            raise StateError("state_missing_rules_exist")  # pass --init for a first install
        return State()

    # ------------------------------------------------------------------ audit / reconcile

    def _bundle_path(self) -> Any:
        return self.cfg.state_dir / "bundle.json"

    def _stored(self) -> str | None:
        """Re-verify the stored copy of the applied bundle; return its rendered rules file."""
        s = self.state
        try:
            d = json.loads(self._bundle_path().read_text(encoding="utf-8"))
            b, sig = d["bundle"], d["signature"]
            if b["seq"] != s.applied_seq or bundle_sha256(b) != s.bundle_sha256:
                return None  # older/newer than the state: not evidence of anything
            verify_bundle(
                b, sig, self.cfg.public_keys, self.cfg.org_id, 0, self._now(),
                self.cfg.node_limits, skip_time=True,
            )  # fmt: skip
            return render(b)
        except (OSError, ValueError, KeyError, TypeError, RecursionError, BundleError, ApplyError):
            return None

    def _audit(self) -> None:
        """Make the rules file equal what the verified bundle renders to: at start and every
        `audit_every` cycles. Fixes a deleted, edited or half-written file."""
        s, cfg = self.state, self.cfg
        if not s.file_sha256 or self.repair:
            return
        cur = sha256_file(cfg.rules_path)
        want = self._stored()
        if want is not None:
            if cur == hashlib.sha256(want.encode("ascii")).hexdigest():
                return
            log.error("rules file drifted from the verified bundle: re-applying it")
            try:
                apply_rules(cfg, want)
            except ApplyError:
                self.detail = "rules_file_mismatch"
            return
        if cur == s.file_sha256:
            return
        if sha256_file(lkg_path(cfg)) == s.file_sha256:  # crash between rename and state write
            log.error("rules file does not match state: restoring the last-known-good copy")
            if not restore(cfg):
                self.detail = "restore_failed"
            return
        log.error("rules file does not match state and no copy matches: re-fetching")
        self.repair = True
        self.detail = "rules_file_mismatch"

    # ------------------------------------------------------------------ one cycle

    def step(self) -> float:
        """One pull cycle plus ack retries. Returns the seconds to wait before the next one."""
        self.cycles += 1
        if self.cycles % self.cfg.audit_every == 0:
            self._audit()
        try:
            delay = self._pull()
        finally:
            self._send_acks()
            self._telemetry()
            self._status()
        return delay

    def _telemetry(self) -> None:
        """Heartbeat + event shipping: own error isolation and time budget; never blocks a pull."""
        if self.telemetry is None:
            return
        self.telemetry.step(Info(self.state.applied_seq, self.rule_count, self.detail == "ok"))

    def safe_step(self) -> float:
        """step() that can never kill the loop: any unexpected error is logged (type only)."""
        try:
            return self.step()
        except Exception as e:  # noqa: BLE001
            log.error("cycle failed: %s", type(e).__name__)
            self.fails += 1
            return self._delay(self._backoff())

    def _backoff(self) -> float:
        return float(min(self.cfg.backoff_max, self.cfg.poll_interval * 2 ** min(self.fails, 20)))

    def _pull(self) -> float:
        have = None if self.repair or self.state.applied_seq == 0 else self.state.applied_seq
        try:
            r = self.fetcher.pull(have)
        except RateLimited as e:
            log.warning("pull rate limited")
            self.detail = "pull_failed"
            self.fails += 1  # a 429 is a failure: Retry-After: 0 must not become a hot loop
            return self._delay(max(e.retry_after, self._backoff()))
        except FetchError as e:
            log.warning("pull failed: %s", e)
            self.detail = "pull_failed"
            self.fails += 1
            return self._delay(self._backoff())
        self.fails = 0
        self.last_pull = self._now()
        if self.detail == "pull_failed":
            self.detail = "ok"
        if r.status == "expired":
            log.error("the cloud reports the serving bundle expired: keeping current rules")
            self.detail = "degraded_expired"
        elif r.status == "bundle":
            self._process(r)
        else:  # unchanged / none: nothing to do
            if self.detail == "degraded_expired":
                self.detail = "ok"
        return self._delay(self.cfg.poll_interval)

    def _delay(self, base: float) -> float:
        j = self.cfg.jitter
        return float(base * (1 + self._rng.uniform(-j, j)))

    # ------------------------------------------------------------------ bundle handling

    def _process(self, r: Pulled) -> None:
        s, cfg = self.state, self.cfg
        assert r.bundle is not None and r.signature is not None and r.seq is not None  # noqa: S101
        key = f"{r.seq}:{r.raw_sha256}"
        if s.last_failed == key:
            return  # this exact response was already rejected and acked
        if s.max_issued_at and self._now() < datetime.strptime(
            s.max_issued_at, _TS
        ).replace(tzinfo=UTC) - MAX_SKEW:  # a rolled-back clock would revive old expiries
            log.error("system clock is behind the newest applied bundle: not applying")
            self.detail = "clock_behind"
            return
        self.detail = "ok"
        try:
            if r.bundle.get("seq") != r.seq:
                raise BundleError("malformed")
            min_seq = min(s.min_seq, s.applied_seq - 1) if self.repair else s.min_seq
            verify_bundle(
                r.bundle, r.signature, cfg.active_keys(self._now()), cfg.org_id, min_seq,
                self._now(),
                cfg.node_limits,
            )  # fmt: skip
            sha = bundle_sha256(r.bundle)
            if (r.bundle_sha256 and r.bundle_sha256 != sha) or (
                self.repair and r.seq == s.applied_seq and sha != s.bundle_sha256
            ):
                raise BundleError("malformed")
        except BundleError as e:
            log.error("bundle seq=%d rejected: %s", r.seq, e.label)
            self._reject(r.seq, key, "verification_failed", e.label in _AUTHENTIC)
            return
        skipped = sum(1 for x in r.bundle["rules"] if x["type"] == "dns_block")
        if skipped:
            log.warning("%d dns_block rule(s) skipped: dns_block is NOT enforced", skipped)
        try:
            fsha = apply_rules(cfg, render(r.bundle))
        except ApplyError as e:
            log.error("bundle seq=%d not applied: %s", r.seq, e.reason)
            self._reject(r.seq, key, e.reason)
            return
        ack: dict[str, Any] = {"seq": r.seq, "state": "applied", "reason": "ok"}
        new = replace(
            s, applied_seq=r.seq, min_seq=max(s.min_seq, r.seq), last_good_seq=s.applied_seq,
            bundle_sha256=sha, file_sha256=fsha, last_failed="",
            max_issued_at=max(s.max_issued_at, r.bundle["issued_at"]),
            pending_acks=self._with_ack(s, ack),
        )  # fmt: skip
        try:
            self.state = st.save(cfg.state_path, new, s)
        except StateError:  # the file changed but could not be recorded: undo it
            log.error("state not saved after apply: restoring the previous rules")
            restore(cfg)
            self._reject(r.seq, key, "apply_failed")
            return
        self.repair = False
        self.dns_skipped = skipped
        self.last_apply = self._now()
        self.rule_count = len(r.bundle["rules"])
        try:  # after the state: a crash in between leaves an older copy, which _stored() ignores
            st.atomic_write(
                self.cfg.state_dir / "bundle.json",
                json.dumps({"bundle": r.bundle, "signature": r.signature}).encode(), 0o600,
            )  # fmt: skip
        except OSError:
            log.error("could not store the applied bundle")
        log.info("applied bundle seq=%d kind=%s", r.seq, r.bundle["kind"])

    def _with_ack(self, s: State, ack: dict[str, Any]) -> list[dict[str, Any]]:
        keep = [a for a in s.pending_acks if a["seq"] != ack["seq"]]
        return [*keep, ack][-st.MAX_PENDING :]

    def _reject(self, seq: int, key: str, reason: str, ack_it: bool = True) -> None:
        self.detail = reason
        ack: dict[str, Any] = {"seq": seq, "state": "failed", "reason": reason}
        acks = self.state.pending_acks
        if ack_it and (seq > self.state.applied_seq or self.repair):  # else already acked
            acks = self._with_ack(self.state, ack)
        new = replace(self.state, last_failed=key, pending_acks=acks)
        try:
            self.state = st.save(self.cfg.state_path, new, self.state)
        except StateError:
            self.state = new  # in memory only: still acked and still not retried

    # ------------------------------------------------------------------ acks

    def _send_acks(self) -> None:
        if not self.state.pending_acks or self._mono() < self.ack_next:
            return
        left = list(self.state.pending_acks)
        for a in list(left):
            if self.fetcher.ack(int(a["seq"]), str(a["state"]), str(a["reason"])) == "retry":
                self.ack_fails += 1
                n = min(self.ack_fails, 20)
                wait = min(self.cfg.backoff_max, self.cfg.poll_interval * 2**n)
                self.ack_next = self._mono() + self._delay(wait)
                log.warning("ack for seq=%d will be retried", int(a["seq"]))
                break
            left.remove(a)
            self.ack_fails = 0
        if len(left) != len(self.state.pending_acks):
            new = replace(self.state, pending_acks=left)
            try:
                self.state = st.save(self.cfg.state_path, new, self.state)
            except StateError:
                self.state = new

    # ------------------------------------------------------------------ status / loop

    def _status(self, state: str | None = None) -> None:
        body: dict[str, Any] = {
            "state": state or ("ok" if self.detail == "ok" else "degraded"),
            "detail": self.detail,
            "last_pull": _iso(self.last_pull),
            "last_apply": _iso(self.last_apply),
            "applied_seq": self.state.applied_seq,
            "dns_block_skipped": self.dns_skipped,  # signed dns_block rules NOT enforced
            "agent_version": VERSION,
        }
        if self.telemetry is not None:
            body["telemetry"] = self.telemetry.public()
        try:
            self.cfg.status_path.parent.mkdir(parents=True, exist_ok=True)
            st.atomic_write(self.cfg.status_path, json.dumps(body).encode(), 0o644)
        except OSError:
            log.error("status file not written")

    def run(self, stop: threading.Event, once: bool = False) -> None:
        self.start()
        try:
            while not stop.is_set():
                delay = self.safe_step()
                if once:
                    return
                stop.wait(delay)
        finally:
            self.close()
