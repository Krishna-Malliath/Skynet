"""Intel scheduler: `python -m gateway.intel serve [--once]`.

shortcut: Celery + Redis Streams is the documented target (backend-cloud-brain doc); this is the
minimal single-process equivalent. Run it as ONE separate process/service (or `--once` from cron);
extra copies are safe because every feed run and the daily recompute hold a lease (job_leases).

Each tick runs every enabled feed that is due: last_fetched + interval (per feed, settings) with
exponential backoff after consecutive failures (doubled per failure, capped at 24 h, reset on
success) plus a small stable jitter (gateway.intel.schedule). recompute_stale runs once per 24 h:
its lease is taken for 24 h and deliberately never released, so the lease IS the daily gate.
The loop never crashes: errors are logged as fixed labels only (never exception text, which could
carry URLs, headers or keys). A stop request finishes the current feed, then returns.
"""

import logging
import threading
import uuid
from collections.abc import Callable
from datetime import UTC, datetime

import httpx
from sqlalchemy.orm import Session, sessionmaker

from gateway.auth import purge_expired_refresh_tokens
from gateway.intel import lease
from gateway.intel.feeds import FEEDS, Feed
from gateway.intel.fetch import make_client
from gateway.intel.ingest import (
    RunResult,
    StopRequested,
    _source_row,
    recompute_stale,
    run_feed,
    sync_enabled,
)
from gateway.intel.schedule import next_run_at
from gateway.settings import Settings

log = logging.getLogger("skynet.intel")
RECOMPUTE_LEASE = "intel:recompute_stale"
RECOMPUTE_EVERY = 86_400  # seconds
NOT_RUN = frozenset(  # run_feed returned without a run
    {"locked", "disabled", "missing_key", "manual_disabled", "not_due", "stopped"}
)


def interval_for(feed: Feed, settings: Settings) -> int:
    return int(getattr(settings, f"intel_interval_{feed.name}"))


def is_due(
    factory: sessionmaker[Session], feed: Feed, settings: Settings, now: datetime
) -> bool:
    """Also syncs the row (interval from settings, key present/missing -> enabled/disabled)."""
    with factory() as db:
        src = _source_row(db, feed)
        sync_enabled(src, feed, settings)
        src.fetch_interval = interval_for(feed, settings)
        db.commit()
        if not src.enabled:
            return False
        due = next_run_at(src, now)
        return due is None or due <= now


def _recheck(
    factory: sessionmaker[Session], feed: Feed, settings: Settings, clock: Callable[[], datetime]
) -> Callable[[], bool]:
    """Due AGAIN once the lease is ours: another copy may have run the feed a moment ago."""
    return lambda: is_due(factory, feed, settings, clock())


def _recompute(factory: sessionmaker[Session], now: datetime) -> None:
    with factory() as db:  # a fresh holder each time: even this process is held off for 24 h
        if not lease.acquire(db, RECOMPUTE_LEASE, uuid.uuid4().hex, RECOMPUTE_EVERY, now):
            return
    try:
        log.info("recompute_stale updated=%d", recompute_stale(factory, now))
    except Exception:  # noqa: BLE001 - the lease stays held: retried in 24 h, never hot-looped
        log.warning("recompute_stale failed")


def tick(
    factory: sessionmaker[Session], settings: Settings, client: httpx.Client, *,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    sleep: Callable[[float], object] | None = None,
    stop: threading.Event | None = None,
) -> list[RunResult]:  # fmt: skip
    """One pass: due feeds (one failing never stops the others), then the daily recompute.
    Default sleep = stop.wait: a stop request interrupts a wait and ends that feed."""
    stop = stop or threading.Event()

    def interruptible(seconds: float) -> None:
        if stop.wait(seconds):
            raise StopRequested

    sleep = sleep or interruptible
    results: list[RunResult] = []
    for feed in FEEDS.values():
        if stop.is_set():
            return results
        try:
            if not is_due(factory, feed, settings, clock()):
                continue
            res = run_feed(
                factory, client, feed, settings, sleep=sleep,
                recheck=_recheck(factory, feed, settings, clock),
            )  # fmt: skip
        except Exception:  # noqa: BLE001 - per-feed isolation; fixed label only
            log.warning("feed %s: scheduling failed", feed.name)
            results.append(RunResult(feed.name, ok=False, error="scheduling error"))
            continue
        if res.error not in NOT_RUN:
            results.append(res)
    if not stop.is_set():
        try:
            _recompute(factory, clock())
        except Exception:  # noqa: BLE001
            log.warning("recompute_stale: lease error")
        try:  # idempotent DELETE of expired refresh tokens/sessions: safe in every copy
            with factory() as db:
                purge_expired_refresh_tokens(db, clock())
        except Exception:  # noqa: BLE001
            log.warning("refresh token purge failed")
    return results


def serve(
    factory: sessionmaker[Session], settings: Settings, *, once: bool = False,
    client: httpx.Client | None = None, stop: threading.Event | None = None,
    clock: Callable[[], datetime] = lambda: datetime.now(UTC),
    sleep: Callable[[float], object] | None = None,
) -> int:  # fmt: skip
    """Loop until `stop` is set (SIGINT/SIGTERM in __main__). --once: one tick; exit 1 if a feed
    failed, else 0. A graceful stop returns 0."""
    stop = stop or threading.Event()
    own = client is None
    client = client or make_client(settings)
    failed = False
    try:
        while not stop.is_set():
            try:
                failed = any(
                    not r.ok
                    for r in tick(
                        factory, settings, client,
                        clock=clock, sleep=sleep, stop=stop,
                    )
                )  # fmt: skip
            except Exception:  # noqa: BLE001 - the loop must survive anything
                failed = True
                log.warning("scheduler tick failed")
            if once:
                return 1 if failed else 0
            stop.wait(settings.intel_tick_seconds)
        return 0
    finally:
        if own:
            client.close()
