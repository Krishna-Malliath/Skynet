"""Ingestion job: fetch -> parse -> idempotent upsert. The ONLY writer of the global intel tables.

Per feed isolation: a failure is recorded on intel_sources (fixed short label) and never stops
other feeds. Feeds only ever add/refresh rows; nothing is deleted. Re-running is safe: rows dedupe
on (type, value) / cve_id and indicator_sources on (indicator, source).
Each run holds a lease `intel:<feed>` (gateway.intel.lease) so two processes never ingest the same
feed at once; a run that finds it held is skipped with the label "locked" (not a failure).
The first-run IntelSource insert race is handled by rollback + re-select.
shortcut: expiry only flips is_active (below); stale rows are never purged.
"""

import contextlib
import logging
import time
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta

import httpx
from pydantic import ValidationError
from sqlalchemy import and_, or_, select, update
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from gateway.intel import lease
from gateway.intel.confidence import (
    FRESH_WINDOW,
    SOURCE_WEIGHTS,
    STALE_AFTER,
    confidence_from_sightings,
)
from gateway.intel.feeds import FEEDS, Feed, Parsed, ParseResult
from gateway.intel.fetch import FetchError, RateLimited, fetch, make_client
from gateway.intel.normalize import NormalizedCve, NormalizedThreat, is_protected
from gateway.intel.schedule import MANUAL_DISABLED, MISSING_KEY
from gateway.models import Cve, IndicatorSource, IntelSource, ThreatIndicator
from gateway.settings import Settings

log = logging.getLogger("skynet.intel")
BATCH = 500
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}
FRESH_RECHECK = timedelta(days=3)  # recompute_stale also revisits rows that just left FRESH_WINDOW
_HELD: dict[str, str] = {}  # lease name -> holder of the feed runs in this process (force exit)


def _batches(items: list[Parsed]) -> Iterator[list[Parsed]]:
    for i in range(0, len(items), BATCH):
        yield items[i : i + BATCH]


@dataclass
class RunResult:
    feed: str
    ok: bool
    rows: int = 0
    error: str | None = None
    skipped: int = 0  # records dropped by the parser (malformed/hostile)
    protected: int = 0  # indicators refused because the destination is PROTECTED


def _aware(d: datetime) -> datetime:
    return d.replace(tzinfo=UTC) if d.tzinfo is None else d  # SQLite returns naive datetimes


class LeaseLost(Exception):
    """Our lease expired and another holder took it: stop at once (never write unprotected)."""


class StopRequested(Exception):
    """A shutdown signal interrupted a wait: end the run quietly (not a feed failure)."""


def _upsert_threats(db: Session, items: list[NormalizedThreat], source: str, now: datetime) -> None:
    merged: dict[tuple[str, str], NormalizedThreat] = {}
    for it in items:  # same indicator twice in one batch: union tags, keep worst severity
        mkey = (it.indicator_type, it.indicator_value)
        prev = merged.get(mkey)
        if prev is not None:
            sev = max(prev.severity, it.severity, key=SEV_RANK.__getitem__)
            tags = tuple(dict.fromkeys((*prev.tags, *it.tags)))
            it = it.model_copy(update={"severity": sev, "tags": tags})
        merged[mkey] = it
    existing: dict[tuple[str, str], ThreatIndicator] = {}
    for kind in {mk[0] for mk in merged}:
        vals = [mk[1] for mk in merged if mk[0] == kind]
        for found in db.scalars(
            select(ThreatIndicator).where(
                ThreatIndicator.indicator_type == kind, ThreatIndicator.indicator_value.in_(vals)
            )
        ):
            existing[(found.indicator_type, found.indicator_value)] = found
    by_ind: dict[uuid.UUID, dict[str, IndicatorSource]] = {}
    ids = [r.id for r in existing.values()]
    if ids:
        for lnk in db.scalars(select(IndicatorSource).where(IndicatorSource.indicator_id.in_(ids))):
            by_ind.setdefault(lnk.indicator_id, {})[lnk.source] = lnk
    new_links: list[IndicatorSource] = []
    for key, it in merged.items():
        first = min(it.first_seen or now, now)
        cur = existing.get(key)
        links: dict[str, IndicatorSource]
        if cur is None:
            row = ThreatIndicator(
                id=uuid.uuid4(), indicator_type=key[0], indicator_value=key[1],
                category=it.category, severity=it.severity, first_seen=first, last_seen=now,
                expiry=it.expiry, tags=list(it.tags[:20]), confidence=0.0, is_active=True,
            )  # fmt: skip
            db.add(row)
            links = {}
        else:
            row = cur
            row.last_seen = now
            row.first_seen = min(_aware(row.first_seen), first)
            row.category = row.category or it.category
            row.severity = max(row.severity, it.severity, key=SEV_RANK.__getitem__)
            row.tags = list(dict.fromkeys([*row.tags, *it.tags]))[:20]
            if it.expiry and row.expiry is not None:  # NULL (never) stays never
                row.expiry = max(_aware(row.expiry), it.expiry)
            links = by_ind.get(row.id, {})
        link = links.get(source)
        if link is None:
            new_links.append(
                IndicatorSource(
                    indicator_id=row.id, source=source, source_url=it.source_url,
                    first_seen=first, last_seen=now,
                )  # fmt: skip
            )
        else:
            link.last_seen, link.source_url = now, it.source_url or link.source_url
        # confidence is recomputed from the REAL per-source sightings, never from "now" alone
        sightings = {name: _aware(ls.last_seen) for name, ls in links.items()}
        sightings[source] = now
        row.confidence = confidence_from_sightings(sightings, now)
        row.is_active = row.expiry is None or _aware(row.expiry) > now
    # no relationship() orders the unit of work: parents must exist before FK children (Postgres)
    db.flush()
    db.add_all(new_links)


def _upsert_cves(db: Session, items: list[NormalizedCve]) -> None:
    last: dict[str, NormalizedCve] = {}
    for it in items:
        last[it.cve_id] = it  # duplicate in one batch: last wins (flags are OR-ed below)
    rows = {
        r.cve_id: r for r in db.scalars(select(Cve).where(Cve.cve_id.in_(list(last))))
    }
    for cid, it in last.items():
        row = rows.get(cid)
        if row is None:
            db.add(
                Cve(
                    cve_id=cid, title=it.title, description=it.description,
                    cvss_score=it.cvss_score, severity=it.severity,
                    affected_products=[list(p) for p in it.affected_products],
                    cwe_ids=list(it.cwe_ids), published_at=it.published_at,
                    modified_at=it.modified_at, exploited_in_wild=it.exploited_in_wild,
                    cisa_kev=it.cisa_kev, rejected=it.rejected,
                )  # fmt: skip
            )
            continue
        # flags only ever turn on (cisa_kev/exploited are STICKY by design: KEV does not un-list);
        # NVD owns the descriptive fields and the `rejected` flag
        row.cisa_kev = row.cisa_kev or it.cisa_kev
        row.exploited_in_wild = row.exploited_in_wild or it.exploited_in_wild
        if it.source == "nvd":
            row.title, row.description = it.title, it.description
            row.published_at, row.modified_at = it.published_at, it.modified_at
            if it.cvss_score is not None:  # an update without metrics must not erase a score
                row.cvss_score, row.severity = it.cvss_score, it.severity
            row.rejected = it.rejected
            row.affected_products = [list(p) for p in it.affected_products]
            row.cwe_ids = list(it.cwe_ids)


def _label(exc: Exception) -> str:
    """Fixed short label only: str(exc) may carry URLs, headers or feed text."""
    if isinstance(exc, FetchError):
        return str(exc)[:200]
    if isinstance(exc, LeaseLost):
        return "lease lost"
    if isinstance(exc, ValueError | ValidationError):
        return "unparseable response"
    if isinstance(exc, SQLAlchemyError):
        return "database error"
    return f"error ({type(exc).__name__})"[:200]


def _source_row(db: Session, feed: Feed) -> IntelSource:
    def find() -> IntelSource | None:
        return db.scalars(select(IntelSource).where(IntelSource.name == feed.name)).first()

    row = find()
    if row is None:
        row = IntelSource(
            name=feed.name, source_type=feed.source_type, enabled=True, fetch_interval=3600,
            consecutive_failures=0, reliability=SOURCE_WEIGHTS.get(feed.name, 0.4),
        )  # fmt: skip
        db.add(row)
        try:
            db.flush()
        except IntegrityError:  # a concurrent first run inserted it: use that row
            db.rollback()
            row = find()
            if row is None:
                raise
    return row


def sync_enabled(src: IntelSource, feed: Feed, settings: Settings) -> None:
    """A feed that cannot run (no key) is disabled with a fixed reason in last_error; it is
    re-enabled automatically once the key appears, but a manual disable is never overridden.
    shortcut: manual = last_error "manual_disabled" (no column yet); a disable that left
    "missing_key" in place is indistinguishable and is re-enabled when the key appears."""
    reason = feed.disabled_reason(settings)
    if reason:
        src.enabled = False
        if src.last_error != MANUAL_DISABLED:
            src.last_error = reason
    elif not src.enabled and src.last_error == MISSING_KEY:
        src.enabled, src.last_error = True, None


def _record_failure(db: Session, feed: Feed, err: str) -> None:
    """Best effort: recording a failure must never itself escape run_feed."""
    try:
        db.rollback()
        src = _source_row(db, feed)
        src.last_error = err
        src.consecutive_failures += 1
        db.commit()
    except Exception:  # noqa: BLE001
        with contextlib.suppress(Exception):
            db.rollback()
        log.warning("feed %s: could not record failure", feed.name)  # fixed label only


def _fetch_page(
    client: httpx.Client, feed: Feed, settings: Settings, page: int, now: datetime,
    sleep: Callable[[float], object], keep: Callable[[], None],
) -> bytes:  # fmt: skip
    try:
        return fetch(client, feed, settings, page, now)
    except RateLimited as rl:  # honor Retry-After (capped by fetch) once; a second 429 fails
        keep()  # renew before and after the wait: the fetch may have eaten most of the TTL
        sleep(rl.retry_after)
        keep()
        return fetch(client, feed, settings, page, now)


def _run_feed(
    factory: sessionmaker[Session], client: httpx.Client, feed: Feed, settings: Settings,
    budget: int | None, sleep: Callable[[float], object], keep: Callable[[], None],
) -> RunResult:  # fmt: skip
    cap = min(budget, settings.intel_max_rows_per_run) if budget is not None else (
        settings.intel_max_rows_per_run
    )
    extra = frozenset(settings.protected_domains)
    now = datetime.now(UTC)
    rows = skipped = refused = 0
    with factory() as db:
        try:
            src = _source_row(db, feed)
            sync_enabled(src, feed, settings)
            if not src.enabled:
                db.commit()
                return RunResult(feed.name, ok=True, error=src.last_error or "disabled")
            src.last_fetched = now
            db.commit()
            partial = False
            for page in range(feed.max_pages):
                delay = feed.page_delay(settings) if page else 0.0
                if delay:
                    sleep(delay)
                keep()
                body = _fetch_page(client, feed, settings, page, now, sleep, keep)
                keep()  # the fetch may have taken up to the whole deadline
                parsed = feed.parse(body)
                if isinstance(parsed, ParseResult):
                    skipped += parsed.skipped
                    partial = partial or parsed.partial
                items: list[Parsed] = parsed[: cap - rows]
                for chunk in _batches(items):
                    keep()  # still the holder right before writing
                    threats = [i for i in chunk if isinstance(i, NormalizedThreat)]
                    kept = [
                        t for t in threats
                        if not is_protected(t.indicator_type, t.indicator_value, extra)
                    ]  # fmt: skip
                    refused += len(threats) - len(kept)
                    cves = [i for i in chunk if isinstance(i, NormalizedCve)]
                    _upsert_threats(db, kept, feed.name, now)
                    _upsert_cves(db, cves)
                    db.commit()
                    keep()  # bounded batch: partial progress survives a later failure
                rows += len(items)
                if rows >= cap or not feed.has_more(body):
                    break
            db.execute(  # expiry-driven deactivation only (never a delete)
                update(ThreatIndicator)
                .where(ThreatIndicator.expiry.is_not(None), ThreatIndicator.expiry < now)
                .values(is_active=False)
            )
            label = f"partial ({skipped} skipped)" if partial else None
            src.last_success, src.last_error, src.consecutive_failures = now, label, 0
            db.commit()
            log.info("feed %s ok rows=%d skipped=%d refused=%d", feed.name, rows, skipped, refused)
            return RunResult(feed.name, True, rows, label, skipped, refused)
        except StopRequested:
            return RunResult(feed.name, ok=True, rows=rows, error="stopped")
        except Exception as exc:  # noqa: BLE001 - per-feed isolation; recorded, not re-raised
            err = _label(exc)
            log.warning("feed %s failed: %s", feed.name, err)
            if not isinstance(exc, LeaseLost):  # the feed is healthy: do not back it off
                _record_failure(db, feed, err)
            return RunResult(feed.name, False, rows, err, skipped, refused)


def run_feed(
    factory: sessionmaker[Session],
    client: httpx.Client,
    feed: Feed,
    settings: Settings,
    budget: int | None = None,
    sleep: Callable[[float], object] = time.sleep,
    recheck: Callable[[], bool] | None = None,
) -> RunResult:
    """Run one feed under its lease; NEVER raises. `budget` = rows still allowed in this run.
    Lease held by someone else -> RunResult(ok=True, error="locked"), nothing fetched.
    `recheck` (the scheduler's is_due) runs once the lease is ours: False -> "not_due" (another
    copy just ran it), lease released, not a failure."""
    lname, holder, ttl = f"intel:{feed.name}", uuid.uuid4().hex, settings.intel_lease_ttl_seconds

    def keep() -> None:
        with factory() as ldb:
            if not lease.renew(ldb, lname, holder, ttl):
                raise LeaseLost

    try:
        with factory() as ldb:
            got = lease.acquire(ldb, lname, holder, ttl)
        if not got:
            log.info("feed %s skipped: locked", feed.name)
            return RunResult(feed.name, ok=True, error="locked")
        _HELD[lname] = holder
        try:
            if recheck is not None and not recheck():
                return RunResult(feed.name, ok=True, error="not_due")
            return _run_feed(factory, client, feed, settings, budget, sleep, keep)
        finally:
            _HELD.pop(lname, None)
            with contextlib.suppress(Exception), factory() as ldb:
                lease.release(ldb, lname, holder)  # best effort; the TTL frees it anyway
    except Exception as exc:  # noqa: BLE001 - e.g. the DB is unreachable even for the session
        err = _label(exc)
        log.warning("feed %s failed: %s", feed.name, err)
        return RunResult(feed.name, ok=False, error=err)


def release_held(factory: sessionmaker[Session]) -> None:
    """Best effort, for a forced exit: free the feed leases this process holds."""
    for name, holder in list(_HELD.items()):
        with contextlib.suppress(Exception), factory() as ldb:
            lease.release(ldb, name, holder)


def run(
    factory: sessionmaker[Session], settings: Settings, names: list[str],
    client: httpx.Client | None = None, sleep: Callable[[float], object] = time.sleep,
) -> list[RunResult]:
    own = client is None
    client = client or make_client(settings)
    try:
        left = settings.intel_max_rows_per_run  # one shared budget across all feeds in this run
        results = []
        for n in names:
            res = run_feed(factory, client, FEEDS[n], settings, left, sleep)
            left = max(left - res.rows, 0)
            results.append(res)
        return results
    finally:
        if own:
            client.close()


def recompute_stale(factory: sessionmaker[Session], now: datetime | None = None) -> int:
    """Recompute confidence for indicators whose newest sighting is older than STALE_AFTER, or
    left FRESH_WINDOW within the last FRESH_RECHECK (drops the 24 h bonus), so it decays without a
    fresh sighting. Batched, never deletes or deactivates. Returns rows changed.
    shortcut: a row that is neither (e.g. a corroborating source aged out while the other is
    still < 30 d) is only revisited when its next sighting arrives or it turns 30 d old."""
    now = now or datetime.now(UTC)
    cutoff, fresh_end = now - STALE_AFTER, now - FRESH_WINDOW
    fresh_start = fresh_end - FRESH_RECHECK
    changed = 0
    last: uuid.UUID | None = None
    with factory() as db:
        while True:
            q = select(ThreatIndicator).where(
                or_(
                    ThreatIndicator.last_seen < cutoff,
                    and_(
                        ThreatIndicator.last_seen < fresh_end,
                        ThreatIndicator.last_seen >= fresh_start,
                    ),
                )
            )
            if last is not None:
                q = q.where(ThreatIndicator.id > last)
            rows = list(db.scalars(q.order_by(ThreatIndicator.id).limit(BATCH)))
            if not rows:
                return changed
            last = rows[-1].id
            seen: dict[uuid.UUID, dict[str, datetime]] = {r.id: {} for r in rows}
            for lnk in db.scalars(
                select(IndicatorSource).where(IndicatorSource.indicator_id.in_(list(seen)))
            ):
                seen[lnk.indicator_id][lnk.source] = _aware(lnk.last_seen)
            for r in rows:
                if seen[r.id]:
                    new = confidence_from_sightings(seen[r.id], now)
                    if new != r.confidence:
                        r.confidence, changed = new, changed + 1
            db.commit()
