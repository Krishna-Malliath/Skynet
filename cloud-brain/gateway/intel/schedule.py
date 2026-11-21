"""Pure scheduling rules (no I/O) shared by the scheduler and GET /intel/feeds."""

import zlib
from datetime import UTC, datetime, timedelta

from gateway.models import IntelSource

MISSING_KEY = "missing_key"  # fixed label: a keyed feed has no key, so it is disabled
MANUAL_DISABLED = "manual_disabled"  # set by a (future) disable path; never auto re-enabled
MAX_BACKOFF = 86_400  # seconds: failure backoff never exceeds 24 h
CLOCK_SLACK = 60  # seconds: a last_fetched further ahead than this is a clock error
JITTER_MAX = 30  # seconds; stable per feed so next_run_at is the same for everyone


def backoff_interval(interval: int, failures: int) -> int:
    """Interval doubled per consecutive failure, capped at 24 h."""
    return min(int(interval * 2 ** min(max(failures, 0), 20)), MAX_BACKOFF)


def next_run_at(src: IntelSource, now: datetime | None = None) -> datetime | None:
    """None = not scheduled (disabled) or due right away (never fetched, or a last_fetched in the
    future beyond clock slack: a bad clock must not stall the feed)."""
    if not src.enabled or src.last_fetched is None:
        return None
    last = src.last_fetched if src.last_fetched.tzinfo else src.last_fetched.replace(tzinfo=UTC)
    if last > (now or datetime.now(UTC)) + timedelta(seconds=CLOCK_SLACK):
        return None
    wait = backoff_interval(src.fetch_interval, src.consecutive_failures)
    return last + timedelta(seconds=wait + zlib.crc32(src.name.encode()) % (JITTER_MAX + 1))


def disabled_reason(src: IntelSource) -> str | None:
    if src.enabled:
        return None
    return MISSING_KEY if src.last_error == MISSING_KEY else "disabled"
