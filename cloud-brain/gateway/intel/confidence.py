"""Indicator confidence (architecture doc 3.4). Every weight below is PROPOSED, not calibrated.

confidence = best source weight
           + 0.15 if >= 2 DISTINCT sources report it (corroboration; syndicated feeds that share
             one upstream would be double-counted: OPEN, tracked in the risks doc)
           + 0.10 if last sighting < 24 h ago, - 0.20 if > 30 days ago (recency)
           + 0.00 internal sensor confirmation (stays 0 until correlation exists)
Recency uses the NEWEST per-source sighting; corroboration only counts sources whose own last
sighting is within CORROBORATION_WINDOW (confidence_from_sightings), so scores decay with time and
re-sighting never stacks bonuses. Clamped to [0, 1], rounded to 3 places. A feed alone can never
reach the 0.8 BLOCK threshold unless it is a top-tier source, so an untrusted feed does not
directly cause a block.
"""

from collections.abc import Iterable, Mapping
from datetime import datetime, timedelta

SOURCE_WEIGHTS = {  # PROPOSED
    "cisa_kev": 0.95,
    "nvd": 0.90,
    "urlhaus": 0.60,  # abuse.ch community-reported; not in the doc list, chosen conservatively
}
DEFAULT_WEIGHT = 0.40  # PROPOSED: unknown source
CORROBORATION_BONUS = 0.15  # PROPOSED
FRESH_BONUS, FRESH_WINDOW = 0.10, timedelta(hours=24)  # PROPOSED
STALE_PENALTY, STALE_AFTER = 0.20, timedelta(days=30)  # PROPOSED
INTERNAL_SENSOR_BONUS = 0.0  # PROPOSED: wired up with correlation
CORROBORATION_WINDOW = timedelta(days=30)  # PROPOSED: a source's sighting stops corroborating after


def calculate_confidence(
    sources: Iterable[str], last_seen: datetime, now: datetime,
    corroborating: Iterable[str] | None = None,
) -> float:  # fmt: skip
    names = set(sources)
    score = max((SOURCE_WEIGHTS.get(s, DEFAULT_WEIGHT) for s in names), default=0.0)
    if len(names if corroborating is None else set(corroborating)) > 1:
        score += CORROBORATION_BONUS
    age = now - last_seen
    if age < FRESH_WINDOW:
        score += FRESH_BONUS
    elif age > STALE_AFTER:
        score -= STALE_PENALTY
    return round(min(max(score + INTERNAL_SENSOR_BONUS, 0.0), 1.0), 3)


def confidence_from_sightings(sightings: Mapping[str, datetime], now: datetime) -> float:
    """sightings = source -> that source's real last_seen (aware). Must not be empty."""
    fresh = [s for s, t in sightings.items() if now - t <= CORROBORATION_WINDOW]
    return calculate_confidence(sightings, max(sightings.values()), now, fresh)
