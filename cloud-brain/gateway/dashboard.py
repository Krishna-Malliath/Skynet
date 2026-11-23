"""Read-only dashboard API (user JWT; every role may read; scoped to the caller's org).

Every query is pinned by org_id AND bounded by the indexed attack_events.timestamp column
(ix_attack_events_org_id_timestamp). Windows/buckets are whitelisted enums, limits are capped,
nothing is cached, nothing is audited, responses carry no raw payloads, headers or user agents.
All strings come from sensors (UNTRUSTED): cleaned (gateway/textclean) and length-capped.
Per-user rate limit through the shared limiter (fail closed -> generic 503).

Threat score (0-100, deterministic, integers, see score_of()):
  rate    = min(60, round(10 * cur / max(base, 1)))   cur = severity-weighted events in the last
            hour, base = weighted events per hour over the 168 h before that (own baseline);
            weights low 1, medium 2, high 4, critical 8
  intel   = min(20, 5 * n)   n = distinct source IPs seen (last 24 h, not blocked) that match an
            active, unexpired 'ip' indicator with confidence >= 0.8
  deploy  = 10 if no serving deployment, or it is past expires_at
  killsw  = 10 if the org killswitch is on
  score   = min(100, rate + intel + deploy + killsw); level low <25, medium <50, high <75, critical
WebSocket/SSE live feed is deferred: /dashboard/live-feed is a polling endpoint.
"""

import base64
import re
import statistics
import threading
import time
from collections import Counter
from collections.abc import Callable, Sequence
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, TypeVar
from urllib.parse import urlsplit

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel
from sqlalchemy import and_, case, func, or_, select
from sqlalchemy.orm import aliased

from gateway.auth import Principal, TenantScope, _limiter, get_principal, get_scope
from gateway.events import _decode, _utc
from gateway.models import (
    Asset,
    AttackEvent,
    FirewallRule,
    Organization,
    RuleDeployment,
    ThreatIndicator,
)
from gateway.settings import Settings
from gateway.textclean import clean

Window = Literal["24h", "7d", "30d"]
Bucket = Literal["hour", "day"]
Level = Literal["low", "medium", "high", "critical"]
WINDOWS = {"24h": timedelta(hours=24), "7d": timedelta(days=7), "30d": timedelta(days=30)}
SEV_WEIGHT = {"low": 1, "medium": 2, "high": 4, "critical": 8}
SENSOR_ONLINE = timedelta(minutes=5)  # a sensor seen within this long counts as online
SCAN_CAP = 200_000  # timeseries rows scanned per request
TOP_N = 10  # attack types in the overview
TARGET_GROUPS = 1000  # distinct URLs read before collapsing to paths
INTEL_PROBE_IPS = 5000  # distinct unblocked IPs (most active first) checked against intel
SEV_LEVELS = ("low", "medium", "high", "critical")


def _now() -> datetime:
    return datetime.now(UTC)


def _gate(request: Request, p: Principal = Depends(get_principal)) -> Principal:
    s: Settings = request.app.state.settings
    lim = _limiter(request)
    # Fixed window: a burst of 2x the limit is possible across a window edge. Every authenticated
    # request counts (valid or not). Per user AND per org, so many users cannot multiply the load.
    for key, limit in (
        (f"rl:dash:{p.user_id}", s.rate_dashboard_read_per_minute),
        (f"rl:dash:org:{p.org_id}", s.rate_dashboard_org_per_minute),
    ):
        d = lim.hit(key, limit, 60)
        if not d.allowed:  # no audit row: volume
            raise HTTPException(
                429, "Too many requests", headers={"Retry-After": str(d.retry_after)}
            )
    return p


_T = TypeVar("_T")
CACHE_TTL = 5.0  # seconds; 0 disables. PER PROCESS (not shared between workers); no Redis.
CACHE_MAX = 512
_CACHE: dict[tuple[Any, ...], tuple[float, Any]] = {}
_CACHE_LOCK = threading.Lock()


def _cached(key: tuple[Any, ...], build: Callable[[], _T]) -> _T:
    """Short in-process TTL cache. The key always starts with the org id: tenants never share."""
    if CACHE_TTL <= 0:
        return build()
    now = time.monotonic()
    with _CACHE_LOCK:
        hit = _CACHE.get(key)
        if hit is not None and now - hit[0] < CACHE_TTL:
            value: _T = hit[1]
            return value
    value = build()
    with _CACHE_LOCK:
        if len(_CACHE) >= CACHE_MAX:
            for k in [k for k, (t, _) in _CACHE.items() if now - t >= CACHE_TTL]:
                del _CACHE[k]
            while len(_CACHE) >= CACHE_MAX:
                del _CACHE[next(iter(_CACHE))]  # oldest insertion
        _CACHE[key] = (now, value)
    return value


router = APIRouter(prefix="/dashboard", tags=["dashboard"])


def _txt(v: Any, n: int) -> str:
    return str(clean(v))[:n]


def _since(window: str) -> datetime:
    return _now() - WINDOWS[window]


def _in_org(scope: TenantScope, since: datetime) -> tuple[Any, Any]:
    return AttackEvent.org_id == scope.org_id, AttackEvent.timestamp >= since


def _by_severity(
    scope: TenantScope, since: datetime, until: datetime | None = None
) -> dict[str, int]:
    q = select(AttackEvent.severity, func.count()).where(*_in_org(scope, since))
    if until is not None:
        q = q.where(AttackEvent.timestamp < until)
    out = dict.fromkeys(SEV_LEVELS, 0)
    for sev, n in scope.db.execute(q.group_by(AttackEvent.severity)):
        if sev in out:  # whitelist: an unexpected stored value never becomes a response key
            out[sev] += int(n)
    return out


def _weighted(by_sev: dict[str, int]) -> int:
    return sum(SEV_WEIGHT[s] * n for s, n in by_sev.items())


class Count(BaseModel):
    type: str
    count: int


class DeploymentState(BaseModel):
    active_seq: int | None
    serving_status: str | None  # active | killswitch
    expired: bool
    killswitch: bool
    rule_count: int
    pending_status: str | None
    pending_seq: int | None


class Overview(BaseModel):
    window: str
    total_events: int
    blocked_events: int
    blocked_percentage: float
    by_severity: dict[str, int]
    top_attack_types: list[Count]
    active_rules: int  # rules in the serving deployment
    pending_approvals: int
    deployment: DeploymentState
    sensors_online: int
    sensors_offline: int
    ai_writer_enabled: bool | None  # admin only


def _deployment(scope: TenantScope, now: datetime) -> tuple[DeploymentState, bool]:
    """State plus 'unprotected' (nothing serving, or the serving bundle is past expires_at)."""
    org_ks = bool(
        scope.db.scalar(select(Organization.killswitch).where(Organization.id == scope.org_id))
    )
    rows = list(
        scope.db.scalars(
            scope.select(RuleDeployment)
            .where(
                RuleDeployment.status.in_(("active", "killswitch", "staged", "canary", "rolling"))
            )
            .order_by(RuleDeployment.seq.desc())
        )
    )
    serving = next((r for r in rows if r.status in ("active", "killswitch")), None)
    pending = next((r for r in rows if r.status not in ("active", "killswitch")), None)
    expired = serving is not None and _utc(serving.expires_at) < now
    state = DeploymentState(
        active_seq=serving.seq if serving else None,
        serving_status=serving.status if serving else None,
        expired=expired,
        killswitch=org_ks,
        rule_count=serving.rule_count if serving else 0,
        pending_status=pending.status if pending else None,
        pending_seq=pending.seq if pending else None,
    )
    return state, serving is None or expired


@router.get("/overview", response_model=Overview)
def overview(
    window: Window = "24h",
    scope: TenantScope = Depends(get_scope),
    p: Principal = Depends(_gate),
) -> Overview:
    admin = p.role == "admin"  # the cache key carries it: the AI flag is admin-only
    return _cached(
        (scope.org_id, "overview", window, admin), lambda: _overview(scope, window, admin)
    )


def _overview(scope: TenantScope, window: str, admin: bool) -> Overview:
    now, since = _now(), _since(window)
    by_sev = _by_severity(scope, since)
    total = sum(by_sev.values())
    blocked = int(
        scope.db.scalar(
            select(func.count())
            .select_from(AttackEvent)
            .where(*_in_org(scope, since), AttackEvent.action_taken == "blocked")
        )
        or 0
    )
    types = scope.db.execute(
        select(AttackEvent.attack_type, func.count())
        .where(*_in_org(scope, since))
        .group_by(AttackEvent.attack_type)
        .order_by(func.count().desc(), AttackEvent.attack_type)
        .limit(TOP_N)
    ).all()
    dep, _ = _deployment(scope, now)
    pending = scope.db.scalar(
        select(func.count())
        .select_from(FirewallRule)
        .where(FirewallRule.org_id == scope.org_id, FirewallRule.status == "pending_approval")
    )
    act = (Asset.org_id == scope.org_id, Asset.is_active.is_(True))
    n_assets = int(scope.db.scalar(select(func.count()).select_from(Asset).where(*act)) or 0)
    n_online = int(
        scope.db.scalar(
            select(func.count())
            .select_from(Asset)
            .where(*act, Asset.last_seen_at >= now - SENSOR_ONLINE)
        )
        or 0
    )
    ai: bool | None = None
    if admin:
        ai = bool(
            scope.db.scalar(
                select(Organization.ai_rule_writer_enabled).where(Organization.id == scope.org_id)
            )
        )
    return Overview(
        window=window,
        total_events=total,
        blocked_events=blocked,
        blocked_percentage=round(blocked * 100 / total, 3) if total else 0.0,
        by_severity=by_sev,
        top_attack_types=[Count(type=_txt(t, 50), count=int(n)) for t, n in types],
        active_rules=dep.rule_count if dep.serving_status else 0,
        pending_approvals=int(pending or 0),
        deployment=dep,
        sensors_online=n_online,
        sensors_offline=n_assets - n_online,
        ai_writer_enabled=ai,
    )


class Attacker(BaseModel):
    source_ip: str
    count: int
    blocked: int
    last_seen: datetime


class Attackers(BaseModel):
    window: str
    items: list[Attacker]
    country_unavailable: bool = True  # events carry no geo data and none is looked up


@router.get("/top-attackers", response_model=Attackers, dependencies=[Depends(_gate)])
def top_attackers(
    window: Window = "24h",
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
    scope: TenantScope = Depends(get_scope),
) -> Attackers:
    return _cached(
        (scope.org_id, "attackers", window, limit), lambda: _attackers(scope, window, limit)
    )


def _attackers(scope: TenantScope, window: str, limit: int) -> Attackers:
    blocked = func.sum(case((AttackEvent.action_taken == "blocked", 1), else_=0))
    rows = scope.db.execute(
        select(
            AttackEvent.source_ip, func.count(), blocked, func.max(AttackEvent.timestamp)
        )
        .where(*_in_org(scope, _since(window)))
        .group_by(AttackEvent.source_ip)
        .order_by(func.count().desc(), AttackEvent.source_ip)
        .limit(limit)
    ).all()
    return Attackers(
        window=window,
        items=[
            Attacker(source_ip=_txt(ip, 45), count=int(n), blocked=int(b or 0), last_seen=_utc(ts))
            for ip, n, b, ts in rows
        ],
    )


class Target(BaseModel):
    path: str
    count: int


class Targets(BaseModel):
    window: str
    items: list[Target]


_TOKENISH = re.compile(r"^(?:[0-9a-fA-F-]{16,}|[A-Za-z0-9_+=~.-]{24,}|[0-9]{8,})$")


def _path(url: str) -> str:
    """Path only: host (also when the scheme is missing), query string and fragment are dropped,
    and id/token-looking segments (long hex, uuid, base64-ish, long numbers) become `:id`."""
    try:
        sp = urlsplit(url)
        path = sp.path
        if not sp.netloc and not url.startswith("/") and "/" in path:
            path = "/" + path.split("/", 1)[1]  # "host.test/a/b" without a scheme
        elif not sp.netloc and not url.startswith("/"):
            path = "/"  # a bare host or token
    except ValueError:
        path = ""
    parts = [":id" if _TOKENISH.match(seg) else seg for seg in (path or "/").split("/")]
    return _txt("/".join(parts) or "/", 200)


@router.get("/top-targets", response_model=Targets, dependencies=[Depends(_gate)])
def top_targets(
    window: Window = "24h",
    limit: Annotated[int, Query(ge=1, le=50)] = 10,
    scope: TenantScope = Depends(get_scope),
) -> Targets:
    return _cached((scope.org_id, "targets", window, limit), lambda: _targets(scope, window, limit))


def _targets(scope: TenantScope, window: str, limit: int) -> Targets:
    # shortcut: only the TARGET_GROUPS most-hit distinct URLs are collapsed to paths, so a long
    # tail of unique query strings can under-count a path; upgrade with a stored path column.
    rows = scope.db.execute(
        select(AttackEvent.destination_url, func.count())
        .where(*_in_org(scope, _since(window)))
        .group_by(AttackEvent.destination_url)
        .order_by(func.count().desc(), AttackEvent.destination_url)
        .limit(TARGET_GROUPS)
    ).all()
    c: Counter[str] = Counter()
    for url, n in rows:
        c[_path(url)] += int(n)
    top = sorted(c.items(), key=lambda kv: (-kv[1], kv[0]))[:limit]
    return Targets(window=window, items=[Target(path=k, count=v) for k, v in top])


class Components(BaseModel):
    rate: int
    intel: int
    deployment: int
    killswitch: int


class ThreatScore(BaseModel):
    score: int
    level: Level
    components: Components
    current_weighted_1h: int
    baseline_weighted_per_hour: float
    unprotected_intel_matches: int


def _level(score: int) -> Level:
    if score < 25:
        return "low"
    if score < 50:
        return "medium"
    return "high" if score < 75 else "critical"


def score_of(
    cur: int, base: float, matches: int, unprotected: bool, killswitch: bool
) -> tuple[int, Components]:
    c = Components(
        rate=min(60, round(10 * cur / max(base, 1.0))),
        intel=min(20, 5 * matches),
        deployment=10 if unprotected else 0,
        killswitch=10 if killswitch else 0,
    )
    return min(100, c.rate + c.intel + c.deployment + c.killswitch), c


@router.get("/threat-score", response_model=ThreatScore, dependencies=[Depends(_gate)])
def threat_score(scope: TenantScope = Depends(get_scope)) -> ThreatScore:
    return _cached((scope.org_id, "score"), lambda: _score(scope))


def _baseline(scope: TenantScope, now: datetime) -> float:
    """MEDIAN of the 168 hourly severity-weighted buckets before the last hour (empty hours count
    as 0), so a burst in a few hours cannot lift the baseline; only sustained load (> 84 h) can.
    Scans at most SCAN_CAP rows (newest first)."""
    h1 = now - timedelta(hours=1)
    rows = scope.db.execute(
        select(AttackEvent.timestamp, AttackEvent.severity)
        .where(*_in_org(scope, now - timedelta(hours=169)), AttackEvent.timestamp < h1)
        .order_by(AttackEvent.timestamp.desc())
        .limit(SCAN_CAP)
    )
    buckets = [0] * 168
    for ts, sev in rows:
        i = (h1 - _utc(ts)) // timedelta(hours=1)
        if 0 <= i < 168 and sev in SEV_WEIGHT:
            buckets[i] += SEV_WEIGHT[sev]
    return float(statistics.median(buckets))


def _score(scope: TenantScope) -> ThreatScore:
    now = _now()
    cur = _weighted(_by_severity(scope, now - timedelta(hours=1)))
    base = _baseline(scope, now)
    # Distinct unblocked IPs of the last 24 h (most active first, deterministic), matched inside
    # the database. Events (sensor._canon) and indicators (norm_ip) both store the canonical text,
    # so plain equality is the comparison.
    probe = (
        select(AttackEvent.source_ip)
        .where(
            *_in_org(scope, now - timedelta(hours=24)),
            AttackEvent.action_taken != "blocked",
        )
        .group_by(AttackEvent.source_ip)
        .order_by(func.count().desc(), AttackEvent.source_ip)
        .limit(INTEL_PROBE_IPS)
        .subquery()
    )
    ind = aliased(ThreatIndicator)
    matches = int(
        scope.db.scalar(
            select(func.count())
            .select_from(ind)
            .where(
                ind.indicator_type == "ip",
                ind.indicator_value.in_(select(probe.c.source_ip)),
                ind.is_active.is_(True),
                ind.confidence >= 0.8,
                or_(ind.expiry.is_(None), ind.expiry > now),
            )
        )
        or 0
    )
    dep, unprotected = _deployment(scope, now)
    score, comp = score_of(cur, base, matches, unprotected, dep.killswitch)
    return ThreatScore(
        score=score,
        level=_level(score),
        components=comp,
        current_weighted_1h=cur,
        baseline_weighted_per_hour=round(base, 3),
        unprotected_intel_matches=matches,
    )


class AttackMap(BaseModel):
    window: str
    country_unavailable: bool
    total_events: int
    countries: list[Count]


@router.get("/attack-map", response_model=AttackMap, dependencies=[Depends(_gate)])
def attack_map(window: Window = "24h", scope: TenantScope = Depends(get_scope)) -> AttackMap:
    return _cached((scope.org_id, "map", window), lambda: _attack_map(scope, window))


def _attack_map(scope: TenantScope, window: str) -> AttackMap:
    # Events store no country and no geo lookup is made (no network): counts only, flagged.
    total = scope.db.scalar(
        select(func.count()).select_from(AttackEvent).where(*_in_org(scope, _since(window)))
    )
    return AttackMap(
        window=window, country_unavailable=True, total_events=int(total or 0), countries=[]
    )


class Point(BaseModel):
    start: datetime
    total: int
    blocked: int


class Series(BaseModel):
    window: str
    bucket: str
    truncated: bool
    points: list[Point]


def _floor(d: datetime, bucket: str) -> datetime:
    d = _utc(d).replace(minute=0, second=0, microsecond=0)
    return d.replace(hour=0) if bucket == "day" else d


@router.get("/timeseries", response_model=Series, dependencies=[Depends(_gate)])
def timeseries(
    window: Window = "24h",
    bucket: Bucket = "hour",
    scope: TenantScope = Depends(get_scope),
) -> Series:
    return _cached((scope.org_id, "series", window, bucket), lambda: _series(scope, window, bucket))


def _series(scope: TenantScope, window: str, bucket: str) -> Series:
    now, since = _now(), _since(window)
    # newest rows first: when capped, the OLDEST part of the window is what is missing
    rows = scope.db.execute(
        select(AttackEvent.timestamp, AttackEvent.action_taken)
        .where(*_in_org(scope, since))
        .order_by(AttackEvent.timestamp.desc())
        .limit(SCAN_CAP + 1)
    ).all()
    truncated = len(rows) > SCAN_CAP
    tot: Counter[datetime] = Counter()
    blk: Counter[datetime] = Counter()
    for ts, act in rows[:SCAN_CAP]:
        b = _floor(ts, bucket)
        tot[b] += 1
        if act == "blocked":
            blk[b] += 1
    step = timedelta(hours=1) if bucket == "hour" else timedelta(days=1)
    pts: list[Point] = []
    cur, end = _floor(since, bucket), _floor(now, bucket)
    while cur <= end:
        pts.append(Point(start=cur, total=tot[cur], blocked=blk[cur]))
        cur += step
    return Series(window=window, bucket=bucket, truncated=truncated, points=pts)


class FeedItem(BaseModel):
    id: str
    timestamp: datetime
    source_ip: str
    http_method: str
    path: str
    attack_type: str
    rule_triggered: str | None
    severity: str
    action_taken: str


class Feed(BaseModel):
    items: list[FeedItem]  # oldest first
    next_cursor: str | None  # pass back as `after`; null only while the org has no events


def _item(e: AttackEvent) -> FeedItem:
    return FeedItem(
        id=str(e.id),
        timestamp=_utc(e.timestamp),
        source_ip=_txt(e.source_ip, 45),
        http_method=_txt(e.http_method, 10),
        path=_path(e.destination_url),
        attack_type=_txt(e.attack_type, 50),
        rule_triggered=_txt(e.rule_triggered, 30) if e.rule_triggered else None,
        severity=_txt(e.severity, 20),
        action_taken=_txt(e.action_taken, 20),
    )


def _cursor(e: AttackEvent) -> str:
    raw = f"{_utc(e.created_at).isoformat()}|{e.id}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


@router.get("/live-feed", response_model=Feed, dependencies=[Depends(_gate)])
def live_feed(
    after: Annotated[str | None, Query(max_length=200)] = None,
    limit: Annotated[int, Query(ge=1, le=100)] = 50,
    scope: TenantScope = Depends(get_scope),
) -> Feed:
    """Polling feed, keyset on INGESTION time (created_at, id), so a late-arriving event with an
    old sensor timestamp still shows up. The /events cursor (sensor timestamp) is unrelated and
    unchanged. Limit: created_at is set per row in the app, so a row that commits after a later
    one with a newer created_at (concurrent ingests) can be skipped by a poller. WebSocket/SSE:
    deferred."""
    q = scope.select(AttackEvent)
    rows: Sequence[AttackEvent]
    if after:
        c_ts, c_id = _decode(after)
        q = q.where(
            or_(
                AttackEvent.created_at > c_ts,
                and_(AttackEvent.created_at == c_ts, AttackEvent.id > c_id),
            )
        ).order_by(AttackEvent.created_at, AttackEvent.id)
        rows = list(scope.db.scalars(q.limit(limit)))
    else:  # latest page, shown oldest first
        q = q.order_by(AttackEvent.created_at.desc(), AttackEvent.id.desc()).limit(limit)
        rows = list(scope.db.scalars(q))[::-1]
    cursor = _cursor(rows[-1]) if rows else after
    return Feed(items=[_item(e) for e in rows], next_cursor=cursor)
