"""Read-only threat-intel API (user JWT; every role may read, /feeds is admin only).

The tables are GLOBAL (no org_id): any authenticated user of any org sees the same data, so
nothing tenant-specific may ever be stored in them. Every string is UNTRUSTED feed data: escape
it in any UI, and an AI engine must treat description/tags/category/title as data only, never as
instructions (quote/wrap them if they are ever put into a prompt).
No write endpoints and no endpoint triggers a fetch (SSRF); no AI summaries.
"""

import base64
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request, Response
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, exists, func, or_, select
from sqlalchemy.orm import Session

from gateway.auth import get_db, get_principal, require_role
from gateway.events import _bound, _decode
from gateway.intel.normalize import CVE_RE, IndicatorType, Severity, norm_indicator
from gateway.intel.schedule import disabled_reason, next_run_at
from gateway.models import Cve, IndicatorSource, IntelSource, ThreatIndicator


def _nosniff(response: Response) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"


# get_principal at router level: no /intel route is reachable without a valid user token.
router = APIRouter(
    prefix="/intel", tags=["intel"], dependencies=[Depends(_nosniff), Depends(get_principal)]
)
SEV_RANK = {"low": 0, "medium": 1, "high": 2, "critical": 3}


class SourceOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    source: str
    source_url: str | None
    first_seen: datetime
    last_seen: datetime


class IndicatorBase(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    indicator_type: str
    indicator_value: str
    category: str | None
    severity: str
    confidence: float
    first_seen: datetime
    last_seen: datetime
    expiry: datetime | None
    tags: list[str]
    is_active: bool


class IndicatorOut(IndicatorBase):
    sources: list[SourceOut]


class IndicatorPage(BaseModel):
    items: list[IndicatorOut]
    next_cursor: str | None


class CveOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    cve_id: str
    title: str
    description: str  # returned as stored (sanitized at ingest), never summarized
    cvss_score: float | None
    severity: str | None
    affected_products: list[Any]
    cwe_ids: list[str]
    published_at: datetime
    modified_at: datetime | None
    exploited_in_wild: bool
    cisa_kev: bool
    rejected: bool


class CvePage(BaseModel):
    items: list[CveOut]
    next_cursor: str | None


class CheckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    type: IndicatorType
    value: str = Field(min_length=1, max_length=2048)


class CheckOut(BaseModel):
    found: bool
    category: str | None = None
    severity: str | None = None
    confidence: float | None = None
    sources: list[str] = []
    recommendation: Literal["BLOCK", "MONITOR", "NONE"]


class FeedOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    name: str
    source_type: str
    enabled: bool
    last_fetched: datetime | None
    last_success: datetime | None
    last_error: str | None
    consecutive_failures: int
    health: str = "unknown"
    disabled_reason: str | None = None  # "missing_key" | "disabled" | null
    next_run_at: datetime | None = None  # null: disabled or due now (never fetched)
    indicator_count: int = 0  # indicators this source has reported


def _encode(ts: datetime, ident: uuid.UUID) -> str:
    ts = ts.replace(tzinfo=UTC) if ts.tzinfo is None else ts.astimezone(UTC)
    return base64.urlsafe_b64encode(f"{ts.isoformat()}|{ident}".encode()).decode()


def _after(col: Any, id_col: Any, cursor: str) -> Any:
    c_ts, c_id = _decode(cursor)  # keyset on (col, id): stable across ties
    return or_(col < c_ts, and_(col == c_ts, id_col < c_id))


@router.get("/indicators", response_model=IndicatorPage)
def list_indicators(
    db: Session = Depends(get_db),
    indicator_type: Annotated[IndicatorType | None, Query(alias="type")] = None,
    category: Annotated[str | None, Query(max_length=100)] = None,
    severity: Severity | None = None,
    min_confidence: Annotated[float | None, Query(ge=0, le=1)] = None,
    source: Annotated[str | None, Query(max_length=100)] = None,
    since: datetime | None = None,  # last_seen >=, inclusive
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> IndicatorPage:
    q = select(ThreatIndicator).where(ThreatIndicator.is_active.is_(True))
    if indicator_type:
        q = q.where(ThreatIndicator.indicator_type == indicator_type)
    if category:
        q = q.where(ThreatIndicator.category == category)
    if severity:
        q = q.where(ThreatIndicator.severity == severity)
    if min_confidence is not None:
        q = q.where(ThreatIndicator.confidence >= min_confidence)
    if source:
        q = q.where(
            exists().where(
                IndicatorSource.indicator_id == ThreatIndicator.id, IndicatorSource.source == source
            )
        )
    if since:
        q = q.where(ThreatIndicator.last_seen >= _bound(since, "since"))
    if cursor:
        q = q.where(_after(ThreatIndicator.last_seen, ThreatIndicator.id, cursor))
    q = q.order_by(ThreatIndicator.last_seen.desc(), ThreatIndicator.id.desc()).limit(limit + 1)
    rows = list(db.scalars(q))
    page = rows[:limit]
    by_id: dict[uuid.UUID, list[SourceOut]] = {r.id: [] for r in page}
    if page:
        for s in db.scalars(
            select(IndicatorSource)
            .where(IndicatorSource.indicator_id.in_(list(by_id)))
            .order_by(IndicatorSource.source)
        ):
            by_id[s.indicator_id].append(SourceOut.model_validate(s))
    items = [
        IndicatorOut(**IndicatorBase.model_validate(r).model_dump(), sources=by_id[r.id])
        for r in page
    ]
    return IndicatorPage(
        items=items,
        next_cursor=_encode(page[-1].last_seen, page[-1].id) if len(rows) > limit else None,
    )


@router.post("/check", response_model=CheckOut)
def check(body: CheckIn, db: Session = Depends(get_db)) -> CheckOut:
    try:
        value = norm_indicator(body.type, body.value)  # same canonical form the ingest stores
    except ValueError:
        raise HTTPException(422, "Invalid indicator") from None
    row = db.scalars(
        select(ThreatIndicator).where(
            ThreatIndicator.indicator_type == body.type,
            ThreatIndicator.indicator_value == value,
            ThreatIndicator.is_active.is_(True),
        )
    ).first()
    if row is None:
        return CheckOut(found=False, recommendation="NONE")
    names = list(
        db.scalars(
            select(IndicatorSource.source)
            .where(IndicatorSource.indicator_id == row.id)
            .order_by(IndicatorSource.source)
        )
    )
    block = row.confidence >= 0.8 and SEV_RANK.get(row.severity, 0) >= SEV_RANK["high"]
    return CheckOut(
        found=True,
        category=row.category,
        severity=row.severity,
        confidence=row.confidence,
        sources=names,
        recommendation="BLOCK" if block else "MONITOR",
    )


@router.get("/cves", response_model=CvePage)
def list_cves(
    db: Session = Depends(get_db),
    cvss_min: Annotated[float | None, Query(ge=0, le=10)] = None,
    exploited: bool | None = None,
    kev: bool | None = None,
    include_rejected: bool = False,  # NVD-rejected CVEs are hidden unless asked for
    since: datetime | None = None,  # published_at >=, inclusive
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> CvePage:
    q = select(Cve)
    if not include_rejected:
        q = q.where(Cve.rejected.is_(False))
    if cvss_min is not None:
        q = q.where(Cve.cvss_score >= cvss_min)
    if exploited is not None:
        q = q.where(Cve.exploited_in_wild.is_(exploited))
    if kev is not None:
        q = q.where(Cve.cisa_kev.is_(kev))
    if since:
        q = q.where(Cve.published_at >= _bound(since, "since"))
    if cursor:
        q = q.where(_after(Cve.published_at, Cve.id, cursor))
    rows = list(db.scalars(q.order_by(Cve.published_at.desc(), Cve.id.desc()).limit(limit + 1)))
    page = rows[:limit]
    return CvePage(
        items=[CveOut.model_validate(c) for c in page],
        next_cursor=_encode(page[-1].published_at, page[-1].id) if len(rows) > limit else None,
    )


@router.get("/cves/{cve_id}", response_model=CveOut)
def get_cve(
    cve_id: Annotated[str, Path(pattern=CVE_RE.pattern)], db: Session = Depends(get_db)
) -> Cve:
    row = db.scalars(select(Cve).where(Cve.cve_id == cve_id)).first()
    if row is None:
        raise HTTPException(404, "CVE not found")
    return row


def _health(s: IntelSource, now: datetime) -> str:
    if not s.enabled:
        return "disabled"
    if s.last_success is None:
        return "failing" if s.consecutive_failures else "never_run"
    ok = s.last_success if s.last_success.tzinfo else s.last_success.replace(tzinfo=UTC)
    if s.consecutive_failures >= 3:
        return "failing"
    if s.consecutive_failures or now - ok > 2 * timedelta(seconds=s.fetch_interval):
        return "degraded"
    return "ok"


COUNTS_TTL = 60.0  # seconds: the grouped count is a full scan, so GET /feeds caches it
_clock = time.monotonic  # patched in tests


def _counts(request: Request, db: Session) -> dict[str, int]:
    """Per-source indicator counts, cached in app.state (tests set intel_counts to None)."""
    hit: tuple[float, dict[str, int]] | None = getattr(request.app.state, "intel_counts", None)
    if hit is not None and _clock() - hit[0] < COUNTS_TTL:
        return hit[1]
    rows = db.execute(select(IndicatorSource.source, func.count()).group_by(IndicatorSource.source))
    counts = {str(src): int(n) for src, n in rows}
    request.app.state.intel_counts = (_clock(), counts)
    return counts


@router.get("/feeds", response_model=list[FeedOut], dependencies=[Depends(require_role("admin"))])
def list_feeds(request: Request, db: Session = Depends(get_db)) -> list[FeedOut]:
    now = datetime.now(UTC)
    counts = _counts(request, db)
    return [
        FeedOut.model_validate(s).model_copy(
            update={
                "health": _health(s, now),
                "disabled_reason": disabled_reason(s),
                "next_run_at": next_run_at(s, now),
                "indicator_count": counts.get(s.name, 0),
            }
        )
        for s in db.scalars(select(IntelSource).order_by(IntelSource.name))
    ]
