"""Tenant read API for stored sensor events (user JWT; every role may read).

All fields are UNTRUSTED sensor data: clients must escape them (payload_snippet especially).
"""

import base64
import uuid
from datetime import UTC, datetime
from typing import Annotated, Literal

from fastapi import APIRouter, Depends, HTTPException, Query, Response
from pydantic import BaseModel, ConfigDict
from sqlalchemy import and_, or_

from gateway.auth import TenantScope, get_scope
from gateway.models import AttackEvent
from gateway.ratelimit import _canon


def _nosniff(response: Response) -> None:
    response.headers["X-Content-Type-Options"] = "nosniff"


router = APIRouter(prefix="/events", tags=["events"], dependencies=[Depends(_nosniff)])


class EventOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    asset_id: uuid.UUID
    event_id: uuid.UUID
    timestamp: datetime
    source_ip: str
    http_method: str
    destination_url: str
    user_agent: str | None
    referer: str | None
    attack_type: str
    rule_triggered: str | None
    severity: str
    action_taken: str
    payload_snippet: str | None
    threat_score: int | None
    created_at: datetime


class EventPage(BaseModel):
    items: list[EventOut]
    next_cursor: str | None


def _utc(d: datetime) -> datetime:
    try:
        return d.replace(tzinfo=UTC) if d.tzinfo is None else d.astimezone(UTC)
    except OverflowError:  # e.g. 0001-01-01T00:00:00+05:00 leaves the datetime range
        raise ValueError("timestamp out of range") from None


def _bound(d: datetime, name: str) -> datetime:
    try:
        return _utc(d)
    except ValueError:
        raise HTTPException(400, f"Invalid {name}") from None


def _encode(e: AttackEvent) -> str:
    raw = f"{_utc(e.timestamp).isoformat()}|{e.id}"
    return base64.urlsafe_b64encode(raw.encode()).decode()


def _decode(cursor: str) -> tuple[datetime, uuid.UUID]:
    try:
        ts, _, ident = base64.urlsafe_b64decode(cursor.encode()).decode().partition("|")
        return _utc(datetime.fromisoformat(ts)), uuid.UUID(ident)
    except ValueError:  # also covers bad base64 / utf-8
        raise HTTPException(400, "Invalid cursor") from None


@router.get("", response_model=EventPage)
def list_events(
    scope: TenantScope = Depends(get_scope),
    asset_id: uuid.UUID | None = None,
    attack_type: Annotated[str | None, Query(max_length=50)] = None,
    severity: Literal["low", "medium", "high", "critical"] | None = None,
    source_ip: Annotated[str | None, Query(max_length=64)] = None,
    action_taken: Literal["blocked", "challenged", "logged", "allowed"] | None = None,
    since: datetime | None = None,  # inclusive
    until: datetime | None = None,  # exclusive
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> EventPage:
    q = scope.select(AttackEvent)
    if asset_id:
        q = q.where(AttackEvent.asset_id == asset_id)
    if attack_type:
        q = q.where(AttackEvent.attack_type == attack_type)
    if severity:
        q = q.where(AttackEvent.severity == severity)
    if action_taken:
        q = q.where(AttackEvent.action_taken == action_taken)
    if source_ip:
        try:
            q = q.where(AttackEvent.source_ip == str(_canon(source_ip)))  # stored normalized
        except ValueError:
            raise HTTPException(422, "Invalid source_ip") from None
    if since:
        q = q.where(AttackEvent.timestamp >= _bound(since, "since"))
    if until:
        q = q.where(AttackEvent.timestamp < _bound(until, "until"))
    if cursor:  # keyset on (timestamp, id): stable across ties, no OFFSET scan
        c_ts, c_id = _decode(cursor)
        q = q.where(
            or_(
                AttackEvent.timestamp < c_ts,
                and_(AttackEvent.timestamp == c_ts, AttackEvent.id < c_id),
            )
        )
    q = q.order_by(AttackEvent.timestamp.desc(), AttackEvent.id.desc()).limit(limit + 1)
    rows = list(scope.db.scalars(q))
    page = rows[:limit]
    more = len(rows) > limit
    return EventPage(
        items=[EventOut.model_validate(e) for e in page],
        next_cursor=_encode(page[-1]) if more else None,
    )


@router.get("/{event_id}", response_model=EventOut)
def get_event(event_id: uuid.UUID, scope: TenantScope = Depends(get_scope)) -> AttackEvent:
    # Scoped query: another tenant's id is indistinguishable from a missing one.
    e: AttackEvent | None = scope.db.scalars(
        scope.select(AttackEvent).where(AttackEvent.id == event_id)
    ).first()
    if e is None:
        raise HTTPException(404, "Event not found")
    return e
