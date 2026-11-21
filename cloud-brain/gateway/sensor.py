"""Sensor-facing API (key auth only). Everything a sensor sends is UNTRUSTED.

org_id/asset_id always come from the authenticated asset, never from the body (extra="forbid").
Audit rows: only sensor-auth failures that engage the rate limit (via auth._too_many); never one
per event/heartbeat, and never payloads, keys or request bodies.
"""

import asyncio
import re
import uuid
from collections.abc import AsyncIterator, Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, TypeVar

from fastapi import APIRouter, Depends, Header, HTTPException, Request
from fastapi.exceptions import RequestValidationError
from pydantic import (
    AwareDatetime,
    BaseModel,
    BeforeValidator,
    ConfigDict,
    Field,
    ValidationError,
    field_validator,
)
from sqlalchemy import select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.orm import Session

from gateway.auth import _limiter, _too_many, get_db
from gateway.models import Asset, AttackEvent, Organization
from gateway.ratelimit import _canon, client_ip
from gateway.security import hash_sensor_key
from gateway.settings import Settings

router = APIRouter(prefix="/sensor", tags=["sensor"])

MAX_FUTURE = timedelta(minutes=5)
MAX_AGE = timedelta(days=7)
HEARTBEAT_MAX_BYTES = 4096
# C0/C1 controls, NUL, lone surrogates, zero-width, bidi and line/paragraph separators
_CTRL = re.compile(
    "[\x00-\x1f\x7f-\x9f\ud800-\udfff\u200b-\u200f\u2028-\u202e\u2066-\u2069\ufeff]"
)


def _clean(v: Any) -> Any:
    return _CTRL.sub("", v) if isinstance(v, str) else v


def _snippet(v: Any) -> Any:
    return _clean(v)[:500] if isinstance(v, str) else v


Clean = Annotated[str, BeforeValidator(_clean)]
Snippet = Annotated[str, BeforeValidator(_snippet)]


@dataclass(frozen=True)
class Sensor:
    asset_id: uuid.UUID
    org_id: uuid.UUID


def get_sensor(
    request: Request,
    db: Session = Depends(get_db),
    key: Annotated[str | None, Header(alias="X-SKYNET-Sensor-Key")] = None,
) -> Sensor:
    """Look up the key hash first; only INVALID attempts count against the per-IP failure cap.

    A valid key is never rate limited by IP (a shared NAT/LB IP must not lock out real sensors)
    and never touches the failure counter. Unknown key, inactive asset and inactive org give the
    same 401; once an IP's invalid-attempt budget is spent, further invalid ones get 429.
    The transaction ends before returning so no pooled connection is held while the body streams.
    """
    s: Settings = request.app.state.settings
    asset: Asset | None = None
    org: Organization | None = None
    if key and len(key) <= 256:
        asset = db.scalar(select(Asset).where(Asset.sensor_key_hash == hash_sensor_key(key)))
        org = db.get(Organization, asset.org_id) if asset else None
    if asset and asset.is_active and org and org.is_active:
        sensor = Sensor(asset.id, asset.org_id)
        db.rollback()  # read-only; returns the connection to the pool
        return sensor
    rl = f"rl:fail:sensor:{client_ip(request, s.trusted_proxy_hops, s.trusted_proxies)}"
    d = _limiter(request).hit(rl, s.rate_sensor_fail_per_minute, 60)
    if not d.allowed:
        raise _too_many(db, request, None, rl, d, "sensor", "ip")
    raise HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "SensorKey"})


async def _read_capped(chunks: AsyncIterator[bytes], cap: int, timeout: float) -> bytes:
    """Whole-body read with a size cap and an overall deadline (slow-loris safe): 413 / 408."""

    async def read() -> bytes:
        buf = bytearray()
        async for chunk in chunks:
            buf += chunk
            if len(buf) > cap:
                raise HTTPException(413, "Payload too large")
        return bytes(buf)

    try:
        return await asyncio.wait_for(read(), timeout)
    except TimeoutError:
        raise HTTPException(408, "Request timeout") from None


def _body(
    name: str, rate_of: Callable[[Settings], int], cap_of: Callable[[Settings], int]
) -> Callable[..., Awaitable[bytes]]:
    """Per-sensor rate limit, then the raw body read with a hard size cap BEFORE any parsing."""

    def gate(request: Request, sensor: Sensor = Depends(get_sensor)) -> Sensor:
        s: Settings = request.app.state.settings
        d = _limiter(request).hit(f"rl:sensor:{name}:{sensor.asset_id}", rate_of(s), 60)
        if not d.allowed:  # no audit row: volume
            retry = {"Retry-After": str(d.retry_after)}
            raise HTTPException(429, "Too many requests", headers=retry)
        return sensor

    async def dep(request: Request, _: Sensor = Depends(gate)) -> bytes:
        s: Settings = request.app.state.settings
        cap = cap_of(s)
        declared = request.headers.get("content-length", "")
        try:
            n = int(declared) if declared else 0
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length") from None
        if n < 0:
            raise HTTPException(400, "Invalid Content-Length")
        if n > cap:
            raise HTTPException(413, "Payload too large")
        # chunked uploads have no Content-Length
        return await _read_capped(request.stream(), cap, s.sensor_body_timeout_seconds)

    return dep


_M = TypeVar("_M", bound=BaseModel)


def _parse(model: type[_M], raw: bytes) -> _M:
    try:
        return model.model_validate_json(raw)
    except ValidationError as exc:  # re-raised so the app's input-stripping 422 handler is used
        raise RequestValidationError(exc.errors()) from None


class HeartbeatIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    agent_version: Clean = Field(min_length=1, max_length=64)
    status: Literal["ok", "degraded"]  # shortcut: validated, not stored; store when UI needs it
    counters: dict[
        Annotated[str, Field(max_length=32)], Annotated[int, Field(ge=0, le=1_000_000_000)]
    ] = Field(default_factory=dict, max_length=16)  # shortcut: validated, not stored


class EventIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    event_id: uuid.UUID
    timestamp: AwareDatetime
    source_ip: str = Field(max_length=64)
    http_method: Literal["GET", "POST", "PUT", "DELETE", "PATCH", "HEAD", "OPTIONS", "TRACE"]
    destination_url: Clean = Field(min_length=1, max_length=2048)
    user_agent: Clean | None = Field(default=None, max_length=512)
    referer: Clean | None = Field(default=None, max_length=2048)
    attack_type: str = Field(pattern=r"^[a-z][a-z0-9_]{0,49}$")
    rule_triggered: Clean | None = Field(default=None, max_length=30)
    severity: Literal["low", "medium", "high", "critical"]
    action_taken: Literal["blocked", "challenged", "logged", "allowed"]
    payload_snippet: Snippet | None = None
    threat_score: int | None = Field(default=None, ge=0, le=100)

    @field_validator("source_ip")
    @classmethod
    def _ip(cls, v: str) -> str:
        try:
            return str(_canon(v))  # normalized: zone id dropped, ::ffff:a.b.c.d -> a.b.c.d
        except ValueError:
            raise ValueError("invalid IP address") from None


class EventBatch(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: list[EventIn] = Field(min_length=1, max_length=100)


class Rejected(BaseModel):
    index: int
    event_id: uuid.UUID
    reason: Literal["timestamp_in_future", "timestamp_too_old", "timestamp_out_of_range"]


class IngestOut(BaseModel):
    accepted: int
    duplicate: int
    rejected: list[Rejected]


_hb_body = _body(
    "heartbeat", lambda s: s.rate_sensor_heartbeat_per_minute, lambda _: HEARTBEAT_MAX_BYTES
)
_ev_body = _body(
    "events", lambda s: s.rate_sensor_events_per_minute, lambda s: s.sensor_max_body_bytes
)


@router.post("/heartbeat")
def heartbeat(
    raw: bytes = Depends(_hb_body),
    sensor: Sensor = Depends(get_sensor),
    db: Session = Depends(get_db),
) -> dict[str, str]:
    body = _parse(HeartbeatIn, raw)
    db.execute(
        update(Asset)
        .where(Asset.id == sensor.asset_id)
        .values(last_seen_at=datetime.now(UTC), agent_version=body.agent_version)
    )
    db.commit()
    return {"status": "ok"}


@router.post("/events", response_model=IngestOut)
def ingest_events(
    request: Request,
    raw: bytes = Depends(_ev_body),
    sensor: Sensor = Depends(get_sensor),
    db: Session = Depends(get_db),
) -> IngestOut:
    batch = _parse(EventBatch, raw)
    now = datetime.now(UTC)
    rows: list[dict[str, Any]] = []
    rejected: list[Rejected] = []
    for i, e in enumerate(batch.events):
        try:
            ts = e.timestamp.astimezone(UTC)  # always bind UTC (SQLite drops tzinfo)
        except OverflowError:  # extreme year + offset leaves the datetime range
            rejected.append(Rejected(index=i, event_id=e.event_id, reason="timestamp_out_of_range"))
            continue
        if ts > now + MAX_FUTURE:
            rejected.append(Rejected(index=i, event_id=e.event_id, reason="timestamp_in_future"))
        elif ts < now - MAX_AGE:
            rejected.append(Rejected(index=i, event_id=e.event_id, reason="timestamp_too_old"))
        else:
            rows.append(
                {
                    **e.model_dump(exclude={"timestamp"}),
                    "timestamp": ts,
                    "id": uuid.uuid4(),
                    "asset_id": sensor.asset_id,  # from the authenticated asset, never the body
                    "org_id": sensor.org_id,
                    "created_at": now,
                }
            )
    inserted = 0
    if rows:
        s: Settings = request.app.state.settings
        # Daily quota per asset, counting every event eligible for storage (duplicates included).
        d = _limiter(request).add(
            f"rl:quota:events:{sensor.asset_id}", len(rows), s.sensor_events_per_day, 86_400
        )
        if not d.allowed:
            raise HTTPException(
                429, "Daily event quota exceeded", headers={"Retry-After": str(d.retry_after)}
            )
        rows.sort(key=lambda r: r["event_id"])  # stable lock order: no insert deadlocks (Postgres)
        # ON CONFLICT DO NOTHING on (asset_id, event_id): a resend (or in-batch repeat) is
        # silently dropped; RETURNING counts the rows actually written.
        ins: Any = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
        stmt = (
            ins(AttackEvent)
            .values(rows)
            .on_conflict_do_nothing(index_elements=["asset_id", "event_id"])
            .returning(AttackEvent.id)
        )
        inserted = len(db.execute(stmt).all())
        db.commit()
    return IngestOut(accepted=inserted, duplicate=len(rows) - inserted, rejected=rejected)
