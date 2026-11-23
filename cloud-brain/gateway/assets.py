import json
import uuid
from datetime import UTC, datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request, Response
from pydantic import BaseModel, ConfigDict, Field, field_validator

from gateway.auth import Principal, TenantScope, _limiter, audit, get_scope, require_role
from gateway.models import Asset
from gateway.security import hash_sensor_key, new_sensor_key
from gateway.settings import Settings

router = APIRouter(prefix="/assets", tags=["assets"])
_writer = Depends(require_role("admin", "operator"))
# Sensor keys steer rollouts (pull/ack/auto-rollback): only an admin may mint one.
_key_minter = Depends(require_role("admin"))


MAX_CONFIG_BYTES = 16384


def _capped(v: dict[str, Any]) -> dict[str, Any]:
    if len(json.dumps(v, separators=(",", ":"), allow_nan=False).encode()) > MAX_CONFIG_BYTES:
        raise ValueError(f"config exceeds {MAX_CONFIG_BYTES} bytes")
    return v


class AssetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    asset_type: Literal["website", "vps", "mobile_agent", "api"]
    hostname: str | None = Field(default=None, max_length=255)
    config: dict[str, Any] = Field(default_factory=dict)

    @field_validator("config")
    @classmethod
    def _cap(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _capped(v)


class AssetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")  # sensor_key_hash/org_id/etc. cannot be mass-assigned
    # Only fields the client sent are applied (exclude_unset). name/config/is_active are
    # NOT NULL, so they are non-Optional (explicit null -> 422; the defaults are never applied).
    # hostname is nullable: send null to clear it.
    name: str = Field(default="", min_length=1, max_length=255)
    hostname: str | None = Field(default=None, max_length=255)
    config: dict[str, Any] = Field(default_factory=dict)
    is_active: bool = True

    @field_validator("config")
    @classmethod
    def _cap(cls, v: dict[str, Any]) -> dict[str, Any]:
        return _capped(v)


class AssetOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    name: str
    asset_type: str
    hostname: str | None
    last_seen_at: datetime | None
    is_active: bool
    config: dict[str, Any]
    created_at: datetime


class AssetCreated(AssetOut):
    sensor_key: str  # returned only by POST; never stored or shown again


def _get_or_404(scope: TenantScope, asset_id: uuid.UUID) -> Asset:
    # Scoped query: another tenant's id is indistinguishable from a missing one.
    asset: Asset | None = scope.db.scalars(scope.select(Asset).where(Asset.id == asset_id)).first()
    if asset is None:
        raise HTTPException(404, "Asset not found")
    return asset


@router.post("", response_model=AssetCreated, status_code=201)
def create_asset(
    body: AssetIn,
    request: Request,
    response: Response,
    p: Principal = _key_minter,
    scope: TenantScope = Depends(get_scope),
) -> AssetCreated:
    response.headers["Cache-Control"] = "no-store"  # the response carries the one-time key
    key = new_sensor_key()
    asset = Asset(org_id=p.org_id, sensor_key_hash=hash_sensor_key(key), **body.model_dump())
    scope.db.add(asset)
    scope.db.flush()
    audit(scope.db, request, "asset.create", p, resource_type="asset", resource_id=asset.id)
    return AssetCreated(**AssetOut.model_validate(asset).model_dump(), sensor_key=key)


# shortcut: no pagination/filtering, upgrade when an org can have many assets.
@router.get("", response_model=list[AssetOut])
def list_assets(scope: TenantScope = Depends(get_scope)) -> list[Asset]:
    return list(scope.db.scalars(scope.select(Asset).order_by(Asset.created_at)))


@router.get("/{asset_id}", response_model=AssetOut)
def get_asset(asset_id: uuid.UUID, scope: TenantScope = Depends(get_scope)) -> Asset:
    return _get_or_404(scope, asset_id)


@router.patch("/{asset_id}", response_model=AssetOut)
def patch_asset(
    asset_id: uuid.UUID,
    body: AssetPatch,
    request: Request,
    p: Principal = _writer,
    scope: TenantScope = Depends(get_scope),
) -> Asset:
    asset = _get_or_404(scope, asset_id)
    changes = body.model_dump(exclude_unset=True)
    for field, value in changes.items():
        setattr(asset, field, value)
    # Field names only: config values are not copied into the audit log.
    audit(
        scope.db, request, "asset.update", p,
        resource_type="asset", resource_id=asset.id, meta={"fields": sorted(changes)},
    )
    return asset


@router.post("/{asset_id}/rotate-key", response_model=AssetCreated)
def rotate_key(
    asset_id: uuid.UUID,
    request: Request,
    response: Response,
    p: Principal = _key_minter,
    scope: TenantScope = Depends(get_scope),
) -> AssetCreated:
    """ADR-004: replace the sensor key. The old hash is overwritten in the same transaction, so the
    old key stops working at once. The new key is returned only here, never stored in plaintext."""
    s: Settings = request.app.state.settings
    d = _limiter(request).hit(f"rl:assets:rotate:{p.user_id}", s.rate_deploy_write_per_minute, 60)
    if not d.allowed:  # no audit row: volume
        raise HTTPException(
            429, "Too many requests", headers={"Retry-After": str(d.retry_after)}
        )
    # Row lock: two concurrent rotations serialize, so the returned key is the stored one.
    asset: Asset | None = scope.db.scalars(
        scope.select(Asset).where(Asset.id == asset_id).with_for_update()
    ).first()
    if asset is None:
        raise HTTPException(404, "Asset not found")
    response.headers["Cache-Control"] = "no-store"
    key = new_sensor_key()
    old_fp, new_hash = asset.sensor_key_hash[:8], hash_sensor_key(key)
    asset.sensor_key_hash = new_hash
    asset.key_rotated_at = datetime.now(UTC)  # acks of this node stop counting for open rollouts
    audit(
        scope.db, request, "asset.rotate_key", p, resource_type="asset", resource_id=asset.id,
        meta={"old_fp": old_fp, "new_fp": new_hash[:8], "was_active": asset.is_active},
    )  # fingerprints are hash prefixes, never key material
    return AssetCreated(**AssetOut.model_validate(asset).model_dump(), sensor_key=key)
