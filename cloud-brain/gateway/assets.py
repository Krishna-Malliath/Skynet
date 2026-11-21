import uuid
from datetime import datetime
from typing import Any, Literal

from fastapi import APIRouter, Depends, HTTPException, Request
from pydantic import BaseModel, ConfigDict, Field

from gateway.auth import Principal, TenantScope, audit, get_scope, require_role
from gateway.models import Asset
from gateway.security import hash_sensor_key, new_sensor_key

router = APIRouter(prefix="/assets", tags=["assets"])
_writer = Depends(require_role("admin", "operator"))


class AssetIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    name: str = Field(min_length=1, max_length=255)
    asset_type: Literal["website", "vps", "mobile_agent", "api"]
    hostname: str | None = Field(default=None, max_length=255)
    config: dict[str, Any] = Field(default_factory=dict)


class AssetPatch(BaseModel):
    model_config = ConfigDict(extra="forbid")  # sensor_key_hash/org_id/etc. cannot be mass-assigned
    name: str | None = Field(default=None, min_length=1, max_length=255)
    config: dict[str, Any] | None = None
    is_active: bool | None = None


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
    asset = scope.db.scalars(scope.select(Asset).where(Asset.id == asset_id)).first()
    if asset is None:
        raise HTTPException(404, "Asset not found")
    return asset


@router.post("", response_model=AssetCreated, status_code=201)
def create_asset(
    body: AssetIn,
    request: Request,
    p: Principal = _writer,
    scope: TenantScope = Depends(get_scope),
) -> AssetCreated:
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
    changes = {k: v for k, v in body.model_dump(exclude_unset=True).items() if v is not None}
    for field, value in changes.items():
        setattr(asset, field, value)
    # Field names only: config values are not copied into the audit log.
    audit(
        scope.db, request, "asset.update", p,
        resource_type="asset", resource_id=asset.id, meta={"fields": sorted(changes)},
    )
    return asset
