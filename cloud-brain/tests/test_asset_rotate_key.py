import hashlib
import uuid
from typing import Any

from sqlalchemy import select

from gateway.models import Asset, AuditLog, Organization, User
from gateway.security import hash_password

from conftest import TEST_PASSWORD, World, bearer, login

HB = "/sensor/heartbeat"
BODY = {"agent_version": "1.0.0", "status": "ok"}


def _create(w: World, email: str = "admin@a.test") -> dict[str, Any]:
    r = w.client.post(
        "/assets",
        json={"name": "Shop", "asset_type": "website"},
        headers=bearer(login(w, email)),
    )
    assert r.status_code == 201
    body: dict[str, Any] = r.json()
    return body


def _beat(w: World, key: str) -> int:
    code: int = w.client.post(HB, json=BODY, headers={"X-SKYNET-Sensor-Key": key}).status_code
    return code


def test_rotate_replaces_key_old_dies_new_works(world: World) -> None:
    a = _create(world)
    old = a["sensor_key"]
    assert _beat(world, old) == 200
    r = world.client.post(
        f"/assets/{a['id']}/rotate-key", headers=bearer(login(world, "admin@a.test"))
    )
    assert r.status_code == 200
    new = r.json()["sensor_key"]
    assert new != old and new.startswith("sk_") and r.json()["id"] == a["id"]
    assert "no-store" in r.headers["cache-control"]
    assert _beat(world, old) == 401  # immediately invalid
    assert _beat(world, new) == 200
    rows = world.rows(select(Asset))
    assert len(rows) == 1 and rows[0].sensor_key_hash == hashlib.sha256(new.encode()).hexdigest()
    # the new key is never readable again
    h = bearer(login(world, "admin@a.test"))
    assert new not in world.client.get(f"/assets/{a['id']}", headers=h).text


def test_rotate_audited_without_key(world: World) -> None:
    a = _create(world)
    r = world.client.post(
        f"/assets/{a['id']}/rotate-key", headers=bearer(login(world, "admin@a.test"))
    )
    rows = world.rows(select(AuditLog).where(AuditLog.action == "asset.rotate_key"))
    assert len(rows) == 1 and str(rows[0].resource_id) == a["id"]
    dump = str([(x.action, x.meta, x.user_agent) for x in world.rows(select(AuditLog))])
    assert r.json()["sensor_key"] not in dump and a["sensor_key"] not in dump


def test_rotation_records_time_and_fingerprints_not_keys(world: World) -> None:
    a = _create(world)
    old_hash = hashlib.sha256(a["sensor_key"].encode()).hexdigest()
    r = world.client.post(
        f"/assets/{a['id']}/rotate-key", headers=bearer(login(world, "admin@a.test"))
    )
    new_key = r.json()["sensor_key"]
    new_hash = hashlib.sha256(new_key.encode()).hexdigest()
    assert world.rows(select(Asset))[0].key_rotated_at is not None
    meta = world.rows(select(AuditLog).where(AuditLog.action == "asset.rotate_key"))[0].meta
    assert meta == {"old_fp": old_hash[:8], "new_fp": new_hash[:8], "was_active": True}
    # no audit row (create or rotate) ever holds a key or a full hash
    dump = str([x.meta for x in world.rows(select(AuditLog))])
    assert a["sensor_key"] not in dump and new_key not in dump
    assert old_hash not in dump and new_hash not in dump


def test_rotating_a_deactivated_asset_is_allowed_and_audited(world: World) -> None:
    a = _create(world)
    h = bearer(login(world, "admin@a.test"))
    off = world.client.patch(f"/assets/{a['id']}", json={"is_active": False}, headers=h)
    assert off.status_code == 200
    assert world.client.post(f"/assets/{a['id']}/rotate-key", headers=h).status_code == 200
    meta = world.rows(select(AuditLog).where(AuditLog.action == "asset.rotate_key"))[0].meta
    assert meta is not None and meta["was_active"] is False
    assert _beat(world, a["sensor_key"]) == 401


def test_create_response_is_no_store(world: World) -> None:
    r = world.client.post(
        "/assets",
        json={"name": "Shop", "asset_type": "website"},
        headers=bearer(login(world, "admin@a.test")),
    )
    assert "no-store" in r.headers["cache-control"]


def test_rotate_admin_only(world: World) -> None:
    a = _create(world)
    with world.db() as db:
        org = db.scalars(select(Organization).where(Organization.slug == "org-a")).one()
        db.add(
            User(
                org_id=org.id,
                email="op@a.test",
                password_hash=hash_password(TEST_PASSWORD),
                role="operator",
            )
        )
        db.commit()
    url = f"/assets/{a['id']}/rotate-key"
    assert world.client.post(url).status_code == 401
    for email in ("viewer@a.test", "op@a.test"):
        assert world.client.post(url, headers=bearer(login(world, email))).status_code == 403
    assert _beat(world, a["sensor_key"]) == 200  # nothing rotated


def test_rotate_tenant_scoped(world: World) -> None:
    a = _create(world)
    b = bearer(login(world, "admin@b.test"))
    assert world.client.post(f"/assets/{a['id']}/rotate-key", headers=b).status_code == 404
    assert world.client.post(f"/assets/{uuid.uuid4()}/rotate-key", headers=b).status_code == 404
    assert _beat(world, a["sensor_key"]) == 200  # the other tenant's attempt changed nothing


def test_rotate_rate_limited(world: World) -> None:
    world.settings.rate_deploy_write_per_minute = 2
    a = _create(world)
    h = bearer(login(world, "admin@a.test"))
    url = f"/assets/{a['id']}/rotate-key"
    assert [world.client.post(url, headers=h).status_code for _ in range(3)] == [200, 200, 429]
