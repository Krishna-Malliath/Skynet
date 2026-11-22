import hashlib
from typing import Any

from sqlalchemy import inspect, select

from gateway.models import Asset, AuditLog, Organization, User
from gateway.security import hash_password

from conftest import TEST_PASSWORD, World, bearer, login

NEW = {"name": "Shop", "asset_type": "website", "hostname": "shop.synthetic.test"}


def _create(w: World, email: str = "admin@a.test", **over: Any) -> dict[str, Any]:
    r = w.client.post("/assets", json={**NEW, **over}, headers=bearer(login(w, email)))
    assert r.status_code == 201
    body: dict[str, Any] = r.json()
    return body


def _names(w: World, email: str) -> list[str]:
    r = w.client.get("/assets", headers=bearer(login(w, email)))
    return [x["name"] for x in r.json()]


def test_create_returns_key_once_and_stores_only_hash(world: World) -> None:
    a = _create(world)
    key = a["sensor_key"]
    assert key.startswith("sk_") and len(key) > 40
    with world.db() as db:
        row = db.scalars(select(Asset)).one()
        values = [getattr(row, c.key) for c in inspect(Asset).column_attrs]
        assert row.sensor_key_hash == hashlib.sha256(key.encode()).hexdigest()
        assert not any(key in str(v) for v in values)
        assert str(row.id) == a["id"] and row.is_active is True
    h = bearer(login(world, "admin@a.test"))
    for resp in (
        world.client.get("/assets", headers=h),
        world.client.get(f"/assets/{a['id']}", headers=h),
    ):
        assert key not in resp.text and "sensor_key" not in resp.text


def test_sensor_key_not_in_audit(world: World) -> None:
    a = _create(world)
    h = bearer(login(world, "admin@a.test"))
    world.client.patch(f"/assets/{a['id']}", json={"name": "Renamed"}, headers=h)
    with world.db() as db:
        rows = list(db.scalars(select(AuditLog)))
    created = [r for r in rows if r.action == "asset.create"]
    updated = [r for r in rows if r.action == "asset.update"]
    assert len(created) == len(updated) == 1
    assert str(created[0].resource_id) == a["id"] and created[0].resource_type == "asset"
    assert updated[0].meta == {"fields": ["name"]}
    dump = str([(r.action, r.meta, r.resource_id, r.user_agent) for r in rows])
    assert a["sensor_key"] not in dump


def test_tenant_isolation(world: World) -> None:
    a = _create(world)
    b = bearer(login(world, "admin@b.test"))
    assert world.client.get(f"/assets/{a['id']}", headers=b).status_code == 404
    patch = world.client.patch(f"/assets/{a['id']}", json={"name": "x"}, headers=b)
    assert patch.status_code == 404
    assert world.client.get("/assets", headers=b).json() == []
    with world.db() as db:
        assert db.scalars(select(Asset)).one().name == "Shop"  # untouched
    assert _names(world, "admin@a.test") == ["Shop"]


def test_list_scoped_to_each_org(world: World) -> None:
    _create(world, name="A1")
    _create(world, "admin@b.test", name="B1")
    assert _names(world, "viewer@a.test") == ["A1"]
    assert _names(world, "admin@b.test") == ["B1"]


def test_viewer_can_read_but_not_write(world: World) -> None:
    a = _create(world)
    h = bearer(login(world, "viewer@a.test"))
    assert world.client.post("/assets", json=NEW, headers=h).status_code == 403
    patch = world.client.patch(f"/assets/{a['id']}", json={"name": "x"}, headers=h)
    assert patch.status_code == 403
    assert world.client.get(f"/assets/{a['id']}", headers=h).status_code == 200
    assert world.client.get("/assets", headers=h).status_code == 200


def test_operator_can_patch_but_not_create(world: World) -> None:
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
    # sensor keys steer rollouts: an operator may not mint one, only manage existing assets
    r = world.client.post("/assets", json=NEW, headers=bearer(login(world, "op@a.test")))
    assert r.status_code == 403
    a = _create(world)
    r = world.client.patch(
        f"/assets/{a['id']}",
        json={"is_active": False, "config": {"mode": "detect"}},
        headers=bearer(login(world, "op@a.test")),
    )
    assert r.status_code == 200 and r.json()["is_active"] is False
    assert r.json()["config"] == {"mode": "detect"}


def test_patch_rejects_unknown_fields_and_requires_auth(world: World) -> None:
    a = _create(world)
    h = bearer(login(world, "admin@a.test"))
    for field in ({"sensor_key_hash": "x"}, {"org_id": "x"}, {"asset_type": "vps"}):
        assert world.client.patch(f"/assets/{a['id']}", json=field, headers=h).status_code == 422
    assert world.client.get("/assets").status_code == 401


def test_invalid_asset_type_rejected_and_no_delete(world: World) -> None:
    h = bearer(login(world, "admin@a.test"))
    bad = world.client.post("/assets", json={**NEW, "asset_type": "toaster"}, headers=h)
    assert bad.status_code == 422
    a = _create(world)
    assert world.client.delete(f"/assets/{a['id']}", headers=h).status_code == 405


def test_config_size_cap_on_create_and_patch(world: World) -> None:
    h = bearer(login(world, "admin@a.test"))
    big = {"blob": "x" * 16384}
    assert world.client.post("/assets", json={**NEW, "config": big}, headers=h).status_code == 422
    a = _create(world, config={"blob": "x" * 16000})  # under the cap is fine
    r = world.client.patch(f"/assets/{a['id']}", json={"config": big}, headers=h)
    assert r.status_code == 422


def test_config_nan_and_infinity_rejected(world: World) -> None:
    h = {**bearer(login(world, "admin@a.test")), "Content-Type": "application/json"}
    for bad in ("NaN", "Infinity", "-Infinity"):
        body = '{"name": "Shop", "asset_type": "website", "config": {"x": %s}}' % bad
        assert world.client.post("/assets", content=body, headers=h).status_code == 422


def test_validation_error_does_not_echo_submitted_password(world: World) -> None:
    secret = "S3cret-" + "x" * 300  # over the 256 cap
    for pw in (secret, 123456789012):  # too long; wrong type
        r = world.client.post("/auth/login", json={"email": "admin@a.test", "password": pw})
        assert r.status_code == 422
        assert str(pw) not in r.text and "input" not in r.text


def test_patch_hostname_and_clear_it(world: World) -> None:
    a = _create(world)
    h = bearer(login(world, "admin@a.test"))
    r = world.client.patch(f"/assets/{a['id']}", json={"hostname": "new.synthetic.test"}, headers=h)
    assert r.status_code == 200 and r.json()["hostname"] == "new.synthetic.test"
    r = world.client.patch(f"/assets/{a['id']}", json={"hostname": None}, headers=h)
    assert r.status_code == 200 and r.json()["hostname"] is None
    r = world.client.patch(f"/assets/{a['id']}", json={"name": "Only name"}, headers=h)
    assert r.json()["name"] == "Only name" and r.json()["is_active"] is True  # unsent untouched


def test_patch_rejects_null_for_non_nullable_fields(world: World) -> None:
    a = _create(world)
    h = bearer(login(world, "admin@a.test"))
    for body in ({"name": None}, {"is_active": None}, {"config": None}):
        assert world.client.patch(f"/assets/{a['id']}", json=body, headers=h).status_code == 422
    assert world.client.get(f"/assets/{a['id']}", headers=h).json()["name"] == "Shop"
