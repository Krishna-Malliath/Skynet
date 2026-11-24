"""ADR-003: every route's minimum role is written down here and verified by real calls.

Roles (org-scoped): viewer < operator < admin. `super_admin` is NOT an API role (admin CLI only).
A new route that is not in MATRIX fails test_every_route_is_in_the_matrix: decide its role first.
"""

import re
import uuid
from typing import Any

import pytest
from sqlalchemy import select
from sqlalchemy.exc import IntegrityError

from gateway.models import Organization, User
from gateway.rules.bundle import Ed25519Signer
from gateway.security import hash_password

from conftest import TEST_PASSWORD, World, bearer, login

RANK = {"viewer": 0, "operator": 1, "admin": 2}
PUBLIC, SENSOR = "public", "sensor-key"

# (method, path template) -> minimum role | PUBLIC | SENSOR
MATRIX: dict[tuple[str, str], str] = {
    ("GET", "/healthz"): PUBLIC,
    ("GET", "/readyz"): PUBLIC,
    ("POST", "/auth/login"): PUBLIC,
    ("POST", "/auth/login/mfa"): PUBLIC,
    ("POST", "/auth/refresh"): PUBLIC,
    ("POST", "/auth/logout"): "viewer",
    ("POST", "/auth/logout-all"): "viewer",
    ("GET", "/auth/me"): "viewer",
    ("POST", "/auth/mfa/setup"): "viewer",
    ("POST", "/auth/mfa/verify"): "viewer",
    ("POST", "/assets"): "admin",
    ("GET", "/assets"): "viewer",
    ("GET", "/assets/{asset_id}"): "viewer",
    ("PATCH", "/assets/{asset_id}"): "operator",
    ("POST", "/assets/{asset_id}/rotate-key"): "admin",
    ("POST", "/sensor/heartbeat"): SENSOR,
    ("POST", "/sensor/events"): SENSOR,
    ("GET", "/sensor/deploy/current"): SENSOR,
    ("POST", "/sensor/deploy/ack"): SENSOR,
    ("GET", "/events"): "viewer",
    ("GET", "/events/{event_id}"): "viewer",
    ("GET", "/dashboard/overview"): "viewer",
    ("GET", "/dashboard/top-attackers"): "viewer",
    ("GET", "/dashboard/top-targets"): "viewer",
    ("GET", "/dashboard/threat-score"): "viewer",
    ("GET", "/dashboard/attack-map"): "viewer",
    ("GET", "/dashboard/timeseries"): "viewer",
    ("GET", "/dashboard/live-feed"): "viewer",
    ("GET", "/intel/indicators"): "viewer",
    ("POST", "/intel/check"): "viewer",
    ("GET", "/intel/cves"): "viewer",
    ("GET", "/intel/cves/{cve_id}"): "viewer",
    ("GET", "/intel/feeds"): "admin",
    ("POST", "/rules"): "operator",
    ("GET", "/rules"): "viewer",
    ("GET", "/rules/{rule_id}"): "viewer",
    ("GET", "/rules/{rule_id}/versions"): "viewer",
    ("GET", "/rules/{rule_id}/versions/{n}"): "viewer",
    ("PUT", "/rules/{rule_id}"): "operator",
    ("POST", "/rules/{rule_id}/submit"): "operator",
    ("POST", "/rules/{rule_id}/disable"): "admin",
    ("POST", "/rules/{rule_id}/archive"): "admin",
    ("POST", "/rules/{rule_id}/approve"): "admin",
    ("POST", "/rules/{rule_id}/reject"): "admin",
    ("POST", "/deployments"): "admin",
    ("GET", "/deployments"): "admin",
    ("GET", "/deployments/{dep_id}"): "admin",
    ("POST", "/deployments/{dep_id}/promote"): "admin",
    ("POST", "/deployments/{dep_id}/abort"): "admin",
    ("POST", "/deployments/{dep_id}/rollback"): "admin",
    ("POST", "/deployments/{dep_id}/reissue"): "admin",
    ("POST", "/deployments/killswitch"): "admin",
    ("POST", "/deployments/killswitch/release"): "admin",
    ("POST", "/ai/rule-runs"): "admin",
    ("GET", "/ai/rule-runs"): "viewer",
    ("GET", "/ai/rule-runs/{run_id}"): "viewer",
    ("GET", "/orgs/me/ai-settings"): "admin",
    ("PUT", "/orgs/me/ai-settings"): "admin",
}
# Documented, not asserted by role: admin-only because they steer rollouts, see ADR-003/004.


def _routes(w: World) -> set[tuple[str, str]]:
    # /t/* are probe routes that conftest adds to every test app (tenant-scope and role helpers);
    # they are not part of the product API, so they are not in the matrix.
    found = set()
    for path, ops in w.app.openapi()["paths"].items():
        for method in ops:
            if method.upper() in {"GET", "POST", "PUT", "PATCH", "DELETE"} and not path.startswith(
                "/t/"
            ):
                found.add((method.upper(), path))
    return found


def _url(template: str) -> str:
    def sub(m: "re.Match[str]") -> str:
        return {"n": "1", "cve_id": "CVE-2024-0001"}.get(m.group(1), str(uuid.uuid4()))

    return re.sub(r"\{(\w+)\}", sub, template)


def test_every_route_is_in_the_matrix(world: World) -> None:
    routes = _routes(world)
    assert not sorted(routes - MATRIX.keys()), "unmapped routes: decide their minimum role"
    assert not sorted(MATRIX.keys() - routes), "stale matrix entries"


def test_no_super_admin_api_role(world: World) -> None:
    assert set(MATRIX.values()) <= {*RANK, PUBLIC, SENSOR}
    # the DB CHECK (ck_users_role) refuses any role outside admin/operator/viewer
    with world.db() as db:
        org = db.scalars(select(Organization).where(Organization.slug == "org-a")).one()
        db.add(
            User(
                org_id=org.id, email="su@a.test", role="super_admin",
                password_hash=hash_password(TEST_PASSWORD),
            )
        )  # fmt: skip
        with pytest.raises(IntegrityError):
            db.commit()


@pytest.mark.parametrize(("method", "template"), sorted(MATRIX))
def test_route_enforces_its_minimum_role(world: World, method: str, template: str) -> None:
    need = MATRIX[(method, template)]
    c = world.client
    world.app.state.signer = Ed25519Signer(bytes(range(32)), "k-test")  # else deploy gives 503
    if need == PUBLIC:
        got = c.request(method, template).status_code
        assert got < 500 and got not in (401, 403)
        return
    if need == SENSOR:
        user = bearer(login(world, "admin@a.test"))
        assert c.request(method, _url(template)).status_code == 401
        assert c.request(method, _url(template), headers=user).status_code == 401
        bad = {"X-SKYNET-Sensor-Key": "sk_" + "x" * 40}
        assert c.request(method, _url(template), headers=bad).status_code == 401
        made = c.post(
            "/assets", json={"name": "S", "asset_type": "website"}, headers=user
        ).json()
        good = {"X-SKYNET-Sensor-Key": made["sensor_key"]}  # a valid key must reach the route
        got = c.request(method, _url(template), json={}, headers=good).status_code
        assert got < 500 and got not in (401, 403)
        return
    with world.db() as db:
        org = db.scalars(select(Organization).where(Organization.slug == "org-a")).one()
        db.add(
            User(
                org_id=org.id, email="op@a.test", role="operator",
                password_hash=hash_password(TEST_PASSWORD),
            )
        )  # fmt: skip
        db.commit()
    tokens = {
        "viewer": login(world, "viewer@a.test"),
        "operator": login(world, "op@a.test"),
        "admin": login(world, "admin@a.test"),
    }
    url = _url(template)
    body: dict[str, Any] = {"json": {}} if method in ("POST", "PUT", "PATCH") else {}
    assert c.request(method, url, **body).status_code == 401
    for role, tok in tokens.items():
        got = c.request(method, url, headers=bearer(tok), **body).status_code
        if RANK[role] < RANK[need]:
            assert got == 403, (role, got)
        else:  # authorized: 404 (synthetic id) / 422 (empty body) / 2xx / 409 all count
            assert got < 500 and got not in (401, 403), (role, got)
