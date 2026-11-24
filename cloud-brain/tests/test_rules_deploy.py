"""Deployment API tests: staging, rollout, rollback, killswitch, agent pull/ack (synthetic data)."""

import base64
import uuid
from collections.abc import Iterator
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from httpx import Response
from pydantic import ValidationError
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError
from test_rules_api import (
    _TOKENS,
    ADMIN,
    ADMIN2,
    ADMIN3,
    ADMIN_B,
    GOOD,
    OP,
    VIEWER,
    act,
    call,
    mk,
    pin,
)

import gateway.rules.deploy as deploy_mod
from gateway.auth import TenantScope
from gateway.models import (
    Asset,
    AuditLog,
    DeploymentAck,
    DeploymentPull,
    FirewallRuleVersion,
    Organization,
    RuleDeployment,
    User,
)
from gateway.ratelimit import RateLimitUnavailable
from gateway.rules.bundle import NODE_LIMITS, BundleError, Ed25519Signer, verify_bundle
from gateway.rules.deploy import PENDING, _cas, rank_cohort
from gateway.security import hash_password
from gateway.settings import Settings

from conftest import TEST_MFA_KEY, TEST_PASSWORD, TEST_REDIS_URL, TEST_SECRET, World, _build

SEED = Ed25519PrivateKey.generate().private_bytes_raw()  # per run, synthetic
KEY_ID = "k-test"
PUB = {KEY_ID: Ed25519Signer(SEED, KEY_ID).public_key}
SIGN = {
    "rule_signing_key": base64.b64encode(SEED).decode(),
    "rule_signing_key_id": KEY_ID,
}
LOOSE = {
    "rate_ip_per_minute": 1000, "rate_fail_limit": 1000, "rate_fail_global_limit": 10_000,
    "rate_deploy_write_per_minute": 1000, "rate_sensor_deploy_per_minute": 600,
    "rate_sensor_fail_per_minute": 1000, "rollout_canary_percent": 50,
    "rollout_second_percent": 75, "rollout_min_sample": 2,
    "rollout_soak_seconds": 0, "rollout_min_ack_fraction": 0.01,  # old behaviour: 1 ack, no soak
    "rollout_min_node_age_seconds": 0,
}  # fmt: skip


def _users(w: World) -> None:
    with w.db() as db:
        org = db.scalars(select(Organization).where(Organization.slug == "org-a")).one()
        pw = hash_password(TEST_PASSWORD)
        db.add_all(
            [
                User(org_id=org.id, email=OP, password_hash=pw, role="operator"),
                User(org_id=org.id, email=ADMIN2, password_hash=pw, role="admin"),
                User(org_id=org.id, email=ADMIN3, password_hash=pw, role="admin"),
            ]
        )
        db.commit()


@pytest.fixture
def dw(db_url: str) -> Iterator[World]:
    for w in _build(db_url, **LOOSE, **SIGN):
        _users(w)
        yield w
        _TOKENS.clear()
        _POOL.clear()
        _USED.clear()


@pytest.fixture
def nokey(db_url: str) -> Iterator[World]:
    for w in _build(db_url, **LOOSE):
        _users(w)
        yield w
        _TOKENS.clear()
        _POOL.clear()
        _USED.clear()


def org_id(w: World, slug: str = "org-a") -> uuid.UUID:
    with w.db() as db:
        return db.scalars(select(Organization.id).where(Organization.slug == slug)).one()


def approved(w: World, author: str = OP, approver: str = ADMIN2, **over: Any) -> str:
    rule = mk(w, author, **over)
    assert act(w, author, rule, "submit").status_code == 200
    r = act(w, approver, rule, "approve", pin(rule))
    assert r.status_code == 200, r.text
    return str(rule["id"])


def deploy(w: World, ids: list[str], who: str = ADMIN3) -> Response:
    return call(w, who, "POST", "/deployments", {"rule_ids": ids})


def stage(w: World, ids: list[str], who: str = ADMIN3) -> dict[str, Any]:
    r = deploy(w, ids, who)
    assert r.status_code == 201, r.text
    body: dict[str, Any] = r.json()
    return body


def settle(w: World, dep: dict[str, Any]) -> None:
    """A node of the current stage pulls and applies the bundle (promotion needs that)."""
    _, h = node_where(w, dep, True)
    assert pull(w, h).json()["status"] == "bundle"
    assert ack(w, h, dep["seq"]).status_code == 200


def promote(w: World, dep: dict[str, Any], who: str = ADMIN, n: int = 1) -> Response:
    r = call(w, who, "POST", f"/deployments/{dep['id']}/promote")
    for _ in range(n - 1):
        assert r.status_code == 200, r.text
        if r.json()["status"] != "active":
            settle(w, r.json())
        r = call(w, who, "POST", f"/deployments/{dep['id']}/promote")
    return r


def go_live(w: World, ids: list[str]) -> dict[str, Any]:
    dep = stage(w, ids)
    assert promote(w, dep, n=3).status_code == 200
    body: dict[str, Any] = call(w, ADMIN3, "GET", f"/deployments/{dep['id']}").json()
    assert body["status"] == "active" and body["stage_percent"] == 100
    return body


def get_dep(w: World, dep: dict[str, Any]) -> dict[str, Any]:
    body: dict[str, Any] = call(w, ADMIN3, "GET", f"/deployments/{dep['id']}").json()
    return body


_POOL: dict[uuid.UUID, dict[str, str]] = {}  # nodes made by node(), reused by node_where
_USED: set[uuid.UUID] = set()


def node(
    w: World, email: str = ADMIN, name: str = "n", old: bool = True
) -> tuple[uuid.UUID, dict[str, str]]:
    """A sensor; `old` backdates it so it predates any deployment staged later."""
    r = call(w, email, "POST", "/assets", {"name": name, "asset_type": "website"})
    assert r.status_code == 201, r.text
    nid = uuid.UUID(r.json()["id"])
    _POOL[nid] = {"X-SKYNET-Sensor-Key": r.json()["sensor_key"]}
    if old:
        with w.db() as db:
            db.execute(
                update(Asset)
                .where(Asset.id == nid)
                .values(
                    created_at=datetime(2020, 1, 1, tzinfo=UTC),
                    last_seen_at=datetime(2020, 1, 2, tzinfo=UTC),  # a real heartbeat long ago
                )
            )
            db.commit()
    return nid, {"X-SKYNET-Sensor-Key": r.json()["sensor_key"]}


def served(w: World, dep: dict[str, Any], inside: bool = True) -> dict[str, str]:
    """Header of a node (in or out of the cohort) that has pulled the deployment's bundle."""
    _, h = node_where(w, dep, inside)
    assert pull(w, h).json()["status"] == "bundle"
    return h


def in_cohort(w: World, dep: dict[str, Any], nid: uuid.UUID) -> bool:
    """Is the node in the deployment's current cohort (frozen fleet snapshot, rank based)?"""
    with w.db() as db:
        d = db.get(RuleDeployment, uuid.UUID(dep["id"]))
        assert d is not None and d.fleet is not None
        return nid in rank_cohort(d.id, [uuid.UUID(x) for x in d.fleet], dep["stage_percent"])


def resnapshot(w: World) -> None:
    """Test helper: pretend the fleet existed before staging by re-freezing the snapshot of the
    pending deployment from the nodes that exist now (production never edits a snapshot)."""
    with w.db() as db:
        for d in db.scalars(select(RuleDeployment).where(RuleDeployment.status.in_(PENDING))):
            ids = deploy_mod._trusted_fleet(db, d.org_id, datetime.now(UTC), w.settings)
            d.fleet = [str(x) for x in deploy_mod.cohort_order(d.id, ids)]
            deploy_mod._FLEETS.drop(d.id)
        db.commit()


def node_where(
    w: World, dep: dict[str, Any], inside: bool
) -> tuple[uuid.UUID, dict[str, str]]:
    # The cohort is a rank over the whole fleet, so growing the fleet moves nodes in and out:
    # create nodes in batches and hand out each pooled node at most once.
    for _ in range(8):
        for nid, hdr in _POOL.items():
            if nid not in _USED and in_cohort(w, dep, nid) == inside:
                _USED.add(nid)
                return nid, hdr
        for _ in range(16):
            node(w)
        resnapshot(w)
    raise AssertionError("no node found")


def pull(w: World, hdr: dict[str, str], have: int | None = None) -> Response:
    params = {} if have is None else {"have_seq": have}
    r: Response = w.client.get("/sensor/deploy/current", params=params, headers=hdr)
    return r


def ack(
    w: World, hdr: dict[str, str], seq: int, state: str = "applied", reason: str = "ok"
) -> Response:
    body = {"seq": seq, "state": state, "reason": reason}
    r: Response = w.client.post("/sensor/deploy/ack", json=body, headers=hdr)
    return r


def agent_verify(w: World, r: Response, min_seq: int = 0, slug: str = "org-a") -> dict[str, Any]:
    j = r.json()
    assert j["status"] == "bundle", j
    org = str(org_id(w, slug))
    verify_bundle(j["bundle"], j["signature"], PUB, org, min_seq, datetime.now(UTC), NODE_LIMITS)
    out: dict[str, Any] = j
    return out


def statuses(w: World) -> dict[int, str]:
    with w.db() as db:
        return {d.seq: d.status for d in db.scalars(select(RuleDeployment))}


# ---------------------------------------------------------------- happy path


def test_stage_promote_pull_verify_and_headers(dw: World) -> None:
    rid = approved(dw)
    dep = stage(dw, [rid])
    assert dep["status"] == "staged" and dep["stage_percent"] == 0 and dep["seq"] == 1
    assert dep["kind"] == "rules" and dep["rule_count"] == 1 and dep["previous_active_id"] is None
    assert dep["applied"] == 0 and dep["manifest"]["rules"][0]["rule_id"] == rid
    _, hdr = node(dw)
    assert pull(dw, hdr).json() == {  # staged: nobody is served yet
        "status": "none", "seq": None, "bundle": None, "signature": None, "bundle_sha256": None
    }
    r = promote(dw, dep, n=3)
    assert r.status_code == 200 and r.json()["status"] == "active"
    r = pull(dw, hdr)
    assert r.headers["cache-control"] == "no-store" and r.headers["x-content-type-options"]
    j = agent_verify(dw, r)
    assert j["seq"] == 1 and j["bundle"]["kind"] == "rules"
    assert pull(dw, hdr, have=1).json()["status"] == "unchanged"
    assert pull(dw, hdr, have=0).json()["status"] == "bundle"
    ra = call(dw, ADMIN3, "GET", "/deployments")
    assert ra.headers["cache-control"] == "no-store" and ra.json()[0]["id"] == dep["id"]
    acts = {a.action for a in dw.rows(select(AuditLog))}
    assert {"deploy.create", "deploy.promote"} <= acts
    meta = [a.meta for a in dw.rows(select(AuditLog)) if a.action == "deploy.create"][0]
    assert meta is not None and "body" not in str(meta)  # never rule content


def test_stage_order_is_enforced(dw: World) -> None:
    dep = stage(dw, [approved(dw)])
    c = promote(dw, dep)
    assert (c.json()["status"], c.json()["stage_percent"]) == ("canary", 50)
    assert promote(dw, dep).status_code == 409  # nobody applied the canary yet
    settle(dw, c.json())
    r = promote(dw, dep)
    assert (r.json()["status"], r.json()["stage_percent"]) == ("rolling", 75)
    settle(dw, r.json())
    r = promote(dw, dep)
    assert (r.json()["status"], r.json()["stage_percent"]) == ("active", 100)
    assert promote(dw, dep).status_code == 409  # nothing after active
    abort = call(dw, ADMIN3, "POST", f"/deployments/{dep['id']}/abort")
    assert abort.status_code == 409  # only a staged one can be aborted
    dep2 = stage(dw, [approved(dw)])
    aborted = call(dw, ADMIN3, "POST", f"/deployments/{dep2['id']}/abort")
    assert aborted.json()["status"] == "aborted"
    assert promote(dw, dep2).status_code == 409
    assert statuses(dw) == {1: "active", 2: "aborted"}


def test_only_one_deployment_in_progress_and_one_active(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    first = go_live(dw, [a])
    second = stage(dw, [a, b])
    assert second["previous_active_id"] == first["id"]
    assert deploy(dw, [a]).status_code == 409  # another is pending
    assert promote(dw, second, n=3).status_code == 200
    assert statuses(dw) == {1: "superseded", 2: "active"}


# ---------------------------------------------------------------- rule eligibility / four-eyes


def test_only_approved_pinned_rules_can_be_bundled(dw: World) -> None:
    draft = mk(dw)["id"]
    pend = mk(dw)
    act(dw, OP, pend, "submit")
    assert deploy(dw, [draft]).status_code == 409
    assert deploy(dw, [pend["id"]]).status_code == 409
    gone = approved(dw)
    assert act(dw, ADMIN2, {"id": gone}, "archive").status_code == 200
    assert deploy(dw, [gone]).status_code == 409
    edited = approved(dw)  # edited since approval: back to draft, new version
    new = GOOD.replace("union", "drop").replace("select", "table")
    r = call(dw, OP, "PUT", f"/rules/{edited}", {"expected_version": 1, "content": new})
    assert r.status_code == 200 and r.json()["status"] == "draft"
    assert deploy(dw, [edited]).status_code == 409
    assert not dw.rows(select(RuleDeployment))  # nothing was signed/stored


def test_body_mutated_after_approval_is_refused(dw: World) -> None:
    rid = approved(dw)
    with dw.db() as db:
        db.execute(
            update(FirewallRuleVersion)
            .where(FirewallRuleVersion.rule_id == uuid.UUID(rid))
            .values(rule_content="SecRule REQUEST_URI \"@contains /evil-path\" \"id:1000001\"")
        )
        db.commit()
    r = deploy(dw, [rid])
    assert r.status_code == 422 and r.json()["detail"] == {"reason": "hash_mismatch"}
    assert not dw.rows(select(RuleDeployment))
    with dw.db() as db:  # the seq taken for the failed attempt was given back with the rollback
        assert db.scalars(select(Organization.deploy_counter)).first() == 0


def test_four_eyes_authors_and_approvers_cannot_deploy(dw: World) -> None:
    rid = approved(dw, author=OP, approver=ADMIN2)
    assert deploy(dw, [rid], ADMIN2).status_code == 403  # approver
    own = approved(dw, author=ADMIN3, approver=ADMIN2)
    assert deploy(dw, [rid, own], ADMIN3).status_code == 403  # author of one of them
    assert deploy(dw, [own], ADMIN).status_code == 201  # a third person may
    assert "deploy.create_rejected" in {a.action for a in dw.rows(select(AuditLog))}


def test_roles_and_cross_tenant_are_404_or_403(dw: World) -> None:
    rid = approved(dw)
    dep = stage(dw, [rid])
    for who in (OP, VIEWER):
        assert deploy(dw, [rid], who).status_code == 403
        assert call(dw, who, "GET", "/deployments").status_code == 403
        assert call(dw, who, "GET", f"/deployments/{dep['id']}").status_code == 403
        assert call(dw, who, "POST", "/deployments/killswitch").status_code == 403
    assert dw.client.get("/deployments").status_code == 401
    for verb in ("promote", "abort", "rollback"):
        assert call(dw, ADMIN_B, "POST", f"/deployments/{dep['id']}/{verb}").status_code == 404
    assert call(dw, ADMIN_B, "GET", f"/deployments/{dep['id']}").status_code == 404
    assert call(dw, ADMIN_B, "GET", "/deployments").json() == []
    assert deploy(dw, [rid], ADMIN_B).status_code == 404  # another tenant's rule id
    assert statuses(dw) == {1: "staged"}


# ---------------------------------------------------------------- cohorts


def test_cohort_is_rank_based_nested_and_never_empty() -> None:
    dep = uuid.uuid4()
    for n in (1, 2, 5, 20, 100, 1000):
        nodes = [uuid.uuid4() for _ in range(n)]
        at = {p: rank_cohort(dep, nodes, p) for p in (5, 25, 100)}
        assert len(at[5]) == max(1, -(-5 * n // 100)) and len(at[25]) == max(1, -(-25 * n // 100))
        assert set(at[100]) == set(nodes)
        assert at[5] == at[25][: len(at[5])] == at[100][: len(at[5])]  # nested prefixes
        assert at[25] == rank_cohort(dep, list(reversed(nodes)), 25)  # order of input irrelevant
    assert rank_cohort(dep, [], 5) == []
    nodes = [uuid.uuid4() for _ in range(100)]
    assert rank_cohort(dep, nodes, 25) != rank_cohort(uuid.uuid4(), nodes, 25)  # per deployment


def test_in_flight_bundle_only_reaches_the_cohort(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    first = go_live(dw, [a])
    second = promote(dw, stage(dw, [a, b])).json()  # canary at 50%
    inside, h_in = node_where(dw, second, True)
    outside, h_out = node_where(dw, second, False)
    assert agent_verify(dw, pull(dw, h_in))["seq"] == 2
    assert agent_verify(dw, pull(dw, h_out))["seq"] == first["seq"]  # previous active bundle
    assert pull(dw, h_in).json() == pull(dw, h_in).json()  # stable
    # an ack for a bundle the node was not served is refused; its own is accepted
    assert ack(dw, h_out, 2).status_code == 409
    assert ack(dw, h_in, 2).json() == {"status": "recorded"}
    assert outside != inside


# ---------------------------------------------------------------- rollback / killswitch


def test_rollback_resigns_last_known_good_with_higher_seq(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    first = go_live(dw, [a])
    second = go_live(dw, [a, b])
    r = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert r.status_code == 201, r.text
    rb = r.json()
    assert rb["seq"] == 3 > second["seq"] and rb["kind"] == "rollback"
    assert rb["status"] == "active" and rb["stage_percent"] == 100
    assert [x["rule_id"] for x in rb["manifest"]["rules"]] == [a]
    assert rb["manifest"]["rules"] == first["manifest"]["rules"]
    assert rb["previous_active_id"] == first["id"] and rb["signature"] != first["signature"]
    assert statuses(dw) == {1: "superseded", 2: "rolled_back", 3: "active"}
    _, hdr = node(dw)
    j = agent_verify(dw, pull(dw, hdr), min_seq=2)  # newer than what the node ran
    assert j["bundle"]["kind"] == "rollback"
    with pytest.raises(BundleError):  # and the OLD bundle is a replay after it
        verify_bundle(first["manifest"], first["signature"], PUB, str(org_id(dw)), 3,
                      datetime.now(UTC), NODE_LIMITS)  # fmt: skip
    again = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert again.status_code == 409  # already rolled back
    assert "deploy.rollback" in {a.action for a in dw.rows(select(AuditLog))}


def test_rollback_of_in_flight_canary_and_missing_lkg(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    only = promote(dw, stage(dw, [a])).json()  # first ever deployment, canary
    r = call(dw, ADMIN, "POST", f"/deployments/{only['id']}/rollback")
    assert r.status_code == 409  # no last known good: killswitch is the way out
    settle(dw, only)
    r2 = promote(dw, only)
    assert r2.status_code == 200
    settle(dw, r2.json())
    assert promote(dw, only).status_code == 200
    second = promote(dw, stage(dw, [a, b])).json()
    assert second["status"] == "canary"
    r = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert r.status_code == 201 and r.json()["seq"] == 3
    assert statuses(dw) == {1: "superseded", 2: "rolled_back", 3: "active"}


def test_rollback_refused_when_a_lkg_rule_was_withdrawn(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    go_live(dw, [a])
    second = go_live(dw, [a, b])
    assert act(dw, ADMIN, {"id": a}, "disable").status_code == 200  # a is bad: disabled
    r = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert r.status_code == 409
    assert statuses(dw) == {1: "superseded", 2: "active"}  # nothing half-done


def test_killswitch_empty_signed_bundle_blocks_new_deployments(dw: World) -> None:
    a = approved(dw)
    go_live(dw, [a])
    _, hdr = node(dw)
    r = call(dw, ADMIN3, "POST", "/deployments/killswitch")
    assert r.status_code == 201, r.text
    ks = r.json()
    assert ks["kind"] == "killswitch" and ks["status"] == "killswitch" and ks["seq"] == 2
    assert ks["stage_percent"] == 100 and ks["manifest"]["rules"] == []
    j = agent_verify(dw, pull(dw, hdr), min_seq=1)
    assert j["bundle"]["kind"] == "killswitch"
    with dw.db() as db:
        q = select(Organization.killswitch).where(Organization.id == org_id(dw))
        assert db.scalars(q).one()
    assert statuses(dw) == {1: "superseded", 2: "killswitch"}
    assert call(dw, ADMIN3, "POST", "/deployments/killswitch").status_code == 409
    assert deploy(dw, [a]).status_code == 409
    assert call(dw, ADMIN, "POST", f"/deployments/{ks['id']}/rollback").status_code == 409
    rel = call(dw, ADMIN, "POST", "/deployments/killswitch/release")
    assert rel.status_code == 200 and rel.json() == {"killswitch": False}
    with dw.db() as db:
        assert not db.scalars(
            select(Organization.killswitch).where(Organization.id == org_id(dw))
        ).one()
    assert call(dw, ADMIN, "POST", "/deployments/killswitch/release").status_code == 409
    nxt = stage(dw, [a])  # allowed again; nodes still hold the killswitch bundle until it is live
    assert nxt["seq"] == 3 and nxt["previous_active_id"] == ks["id"]
    assert promote(dw, nxt, n=3).status_code == 200
    assert statuses(dw) == {1: "superseded", 2: "superseded", 3: "active"}
    acts = {x.action for x in dw.rows(select(AuditLog))}
    assert {"deploy.killswitch", "deploy.killswitch_release"} <= acts


def test_killswitch_cannot_be_rolled_into(dw: World) -> None:
    a = approved(dw)
    go_live(dw, [a])
    ks = call(dw, ADMIN3, "POST", "/deployments/killswitch").json()
    call(dw, ADMIN, "POST", "/deployments/killswitch/release")
    nxt = go_live(dw, [a])
    assert call(dw, ADMIN, "POST", f"/deployments/{nxt['id']}/rollback").status_code == 409
    assert ks["seq"] < nxt["seq"]


# ---------------------------------------------------------------- acks / auto-rollback


def test_auto_rollback_on_failed_acks_blocks_promotion(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    first = go_live(dw, [a])
    second = promote(dw, stage(dw, [a, b])).json()
    h1, h2 = served(dw, second), served(dw, second)
    assert ack(dw, h1, 2, "failed", "apachectl_test_failed").json() == {"status": "recorded"}
    assert get_dep(dw, second)["status"] == "canary"  # below the minimum sample
    assert ack(dw, h2, 2, "failed", "verification_failed").status_code == 200
    assert statuses(dw) == {1: "superseded", 2: "rolled_back", 3: "active"}
    assert get_dep(dw, first)["status"] == "superseded"
    sys = [x for x in dw.rows(select(AuditLog)) if x.action == "deploy.auto_rollback"]
    assert len(sys) == 1 and sys[0].org_id == org_id(dw) and sys[0].user_id is None
    assert promote(dw, second).status_code == 409  # promotion of the failed one is blocked
    new = call(dw, ADMIN3, "GET", "/deployments").json()[0]
    assert new["seq"] == 3 and new["kind"] == "rollback" and new["created_by"] is None
    assert [x["rule_id"] for x in get_dep(dw, new)["manifest"]["rules"]] == [a]


def test_failures_below_ratio_do_not_roll_back(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    go_live(dw, [a])
    second = promote(dw, stage(dw, [a, b])).json()
    for _ in range(16):
        node(dw)  # a fixed fleet first: growing it later would move nodes out of the cohort
    hdrs = [served(dw, second) for _ in range(6)]
    for h in hdrs[:5]:
        assert ack(dw, h, 2).status_code == 200
    assert ack(dw, hdrs[5], 2, "failed", "apply_failed").status_code == 200  # 1/6 < 0.2
    assert get_dep(dw, second)["status"] == "canary"
    assert (get_dep(dw, second)["applied"], get_dep(dw, second)["failed"]) == (5, 1)
    assert promote(dw, second).status_code == 409  # any failed ack blocks promotion
    rows = dw.rows(select(AuditLog))
    blocked = [x for x in rows if x.action == "deploy.ack_failed"]
    assert len(blocked) == 1 and blocked[0].org_id == org_id(dw)


def test_auto_path_never_mints_an_empty_killswitch_bundle(dw: World) -> None:
    only = promote(dw, stage(dw, [approved(dw)])).json()
    h1, h2 = served(dw, only), served(dw, only)
    assert ack(dw, h1, 1, "failed", "other").status_code == 200
    assert ack(dw, h2, 1, "failed", "other").status_code == 200
    assert statuses(dw) == {1: "aborted"}  # no killswitch deployment: an admin decides
    acts = {x.action for x in dw.rows(select(AuditLog))}
    assert "deploy.auto_unrecoverable" in acts and "deploy.auto_killswitch" not in acts
    with dw.db() as db:
        q = select(Organization.killswitch).where(Organization.id == org_id(dw))
        assert not db.scalars(q).one()
    assert promote(dw, only).status_code == 409


def test_untrusted_acks_neither_unlock_nor_block_promotion(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    go_live(dw, [a])
    second = promote(dw, stage(dw, [a, b])).json()
    # sensors registered AFTER staging are outside every cohort: they get the serving bundle
    # and cannot ack the in-flight one
    for _ in range(3):
        _, h = node(dw, old=False)
        assert pull(dw, h).json()["seq"] == 1
        assert ack(dw, h, 2, "failed", "apply_failed").status_code in (404, 409)
    assert promote(dw, second).status_code == 409  # no trusted ack: not unlocked
    assert get_dep(dw, second)["status"] == "canary" and get_dep(dw, second)["failed"] == 0
    assert statuses(dw) == {1: "active", 2: "canary"}  # no rollback


def test_ack_uniqueness_validation_and_tenant_isolation(dw: World) -> None:
    dep = go_live(dw, [approved(dw)])
    nid, h = node(dw)
    _, hb = node(dw, ADMIN_B, "b-node")
    assert ack(dw, h, 1).status_code == 409  # never pulled: counts for nothing
    assert pull(dw, h).json()["status"] == "bundle"
    assert ack(dw, h, 1).json() == {"status": "recorded"}
    assert ack(dw, h, 1).json() == {"status": "duplicate"}
    assert ack(dw, h, 1, "failed", "apply_failed").status_code == 409  # cannot flip
    with dw.db() as db:
        rows = list(db.scalars(select(DeploymentAck).where(DeploymentAck.asset_id == nid)))
    assert len(rows) == 1 and rows[0].asset_id == nid and rows[0].org_id == org_id(dw)
    assert get_dep(dw, dep)["applied"] == 3  # + one per stage that settled
    assert ack(dw, hb, 1).status_code == 404  # another tenant's seq does not exist for them
    assert ack(dw, h, 99).status_code == 404
    for bad in (
        {"seq": 1, "state": "applied", "reason": "apply_failed"},
        {"seq": 1, "state": "failed", "reason": "ok"},
        {"seq": 1, "state": "failed", "reason": "free text with <script>"},
        {"seq": 1, "state": "weird", "reason": "ok"},
        {"seq": 1, "state": "applied", "reason": "ok", "org_id": str(uuid.uuid4())},
    ):
        r = dw.client.post("/sensor/deploy/ack", json=bad, headers=h)
        assert r.status_code == 422 and "script" not in r.text
    assert dw.client.post("/sensor/deploy/ack", json={"seq": 1}).status_code == 401
    assert pull(dw, {"X-SKYNET-Sensor-Key": "sk_nope"}).status_code == 401
    assert pull(dw, hb).json()["status"] == "none"  # org B's node sees nothing of org A


def test_agent_never_serves_a_tampered_row(dw: World) -> None:
    dep = go_live(dw, [approved(dw)])
    _, h = node(dw)
    with dw.db() as db:
        row = db.get(RuleDeployment, uuid.UUID(dep["id"]))
        assert row is not None
        m = dict(row.manifest)
        m["seq"] = 7
        db.execute(update(RuleDeployment).where(RuleDeployment.id == row.id).values(manifest=m))
        db.commit()
    dw.app.state.deploy_ok.clear()  # the integrity result is cached per (deployment, updated_at)
    assert pull(dw, h, have=1).json()["status"] == "unchanged"  # answered before any hashing
    r = pull(dw, h)
    assert r.status_code == 503 and r.json() == {"detail": "Service unavailable"}


# ---------------------------------------------------------------- invariants / failure modes


def test_db_enforces_one_serving_and_one_pending(dw: World) -> None:
    dep = go_live(dw, [approved(dw)])
    oid = org_id(dw)

    def row(seq: int, status: str) -> RuleDeployment:
        return RuleDeployment(
            org_id=oid, seq=seq, kind="rules", status=status, manifest={}, signature="s",
            bundle_sha256="h", stage_percent=0, rule_count=0, expires_at=datetime.now(UTC),
        )  # fmt: skip

    for status in ("active", "killswitch"):
        with dw.db() as db, pytest.raises(IntegrityError):
            db.add(row(50, status))
            db.commit()
    with dw.db() as db:
        db.add(row(60, "staged"))
        db.commit()
    for status in ("staged", "canary", "rolling"):
        with dw.db() as db, pytest.raises(IntegrityError):
            db.add(row(61, status))
            db.commit()
    with dw.db() as db, pytest.raises(IntegrityError):  # seq is unique per org
        db.add(row(int(dep["seq"]), "superseded"))
        db.commit()


def test_conditional_update_lets_exactly_one_racer_win(dw: World) -> None:
    dep = stage(dw, [approved(dw)])
    oid = org_id(dw)
    with dw.db() as s1, dw.db() as s2:
        sc1, sc2 = TenantScope(s1, oid), TenantScope(s2, oid)
        d1 = s1.get(RuleDeployment, uuid.UUID(dep["id"]))
        d2 = s2.get(RuleDeployment, uuid.UUID(dep["id"]))
        assert d1 is not None and d2 is not None
        assert _cas(sc1, d1, ("staged",), "canary") is True
        s1.commit()
        assert _cas(sc2, d2, ("staged",), "canary") is False  # already moved
        s2.rollback()
        other = TenantScope(s2, uuid.uuid4())  # wrong tenant never matches
        assert _cas(other, d2, ("canary",), "aborted") is False


def test_missing_signing_key_is_a_generic_503_and_app_still_boots(nokey: World) -> None:
    rid = approved(nokey)
    assert nokey.client.get("/healthz").status_code == 200
    for r in (
        deploy(nokey, [rid]),
        call(nokey, ADMIN3, "POST", "/deployments/killswitch"),
        call(nokey, ADMIN, "POST", f"/deployments/{uuid.uuid4()}/promote"),
        call(nokey, ADMIN, "POST", f"/deployments/{uuid.uuid4()}/rollback"),
    ):
        assert r.status_code == 503 and r.json() == {"detail": "Service unavailable"}
    assert call(nokey, ADMIN3, "GET", "/deployments").json() == []
    _, h = node(nokey)
    assert pull(nokey, h).json()["status"] == "none"


def test_limiter_down_fails_closed(dw: World, monkeypatch: pytest.MonkeyPatch) -> None:
    rid = approved(dw)
    go_live(dw, [rid])
    _, h = node(dw)
    assert call(dw, ADMIN3, "GET", "/deployments").status_code == 200  # token cached first

    def boom(*_: Any, **__: Any) -> None:
        raise RateLimitUnavailable

    monkeypatch.setattr(dw.app.state.limiter, "hit", boom)
    assert deploy(dw, [rid]).status_code == 503
    assert call(dw, ADMIN3, "GET", "/deployments").status_code == 503
    assert pull(dw, h).status_code == 503
    assert ack(dw, h, 1).status_code == 503
    # the killswitch is the exception: its pre-limit fails OPEN (audited), everything else closed
    ks = call(dw, ADMIN3, "POST", "/deployments/killswitch")
    assert ks.status_code == 201 and ks.json()["kind"] == "killswitch"
    assert "deploy.killswitch_limiter_down" in {x.action for x in dw.rows(select(AuditLog))}
    assert call(dw, ADMIN, "POST", "/deployments/killswitch/release").status_code == 503
    assert call(dw, ADMIN3, "POST", "/deployments/killswitch").status_code == 409  # engaged
    down = [x for x in dw.rows(select(AuditLog)) if x.action.endswith("limiter_down")]
    assert len(down) == 1  # deduped: one row per user per minute


def test_rate_limits_apply_to_admins_and_nodes(db_url: str) -> None:
    for w in _build(
        db_url, **{**LOOSE, "rate_deploy_write_per_minute": 2, "rate_sensor_deploy_per_minute": 2},
        **SIGN,
    ):  # fmt: skip
        _users(w)
        _, h = node(w)
        assert [pull(w, h).status_code for _ in range(3)] == [200, 200, 429]
        assert ack(w, h, 1).status_code == 404  # the ack bucket is separate: not 429
        url = "/deployments/killswitch/release"
        codes = [call(w, ADMIN, "POST", url).status_code for _ in range(3)]
        assert codes == [409, 409, 429]
        _TOKENS.clear()
        _POOL.clear()
        _USED.clear()


# ---------------------------------------------------------------- settings


def test_settings_fail_closed_on_bad_values() -> None:
    base: dict[str, Any] = {
        "jwt_secret": TEST_SECRET, "mfa_encryption_key": TEST_MFA_KEY,
        "database_url": "sqlite:///x.db", "redis_url": TEST_REDIS_URL,
    }  # fmt: skip
    ok = Settings.model_validate({**base, **SIGN})
    assert ok.rule_signing_key is not None
    assert SIGN["rule_signing_key"] not in repr(ok)
    assert Settings.model_validate({**base, "rule_signing_key": "  "}).rule_signing_key is None
    bad: list[dict[str, Any]] = [
        {**SIGN, "rule_signing_key": "!!!not-base64!!!"},
        {**SIGN, "rule_signing_key": base64.b64encode(b"short").decode()},
        {"rule_signing_key": SIGN["rule_signing_key"]},  # key without id
        {**SIGN, "rule_signing_key_id": "bad id!"},
        {"rollout_canary_percent": 25, "rollout_second_percent": 25},
        {"rollout_canary_percent": 0},
        {"rollout_second_percent": 100},
        {"rollout_failure_ratio": 0},
        {"rollout_failure_ratio": 1.5},
        {"rollout_failure_ratio": float("nan")},
        {"rollout_min_sample": 0},
        {"rule_bundle_ttl_hours": 0},
        {"rule_bundle_ttl_hours": 100_000},
        {"rule_bundle_ttl_hours": 24, "rollout_min_remaining_hours": 24},
        {"rollout_min_applied": 0},
        {"rollout_min_failed_nodes": 0},
    ]
    for extra in bad:
        with pytest.raises(ValidationError):
            Settings.model_validate({**base, **extra})


# ---------------------------------------------------------------- review fixes


def test_promote_repins_rules_and_needs_remaining_lifetime(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    dep = stage(dw, [a, b])
    assert act(dw, ADMIN, {"id": b}, "disable").status_code == 200  # withdrawn after signing
    assert promote(dw, dep).status_code == 409
    assert get_dep(dw, dep)["status"] == "staged"
    assert call(dw, ADMIN, "POST", f"/deployments/{dep['id']}/abort").status_code == 200
    ok = stage(dw, [a])
    with dw.db() as db:  # 1 hour of life left: less than the 24 h minimum
        db.execute(
            update(RuleDeployment)
            .where(RuleDeployment.id == uuid.UUID(ok["id"]))
            .values(expires_at=datetime.now(UTC) + timedelta(hours=1))
        )
        db.commit()
    assert promote(dw, ok).status_code == 409
    with dw.db() as db:  # body changed in the DB after signing: refused at every stage move
        db.execute(
            update(RuleDeployment)
            .where(RuleDeployment.id == uuid.UUID(ok["id"]))
            .values(expires_at=datetime.now(UTC) + timedelta(days=3))
        )
        db.execute(
            update(FirewallRuleVersion)
            .where(FirewallRuleVersion.rule_id == uuid.UUID(a))
            .values(rule_content="x")
        )
        db.commit()
    assert promote(dw, ok).status_code == 409


def test_promote_needs_applied_acks_and_soak(dw: World) -> None:
    dep = promote(dw, stage(dw, [approved(dw)])).json()
    assert promote(dw, dep).status_code == 409  # zero applied
    settle(dw, dep)
    dw.settings.rollout_soak_seconds = 3600
    assert promote(dw, dep).status_code == 409  # applied, but not soaked
    dw.settings.rollout_soak_seconds = 0
    dw.settings.rollout_min_applied = 2
    assert promote(dw, dep).status_code == 409  # one distinct node is not enough
    settle(dw, dep)
    assert promote(dw, dep).status_code == 200


def test_pull_is_recorded_and_unchanged_is_cheap(dw: World) -> None:
    dep = go_live(dw, [approved(dw)])
    _, h = node(dw)
    assert pull(dw, h, have=1).json()["status"] == "unchanged"  # no pull recorded for that
    assert ack(dw, h, 1).status_code == 409
    assert pull(dw, h).json()["status"] == "bundle" and pull(dw, h).json()["status"] == "bundle"
    with dw.db() as db:
        pulls = list(db.scalars(select(DeploymentPull).where(
            DeploymentPull.deployment_id == uuid.UUID(dep["id"]))))
    assert len({p.asset_id for p in pulls}) == len(pulls) and pulls[-1].seq == 1
    assert ack(dw, h, 1).status_code == 200


def test_list_is_capped_and_uses_the_rule_count_column(dw: World) -> None:
    go_live(dw, [approved(dw), approved(dw)])
    assert call(dw, ADMIN3, "GET", "/deployments").json()[0]["rule_count"] == 2
    assert call(dw, ADMIN3, "GET", "/deployments?limit=100").status_code == 200
    assert call(dw, ADMIN3, "GET", "/deployments?limit=101").status_code == 422


def test_expired_serving_bundle_is_reported_and_can_be_reissued(dw: World) -> None:
    a = approved(dw)
    first = go_live(dw, [a])
    _, h = node(dw)
    assert pull(dw, h).json()["status"] == "bundle"
    with dw.db() as db:
        db.execute(
            update(RuleDeployment)
            .where(RuleDeployment.id == uuid.UUID(first["id"]))
            .values(expires_at=datetime.now(UTC) - timedelta(minutes=1))
        )
        db.commit()
    for have in (None, 1):  # even a node that already has it is told
        assert pull(dw, h, have=have).json() == {
            "status": "expired", "seq": 1, "bundle": None, "signature": None, "bundle_sha256": None
        }
    r = call(dw, ADMIN3, "POST", f"/deployments/{first['id']}/reissue")
    assert r.status_code == 201, r.text
    new = r.json()
    assert new["seq"] == 2 and new["kind"] == "rollback" and new["status"] == "active"
    assert new["manifest"]["rules"] == first["manifest"]["rules"]
    assert statuses(dw) == {1: "superseded", 2: "active"}
    assert new["previous_active_id"] is None  # inherits the target's last known good
    assert agent_verify(dw, pull(dw, h), min_seq=1)["seq"] == 2
    assert call(dw, ADMIN3, "POST", f"/deployments/{first['id']}/reissue").status_code == 409
    assert call(dw, ADMIN_B, "POST", f"/deployments/{new['id']}/reissue").status_code == 404
    assert "deploy.reissue" in {x.action for x in dw.rows(select(AuditLog))}


def test_creator_authors_and_approvers_cannot_promote_or_roll_back(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    go_live(dw, [a])
    dep = stage(dw, [a, b])  # created by ADMIN3; author OP; approver ADMIN2
    for who in (ADMIN3, ADMIN2):
        assert promote(dw, dep, who).status_code == 403
    assert promote(dw, dep, ADMIN).status_code == 200
    settle(dw, get_dep(dw, dep))
    for who in (ADMIN3, ADMIN2):
        r = call(dw, who, "POST", f"/deployments/{dep['id']}/rollback")
        assert r.status_code == 403
    assert call(dw, ADMIN, "POST", f"/deployments/{dep['id']}/rollback").status_code == 201


def test_no_eligible_admin_is_a_clear_409(dw: World) -> None:
    dep = stage(dw, [approved(dw)])
    with dw.db() as db:  # the only admin who is neither creator nor approver goes away
        db.execute(update(User).where(User.email == ADMIN).values(is_active=False))
        db.commit()
    r = promote(dw, dep, ADMIN3)
    assert r.status_code == 409 and "eligible" in r.json()["detail"]


def test_killswitch_releaser_must_differ_from_the_trigger(dw: World) -> None:
    go_live(dw, [approved(dw)])
    assert call(dw, ADMIN3, "POST", "/deployments/killswitch").status_code == 201
    # the trigger may not release inside the cooldown; any other admin (even an approver) may
    assert call(dw, ADMIN3, "POST", "/deployments/killswitch/release").status_code == 403
    assert call(dw, ADMIN2, "POST", "/deployments/killswitch/release").status_code == 200
    assert "deploy.killswitch_release" in {x.action for x in dw.rows(select(AuditLog))}


def test_killswitch_trigger_break_glass_after_cooldown(dw: World) -> None:
    go_live(dw, [approved(dw)])
    assert call(dw, ADMIN3, "POST", "/deployments/killswitch").status_code == 201
    dw.settings.killswitch_cooldown_hours = 0  # cooldown over
    assert call(dw, ADMIN3, "POST", "/deployments/killswitch/release").status_code == 200
    acts = {x.action for x in dw.rows(select(AuditLog))}
    assert "deploy.killswitch_release_breakglass" in acts


def test_create_serializes_on_the_org_row_and_still_works(dw: World) -> None:
    from sqlalchemy import event

    seen: list[str] = []
    event.listen(dw.app.state.engine, "before_cursor_execute",
                 lambda c, cur, stmt, *a: seen.append(stmt))
    stage(dw, [approved(dw)])
    assert any("organizations" in q and "deploy_counter" in q for q in seen)


def test_engine_hides_parameters_and_deployment_500s_log_only_the_type(
    dw: World, monkeypatch: pytest.MonkeyPatch, caplog: pytest.LogCaptureFixture
) -> None:
    assert dw.app.state.engine.hide_parameters is True
    call(dw, ADMIN3, "GET", "/deployments")  # token cached

    def boom(*_: Any, **__: Any) -> None:
        raise RuntimeError("secret-rule-text-SKYNET")

    stage(dw, [approved(dw)])
    monkeypatch.setattr("gateway.rules.deploy._out", boom)
    with caplog.at_level("ERROR", logger="gateway.rules"):
        r = call(dw, ADMIN3, "GET", "/deployments")
    assert r.status_code == 500 and r.json() == {"detail": "Internal error"}
    assert r.headers["cache-control"] == "no-store"
    assert "RuntimeError" in caplog.text
    assert "secret-rule-text" not in caplog.text and not any(x.exc_info for x in caplog.records)


def test_startup_fails_without_a_signing_key_outside_dev(
    monkeypatch: pytest.MonkeyPatch,
) -> None:
    from gateway.app import create_app

    monkeypatch.setattr("gateway.app.enforce", lambda *a, **k: None)  # preflight has its own tests

    base: dict[str, Any] = {
        "jwt_secret": TEST_SECRET + "-prod", "mfa_encryption_key": TEST_MFA_KEY,
        "database_url": "sqlite:///x.db", "redis_url": "redis://:real-pass@localhost:6379/0",
        "env": "prod",
    }  # fmt: skip
    with pytest.raises(RuntimeError, match="SIGNING_KEY"):
        create_app(Settings.model_validate(base))
    assert create_app(Settings.model_validate({**base, **SIGN})) is not None


def test_reissue_refuses_while_a_deployment_is_pending(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    first = go_live(dw, [a])
    pending = stage(dw, [a, b])
    assert call(dw, ADMIN3, "POST", f"/deployments/{first['id']}/reissue").status_code == 409
    assert statuses(dw) == {1: "active", 2: "staged"} and pending["status"] == "staged"


def test_rollback_refused_when_last_known_good_is_the_same_set(dw: World) -> None:
    a = approved(dw)
    go_live(dw, [a])
    second = go_live(dw, [a])  # same rule set, new bundle
    r = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert r.status_code == 409 and "same rule set" in r.json()["detail"]
    assert statuses(dw) == {1: "superseded", 2: "active"}


def test_create_with_no_eligible_admin_is_a_clear_409(dw: World) -> None:
    rid = approved(dw)  # author OP, approver ADMIN2
    with dw.db() as db:
        db.execute(update(User).where(User.email.in_([ADMIN, ADMIN3])).values(is_active=False))
        db.commit()
    r = deploy(dw, [rid], ADMIN2)
    assert r.status_code == 409 and "eligible" in r.json()["detail"]


def test_aborted_deployment_that_served_nodes_can_be_rolled_back(dw: World) -> None:
    a, b = approved(dw), approved(dw)
    go_live(dw, [a])
    second = promote(dw, stage(dw, [a, b])).json()
    h1, h2 = served(dw, second), served(dw, second)
    key = dw.app.state.signer
    dw.app.state.signer = None  # auto-rollback cannot sign: aborts
    ack(dw, h1, 2, "failed", "apply_failed")
    ack(dw, h2, 2, "failed", "apply_failed")
    assert get_dep(dw, second)["status"] == "aborted"
    dw.app.state.signer = key  # key is back: an admin reverses what the nodes run
    r = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert r.status_code == 201 and r.json()["seq"] == 3
    assert statuses(dw) == {1: "superseded", 2: "rolled_back", 3: "active"}
    never = stage(dw, [a, b])  # staged then aborted: no node ever pulled it
    call(dw, ADMIN, "POST", f"/deployments/{never['id']}/abort")
    assert call(dw, ADMIN, "POST", f"/deployments/{never['id']}/rollback").status_code == 409


def test_failed_ack_on_the_active_deployment_is_audited(dw: World) -> None:
    go_live(dw, [approved(dw)])
    _, h = node(dw)
    assert pull(dw, h).json()["status"] == "bundle"
    assert ack(dw, h, 1, "failed", "health_check_failed").status_code == 200
    rows = [x for x in dw.rows(select(AuditLog)) if x.action == "deploy.ack_failed_active"]
    meta = rows[0].meta
    assert len(rows) == 1 and meta is not None and meta["reason"] == "health_check_failed"
    assert statuses(dw) == {1: "active"}


def test_env_is_a_closed_set_and_defaults_to_prod(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.delenv("SKYNET_ENV")  # conftest sets dev for the suite
    base: dict[str, Any] = {
        "jwt_secret": TEST_SECRET, "mfa_encryption_key": TEST_MFA_KEY,
        "database_url": "sqlite:///x.db", "redis_url": TEST_REDIS_URL,
    }  # fmt: skip
    assert Settings.model_validate(base).env == "prod"
    with pytest.raises(ValidationError):
        Settings.model_validate({**base, "env": "staging"})


def test_aborted_rollback_needs_no_pending_and_the_newest_served(dw: World) -> None:
    a, b, c = approved(dw), approved(dw), approved(dw)
    go_live(dw, [a])
    key = dw.app.state.signer

    def fail_one(dep: dict[str, Any]) -> None:
        h1, h2 = served(dw, dep), served(dw, dep)
        dw.app.state.signer = None  # auto-rollback cannot sign: aborts
        ack(dw, h1, dep["seq"], "failed", "apply_failed")
        ack(dw, h2, dep["seq"], "failed", "apply_failed")
        dw.app.state.signer = key

    second = promote(dw, stage(dw, [a, b])).json()
    fail_one(second)
    assert get_dep(dw, second)["status"] == "aborted"
    pending = stage(dw, [a, c])  # somebody else's rollout is now pending
    r = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert r.status_code == 409 and "in progress" in r.json()["detail"]
    assert get_dep(dw, pending)["status"] == "staged"  # untouched
    assert call(dw, ADMIN, "POST", f"/deployments/{pending['id']}/abort").status_code == 200
    third = promote(dw, stage(dw, [a, c])).json()  # a newer deployment that served nodes
    fail_one(third)
    old = call(dw, ADMIN, "POST", f"/deployments/{second['id']}/rollback")
    assert old.status_code == 409 and "newer" in old.json()["detail"]
    assert call(dw, ADMIN, "POST", f"/deployments/{third['id']}/rollback").status_code == 201


def test_promotion_needs_a_share_of_the_stage_cohort_and_default_soak(dw: World) -> None:
    dw.settings.rollout_min_ack_fraction = 1.0  # every cohort node must have applied
    dep = promote(dw, stage(dw, [approved(dw)])).json()
    for _ in range(8):
        node(dw)  # a fleet of 8 trusted nodes: the 50% canary has 4 nodes
    resnapshot(dw)
    h = [served(dw, dep) for _ in range(4)]
    for x in h[:3]:
        assert ack(dw, x, dep["seq"]).status_code == 200
    assert promote(dw, dep).status_code == 409  # 3 of 4: acks of the stage are not enough
    assert ack(dw, h[3], dep["seq"]).status_code == 200
    assert promote(dw, dep).status_code == 200


def test_rolling_to_active_cannot_ride_on_canary_acks(dw: World) -> None:
    dw.settings.rollout_min_ack_fraction = 1.0
    for _ in range(8):
        node(dw)
    dep = promote(dw, stage(dw, [approved(dw)])).json()
    for _ in range(4):
        assert ack(dw, served(dw, dep), dep["seq"]).status_code == 200
    rolling = promote(dw, dep).json()  # 75% of 8 = 6 nodes; only the 4 canary acks exist
    assert rolling["status"] == "rolling"
    assert promote(dw, rolling).status_code == 409


def test_soak_default_is_not_zero() -> None:
    from gateway.settings import Settings

    assert Settings.model_fields["rollout_soak_seconds"].default == 300
    assert Settings.model_fields["rollout_min_ack_fraction"].default == 0.5


# ---------------------------------------------------------------- trust (ADR-005 review)


def _set_asset(w: World, nid: uuid.UUID, **vals: Any) -> None:
    with w.db() as db:
        db.execute(update(Asset).where(Asset.id == nid).values(**vals))
        db.commit()


def _fleet_of(w: World, dep: dict[str, Any]) -> list[str]:
    with w.db() as db:
        d = db.get(RuleDeployment, uuid.UUID(dep["id"]))
        assert d is not None and d.fleet is not None
        return list(d.fleet)


Nodes = list[tuple[uuid.UUID, dict[str, str]]]


def _canary(w: World, n: int = 8) -> tuple[dict[str, Any], Nodes]:
    """n established nodes, a live deployment, then a canary one (50% of n); two cohort nodes."""
    for _ in range(n):
        node(w)
    go_live(w, [approved(w)])
    dep = promote(w, stage(w, [approved(w)])).json()
    _USED.clear()  # nodes used for the previous deployment are fresh for this one
    return dep, [node_where(w, dep, True) for _ in range(2)]


def test_young_or_silent_nodes_never_enter_the_fleet(dw: World) -> None:
    dw.settings.rollout_min_node_age_seconds = 3600
    old, _ = node(dw)
    young, _ = node(dw)
    silent, _ = node(dw)
    now = datetime.now(UTC)
    _set_asset(dw, young, created_at=now - timedelta(minutes=5), last_seen_at=now)  # late
    _set_asset(dw, silent, last_seen_at=None)  # old, but never sent a heartbeat
    go_live(dw, [approved(dw)])
    second = stage(dw, [approved(dw)])
    fleet = _fleet_of(dw, second)
    assert str(old) in fleet and str(young) not in fleet and str(silent) not in fleet
    promote(dw, second)
    for nid in (young, silent):  # they are served the live bundle and their acks are refused
        h = _POOL[nid]
        assert pull(dw, h).json()["seq"] == 1
        assert ack(dw, h, 2).status_code == 409
    assert promote(dw, get_dep(dw, second)).status_code == 409  # nobody trusted has applied


def test_acks_of_a_rotated_key_do_not_count(dw: World) -> None:
    dep, nodes = _canary(dw)
    (x, hx), (y, hy) = nodes
    for h in (hx, hy):
        assert pull(dw, h).json()["status"] == "bundle"
    assert ack(dw, hx, dep["seq"]).status_code == 200
    assert call(dw, ADMIN, "POST", f"/assets/{x}/rotate-key").status_code == 200
    assert promote(dw, dep).status_code == 409  # the only applied ack came from a rotated key
    assert ack(dw, hy, dep["seq"]).status_code == 200
    assert promote(dw, dep).status_code == 200


def test_failed_ack_of_a_rotated_key_cannot_block_or_roll_back(dw: World) -> None:
    dep, nodes = _canary(dw)
    (x, hx), (y, hy) = nodes
    for h in (hx, hy):
        assert pull(dw, h).json()["status"] == "bundle"
    assert ack(dw, hx, dep["seq"], "failed", "apply_failed").status_code == 200
    assert call(dw, ADMIN, "POST", f"/assets/{x}/rotate-key").status_code == 200
    assert ack(dw, hy, dep["seq"]).status_code == 200
    assert promote(dw, dep).status_code == 200  # the failure is untrusted: it blocks nothing


def test_cohort_is_frozen_at_staging(dw: World) -> None:
    dep, nodes = _canary(dw)
    before = _fleet_of(dw, dep)
    (x, hx), (y, hy) = nodes
    assert pull(dw, hx).json()["status"] == "bundle"
    assert ack(dw, hx, dep["seq"]).status_code == 200
    # later: a cohort node is deactivated and a brand new established-looking node appears
    assert call(dw, ADMIN, "PATCH", f"/assets/{x}", {"is_active": False}).status_code == 200
    late, hl = node(dw)
    assert _fleet_of(dw, dep) == before and str(late) not in before
    assert pull(dw, hl).json()["seq"] == 1  # not in any cohort of the staged deployment
    assert pull(dw, hy).json()["seq"] == dep["seq"]  # the other cohort node is unaffected
    assert promote(dw, dep).status_code == 409  # x is deactivated: its applied ack is ignored
    assert ack(dw, hy, dep["seq"]).status_code == 200
    assert promote(dw, dep).status_code == 200


def test_fleet_cap_refuses_staging(dw: World, monkeypatch: pytest.MonkeyPatch) -> None:
    for _ in range(3):
        node(dw)
    monkeypatch.setattr(deploy_mod, "MAX_FLEET", 2)
    r = deploy(dw, [approved(dw)])
    assert r.status_code == 409 and r.json()["detail"] == "Fleet too large to stage"
    assert statuses(dw) == {}


def test_promote_loses_a_race_with_a_failed_ack(
    dw: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    dep, nodes = _canary(dw)
    (x, hx), (y, hy) = nodes
    for h in (hx, hy):
        assert pull(dw, h).json()["status"] == "bundle"
    assert ack(dw, hx, dep["seq"]).status_code == 200
    real = deploy_mod.promotion_blocker

    def interleaved(*a: Any, **k: Any) -> str | None:
        out = real(*a, **k)  # the gate says "go" ...
        assert ack(dw, hy, dep["seq"], "failed", "apply_failed").status_code == 200  # ... then this
        return out

    monkeypatch.setattr(deploy_mod, "promotion_blocker", interleaved)
    assert promote(dw, dep).status_code == 409
    assert get_dep(dw, dep)["status"] == "canary"
    monkeypatch.setattr(deploy_mod, "promotion_blocker", real)
    r = promote(dw, dep)
    assert r.status_code == 409 and "failed" in r.json()["detail"]


def test_newest_ack_must_have_aged(dw: World) -> None:
    dep, nodes = _canary(dw)
    dw.settings.rollout_soak_seconds = 60
    (x, hx), _ = nodes
    assert pull(dw, hx).json()["status"] == "bundle"
    assert ack(dw, hx, dep["seq"]).status_code == 200
    with dw.db() as db:  # the stage is old enough, the ack is not
        db.execute(
            update(RuleDeployment)
            .where(RuleDeployment.id == uuid.UUID(dep["id"]))
            .values(updated_at=datetime.now(UTC) - timedelta(hours=2))
        )
        db.commit()
    r = promote(dw, dep)
    assert r.status_code == 409 and "too recent" in r.json()["detail"]
    with dw.db() as db:
        db.execute(
            update(DeploymentAck).values(created_at=datetime.now(UTC) - timedelta(minutes=5))
        )
        db.commit()
    assert promote(dw, dep).status_code == 200


def test_fleet_cache_single_flight_lru_and_eviction(dw: World) -> None:
    import threading
    from types import SimpleNamespace

    cache = deploy_mod._FleetCache(cap=3)
    ids = [str(uuid.uuid4()) for _ in range(50)]
    dep: Any = SimpleNamespace(id=uuid.uuid4(), fleet=ids)
    got: list[Any] = []
    ts = [threading.Thread(target=lambda: got.append(cache.get(dep))) for _ in range(16)]
    for t in ts:
        t.start()
    for t in ts:
        t.join()
    assert cache.builds == 1 and all(g is got[0] for g in got)  # one parse under a stampede
    assert got[0].contains(uuid.UUID(ids[0]), 5) is not None
    for _ in range(5):
        cache.get(SimpleNamespace(id=uuid.uuid4(), fleet=ids))  # type: ignore[arg-type]
    assert len(cache.lru) == 3 and dep.id not in cache.lru and len(cache.locks) == 3
    cache.drop(next(iter(cache.lru)))
    assert len(cache.lru) == 2
    # a deployment that reached a terminal status leaves the shared cache
    for _ in range(4):
        node(dw)
    d = stage(dw, [approved(dw)])
    assert promote(dw, d).status_code == 200
    settle(dw, d)
    assert uuid.UUID(d["id"]) in deploy_mod._FLEETS.lru  # canary: cached
    assert promote(dw, d, n=2).status_code == 200  # rolling, then active
    assert uuid.UUID(d["id"]) not in deploy_mod._FLEETS.lru  # serving: evicted


def test_list_deployments_cursor_and_cap(dw: World) -> None:
    stage(dw, [approved(dw)])
    r = call(dw, ADMIN3, "GET", "/deployments?limit=1")
    assert r.status_code == 200 and isinstance(r.json(), list) and len(r.json()) == 1
    assert "x-next-cursor" not in r.headers  # only one deployment: no next page
    assert call(dw, ADMIN3, "GET", "/deployments?limit=101").status_code == 422
    assert call(dw, ADMIN3, "GET", "/deployments?cursor=%21%21").status_code == 400
    cur = base64.urlsafe_b64encode(f"{r.json()[0]['seq']}|{r.json()[0]['id']}".encode()).decode()
    assert call(dw, ADMIN3, "GET", f"/deployments?cursor={cur}").json() == []
