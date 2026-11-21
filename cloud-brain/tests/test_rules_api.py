"""Rule lifecycle API tests (synthetic rules only). Runs on SQLite and Postgres."""

import hashlib
import uuid
from collections.abc import Iterator
from typing import Any

import pytest
from httpx import Response
from sqlalchemy import select, update
from sqlalchemy.exc import IntegrityError

from gateway.auth import TenantScope
from gateway.models import (
    AuditLog,
    FirewallRule,
    FirewallRuleVersion,
    Organization,
    ThreatIndicator,
    User,
)
from gateway.rules.api import _cas, _next_ref
from gateway.security import hash_password

from conftest import TEST_PASSWORD, World, bearer, login

GOOD = (
    r"""SecRule ARGS "@rx union\s+select" "id:@@ID@@,phase:2,block,status:403,capture,t:none,"""
    r"""t:urlDecodeUni,t:lowercase,msg:'SKYNET: SQLi',severity:'CRITICAL'" """
).strip()
GOOD2 = GOOD.replace("union", "drop").replace("select", "table")
NEW: dict[str, Any] = {
    "name": "SQLi union",
    "rule_type": "modsecurity",
    "severity": "high",
    "attack_category": "sqli",
    "content": GOOD,
    "description": "synthetic",
}
OP, ADMIN, ADMIN2, ADMIN3, VIEWER, ADMIN_B = (
    "op@a.test", "admin@a.test", "admin2@a.test", "admin3@a.test", "viewer@a.test",
    "admin@b.test",
)  # fmt: skip
_TOKENS: dict[tuple[int, str], str] = {}


@pytest.fixture
def w(world: World) -> Iterator[World]:
    with world.db() as db:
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
    yield world
    _TOKENS.clear()


def call(w: World, email: str, method: str, path: str, body: Any = None) -> Response:
    key = (id(w), email)
    if key not in _TOKENS:
        _TOKENS[key] = login(w, email)
    resp: Response = w.client.request(method, path, json=body, headers=bearer(_TOKENS[key]))
    return resp


def mk(w: World, email: str = OP, **over: Any) -> dict[str, Any]:
    r = call(w, email, "POST", "/rules", {**NEW, **over})
    assert r.status_code == 201, r.text
    body: dict[str, Any] = r.json()
    return body


def act(w: World, email: str, rule: dict[str, Any], verb: str, body: Any = None) -> Response:
    return call(w, email, "POST", f"/rules/{rule['id']}/{verb}", body)


def pin(rule: dict[str, Any]) -> dict[str, Any]:
    cur = rule["current"]
    return {"version": cur["version"], "content_sha256": cur["content_sha256"]}


def pending(w: World, author: str = OP, **over: Any) -> dict[str, Any]:
    rule = mk(w, author, **over)
    r = act(w, author, rule, "submit")
    assert r.status_code == 200, r.text
    body: dict[str, Any] = r.json()
    return body


def actions(w: World) -> list[str]:
    with w.db() as db:
        return [a.action for a in db.scalars(select(AuditLog).order_by(AuditLog.created_at))]


def audit_rows(w: World, action: str) -> list[AuditLog]:
    with w.db() as db:
        q = select(AuditLog).where(AuditLog.action == action).order_by(AuditLog.created_at)
        return list(db.scalars(q))


def errs(r: Response) -> set[str]:
    return {e["code"] for e in r.json()["detail"]["errors"]}


# ---------------------------------------------------------------- create / read


def test_create_draft_v1(w: World) -> None:
    rule = mk(w)
    assert rule["status"] == "draft" and rule["current_version"] == 1
    assert rule["rule_ref"] == "SKYNET-100001" and rule["is_ai_generated"] is False
    cur = rule["current"]
    assert "id:1000001," in cur["content"] and "@@ID@@" not in cur["content"]
    assert cur["content_sha256"] == hashlib.sha256(cur["content"].encode()).hexdigest()
    assert cur["approved_by"] is None and cur["changed_by"] is not None
    r = call(w, VIEWER, "GET", f"/rules/{rule['id']}")
    assert r.status_code == 200 and r.headers["x-content-type-options"] == "nosniff"
    assert r.json()["current"]["content"] == cur["content"]


def test_explicit_correct_id_is_accepted_wrong_id_is_not(w: World) -> None:
    assert mk(w, content=GOOD.replace("@@ID@@", "1000001"))["status"] == "draft"
    r = call(w, OP, "POST", "/rules", {**NEW, "content": GOOD.replace("@@ID@@", "1000001")})
    assert r.status_code == 422 and errs(r) == {"id_mismatch"}  # next ref is 100002


def test_rule_ref_allocation_is_unique_and_per_org(w: World) -> None:
    refs = [mk(w)["rule_ref"] for _ in range(5)]
    assert refs == [f"SKYNET-{100001 + i}" for i in range(5)]
    assert call(w, OP, "POST", "/rules", {**NEW, "content": "SecRule x"}).status_code == 422
    assert mk(w)["rule_ref"] == "SKYNET-100006"  # the failed create gave its number back
    assert mk(w, ADMIN_B)["rule_ref"] == "SKYNET-100001"  # another org starts at its own 1
    with w.db() as db:
        rows = db.scalars(select(FirewallRule)).all()
        assert len({(r.org_id, r.rule_ref) for r in rows}) == len(rows) == 7


def test_invalid_content_is_422_with_structured_errors_and_stores_nothing(w: World) -> None:
    bad = GOOD.replace("block", "block,allow")
    r = call(w, OP, "POST", "/rules", {**NEW, "content": bad})
    assert r.status_code == 422 and errs(r) == {"action_dangerous"}
    assert set(r.json()["detail"]["errors"][0]) == {"code", "message", "position"}
    with w.db() as db:
        assert db.scalars(select(FirewallRule)).all() == []


def test_unknown_and_privileged_fields_are_refused(w: World) -> None:
    privileged = ({"status": "approved"}, {"org_id": str(uuid.uuid4())}, {"is_ai_generated": True})
    for extra in privileged:
        assert call(w, OP, "POST", "/rules", {**NEW, **extra}).status_code == 422
    assert call(w, OP, "POST", "/rules", {**NEW, "rule_type": "nginx"}).status_code == 422
    assert call(w, OP, "POST", "/rules", {**NEW, "attack_category": "Bad Cat"}).status_code == 422


def test_dns_block_rule(w: World) -> None:
    dns = {**NEW, "rule_type": "dns_block", "content": "c2.evil-host.example.org"}
    r = call(w, OP, "POST", "/rules", dns)
    assert r.status_code == 201 and r.json()["current"]["content"] == dns["content"]
    for bad in ("8.8.8.8", "co.uk", "Evil.example.org", "localhost"):
        assert call(w, OP, "POST", "/rules", {**dns, "content": bad}).status_code == 422


def test_source_ioc_must_exist(w: World) -> None:
    unknown = {**NEW, "source_ioc_id": str(uuid.uuid4())}
    assert call(w, OP, "POST", "/rules", unknown).status_code == 422
    with w.db() as db:
        ioc = ThreatIndicator(indicator_type="domain", indicator_value="c2.example.org")
        db.add(ioc)
        db.commit()
        ioc_id = str(ioc.id)
    rule = mk(w, source_ioc_id=ioc_id, source_cve="CVE-2024-12345")
    assert rule["source_ioc_id"] == ioc_id and rule["source_cve"] == "CVE-2024-12345"


def test_body_size_cap_and_rate_limit(w: World) -> None:
    w.app.state.settings.rules_max_body_bytes = 4096
    big = {**NEW, "description": "d" * 2000, "name": "n" * 255, "content": "a" * 4000}
    assert call(w, OP, "POST", "/rules", big).status_code == 413
    w.app.state.settings.rules_max_body_bytes = 32_768
    assert call(w, OP, "POST", "/rules", {**NEW, "content": "a" * 5000}).status_code == 422
    w.app.state.settings.rate_rules_write_per_minute = 3  # counted per user: ADMIN is fresh
    codes = [call(w, ADMIN, "POST", "/rules", NEW).status_code for _ in range(4)]
    assert codes == [201, 201, 201, 429]


def test_read_rate_limit_is_per_user(w: World) -> None:
    rule = mk(w)
    w.app.state.settings.rate_rules_read_per_minute = 3
    codes = [call(w, VIEWER, "GET", f"/rules/{rule['id']}").status_code for _ in range(4)]
    assert codes == [200, 200, 200, 429]
    assert call(w, ADMIN, "GET", "/rules").status_code == 200  # another user: own budget


def test_rule_responses_are_no_store_and_nosniff(w: World) -> None:
    created = call(w, OP, "POST", "/rules", NEW)
    rid = created.json()["id"]
    responses = [
        created,
        call(w, VIEWER, "GET", "/rules"),
        call(w, VIEWER, "GET", f"/rules/{rid}"),
        call(w, VIEWER, "GET", f"/rules/{rid}/versions"),
        call(w, VIEWER, "GET", f"/rules/{rid}/versions/1"),
        call(w, OP, "POST", f"/rules/{rid}/submit"),
    ]
    for r in responses:
        assert r.status_code in (200, 201)
        assert r.headers["cache-control"] == "no-store"
        assert r.headers["x-content-type-options"] == "nosniff"


def test_create_validates_before_taking_a_ref_and_explicit_ids_still_work(w: World) -> None:
    bad = GOOD.replace("block", "block,allow")
    assert call(w, OP, "POST", "/rules", {**NEW, "content": bad}).status_code == 422
    assert mk(w)["rule_ref"] == "SKYNET-100001"  # nothing was consumed
    wrong = {**NEW, "content": GOOD.replace("@@ID@@", "1000009")}
    assert call(w, OP, "POST", "/rules", wrong).status_code == 422
    ok = mk(w, content=GOOD.replace("@@ID@@", "1000002"))
    assert ok["rule_ref"] == "SKYNET-100002"


# ---------------------------------------------------------------- roles / tenancy


def test_viewer_cannot_write_but_can_read(w: World) -> None:
    rule = mk(w)
    assert call(w, VIEWER, "POST", "/rules", NEW).status_code == 403
    body = {"expected_version": 1, "content": GOOD2}
    assert call(w, VIEWER, "PUT", f"/rules/{rule['id']}", body).status_code == 403
    for verb in ("submit", "disable"):
        assert act(w, VIEWER, rule, verb).status_code == 403
    assert act(w, VIEWER, rule, "approve", pin(rule)).status_code == 403
    assert act(w, VIEWER, rule, "reject", {"comment": "no"}).status_code == 403
    assert act(w, VIEWER, rule, "archive").status_code == 403
    assert call(w, VIEWER, "GET", "/rules").status_code == 200
    assert call(w, VIEWER, "GET", f"/rules/{rule['id']}/versions").status_code == 200
    assert w.client.get("/rules").status_code == 401


def test_operator_cannot_approve_reject_or_archive(w: World) -> None:
    rule = pending(w)
    assert act(w, OP, rule, "approve", pin(rule)).status_code == 403
    assert act(w, OP, rule, "reject", {"comment": "no"}).status_code == 403
    assert act(w, OP, rule, "archive").status_code == 403
    assert act(w, OP, rule, "disable").status_code == 403  # disable is admin only
    assert call(w, OP, "GET", f"/rules/{rule['id']}").json()["status"] == "pending_approval"


def test_forbidden_is_audited_once_per_user_and_action(w: World) -> None:
    rule = pending(w)
    for _ in range(5):  # repeated forbidden calls must not flood the audit log
        assert act(w, OP, rule, "approve", pin(rule)).status_code == 403
    assert act(w, OP, rule, "archive").status_code == 403
    for _ in range(3):
        assert act(w, VIEWER, rule, "reject", {"comment": "x"}).status_code == 403
    rows = audit_rows(w, "rule.forbidden")
    assert len(rows) == 3
    assert {r.meta["action"] for r in rows if r.meta} == {"approve", "archive", "reject"}
    for row in rows:
        assert row.meta is not None and set(row.meta) == {"rule_ref", "action"}
        assert row.meta["rule_ref"] == rule["rule_ref"] and row.user_id is not None
    # another tenant's id is not attributed: plain 403 for a viewer, nothing written
    assert act(w, ADMIN_B, rule, "approve", pin(rule)).status_code == 404
    assert len(audit_rows(w, "rule.forbidden")) == 3


def test_tenant_isolation_on_every_route(w: World) -> None:
    rule = mk(w)
    rid = rule["id"]
    other = [
        ("GET", f"/rules/{rid}", None),
        ("GET", f"/rules/{rid}/versions", None),
        ("GET", f"/rules/{rid}/versions/1", None),
        ("PUT", f"/rules/{rid}", {"expected_version": 1, "content": GOOD2}),
        ("POST", f"/rules/{rid}/submit", None),
        ("POST", f"/rules/{rid}/approve", pin(rule)),
        ("POST", f"/rules/{rid}/reject", {"comment": "x"}),
        ("POST", f"/rules/{rid}/disable", None),
        ("POST", f"/rules/{rid}/archive", None),
    ]
    for method, path, body in other:
        assert call(w, ADMIN_B, method, path, body).status_code == 404, path
    assert call(w, ADMIN_B, "GET", "/rules").json() == {"items": [], "next_cursor": None}
    assert call(w, ADMIN, "GET", f"/rules/{rid}").json()["status"] == "draft"  # untouched
    assert call(w, ADMIN, "GET", f"/rules/{rid}/versions").json()[0]["version"] == 1


# ---------------------------------------------------------------- lifecycle


def test_full_lifecycle_happy_path(w: World) -> None:
    rule = pending(w)
    assert rule["status"] == "pending_approval"
    r = act(w, ADMIN, rule, "approve", pin(rule))
    assert r.status_code == 200, r.text
    ok = r.json()
    assert ok["status"] == "approved" and ok["current"]["approved_by"] is not None
    assert ok["current"]["approved_at"] is not None
    assert act(w, ADMIN, rule, "disable").json()["status"] == "disabled"
    assert act(w, ADMIN, rule, "archive").json()["status"] == "archived"
    # terminal: nothing moves it again
    for verb, who, body in (
        ("submit", OP, None), ("disable", ADMIN, None), ("archive", ADMIN, None),
    ):  # fmt: skip
        assert act(w, who, rule, verb, body).status_code == 409
    assert act(w, ADMIN2, rule, "approve", pin(rule)).status_code == 409
    put = call(w, OP, "PUT", f"/rules/{rule['id']}", {"expected_version": 1, "content": GOOD2})
    assert put.status_code == 409
    assert actions(w).count("rule.approve") == 1


def test_reject_needs_comment_and_edit_reopens_as_draft(w: World) -> None:
    rule = pending(w)
    assert act(w, ADMIN, rule, "reject", {}).status_code == 422
    assert act(w, ADMIN, rule, "reject", {"comment": "   "}).status_code == 422
    r = act(w, ADMIN, rule, "reject", {"comment": "too broad"})
    assert r.status_code == 200 and r.json()["status"] == "rejected"
    cur = r.json()["current"]
    assert cur["review_comment"] == "too broad" and cur["rejected_by"] and cur["rejected_at"]
    assert act(w, ADMIN, rule, "reject", {"comment": "again"}).status_code == 409
    put = call(w, OP, "PUT", f"/rules/{rule['id']}", {"expected_version": 1, "content": GOOD2})
    assert put.status_code == 200 and put.json()["status"] == "draft"
    assert put.json()["current"]["review_comment"] is None  # the new version starts clean


def test_illegal_transitions_are_409(w: World) -> None:
    rule = mk(w)  # draft
    assert act(w, ADMIN, rule, "approve", pin(rule)).status_code == 409
    assert act(w, ADMIN, rule, "reject", {"comment": "x"}).status_code == 409
    assert act(w, ADMIN, rule, "disable").status_code == 409
    assert act(w, OP, rule, "submit").status_code == 200
    assert act(w, OP, rule, "submit").status_code == 409  # already pending
    assert act(w, ADMIN, rule, "disable").status_code == 409  # only approved can be disabled


def test_edit_creates_new_draft_version_and_history_is_immutable(w: World) -> None:
    rule = pending(w)
    assert act(w, ADMIN, rule, "approve", pin(rule)).status_code == 200
    v1 = call(w, VIEWER, "GET", f"/rules/{rule['id']}/versions/1").json()
    r = call(w, OP, "PUT", f"/rules/{rule['id']}", {
        "expected_version": 1, "content": GOOD2, "change_reason": "tighten", "name": "renamed",
    })  # fmt: skip
    assert r.status_code == 200, r.text
    body = r.json()
    assert body["status"] == "draft" and body["current_version"] == 2 and body["name"] == "renamed"
    assert body["severity"] == "high"  # not sent: unchanged
    assert "drop" in body["current"]["content"] and "id:1000001," in body["current"]["content"]
    assert body["current"]["approved_by"] is None and body["current"]["change_reason"] == "tighten"
    assert call(w, VIEWER, "GET", f"/rules/{rule['id']}/versions/1").json() == v1
    assert v1["approved_by"] is not None and "union" in v1["content"]
    versions = call(w, VIEWER, "GET", f"/rules/{rule['id']}/versions").json()
    assert [v["version"] for v in versions] == [2, 1]
    assert call(w, VIEWER, "GET", f"/rules/{rule['id']}/versions/3").status_code == 404
    # the old approval no longer applies: v1's pin cannot approve anything now
    assert act(w, ADMIN2, rule, "approve", pin(rule)).status_code == 409
    assert act(w, ADMIN2, body, "approve", pin(body)).status_code == 409  # still draft


def test_optimistic_concurrency(w: World) -> None:
    rule = mk(w)
    path = f"/rules/{rule['id']}"
    assert call(w, OP, "PUT", path, {"expected_version": 5, "content": GOOD2}).status_code == 409
    assert call(w, OP, "PUT", path, {"expected_version": 1, "content": GOOD2}).status_code == 200
    assert call(w, OP, "PUT", path, {"expected_version": 1, "content": GOOD2}).status_code == 409
    assert call(w, OP, "PUT", path, {"expected_version": 2, "content": GOOD}).status_code == 200
    bad = call(w, OP, "PUT", path, {"expected_version": 3, "content": GOOD + " SecRule"})
    assert bad.status_code == 422
    assert call(w, OP, "GET", path).json()["current_version"] == 3  # failed edit stored nothing
    ver = {"expected_version": 3, "content": GOOD2, "rule_type": "dns_block"}
    assert call(w, OP, "PUT", path, ver).status_code == 422  # rule_type is immutable


# ---------------------------------------------------------------- four-eyes / pinning


def test_creator_cannot_approve_own_version(w: World) -> None:
    rule = pending(w, ADMIN)  # an admin authors and submits
    r = act(w, ADMIN, rule, "approve", pin(rule))
    assert r.status_code == 403
    assert call(w, ADMIN, "GET", f"/rules/{rule['id']}").json()["status"] == "pending_approval"
    assert [r.meta for r in audit_rows(w, "rule.approve_rejected")] == [
        {"rule_ref": rule["rule_ref"], "version": 1, "reason": "four_eyes"}
    ]
    assert act(w, ADMIN2, rule, "approve", pin(rule)).status_code == 200  # another admin can


def test_collusion_creator_cannot_approve_after_a_trivial_edit_by_a_friend(w: World) -> None:
    rule = mk(w, ADMIN)  # A creates v1
    r = call(w, ADMIN2, "PUT", f"/rules/{rule['id']}", {"expected_version": 1, "content": GOOD2})
    edited = r.json()  # B makes a trivial v2 and submits it
    assert r.status_code == 200 and edited["current"]["changed_by"] != rule["current"]["changed_by"]
    assert act(w, ADMIN2, edited, "submit").status_code == 200
    assert act(w, ADMIN, edited, "approve", pin(edited)).status_code == 403  # A created the rule
    assert act(w, ADMIN2, edited, "approve", pin(edited)).status_code == 403  # B authored v2
    assert act(w, ADMIN3, edited, "approve", pin(edited)).status_code == 200  # C is independent


def test_approver_who_authored_an_old_version_cannot_approve(w: World) -> None:
    rule = mk(w, OP)
    path = f"/rules/{rule['id']}"
    first = call(w, ADMIN2, "PUT", path, {"expected_version": 1, "content": GOOD2})
    assert first.status_code == 200
    r = call(w, OP, "PUT", path, {"expected_version": 2, "content": GOOD})
    v3 = r.json()
    assert r.status_code == 200 and v3["current"]["version"] == 3
    assert act(w, OP, v3, "submit").status_code == 200
    assert act(w, ADMIN2, v3, "approve", pin(v3)).status_code == 403  # wrote v2, not v3
    assert act(w, ADMIN, v3, "approve", pin(v3)).status_code == 200


def test_unknown_author_cannot_be_approved(w: World) -> None:
    rule = pending(w)
    with w.db() as db:
        db.execute(
            update(FirewallRuleVersion)
            .where(FirewallRuleVersion.rule_id == uuid.UUID(rule["id"]))
            .values(changed_by=None)
        )
        db.commit()
    r = act(w, ADMIN, rule, "approve", pin(rule))
    assert r.status_code == 409 and "author unknown" in r.json()["detail"].lower()
    assert call(w, ADMIN, "GET", f"/rules/{rule['id']}").json()["status"] == "pending_approval"


def test_rejected_approvals_are_audited_with_a_reason_only(w: World) -> None:
    rule = pending(w)
    assert act(w, ADMIN, rule, "approve", {**pin(rule), "version": 9}).status_code == 409
    wrong = {**pin(rule), "content_sha256": "0" * 64}
    assert act(w, ADMIN, rule, "approve", wrong).status_code == 409
    assert act(w, ADMIN, mk(w), "approve", pin(rule)).status_code == 409  # that rule is a draft
    own = pending(w, ADMIN)
    assert act(w, ADMIN, own, "approve", pin(own)).status_code == 403
    rows = audit_rows(w, "rule.approve_rejected")
    assert sorted(r.meta["reason"] for r in rows if r.meta) == [
        "four_eyes", "stale_hash", "stale_version", "wrong_status",
    ]  # fmt: skip
    for row in rows:
        assert row.meta is not None and set(row.meta) == {"rule_ref", "version", "reason"}


def test_editor_cannot_approve_own_edit(w: World) -> None:
    rule = pending(w, OP)
    r = call(w, ADMIN, "PUT", f"/rules/{rule['id']}", {"expected_version": 1, "content": GOOD2})
    edited = r.json()
    assert r.status_code == 200 and edited["current"]["version"] == 2
    assert act(w, ADMIN, edited, "submit").status_code == 200
    assert act(w, ADMIN, edited, "approve", pin(edited)).status_code == 403  # edited v2 himself
    assert act(w, ADMIN2, edited, "approve", pin(edited)).status_code == 200
    assert call(w, ADMIN, "GET", f"/rules/{rule['id']}/versions/2").json()["approved_by"]


def test_approval_is_pinned_to_version_and_hash(w: World) -> None:
    rule = pending(w)
    old = pin(rule)
    put = call(w, OP, "PUT", f"/rules/{rule['id']}", {"expected_version": 1, "content": GOOD2})
    assert put.json()["status"] == "draft"  # edit after submit invalidates the submission
    assert act(w, ADMIN, rule, "approve", old).status_code == 409  # no longer pending
    v2 = act(w, OP, put.json(), "submit").json()
    assert act(w, ADMIN, v2, "approve", old).status_code == 409  # stale version + hash
    wrong_hash = {**pin(v2), "content_sha256": old["content_sha256"]}
    assert act(w, ADMIN, v2, "approve", wrong_hash).status_code == 409
    assert act(w, ADMIN, v2, "approve", {**pin(v2), "version": 1}).status_code == 409
    assert act(w, ADMIN, v2, "approve", {"version": 2, "content_sha256": "zz"}).status_code == 422
    assert act(w, ADMIN, v2, "approve", pin(v2)).status_code == 200


def test_double_approve_second_loses(w: World) -> None:
    rule = pending(w)
    assert act(w, ADMIN, rule, "approve", pin(rule)).status_code == 200
    assert act(w, ADMIN2, rule, "approve", pin(rule)).status_code == 409
    assert actions(w).count("rule.approve") == 1


def test_conditional_update_cannot_transition_twice(w: World) -> None:
    rule = pending(w)
    with w.db() as db:
        row = db.get(FirewallRule, uuid.UUID(rule["id"]))
        assert row is not None
        scope = TenantScope(db, row.org_id)
        assert _cas(scope, row, ("pending_approval",), "approved", 1) is True
        assert _cas(scope, row, ("pending_approval",), "approved", 1) is False
        assert _cas(scope, row, ("approved",), "disabled", 2) is False  # wrong version
        db.commit()


# ---------------------------------------------------------------- re-validation


def _tamper(w: World, rule: dict[str, Any], content: str, rehash: bool) -> None:
    vals: dict[str, Any] = {"rule_content": content}
    if rehash:
        vals["content_sha256"] = hashlib.sha256(content.encode()).hexdigest()
    with w.db() as db:
        db.execute(
            update(FirewallRuleVersion)
            .where(FirewallRuleVersion.rule_id == uuid.UUID(rule["id"]))
            .values(**vals)
        )
        db.commit()


EVIL = 'SecRule ARGS "@exec /bin/sh" "id:1000001,phase:2,block,status:403"'


def test_revalidation_blocks_tampered_stored_version_on_approve(w: World) -> None:
    rule = pending(w)
    _tamper(w, rule, EVIL, rehash=False)  # content no longer matches its hash
    r = act(w, ADMIN, rule, "approve", pin(rule))
    assert r.status_code == 422 and errs(r) == {"integrity"}
    _tamper(w, rule, EVIL, rehash=True)  # hash fixed up too: the validator still refuses it
    pinned = {**pin(rule), "content_sha256": hashlib.sha256(EVIL.encode()).hexdigest()}
    r = act(w, ADMIN, rule, "approve", pinned)
    assert r.status_code == 422 and errs(r) == {"operator_not_allowed"}
    assert call(w, ADMIN, "GET", f"/rules/{rule['id']}").json()["status"] == "pending_approval"
    rows = audit_rows(w, "rule.approve_rejected")
    assert [r.meta["reason"] for r in rows if r.meta] == ["hash_mismatch", "validation_failed"]
    assert "rule.approve" not in actions(w)


def test_revalidation_on_submit(w: World) -> None:
    rule = mk(w)
    _tamper(w, rule, EVIL, rehash=True)
    r = act(w, OP, rule, "submit")
    assert r.status_code == 422 and errs(r) == {"operator_not_allowed"}
    assert call(w, OP, "GET", f"/rules/{rule['id']}").json()["status"] == "draft"
    assert "rule.submit_invalid" in actions(w)


# ---------------------------------------------------------------- audit / scope of the unit


def test_audit_rows_exist_and_never_contain_content(w: World) -> None:
    rule = pending(w, ADMIN)
    act(w, ADMIN, rule, "approve", pin(rule))  # four-eyes: rejected
    act(w, ADMIN2, rule, "approve", pin(rule))
    act(w, ADMIN, rule, "disable")
    other = pending(w)
    act(w, OP, other, "approve", pin(other))  # role: forbidden
    act(w, ADMIN, other, "reject", {"comment": "secret-reviewer-note"})
    call(w, OP, "PUT", f"/rules/{other['id']}", {"expected_version": 1, "content": GOOD2})
    act(w, ADMIN, other, "archive")
    done = set(actions(w))
    assert {
        "rule.create", "rule.submit", "rule.approve", "rule.reject", "rule.disable",
        "rule.archive", "rule.edit", "rule.approve_rejected", "rule.forbidden",
    } <= done  # fmt: skip
    with w.db() as db:
        rows = list(db.scalars(select(AuditLog).where(AuditLog.resource_type == "firewall_rule")))
    assert rows
    plain = {"rule_ref", "version", "content_sha256"}
    keys = {a: plain for a in done}
    keys["rule.approve_rejected"] = {"rule_ref", "version", "reason"}
    keys["rule.forbidden"] = {"rule_ref", "action"}
    for row in rows:
        assert row.meta is not None and set(row.meta) == keys[row.action]
        assert row.resource_id is not None and row.user_id is not None
    dump = str([(r.action, r.meta, r.user_agent) for r in rows]).lower()
    assert "secrule" not in dump and "union" not in dump and "secret-reviewer-note" not in dump


def test_no_active_status_and_no_deployment_surface(w: World) -> None:
    rule = pending(w)
    approved = act(w, ADMIN, rule, "approve", pin(rule)).json()
    assert approved["status"] == "approved"
    assert approved["status"] != "active"
    paths: dict[str, dict[str, Any]] = w.app.openapi()["paths"]  # routes as the app serves them
    rule_paths = {p: ops for p, ops in paths.items() if p.startswith("/rules")}
    assert "/rules" in rule_paths and "/rules/{rule_id}/approve" in rule_paths
    assert not any(
        word in p for p in rule_paths for word in ("deploy", "activate", "sign", "bundle")
    )
    methods = {m.upper() for ops in rule_paths.values() for m in ops}
    assert "DELETE" not in methods  # no hard delete anywhere
    with w.db() as db:
        row = db.get(FirewallRule, uuid.UUID(rule["id"]))
        assert row is not None
        row.status = "active"
        with pytest.raises(IntegrityError):
            db.flush()
        db.rollback()


# ---------------------------------------------------------------- list / filters / pagination


def test_pagination_and_filters(w: World) -> None:
    mk(w, severity="low", attack_category="xss", name="r1")
    mk(w, severity="high", attack_category="sqli", name="r2")
    mk(w, severity="critical", attack_category="sqli", name="r3")
    dns = {"rule_type": "dns_block", "content": "c2.evil-host.example.org", "attack_category": "c2"}
    mk(w, severity="medium", name="r4", **dns)
    last = mk(w, ADMIN, severity="medium", name="r5", attack_category="xss", content=GOOD)
    act(w, OP, last, "submit")

    seen: list[str] = []
    stamps: list[str] = []
    cursor: str | None = None
    pages = 0
    while True:
        qs = "limit=2" + (f"&cursor={cursor}" if cursor else "")
        page = call(w, VIEWER, "GET", f"/rules?{qs}").json()
        seen += [i["name"] for i in page["items"]]
        stamps += [i["created_at"] for i in page["items"]]
        pages += 1
        cursor = page["next_cursor"]
        if not cursor:
            break
    assert sorted(seen) == ["r1", "r2", "r3", "r4", "r5"] and pages == 3  # no repeats or gaps
    assert stamps == sorted(stamps, reverse=True)  # newest first

    def names(qs: str) -> list[str]:
        r = call(w, VIEWER, "GET", f"/rules?{qs}")
        assert r.status_code == 200, r.text
        return sorted(i["name"] for i in r.json()["items"])

    assert names("severity=high") == ["r2"]
    assert names("attack_category=sqli") == ["r2", "r3"]
    assert names("rule_type=dns_block") == ["r4"]
    assert names("status=pending_approval") == ["r5"]
    assert names("status=draft") == ["r1", "r2", "r3", "r4"]
    assert names("is_ai_generated=true") == []
    assert names("is_ai_generated=false&severity=medium") == ["r4", "r5"]
    assert call(w, VIEWER, "GET", "/rules?cursor=!!!").status_code == 400
    assert call(w, VIEWER, "GET", "/rules?status=active").status_code == 422
    assert call(w, VIEWER, "GET", "/rules?limit=0").status_code == 422
    assert "content" not in call(w, VIEWER, "GET", "/rules").json()["items"][0]


# ---------------------------------------------------------------- round 3 hardening


def test_error_responses_carry_no_store_and_nosniff(w: World) -> None:
    rule = mk(w)
    rid = rule["id"]
    bad = {**NEW, "content": GOOD.replace("block", "block,allow")}
    got = {
        401: w.client.get("/rules"),
        403: call(w, VIEWER, "POST", "/rules", NEW),
        404: call(w, VIEWER, "GET", f"/rules/{uuid.uuid4()}"),
        409: call(w, ADMIN, "POST", f"/rules/{rid}/disable"),  # a draft cannot be disabled
        422: call(w, OP, "POST", "/rules", bad),
    }
    w.app.state.settings.rate_rules_read_per_minute = 1
    call(w, VIEWER, "GET", "/rules")
    got[429] = call(w, VIEWER, "GET", "/rules")
    for status, r in got.items():
        assert r.status_code == status, status
        assert r.headers["cache-control"] == "no-store", status
        assert r.headers["x-content-type-options"] == "nosniff", status


def test_forbidden_audit_slot_is_not_burned_by_an_unknown_id(w: World) -> None:
    rule = pending(w)
    for _ in range(3):  # random / foreign id: same 403, no audit row, no dedupe slot taken
        r = call(w, VIEWER, "POST", f"/rules/{uuid.uuid4()}/approve", pin(rule))
        assert r.status_code == 403
    assert audit_rows(w, "rule.forbidden") == []
    assert act(w, VIEWER, rule, "approve", pin(rule)).status_code == 403
    assert len(audit_rows(w, "rule.forbidden")) == 1  # the real rule still gets its row


def test_approve_rejected_audit_is_deduped_per_user_rule_and_reason(w: World) -> None:
    rule = pending(w)
    wrong = {**pin(rule), "content_sha256": "0" * 64}
    for _ in range(4):
        assert act(w, ADMIN, rule, "approve", wrong).status_code == 409
    assert len(audit_rows(w, "rule.approve_rejected")) == 1
    assert act(w, ADMIN, rule, "approve", {**pin(rule), "version": 9}).status_code == 409
    assert act(w, ADMIN2, rule, "approve", wrong).status_code == 409  # another user: own slot
    assert len(audit_rows(w, "rule.approve_rejected")) == 3


# ---------------------------------------------------------------- round 4 hardening


def test_unhandled_crash_on_a_rules_route_is_generic_500_with_headers(
    w: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    rule = mk(w)

    def boom(*_a: Any, **_k: Any) -> None:
        raise RuntimeError("secret-boom-detail")

    monkeypatch.setattr("gateway.rules.api._detail", boom)
    r = call(w, VIEWER, "GET", f"/rules/{rule['id']}")
    assert r.status_code == 500 and r.json() == {"detail": "Internal error"}
    assert r.headers["cache-control"] == "no-store"
    assert r.headers["x-content-type-options"] == "nosniff"
    assert "Traceback" not in r.text and "secret-boom-detail" not in r.text


def test_role_refusals_are_rate_limited_before_the_role_check(w: World) -> None:
    rule = pending(w)
    w.app.state.settings.rate_rules_write_per_minute = 2
    codes = [act(w, VIEWER, rule, "approve", pin(rule)).status_code for _ in range(4)]
    assert codes == [403, 403, 429, 429]


def test_submit_invalid_audit_is_deduped(w: World) -> None:
    rule = mk(w)
    _tamper(w, rule, EVIL, rehash=True)
    for _ in range(3):
        assert act(w, OP, rule, "submit").status_code == 422
    assert len(audit_rows(w, "rule.submit_invalid")) == 1


def test_forbidden_dedupe_is_per_rule(w: World) -> None:
    first, second = pending(w), pending(w)
    for rule in (first, second, first, second):
        assert act(w, OP, rule, "approve", pin(rule)).status_code == 403
    assert len(audit_rows(w, "rule.forbidden")) == 2


def test_explicit_id_is_validated_before_the_org_lock(
    w: World, monkeypatch: pytest.MonkeyPatch
) -> None:
    calls: list[int] = []
    real = _next_ref

    def counted(scope: TenantScope) -> str:
        calls.append(1)
        return real(scope)

    monkeypatch.setattr("gateway.rules.api._next_ref", counted)
    bad = GOOD.replace("@@ID@@", "1000001").replace("block", "block,allow")
    r = call(w, OP, "POST", "/rules", {**NEW, "content": bad})
    assert r.status_code == 422 and errs(r) == {"action_dangerous"} and calls == []
    wrong = call(w, OP, "POST", "/rules", {**NEW, "content": GOOD.replace("@@ID@@", "1000005")})
    assert wrong.status_code == 422 and errs(wrong) == {"id_mismatch"} and calls == [1]
    assert mk(w)["rule_ref"] == "SKYNET-100001"  # the allocated number was given back
