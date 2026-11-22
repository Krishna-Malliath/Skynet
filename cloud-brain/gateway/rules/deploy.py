"""Rule deployment: sign approved rules, roll them out in stages, roll back. Fail closed.

Admin API (/deployments, admin only, tenant scoped, audited) and the agent pull API
(/sensor/deploy, sensor-key auth). Only rules with status 'approved' at their pinned version and
hash can be bundled; 'approved' alone never reaches a node, only a deployment that is `active`
(or `killswitch`) is served. Signing/verification live in gateway/rules/bundle.py.

Invariants: every status change is ONE conditional UPDATE (id, org_id, status); per org at most
one serving deployment (active | killswitch) and one pending one (staged | canary | rolling),
enforced by partial unique indexes too; `seq` comes from an atomic per-org counter and never
decreases (a rollback is a NEW, higher-seq bundle that re-signs the last known good rule set).
Four-eyes: the creator of a deployment must not have authored or approved any included rule.
Audit rows carry seq/kind/status/hash only, never rule content. A missing signing key answers 503.
"""

import hashlib
import time
import uuid
from collections.abc import Collection
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any, Literal, Self

from fastapi import APIRouter, Depends, HTTPException, Query, Request
from pydantic import BaseModel, ConfigDict, Field, field_validator, model_validator
from sqlalchemy import func, select, update
from sqlalchemy.dialects.postgresql import insert as pg_insert
from sqlalchemy.dialects.sqlite import insert as sqlite_insert
from sqlalchemy.exc import IntegrityError
from sqlalchemy.orm import Session, defer

from gateway.auth import (
    Principal,
    TenantScope,
    _limiter,
    _rowcount,
    audit,
    get_db,
    get_principal,
    get_scope,
    require_role,
)
from gateway.models import (
    AiRuleProvenance,
    AiRuleRun,
    Asset,
    AuditLog,
    DeploymentAck,
    DeploymentPull,
    FirewallRule,
    FirewallRuleVersion,
    Organization,
    RuleDeployment,
    User,
)
from gateway.ratelimit import RateLimitUnavailable
from gateway.rules.api import _json, _rate
from gateway.rules.bundle import (
    MAX_RULES,
    BundleError,
    RuleSpec,
    SignedBundle,
    Signer,
    build_bundle,
    canonical,
)
from gateway.sensor import Sensor, _body, _parse, get_sensor
from gateway.settings import Settings

SERVING = ("active", "killswitch")
PENDING = ("staged", "canary", "rolling")
IN_FLIGHT = ("canary", "rolling")
NODE_VISIBLE = (*IN_FLIGHT, *SERVING)  # states a node may have been served (and may ack)

router = APIRouter(
    prefix="/deployments", tags=["deployments"], dependencies=[Depends(get_principal)]
)
agent = APIRouter(prefix="/sensor/deploy", tags=["sensor"])


def _now() -> datetime:
    return datetime.now(UTC)


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)  # SQLite drops tzinfo


def _settings(request: Request) -> Settings:
    s: Settings = request.app.state.settings
    return s


def _signer(request: Request) -> Signer:
    signer: Signer | None = request.app.state.signer
    if signer is None:  # no key configured: generic, nothing about why
        raise HTTPException(503, "Service unavailable")
    return signer


def _admin(kind: Literal["w", "r"]) -> Any:
    """Admin role check, then the per-user rate limit (Redis; fails closed)."""
    check = require_role("admin")

    def dep(request: Request, p: Principal = Depends(check)) -> Principal:
        s = _settings(request)
        limit = s.rate_deploy_write_per_minute if kind == "w" else s.rate_rules_read_per_minute
        _rate(request, f"rl:deploy:{kind}:{p.user_id}", limit)
        return p

    return dep


_W = Depends(_admin("w"))
_R = [Depends(_admin("r"))]


class DeployCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")
    rule_ids: list[uuid.UUID] = Field(min_length=1, max_length=MAX_RULES)  # the FULL rule set

    @field_validator("rule_ids")
    @classmethod
    def _unique(cls, v: list[uuid.UUID]) -> list[uuid.UUID]:
        if len(set(v)) != len(v):
            raise ValueError("duplicate rule id")
        return v


class DeploymentOut(BaseModel):
    id: uuid.UUID
    seq: int
    kind: str
    status: str
    stage_percent: int
    created_by: uuid.UUID | None
    promoted_by: uuid.UUID | None
    previous_active_id: uuid.UUID | None
    bundle_sha256: str
    rule_count: int
    created_at: datetime
    updated_at: datetime


class DeploymentDetail(DeploymentOut):
    manifest: dict[str, Any]  # UNTRUSTED rule text inside: clients must escape it
    signature: str
    applied: int
    failed: int


def _out(d: RuleDeployment) -> DeploymentOut:
    return DeploymentOut(
        id=d.id, seq=d.seq, kind=d.kind, status=d.status, stage_percent=d.stage_percent,
        created_by=d.created_by, promoted_by=d.promoted_by, previous_active_id=d.previous_active_id,
        bundle_sha256=d.bundle_sha256, rule_count=d.rule_count,
        created_at=d.created_at, updated_at=d.updated_at,
    )  # fmt: skip


# ------------------------------------------------------------------ helpers


def _conflict(scope: TenantScope, msg: str = "Illegal transition or stale state") -> HTTPException:
    scope.db.rollback()
    return HTTPException(409, msg)


def _get(scope: TenantScope, dep_id: uuid.UUID) -> RuleDeployment:
    # Scoped query: another tenant's id is indistinguishable from a missing one.
    dep: RuleDeployment | None = scope.db.scalars(
        scope.select(RuleDeployment)
        .where(RuleDeployment.id == dep_id)
        .execution_options(populate_existing=True)  # core UPDATEs bypass the ORM state
    ).first()
    if dep is None:
        raise HTTPException(404, "Deployment not found")
    return dep


def _one(scope: TenantScope, statuses: tuple[str, ...]) -> RuleDeployment | None:
    row: RuleDeployment | None = scope.db.scalars(
        scope.select(RuleDeployment)
        .where(RuleDeployment.status.in_(statuses))
        .execution_options(populate_existing=True)
    ).first()
    return row


def _detail(scope: TenantScope, dep_id: uuid.UUID) -> DeploymentDetail:
    d = _get(scope, dep_id)
    n = {
        state: c
        for state, c in scope.db.execute(
            select(DeploymentAck.state, func.count())
            .where(DeploymentAck.deployment_id == d.id)
            .group_by(DeploymentAck.state)
        )
    }
    return DeploymentDetail(
        **_out(d).model_dump(), manifest=d.manifest, signature=d.signature,
        applied=n.get("applied", 0), failed=n.get("failed", 0),
    )  # fmt: skip


def _cas(
    scope: TenantScope, dep: RuleDeployment, frm: tuple[str, ...], to: str, **vals: Any
) -> bool:
    """The ONLY deployment status writer: one conditional UPDATE; False if somebody got there
    first (or the one-serving / one-pending index refused it)."""
    try:
        res = scope.db.execute(
            update(RuleDeployment)
            .where(
                RuleDeployment.id == dep.id,
                RuleDeployment.org_id == scope.org_id,
                RuleDeployment.status.in_(frm),
            )
            .values(status=to, updated_at=_now(), **vals)
            .execution_options(synchronize_session=False)
        )
    except IntegrityError:
        return False
    return _rowcount(res) == 1


def _add(scope: TenantScope, dep: RuleDeployment) -> None:
    scope.db.add(dep)
    try:
        scope.db.flush()
    except IntegrityError:
        raise _conflict(scope) from None


def _no_killswitch(scope: TenantScope) -> None:
    on = scope.db.scalar(select(Organization.killswitch).where(Organization.id == scope.org_id))
    if on:
        raise _conflict(scope, "Killswitch engaged")


def _next_seq(scope: TenantScope) -> int:
    """Atomic per-org counter (row lock serializes concurrent deployments)."""
    n = scope.db.execute(
        update(Organization)
        .where(Organization.id == scope.org_id)
        .values(deploy_counter=Organization.deploy_counter + 1)
        .returning(Organization.deploy_counter)
        .execution_options(synchronize_session=False)
    ).scalar_one_or_none()
    if n is None:
        scope.db.rollback()
        raise HTTPException(404, "Organization not found")
    return int(n)


def _sign(
    scope: TenantScope, request: Request, signer: Signer, seq: int, kind: str, specs: list[RuleSpec]
) -> SignedBundle:
    s = _settings(request)
    try:
        return build_bundle(
            signer, str(scope.org_id), seq, kind, specs, _now(),
            timedelta(hours=s.rule_bundle_ttl_hours), frozenset(s.protected_domains),
        )  # fmt: skip
    except BundleError as e:
        scope.db.rollback()
        raise HTTPException(422, {"reason": e.label}) from None


def _new(
    scope: TenantScope, seq: int, kind: str, status: str, pct: int, b: SignedBundle,
    created_by: uuid.UUID | None, prev: uuid.UUID | None,
) -> RuleDeployment:  # fmt: skip
    return RuleDeployment(
        org_id=scope.org_id, seq=seq, kind=kind, status=status, stage_percent=pct,
        manifest=b.manifest, signature=b.signature, bundle_sha256=b.bundle_sha256,
        rule_count=len(b.manifest["rules"]),
        expires_at=datetime.fromisoformat(b.manifest["expires_at"]),
        created_by=created_by, previous_active_id=prev,
    )  # fmt: skip


def _retire(scope: TenantScope) -> uuid.UUID | None:
    """A new bundle takes over: the serving deployment is superseded, a pending one aborted.
    Returns the id of the one that was serving."""
    serving = _one(scope, SERVING)
    if serving is not None and not _cas(scope, serving, SERVING, "superseded"):
        raise _conflict(scope)
    scope.db.execute(
        update(RuleDeployment)
        .where(RuleDeployment.org_id == scope.org_id, RuleDeployment.status.in_(PENDING))
        .values(status="aborted", updated_at=_now())
        .execution_options(synchronize_session=False)
    )
    return serving.id if serving else None


def _audit(
    scope: TenantScope, request: Request, action: str, p: Principal, d: RuleDeployment, **more: Any
) -> None:
    audit(
        scope.db, request, action, p, resource_type="rule_deployment", resource_id=d.id,
        meta={
            "seq": d.seq, "kind": d.kind, "status": d.status, "stage_percent": d.stage_percent,
            "bundle_sha256": d.bundle_sha256, **more,
        },
    )  # fmt: skip


def _counts(db: Session, dep: RuleDeployment) -> tuple[int, int]:
    """(applied, failed) over TRUSTED acks only: nodes that existed before the deployment was
    staged (and, as every ack needs a pull, pulled it). Newer sensors may ack, but their acks are
    only recorded: they never unlock promotion, never dilute the ratio, never block either."""
    n = {
        state: c
        for state, c in db.execute(
            select(DeploymentAck.state, func.count())
            .select_from(DeploymentAck)
            .join(Asset, Asset.id == DeploymentAck.asset_id)
            .where(DeploymentAck.deployment_id == dep.id, Asset.created_at < dep.created_at)
            .group_by(DeploymentAck.state)
        )
    }
    return n.get("applied", 0), n.get("failed", 0)


def _failure_exceeded(db: Session, dep: RuleDeployment, s: Settings) -> bool:
    """Auto-rollback trigger: enough distinct failed nodes AND over the ratio of a sample, all
    counted over trusted acks (a freshly registered sensor key must not drive a rollback)."""
    applied, failed = _counts(db, dep)
    total = applied + failed
    return (
        failed >= s.rollout_min_failed_nodes
        and total >= s.rollout_min_sample
        and failed > s.rollout_failure_ratio * total
    )


def _ai_starters(scope: TenantScope, rule_ids: Collection[uuid.UUID]) -> set[uuid.UUID | None]:
    """Whoever started an AI run that wrote a version of these rules is an author of them."""
    if not rule_ids:
        return set()
    return set(
        scope.db.scalars(
            select(AiRuleRun.user_id)
            .join(AiRuleProvenance, AiRuleProvenance.run_id == AiRuleRun.id)
            .where(AiRuleProvenance.org_id == scope.org_id, AiRuleProvenance.rule_id.in_(rule_ids))
        )
    )


def _people(scope: TenantScope, deps: list[RuleDeployment]) -> set[uuid.UUID]:
    """Everyone who created these deployments or authored/approved ANY version of their rules."""
    people: set[uuid.UUID | None] = {d.created_by for d in deps}
    ids = {uuid.UUID(e["rule_id"]) for d in deps for e in d.manifest["rules"]}
    if ids:
        people |= set(
            scope.db.scalars(
                select(FirewallRule.created_by_user).where(
                    FirewallRule.org_id == scope.org_id, FirewallRule.id.in_(ids)
                )
            )
        )
        for changed, approved in scope.db.execute(
            select(FirewallRuleVersion.changed_by, FirewallRuleVersion.approved_by).where(
                FirewallRuleVersion.rule_id.in_(ids)
            )
        ):
            people |= {changed, approved}
        people |= _ai_starters(scope, ids)
    people.discard(None)
    return {x for x in people if x is not None}


def _check_actor(scope: TenantScope, p: Principal, deps: list[RuleDeployment]) -> None:
    """Four-eyes for promote / rollback / killswitch release. If every admin of the org is
    excluded nobody can act: a clear 409 (needs another admin), never a silent bypass."""
    people = _people(scope, deps)
    if p.user_id in people:
        _refuse_actor(scope, people)


def _refuse_actor(scope: TenantScope, people: Collection[uuid.UUID | None]) -> None:
    """403, or a clear 409 when every admin of the org is excluded (nobody could act)."""
    eligible = scope.db.scalars(
        scope.select(User).where(User.role == "admin", User.is_active.is_(True)).limit(500)
    )
    if not any(u.id not in people for u in eligible):
        raise HTTPException(409, "No eligible admin: another admin must be added")
    raise HTTPException(403, "Actor must not have created or authored/approved this deployment")


def in_cohort(dep_id: uuid.UUID, node_id: uuid.UUID, percent: int) -> bool:
    """Stable per (deployment, node): a node stays in once in as the percentage only grows."""
    h = hashlib.sha256(f"{dep_id}|{node_id}".encode()).digest()
    return int.from_bytes(h[:8], "big") % 100 < percent


# ------------------------------------------------------------------ rule selection


def _pinned_rules(
    scope: TenantScope, request: Request, p: Principal, ids: list[uuid.UUID]
) -> list[RuleSpec]:
    """Approved rules at their current approved version, with four-eyes against the deployer."""
    rules = list(
        scope.db.scalars(
            scope.select(FirewallRule)
            .where(FirewallRule.id.in_(ids))
            .execution_options(populate_existing=True)
        )
    )
    if len(rules) != len(ids):  # unknown or another tenant's id
        raise HTTPException(404, "Rule not found")
    versions = {
        (v.rule_id, v.version): v
        for v in scope.db.scalars(
            select(FirewallRuleVersion)
            .where(FirewallRuleVersion.rule_id.in_(ids))
            .execution_options(populate_existing=True)
        )
    }
    people: set[uuid.UUID | None] = {r.created_by_user for r in rules}
    people |= {v.changed_by for v in versions.values()}  # authors of ANY version
    people |= _ai_starters(scope, ids)
    specs: list[RuleSpec] = []
    for r in rules:
        v = versions.get((r.id, r.current_version))
        if r.status != "approved" or v is None or v.approved_by is None or v.approved_at is None:
            raise HTTPException(409, "Rule is not approved at its current version")
        people.add(v.approved_by)
        specs.append(RuleSpec(str(r.id), r.rule_ref, v.version, r.rule_type, v.rule_content,
                              v.content_sha256))  # fmt: skip
    if p.user_id in people:
        if _limiter(request).first(f"rl:aud:deploy:four_eyes:{p.user_id}", 300):
            audit(
                scope.db, request, "deploy.create_rejected", p, resource_type="rule_deployment",
                meta={"reason": "four_eyes"},
            )  # fmt: skip
        _refuse_actor(scope, people)
    return specs


def _lkg_specs(
    scope: TenantScope, lkg: RuleDeployment, msg: str = "Last known good unusable: killswitch"
) -> list[RuleSpec]:
    """The rule set of a last known good deployment, re-pinned against the DB: every version must
    still exist, be approved and byte-identical, and its rule must not be disabled or archived."""
    entries: list[dict[str, Any]] = lkg.manifest["rules"]
    ids = [uuid.UUID(e["rule_id"]) for e in entries]
    rules = {
        r.id: r
        for r in scope.db.scalars(
            scope.select(FirewallRule)
            .where(FirewallRule.id.in_(ids))
            .execution_options(populate_existing=True)
        )
    }
    versions = {
        (v.rule_id, v.version): v
        for v in scope.db.scalars(
            select(FirewallRuleVersion)
            .where(FirewallRuleVersion.rule_id.in_(ids))
            .execution_options(populate_existing=True)
        )
    }
    specs: list[RuleSpec] = []
    for e, rid in zip(entries, ids, strict=True):
        r, v = rules.get(rid), versions.get((rid, e["version"]))
        if (
            r is None or v is None or v.approved_at is None
            or r.status in ("disabled", "archived") or r.rule_ref != e["rule_ref"]
            or v.content_sha256 != e["content_sha256"] or v.rule_content != e["body"]
        ):  # fmt: skip
            raise _conflict(scope, msg)
        specs.append(RuleSpec(e["rule_id"], r.rule_ref, v.version, r.rule_type, v.rule_content,
                              v.content_sha256))  # fmt: skip
    return specs


def _ruleset(d: RuleDeployment) -> list[tuple[str, int, str]]:
    return sorted((e["rule_id"], e["version"], e["content_sha256"]) for e in d.manifest["rules"])


def _rollback(
    scope: TenantScope, request: Request, signer: Signer, target: RuleDeployment,
    user_id: uuid.UUID | None,
) -> RuleDeployment:  # fmt: skip
    """New bundle (higher seq, kind rollback) re-signing the last known good rule set, active at
    100% at once. The rolled-back deployment ends rolled_back, whatever stage it was in."""
    aborted = target.status == "aborted"
    if aborted:  # an aborted deployment that served nodes (auto-abort) must still be reversible
        served = scope.db.scalar(
            select(DeploymentPull.id).where(DeploymentPull.deployment_id == target.id).limit(1)
        )
        if served is None:
            raise _conflict(scope)
        if _one(scope, PENDING) is not None:  # _retire would abort someone else's rollout
            raise _conflict(scope, "Another deployment is in progress")
        newer = scope.db.scalar(  # never roll back past a newer deployment that served nodes
            scope.select(RuleDeployment)
            .where(
                RuleDeployment.seq > target.seq,
                RuleDeployment.status.in_(SERVING)
                | RuleDeployment.id.in_(select(DeploymentPull.deployment_id)),
            )
            .limit(1)
            .with_only_columns(RuleDeployment.id)
        )
        if newer is not None:
            raise _conflict(scope, "A newer deployment served nodes: roll that one back instead")
    elif target.status not in (*IN_FLIGHT, "active"):
        raise _conflict(scope)
    lkg = (
        _get(scope, target.previous_active_id) if target.previous_active_id is not None else None
    )
    # for an aborted one the LKG must still BE the serving set (never roll back past newer ones)
    ok_status = ("active",) if aborted else ("active", "superseded")
    if lkg is None or lkg.kind == "killswitch" or lkg.status not in ok_status:
        raise _conflict(scope, "No last known good to roll back to: use the killswitch")
    if _ruleset(lkg) == _ruleset(target):
        raise _conflict(scope, "Last known good has the same rule set: nothing to roll back to")
    specs = _lkg_specs(scope, lkg)
    seq = _next_seq(scope)
    bundle = _sign(scope, request, signer, seq, "rollback", specs)
    if not _cas(scope, target, (target.status,), "rolled_back"):
        raise _conflict(scope)
    _retire(scope)
    new = _new(scope, seq, "rollback", "active", 100, bundle, user_id, lkg.id)
    _add(scope, new)
    return new


# ------------------------------------------------------------------ admin routes


@router.post("", response_model=DeploymentDetail, status_code=201)
def create_deployment(
    request: Request,
    pb: tuple[Principal, DeployCreate] = Depends(_json(DeployCreate, _admin("w"))),
    scope: TenantScope = Depends(get_scope),
) -> DeploymentDetail:
    """Stage a bundle (0%, nothing is served yet) of exactly these approved rules."""
    p, body = pb
    signer = _signer(request)
    scope.db.execute(  # serialize creates per org (FOR UPDATE; a no-op on SQLite)
        select(Organization.id).where(Organization.id == scope.org_id).with_for_update()
    )
    _no_killswitch(scope)
    if _one(scope, PENDING) is not None:
        raise HTTPException(409, "Another deployment is in progress")
    specs = _pinned_rules(scope, request, p, body.rule_ids)
    serving = _one(scope, SERVING)
    seq = _next_seq(scope)
    bundle = _sign(scope, request, signer, seq, "rules", specs)
    dep = _new(scope, seq, "rules", "staged", 0, bundle, p.user_id, serving.id if serving else None)
    _add(scope, dep)
    _audit(scope, request, "deploy.create", p, dep, rules=len(specs))  # commits
    return _detail(scope, dep.id)


@router.get("", response_model=list[DeploymentOut], dependencies=_R)
def list_deployments(
    scope: TenantScope = Depends(get_scope),
    limit: Annotated[int, Query(ge=1, le=100)] = 25,
) -> list[DeploymentOut]:
    # shortcut: newest first, capped at `limit`, no cursor; add one when deployments pile up.
    q = (
        scope.select(RuleDeployment)
        .options(defer(RuleDeployment.manifest))  # lists never load the rule bodies
        .order_by(RuleDeployment.seq.desc())
        .limit(limit)
    )
    return [_out(d) for d in scope.db.scalars(q)]


@router.get("/{dep_id}", response_model=DeploymentDetail, dependencies=_R)
def get_deployment(dep_id: uuid.UUID, scope: TenantScope = Depends(get_scope)) -> DeploymentDetail:
    return _detail(scope, dep_id)


@router.post("/{dep_id}/promote", response_model=DeploymentDetail)
def promote(
    dep_id: uuid.UUID,
    request: Request,
    p: Principal = _W,
    scope: TenantScope = Depends(get_scope),
) -> DeploymentDetail:
    """staged -> canary -> rolling -> active, strictly in that order, never skipping a stage.

    Every move re-pins the rules against the DB, needs enough bundle lifetime left, a promoter who
    is not the creator or an author/approver, and (after canary) enough distinct applied acks,
    no failed ack, and the soak time."""
    s = _settings(request)
    _signer(request)  # no key, no rollout: an auto-rollback could not be signed
    _no_killswitch(scope)
    dep = _get(scope, dep_id)
    steps = {
        "staged": ("canary", s.rollout_canary_percent),
        "canary": ("rolling", s.rollout_second_percent),
        "rolling": ("active", 100),
    }
    if dep.status not in steps:
        raise HTTPException(409, "Illegal transition")
    _check_actor(scope, p, [dep])
    if _aware(dep.expires_at) - _now() < timedelta(hours=s.rollout_min_remaining_hours):
        raise HTTPException(409, "Bundle expires too soon: create a new deployment")
    _lkg_specs(scope, dep, "A rule was withdrawn or changed since signing: abort or roll back")
    if dep.status != "staged":
        applied, failed = _counts(scope.db, dep)
        if failed:
            raise HTTPException(409, "A trusted node failed to apply this bundle: roll back")
        if applied < s.rollout_min_applied:
            raise HTTPException(409, "Not enough nodes applied this stage yet")
        if _now() - _aware(dep.updated_at) < timedelta(seconds=s.rollout_soak_seconds):
            raise HTTPException(409, "Soak time of this stage has not elapsed")
    to, pct = steps[dep.status]
    if to == "active":  # the serving one must still be the one this was staged against
        serving = _one(scope, SERVING)
        if (serving.id if serving else None) != dep.previous_active_id:
            raise _conflict(scope, "Serving deployment changed: roll back or create a new one")
        if serving is not None and not _cas(scope, serving, SERVING, "superseded"):
            raise _conflict(scope)
    if not _cas(scope, dep, (dep.status,), to, stage_percent=pct, promoted_by=p.user_id):
        raise _conflict(scope)
    _audit(scope, request, "deploy.promote", p, dep, to_status=to, to_percent=pct)  # commits
    return _detail(scope, dep.id)


@router.post("/{dep_id}/abort", response_model=DeploymentDetail)
def abort(
    dep_id: uuid.UUID,
    request: Request,
    p: Principal = _W,
    scope: TenantScope = Depends(get_scope),
) -> DeploymentDetail:
    """Only a staged deployment (no node was served): after that the nodes must be rolled back."""
    dep = _get(scope, dep_id)
    if not _cas(scope, dep, ("staged",), "aborted"):
        raise _conflict(scope)
    _audit(scope, request, "deploy.abort", p, dep, from_status="staged")  # commits
    return _detail(scope, dep.id)


@router.post("/{dep_id}/rollback", response_model=DeploymentDetail, status_code=201)
def rollback(
    dep_id: uuid.UUID,
    request: Request,
    p: Principal = _W,
    scope: TenantScope = Depends(get_scope),
) -> DeploymentDetail:
    signer = _signer(request)
    _no_killswitch(scope)
    target = _get(scope, dep_id)
    _check_actor(scope, p, [target])
    new = _rollback(scope, request, signer, target, p.user_id)
    _audit(scope, request, "deploy.rollback", p, new, rolled_back_seq=target.seq)  # commits
    return _detail(scope, new.id)


@router.post("/{dep_id}/reissue", response_model=DeploymentDetail, status_code=201)
def reissue(
    dep_id: uuid.UUID,
    request: Request,
    p: Principal = _W,
    scope: TenantScope = Depends(get_scope),
) -> DeploymentDetail:
    """Bundles expire: re-sign the SAME rule set of the serving deployment as a new rollback-kind
    bundle (higher seq, fresh expiry). Nothing calls this automatically yet (scheduler deferred)."""
    signer = _signer(request)
    _no_killswitch(scope)
    if _one(scope, PENDING) is not None:  # a re-issue must not abort someone's rollout
        raise HTTPException(409, "Another deployment is in progress")
    target = _get(scope, dep_id)
    if target.status != "active":
        raise HTTPException(409, "Only the active deployment can be re-issued")
    specs = _lkg_specs(scope, target, "A rule was withdrawn since signing: use a new deployment")
    seq = _next_seq(scope)
    bundle = _sign(scope, request, signer, seq, "rollback", specs)
    _retire(scope)  # supersedes the target (serving) and aborts any pending one
    new = _new(scope, seq, "rollback", "active", 100, bundle, p.user_id, target.previous_active_id)
    _add(scope, new)
    _audit(scope, request, "deploy.reissue", p, new, from_seq=target.seq)  # commits
    return _detail(scope, new.id)


def _engage_killswitch(
    scope: TenantScope, request: Request, signer: Signer, user_id: uuid.UUID | None
) -> RuleDeployment:
    res = scope.db.execute(
        update(Organization)
        .where(Organization.id == scope.org_id, Organization.killswitch.is_(False))
        .values(killswitch=True)
        .execution_options(synchronize_session=False)
    )
    if _rowcount(res) != 1:
        raise _conflict(scope, "Killswitch already engaged")
    seq = _next_seq(scope)
    bundle = _sign(scope, request, signer, seq, "killswitch", [])
    prev = _retire(scope)
    dep = _new(scope, seq, "killswitch", "killswitch", 100, bundle, user_id, prev)
    _add(scope, dep)
    return dep


_ADMIN = require_role("admin")
_KS_DOWN_SEEN: dict[uuid.UUID, float] = {}  # in-memory audit dedupe (per process)
_KS_DOWN_TTL = 60.0


def _ks_gate(
    request: Request, p: Principal = Depends(_ADMIN), db: Session = Depends(get_db)
) -> Principal:
    """Killswitch must work when Redis is down: the pre-limit FAILS OPEN here (and is audited)."""
    s = _settings(request)
    try:
        d = _limiter(request).hit(f"rl:deploy:ks:{p.user_id}", s.rate_deploy_write_per_minute, 60)
    except RateLimitUnavailable:
        now = time.monotonic()
        if now - _KS_DOWN_SEEN.get(p.user_id, -_KS_DOWN_TTL) >= _KS_DOWN_TTL:  # one row/user/min
            if len(_KS_DOWN_SEEN) > 1000:
                _KS_DOWN_SEEN.clear()
            _KS_DOWN_SEEN[p.user_id] = now
            audit(db, request, "deploy.killswitch_limiter_down", p, resource_type="rule_deployment")
        return p
    if not d.allowed:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(d.retry_after)})
    return p


@router.post("/killswitch", response_model=DeploymentDetail, status_code=201)
def killswitch(
    request: Request, p: Principal = Depends(_ks_gate), scope: TenantScope = Depends(get_scope)
) -> DeploymentDetail:
    """Signed EMPTY bundle (kind killswitch) at 100% at once; no new deployment until released."""
    dep = _engage_killswitch(scope, request, _signer(request), p.user_id)
    _audit(scope, request, "deploy.killswitch", p, dep)  # commits
    return _detail(scope, dep.id)


@router.post("/killswitch/release")
def release_killswitch(
    request: Request, p: Principal = _W, scope: TenantScope = Depends(get_scope)
) -> dict[str, bool]:
    """Lifts the flag only (nodes keep the killswitch bundle until a NEW deployment is active).
    Another admin may release at once; the one who triggered it only after the cooldown
    (`SKYNET_KILLSWITCH_COOLDOWN_HOURS`) as an audited break-glass."""
    if not scope.db.scalar(select(Organization.killswitch).where(Organization.id == scope.org_id)):
        raise _conflict(scope, "Killswitch not engaged")
    ks = scope.db.scalars(
        scope.select(RuleDeployment)
        .where(RuleDeployment.kind == "killswitch")
        .order_by(RuleDeployment.seq.desc())
    ).first()
    glass = ks is not None and ks.created_by == p.user_id
    cooldown = timedelta(hours=_settings(request).killswitch_cooldown_hours)
    if ks is not None and glass and _now() - _aware(ks.created_at) < cooldown:
        raise HTTPException(403, "Only another admin may release before the cooldown has passed")
    res = scope.db.execute(
        update(Organization)
        .where(Organization.id == scope.org_id, Organization.killswitch.is_(True))
        .values(killswitch=False)
        .execution_options(synchronize_session=False)
    )
    if _rowcount(res) != 1:
        raise _conflict(scope, "Killswitch not engaged")
    action = "deploy.killswitch_release_breakglass" if glass else "deploy.killswitch_release"
    audit(scope.db, request, action, p, resource_type="organization", resource_id=scope.org_id)
    return {"killswitch": False}


# ------------------------------------------------------------------ agent routes (sensor key)

Reason = Literal[
    "ok", "apachectl_test_failed", "verification_failed", "apply_failed", "health_check_failed",
    "other",
]  # fmt: skip


class AckIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    seq: int = Field(ge=1, le=2_147_483_647)
    state: Literal["applied", "failed"]
    reason: Reason  # fixed labels only, no free text

    @model_validator(mode="after")
    def _consistent(self) -> Self:
        if (self.state == "applied") != (self.reason == "ok"):
            raise ValueError("reason does not match state")
        return self


class AckOut(BaseModel):
    status: Literal["recorded", "duplicate"]


class AgentBundle(BaseModel):
    # expired: the serving bundle is past expires_at; the node must not trust it (an admin
    # re-issues it, see /deployments/{id}/reissue).
    status: Literal["bundle", "unchanged", "none", "expired"]
    seq: int | None = None
    bundle: dict[str, Any] | None = None
    signature: str | None = None
    bundle_sha256: str | None = None


def _node_gate(request: Request, sensor: Sensor = Depends(get_sensor)) -> Sensor:
    s = _settings(request)  # own bucket: pulls must not starve acks (and vice versa)
    key = f"rl:sensor:deploy_pull:{sensor.asset_id}"
    d = _limiter(request).hit(key, s.rate_sensor_deploy_per_minute, 60)
    if not d.allowed:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(d.retry_after)})
    return sensor


_INTACT_TTL = 60.0  # seconds a passed integrity check is trusted per (deployment, updated_at)


def _intact(request: Request, org_id: uuid.UUID, d: RuleDeployment) -> bool:
    """The stored row must still be what was signed, and be this tenant's. Cached, so a pull does
    not re-hash the manifest every time. shortcut: a DB edit that keeps updated_at is seen only
    after the TTL; add a trigger or a signature check on read if that matters."""
    cache: dict[tuple[uuid.UUID, datetime], float] = request.app.state.deploy_ok
    key, now = (d.id, d.updated_at), time.monotonic()
    seen = cache.get(key)
    if seen is not None and now - seen < _INTACT_TTL:
        return True
    ok = (
        hashlib.sha256(canonical(d.manifest)).hexdigest() == d.bundle_sha256
        and d.manifest.get("org_id") == str(org_id)
        and d.manifest.get("seq") == d.seq
    )
    if ok:
        if len(cache) > 1000:
            cache.clear()
        cache[key] = now
    return ok


@agent.get("/current", response_model=AgentBundle)
def current_bundle(
    request: Request,
    have_seq: Annotated[int | None, Query(ge=0, le=2_147_483_647)] = None,
    sensor: Sensor = Depends(_node_gate),
    db: Session = Depends(get_db),
) -> AgentBundle:
    """The bundle for THIS node: the in-flight one if the node is in its cohort, else the serving
    one. The agent must still verify the signature itself (verify_bundle). A pull is recorded:
    only a node that pulled a deployment can ack it."""
    rows = list(
        db.scalars(
            select(RuleDeployment)
            .where(RuleDeployment.org_id == sensor.org_id, RuleDeployment.status.in_(NODE_VISIBLE))
            .options(defer(RuleDeployment.manifest))  # loaded below only if it is served
            .execution_options(populate_existing=True)
        )
    )
    serving = next((r for r in rows if r.status in SERVING), None)
    flight = next((r for r in rows if r.status in IN_FLIGHT), None)
    in_flight = flight and in_cohort(flight.id, sensor.asset_id, flight.stage_percent)
    chosen = flight if in_flight else serving
    if chosen is None:
        return AgentBundle(status="none")
    if _aware(chosen.expires_at) <= _now():
        return AgentBundle(status="expired", seq=chosen.seq)
    if have_seq == chosen.seq:  # before any hashing
        return AgentBundle(status="unchanged", seq=chosen.seq)
    if not _intact(request, sensor.org_id, chosen):
        raise HTTPException(503, "Service unavailable")
    ins: Any = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    db.execute(
        ins(DeploymentPull)
        .values(
            id=uuid.uuid4(), deployment_id=chosen.id, asset_id=sensor.asset_id,
            org_id=sensor.org_id, seq=chosen.seq, created_at=_now(),
        )  # fmt: skip
        .on_conflict_do_nothing(index_elements=["deployment_id", "asset_id"])
    )
    db.commit()
    return AgentBundle(
        status="bundle", seq=chosen.seq, bundle=chosen.manifest, signature=chosen.signature,
        bundle_sha256=chosen.bundle_sha256,
    )  # fmt: skip


def _sys_audit(
    db: Session, org_id: uuid.UUID, action: str, dep: RuleDeployment, **meta: Any
) -> None:
    """System actor: no user, org kept so the tenant sees it. Metadata only."""
    db.add(
        AuditLog(
            org_id=org_id, action=action, resource_type="rule_deployment", resource_id=dep.id,
            meta={"seq": dep.seq, **meta},
        )  # fmt: skip
    )
    db.commit()


def _auto_rollback(request: Request, db: Session, org_id: uuid.UUID, dep_id: uuid.UUID) -> None:
    """After a failed ack in canary/rolling. Below the thresholds the failure only blocks
    promotion when it comes from a trusted node (promote refuses on any trusted failed ack) and is
    audited either way. Past them, nodes that already
    run the in-flight seq need something newer: a rollback bundle of the serving set. The auto path
    NEVER mints an empty (killswitch) bundle: if the rollback is impossible (no usable last known
    good, no key) the deployment is aborted (blocks rollout), `deploy.auto_unrecoverable` is
    audited and an ADMIN decides (rollback, new deployment or killswitch)."""
    scope = TenantScope(db, org_id)
    dep = _get(scope, dep_id)
    if dep.status not in IN_FLIGHT:
        return
    if not _failure_exceeded(db, dep, _settings(request)):
        _sys_audit(db, org_id, "deploy.ack_failed", dep)
        return
    action, result = "deploy.auto_rollback", dep
    try:
        result = _rollback(scope, request, _signer(request), dep, None)
    except HTTPException:  # no key, no usable last known good, or a lost race
        db.rollback()
        if not _cas(scope, dep, IN_FLIGHT, "aborted"):
            db.rollback()
            return
        action = "deploy.auto_unrecoverable"
    _sys_audit(db, org_id, action, dep, new_seq=result.seq, bundle_sha256=result.bundle_sha256)


_ack_body = _body("deploy_ack", lambda s: s.rate_sensor_deploy_per_minute, lambda _: 1024)


@agent.post("/ack", response_model=AckOut)
def ack(
    request: Request,
    raw: bytes = Depends(_ack_body),
    sensor: Sensor = Depends(get_sensor),
    db: Session = Depends(get_db),
) -> AckOut:
    body = _parse(AckIn, raw)
    dep = db.scalars(
        select(RuleDeployment).where(
            RuleDeployment.org_id == sensor.org_id, RuleDeployment.seq == body.seq
        )
    ).first()
    if dep is None:
        raise HTTPException(404, "Deployment not found")
    if dep.status not in NODE_VISIBLE or (
        dep.status in IN_FLIGHT and not in_cohort(dep.id, sensor.asset_id, dep.stage_percent)
    ):
        raise HTTPException(409, "Deployment was not served to this node")
    pulled = db.scalar(
        select(DeploymentPull.id).where(
            DeploymentPull.deployment_id == dep.id, DeploymentPull.asset_id == sensor.asset_id
        )
    )
    if pulled is None:  # an ack from a node that never fetched this bundle counts for nothing
        raise HTTPException(409, "Deployment was not pulled by this node")
    ins: Any = pg_insert if db.get_bind().dialect.name == "postgresql" else sqlite_insert
    stmt = (
        ins(DeploymentAck)
        .values(
            id=uuid.uuid4(), deployment_id=dep.id, asset_id=sensor.asset_id, org_id=sensor.org_id,
            state=body.state, reason=body.reason, created_at=_now(),
        )  # fmt: skip
        .on_conflict_do_nothing(index_elements=["deployment_id", "asset_id"])
        .returning(DeploymentAck.id)
    )
    if db.execute(stmt).first() is None:  # one ack per node and deployment
        prior = db.scalar(
            select(DeploymentAck.state).where(
                DeploymentAck.deployment_id == dep.id, DeploymentAck.asset_id == sensor.asset_id
            )
        )
        db.rollback()
        if prior != body.state:
            raise HTTPException(409, "Conflicting acknowledgement")
        return AckOut(status="duplicate")
    db.commit()
    if body.state == "failed" and dep.status in IN_FLIGHT:
        _auto_rollback(request, db, sensor.org_id, dep.id)
    elif body.state == "failed" and dep.status in SERVING:  # live bundle failing on a node
        _sys_audit(db, sensor.org_id, "deploy.ack_failed_active", dep, reason=body.reason)
    return AckOut(status="recorded")
