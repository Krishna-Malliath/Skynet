"""Firewall rule lifecycle API: create -> validate -> submit -> human approval (four-eyes).

NO signing, NO deployment, NO agent endpoints here: 'approved' only means a second human accepted
exactly this version+hash. There is no 'active' status and no hard delete. Rule content is
UNTRUSTED text: it is only ever returned as stored data (never rendered or executed by this API)
and never copied into audit rows (meta holds rule_ref, version and content_sha256 only).

Security invariants: every query is tenant scoped (another org's id is a 404); every transition is
one conditional UPDATE on (id, org_id, status, current_version), so concurrent requests cannot
double-transition; content is re-validated on submit and approve; approval is pinned to the
version AND hash; the approver must not have authored ANY version of the rule nor created it,
and the version's author must be known. Rejected approvals and role 403s are audited (reason /
action only; both deduped per user for a few minutes). Every /rules response, error responses
included, carries Cache-Control: no-store and nosniff (RulesHeaders middleware, see app.py).
"""

import base64
import logging
import re
import uuid
from collections.abc import Awaitable, Callable
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Annotated, Any, Literal, TypeVar

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import and_, or_, select, update
from sqlalchemy.orm import Session
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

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
from gateway.events import _decode, _utc
from gateway.intel.normalize import CVE_RE, Clean, Severity
from gateway.models import (
    AiRuleProvenance,
    AiRuleRun,
    FirewallRule,
    FirewallRuleVersion,
    Organization,
    ThreatIndicator,
)
from gateway.rules.validate import (
    ID_BASE,
    ID_MAX,
    ID_PLACEHOLDER,
    MAX_CONTENT,
    REF_BASE,
    RuleError,
    content_sha256,
    id_errors,
    modsec_id,
    validate_rule,
)
from gateway.sensor import _parse, _read_capped
from gateway.settings import Settings

NO_STORE_PREFIXES = ("/rules", "/deployments", "/sensor/deploy", "/ai", "/orgs")  # +rollout API
AI_AUTHOR = "ai:rule-writer"  # author marker of a non-human version (changed_by stays NULL)


class RulesHeaders:
    """ASGI middleware: no-store + nosniff on EVERY /rules, /deployments and /sensor/deploy
    response (401/403/404/409/422/429 too; a dependency cannot set headers on an error response)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        path = scope.get("path", "")
        if scope["type"] != "http" or not any(
            path == pre or path.startswith(pre + "/") for pre in NO_STORE_PREFIXES
        ):
            await self.app(scope, receive, send)
            return

        started = False

        async def wrapped(message: Message) -> None:
            nonlocal started
            if message["type"] == "http.response.start":
                started = True
                message.setdefault("headers", [])
                headers = MutableHeaders(scope=message)
                headers["Cache-Control"] = "no-store"
                headers["X-Content-Type-Options"] = "nosniff"
            await send(message)

        try:
            await self.app(scope, receive, wrapped)
        except Exception as exc:
            # Starlette would answer from ServerErrorMiddleware, OUTSIDE this middleware, without
            # the headers. Answer here with a generic body (the traceback goes to the log only).
            if started:
                raise
            log = logging.getLogger("gateway.rules")
            if path.startswith("/rules"):
                log.exception("unhandled error on a /rules route")
            else:  # deployment routes: exception TYPE only (messages may hold rule text)
                log.error("unhandled %s on a deployment route", type(exc).__name__)
            body = b'{"detail":"Internal error"}'
            await wrapped(
                {
                    "type": "http.response.start", "status": 500,
                    "headers": [
                        (b"content-type", b"application/json"),
                        (b"content-length", str(len(body)).encode()),
                    ],
                }  # fmt: skip
            )
            await wrapped({"type": "http.response.body", "body": body})


# get_principal at router level: no /rules route is reachable without a valid user token.
router = APIRouter(prefix="/rules", tags=["rules"], dependencies=[Depends(get_principal)])
Status = Literal["draft", "pending_approval", "approved", "rejected", "disabled", "archived"]
RuleType = Literal["modsecurity", "dns_block"]
Category = Annotated[str, Field(pattern=r"^[a-z][a-z0-9_]{0,49}$")]
MAX_RULES_PER_ORG = 999_999  # keeps every ModSecurity id inside 1,000,000-1,999,999
PROVISIONAL_REF = "SKYNET-100001"  # only used to validate before the counter is taken
_M = TypeVar("_M", bound=BaseModel)


# ------------------------------------------------------------------ request gates


def _rate(request: Request, key: str, limit: int) -> None:
    d = _limiter(request).hit(key, limit, 60)
    if not d.allowed:  # no audit row: volume
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(d.retry_after)})


def _write(*roles: str) -> Callable[..., Principal]:
    """Role check, then the per-user write rate limit (Redis; fails closed)."""
    check = require_role(*roles)

    def dep(request: Request, p: Principal = Depends(check)) -> Principal:
        s: Settings = request.app.state.settings
        _rate(request, f"rl:rules:w:{p.user_id}", s.rate_rules_write_per_minute)
        return p

    return dep


def _write_rule(action: str, *roles: str) -> Callable[..., Principal]:
    """Like _write for /{rule_id} routes. The rate limit comes FIRST, so a refused role cannot loop
    on DB lookups; a role refusal is audited (deduped per user+action+rule)."""
    check = require_role(*roles)

    def dep(
        request: Request,
        rule_id: uuid.UUID,
        p: Principal = Depends(get_principal),
        db: Session = Depends(get_db),
    ) -> Principal:
        s: Settings = request.app.state.settings
        _rate(request, f"rl:rules:w:{p.user_id}", s.rate_rules_write_per_minute)
        try:
            check(p)
        except HTTPException:
            ref = db.scalars(
                select(FirewallRule.rule_ref).where(
                    FirewallRule.id == rule_id, FirewallRule.org_id == p.org_id
                )
            ).first()
            # Only a rule of the caller's org takes the dedupe slot: a random or foreign id burns
            # nothing, audits nothing and answers exactly like any other 403.
            key = f"rl:aud:rules:forbidden:{p.user_id}:{action}:{rule_id}"
            if ref is not None and _limiter(request).first(key, 300):
                audit(
                    db, request, "rule.forbidden", p, resource_type="firewall_rule",
                    resource_id=rule_id, meta={"rule_ref": ref, "action": action},
                )  # fmt: skip
            raise
        return p

    return dep


def _read(request: Request, p: Principal = Depends(get_principal)) -> None:
    s: Settings = request.app.state.settings
    _rate(request, f"rl:rules:r:{p.user_id}", s.rate_rules_read_per_minute)


def _json(
    model: type[_M], gate: Callable[..., Principal]
) -> Callable[..., Awaitable[tuple[Principal, _M]]]:
    """Auth + rate limit first, then the body is read with a hard size cap BEFORE parsing."""

    async def dep(request: Request, p: Principal = Depends(gate)) -> tuple[Principal, _M]:
        s: Settings = request.app.state.settings
        cap = s.rules_max_body_bytes
        declared = request.headers.get("content-length", "")
        try:
            n = int(declared) if declared else 0
        except ValueError:
            raise HTTPException(400, "Invalid Content-Length") from None
        if n < 0:
            raise HTTPException(400, "Invalid Content-Length")
        if n > cap:
            raise HTTPException(413, "Payload too large")
        raw = await _read_capped(request.stream(), cap, s.sensor_body_timeout_seconds)
        return p, _parse(model, raw)

    return dep


_ADMIN_OP = Depends(_write("admin", "operator"))
_ARCHIVE = Depends(_write_rule("archive", "admin"))
_DISABLE = Depends(_write_rule("disable", "admin"))  # taking a live rule out is an admin call
_READ = [Depends(_read)]


# ------------------------------------------------------------------ schemas


class RuleCreate(BaseModel):
    model_config = ConfigDict(extra="forbid")  # org_id/status/is_ai_generated are never client set
    name: Clean = Field(min_length=1, max_length=255)
    description: Clean | None = Field(default=None, max_length=2000)
    rule_type: RuleType
    attack_category: Category | None = None
    severity: Severity
    content: str = Field(min_length=1, max_length=MAX_CONTENT)  # validated, never "cleaned"
    change_reason: Clean | None = Field(default=None, max_length=500)
    source_cve: Annotated[str, Field(pattern=CVE_RE.pattern)] | None = None
    source_ioc_id: uuid.UUID | None = None


class RuleEdit(BaseModel):
    model_config = ConfigDict(extra="forbid")  # rule_type is immutable
    expected_version: int = Field(ge=1, le=1_000_000)
    content: str = Field(min_length=1, max_length=MAX_CONTENT)
    change_reason: Clean | None = Field(default=None, max_length=500)
    # Only fields the client sent are applied (exclude_unset); name/severity are NOT NULL.
    name: Clean = Field(default="x", min_length=1, max_length=255)
    description: Clean | None = Field(default=None, max_length=2000)
    severity: Severity = "medium"
    attack_category: Category | None = None


class ApproveIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    version: int = Field(ge=1, le=1_000_000)
    content_sha256: str = Field(pattern=r"^[0-9a-f]{64}$")


class RejectIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    comment: Clean = Field(min_length=1, max_length=1000, pattern=r"\S")


class RuleOut(BaseModel):
    model_config = ConfigDict(from_attributes=True)
    id: uuid.UUID
    rule_ref: str
    name: str
    description: str | None
    rule_type: str
    attack_category: str | None
    severity: str
    status: str
    current_version: int
    is_ai_generated: bool
    source_cve: str | None
    source_ioc_id: uuid.UUID | None
    created_by_user: uuid.UUID | None
    created_at: datetime
    updated_at: datetime


class VersionOut(BaseModel):
    version: int
    content: str  # UNTRUSTED text: clients must escape it
    content_sha256: str
    changed_by: uuid.UUID | None
    author_label: str | None  # 'ai:rule-writer' for a version no human wrote
    change_reason: str | None
    created_at: datetime
    approved_by: uuid.UUID | None
    approved_at: datetime | None
    rejected_by: uuid.UUID | None
    rejected_at: datetime | None
    review_comment: str | None


class RuleDetail(RuleOut):
    current: VersionOut


class RulePage(BaseModel):
    items: list[RuleOut]
    next_cursor: str | None


def _vout(v: FirewallRuleVersion) -> VersionOut:
    return VersionOut(
        version=v.version, content=v.rule_content, content_sha256=v.content_sha256,
        changed_by=v.changed_by, author_label=v.author_label, change_reason=v.change_reason,
        created_at=v.created_at, approved_by=v.approved_by, approved_at=v.approved_at,
        rejected_by=v.rejected_by, rejected_at=v.rejected_at, review_comment=v.review_comment,
    )  # fmt: skip


# ------------------------------------------------------------------ helpers


def _now() -> datetime:
    return datetime.now(UTC)


def _errors(errs: list[RuleError]) -> list[dict[str, Any]]:
    return [{"code": e.code, "message": e.message, "position": e.position} for e in errs]


def _invalid(errs: list[RuleError]) -> HTTPException:
    return HTTPException(422, {"errors": _errors(errs)})


def _extra(request: Request) -> frozenset[str]:
    s: Settings = request.app.state.settings
    return frozenset(s.protected_domains)


def _get_rule(scope: TenantScope, rule_id: uuid.UUID) -> FirewallRule:
    # Scoped query: another tenant's id is indistinguishable from a missing one.
    rule: FirewallRule | None = scope.db.scalars(
        scope.select(FirewallRule)
        .where(FirewallRule.id == rule_id)
        .execution_options(populate_existing=True)  # core UPDATEs bypass the ORM state
    ).first()
    if rule is None:
        raise HTTPException(404, "Rule not found")
    return rule


def _version(scope: TenantScope, rule: FirewallRule, n: int) -> FirewallRuleVersion | None:
    # Only reachable with a rule already loaded through the tenant scope.
    v: FirewallRuleVersion | None = scope.db.scalars(
        select(FirewallRuleVersion)
        .where(FirewallRuleVersion.rule_id == rule.id, FirewallRuleVersion.version == n)
        .execution_options(populate_existing=True)
    ).first()
    return v


def _current(scope: TenantScope, rule: FirewallRule) -> FirewallRuleVersion:
    v = _version(scope, rule, rule.current_version)
    if v is None:  # cannot happen: a rule and its first version are created together
        raise HTTPException(500, "Rule data is inconsistent")
    return v


def _detail(scope: TenantScope, rule_id: uuid.UUID) -> RuleDetail:
    rule = _get_rule(scope, rule_id)
    return RuleDetail(
        **RuleOut.model_validate(rule).model_dump(), current=_vout(_current(scope, rule))
    )


def _audit(
    scope: TenantScope,
    request: Request,
    action: str,
    p: Principal,
    rule: FirewallRule,
    version: int,
    sha: str,
    extra: dict[str, Any] | None = None,
) -> None:
    # Metadata only: never rule content, comments or request bodies.
    audit(
        scope.db, request, action, p, resource_type="firewall_rule", resource_id=rule.id,
        meta={
            "rule_ref": rule.rule_ref, "version": version, "content_sha256": sha, **(extra or {})
        },
    )  # fmt: skip


def _cas(
    scope: TenantScope, rule: FirewallRule, frm: tuple[str, ...], to: str, version: int
) -> bool:
    """The ONLY status writer: one conditional UPDATE; False if another request got there."""
    res = scope.db.execute(
        update(FirewallRule)
        .where(
            FirewallRule.id == rule.id,
            FirewallRule.org_id == scope.org_id,
            FirewallRule.status.in_(frm),
            FirewallRule.current_version == version,
        )
        .values(status=to, updated_at=_now())
        .execution_options(synchronize_session=False)
    )
    return _rowcount(res) == 1


def _conflict(scope: TenantScope) -> HTTPException:
    scope.db.rollback()
    return HTTPException(409, "Illegal transition or stale version")


def _check(request: Request, rule: FirewallRule, ver: FirewallRuleVersion) -> list[RuleError]:
    """Defense in depth: the STORED text is checked again (hash first: detects DB tampering)."""
    if content_sha256(ver.rule_content) != ver.content_sha256:
        return [RuleError("integrity", "stored content does not match its hash")]
    return validate_rule(rule.rule_type, ver.rule_content, rule.rule_ref, _extra(request))


def _rejected(
    scope: TenantScope, request: Request, p: Principal, rule: FirewallRule, version: int, why: str
) -> None:
    # Metadata only: rule_ref, version and a fixed reason code. One row per user+rule+reason per 5
    # minutes, so a repeated bad approval cannot flood the audit log.
    if not _limiter(request).first(f"rl:aud:rules:rejected:{p.user_id}:{rule.id}:{why}", 300):
        return
    audit(
        scope.db, request, "rule.approve_rejected", p, resource_type="firewall_rule",
        resource_id=rule.id, meta={"rule_ref": rule.rule_ref, "version": version, "reason": why},
    )  # fmt: skip


def _next_ref(scope: TenantScope) -> str:
    """Atomic per-org counter: one UPDATE ... RETURNING (row lock serializes concurrent creates)."""
    n = scope.db.execute(
        update(Organization)
        .where(Organization.id == scope.org_id)
        .values(rule_counter=Organization.rule_counter + 1)
        .returning(Organization.rule_counter)
        .execution_options(synchronize_session=False)
    ).scalar_one_or_none()
    if n is None:
        scope.db.rollback()
        raise HTTPException(404, "Organization not found")
    if n > MAX_RULES_PER_ORG:
        scope.db.rollback()
        raise HTTPException(409, "Rule limit reached")
    return f"SKYNET-{REF_BASE + n}"


_ID_RE = re.compile(r"(?:^|[ ,\"])id:([0-9]{7})(?=[,\"' ]|$)")


def _explicit_ref(content: str) -> str:
    """The rule_ref an explicit `id:N` derives to (the provisional one when there is none)."""
    m = _ID_RE.search(content)
    if m and ID_BASE <= int(m.group(1)) <= ID_MAX:
        return f"SKYNET-{REF_BASE + int(m.group(1)) - ID_BASE}"
    return PROVISIONAL_REF


def _with_id(rule_type: str, content: str, rule_ref: str) -> str:
    if rule_type != "modsecurity":
        return content
    return content.replace(ID_PLACEHOLDER, f"id:{modsec_id(rule_ref)}", 1)


def _encode(r: FirewallRule) -> str:
    return base64.urlsafe_b64encode(f"{_utc(r.created_at).isoformat()}|{r.id}".encode()).decode()


# ------------------------------------------------------------------ create / read / edit

_create_body = _json(RuleCreate, _write("admin", "operator"))
_edit_body = _json(RuleEdit, _write("admin", "operator"))
_approve_body = _json(ApproveIn, _write_rule("approve", "admin"))
_reject_body = _json(RejectIn, _write_rule("reject", "admin"))


@dataclass(frozen=True)
class AiOrigin:
    """Provenance of a rule the AI rule writer proposed (gateway/ai). Its presence is the ONLY
    thing that differs from a human create: the result is still a validated v1 'draft'."""

    run_id: uuid.UUID
    event_ids: list[str]
    indicator_ids: list[str]
    cve_ids: list[str]
    model_id: str
    prompt_hash: str
    prompt_version: str


@router.post("", response_model=RuleDetail, status_code=201)
def create_rule(
    request: Request,
    pb: tuple[Principal, RuleCreate] = Depends(_create_body),
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    """Validates, then stores v1 as 'draft'. Write `id:@@ID@@` and the server fills in the id."""
    p, body = pb
    return _detail(scope, create_draft(scope, request, p, body))


def create_draft(
    scope: TenantScope,
    request: Request,
    p: Principal,
    body: RuleCreate,
    ai: AiOrigin | None = None,
) -> uuid.UUID:
    """The one create path (human and AI). `p` is the human acting; with `ai` the version is
    authored by the non-human marker instead (changed_by/created_by_user NULL) and a provenance
    row is stored in the same transaction. Raises HTTPException (422 invalid, 409 limit)."""
    if body.source_ioc_id and scope.db.get(ThreatIndicator, body.source_ioc_id) is None:
        raise HTTPException(422, "Unknown source_ioc_id")
    # Validate BEFORE the org counter row is locked. An explicit id is checked against the ref it
    # derives to; after allocation the real ref must equal it (else 422 id_mismatch).
    explicit = body.rule_type == "modsecurity" and ID_PLACEHOLDER not in body.content
    pre_ref = _explicit_ref(body.content) if explicit else PROVISIONAL_REF
    pre = _with_id(body.rule_type, body.content, pre_ref)
    errs = validate_rule(body.rule_type, pre, pre_ref, _extra(request))
    if errs:
        raise _invalid(errs)
    ref = _next_ref(scope)
    content = _with_id(body.rule_type, body.content, ref)
    if body.rule_type == "modsecurity":
        errs = id_errors(content, ref)  # only the substituted / explicit id can differ
    if errs:
        scope.db.rollback()  # the allocated number is given back
        raise _invalid(errs)
    sha = content_sha256(content)
    rule = FirewallRule(
        org_id=scope.org_id, rule_ref=ref, name=body.name, description=body.description,
        rule_type=body.rule_type, attack_category=body.attack_category, severity=body.severity,
        status="draft", current_version=1, is_ai_generated=ai is not None,
        source_cve=body.source_cve, source_ioc_id=body.source_ioc_id,
        created_by_user=None if ai else p.user_id,
    )  # fmt: skip
    scope.db.add(rule)
    scope.db.flush()  # parent first: SQLite enforces the FK
    scope.db.add(
        FirewallRuleVersion(
            rule_id=rule.id, version=1, rule_content=content, content_sha256=sha,
            changed_by=None if ai else p.user_id, author_label=AI_AUTHOR if ai else None,
            change_reason=body.change_reason,
        )  # fmt: skip
    )
    if ai is None:
        _audit(scope, request, "rule.create", p, rule, 1, sha)  # commits
        return rule.id
    scope.db.add(
        AiRuleProvenance(
            org_id=scope.org_id, rule_id=rule.id, version=1, run_id=ai.run_id,
            source_event_ids=ai.event_ids, indicator_ids=ai.indicator_ids, cve_ids=ai.cve_ids,
            model_id=ai.model_id, prompt_hash=ai.prompt_hash, prompt_version=ai.prompt_version,
        )  # fmt: skip
    )
    extra = {"run_id": str(ai.run_id), "author": AI_AUTHOR}  # p = the human who started the run
    _audit(scope, request, "rule.create_ai", p, rule, 1, sha, extra)  # commits
    return rule.id


@router.get("", response_model=RulePage, dependencies=_READ)
def list_rules(
    scope: TenantScope = Depends(get_scope),
    status: Status | None = None,
    rule_type: RuleType | None = None,
    attack_category: Annotated[str | None, Query(max_length=50)] = None,
    severity: Severity | None = None,
    is_ai_generated: bool | None = None,
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
    cursor: Annotated[str | None, Query(max_length=200)] = None,
) -> RulePage:
    q = scope.select(FirewallRule)
    if status:
        q = q.where(FirewallRule.status == status)
    if rule_type:
        q = q.where(FirewallRule.rule_type == rule_type)
    if attack_category:
        q = q.where(FirewallRule.attack_category == attack_category)
    if severity:
        q = q.where(FirewallRule.severity == severity)
    if is_ai_generated is not None:
        q = q.where(FirewallRule.is_ai_generated == is_ai_generated)
    if cursor:  # keyset on (created_at, id)
        c_ts, c_id = _decode(cursor)
        q = q.where(
            or_(
                FirewallRule.created_at < c_ts,
                and_(FirewallRule.created_at == c_ts, FirewallRule.id < c_id),
            )
        )
    q = q.order_by(FirewallRule.created_at.desc(), FirewallRule.id.desc()).limit(limit + 1)
    rows = list(scope.db.scalars(q))
    page = rows[:limit]
    return RulePage(
        items=[RuleOut.model_validate(r) for r in page],
        next_cursor=_encode(page[-1]) if len(rows) > limit else None,
    )


@router.get("/{rule_id}", response_model=RuleDetail, dependencies=_READ)
def get_rule(rule_id: uuid.UUID, scope: TenantScope = Depends(get_scope)) -> RuleDetail:
    return _detail(scope, rule_id)


# shortcut: newest first, capped at `limit`, no cursor; add one if rules get hundreds of edits.
@router.get("/{rule_id}/versions", response_model=list[VersionOut], dependencies=_READ)
def list_versions(
    rule_id: uuid.UUID,
    scope: TenantScope = Depends(get_scope),
    limit: Annotated[int, Query(ge=1, le=200)] = 50,
) -> list[VersionOut]:
    rule = _get_rule(scope, rule_id)
    rows = scope.db.scalars(
        select(FirewallRuleVersion)
        .where(FirewallRuleVersion.rule_id == rule.id)
        .order_by(FirewallRuleVersion.version.desc())
        .limit(limit)
    )
    return [_vout(v) for v in rows]


@router.get("/{rule_id}/versions/{n}", response_model=VersionOut, dependencies=_READ)
def get_version(
    rule_id: uuid.UUID,
    n: Annotated[int, Path(ge=1, le=1_000_000)],
    scope: TenantScope = Depends(get_scope),
) -> VersionOut:
    v = _version(scope, _get_rule(scope, rule_id), n)
    if v is None:
        raise HTTPException(404, "Version not found")
    return _vout(v)


@router.put("/{rule_id}", response_model=RuleDetail)
def edit_rule(
    rule_id: uuid.UUID,
    request: Request,
    pb: tuple[Principal, RuleEdit] = Depends(_edit_body),
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    """Always a NEW version and status 'draft': any earlier approval no longer applies."""
    p, body = pb
    rule = _get_rule(scope, rule_id)
    if rule.status == "archived" or rule.current_version != body.expected_version:
        raise HTTPException(409, "Archived rule or stale expected_version")
    content = _with_id(rule.rule_type, body.content, rule.rule_ref)
    errs = validate_rule(rule.rule_type, content, rule.rule_ref, _extra(request))
    if errs:
        raise _invalid(errs)
    sha = content_sha256(content)
    new = body.expected_version + 1
    fields = {"name", "description", "severity", "attack_category"}
    meta = body.model_dump(include=fields, exclude_unset=True)
    res = scope.db.execute(
        update(FirewallRule)
        .where(
            FirewallRule.id == rule.id,
            FirewallRule.org_id == scope.org_id,
            FirewallRule.current_version == body.expected_version,
            FirewallRule.status != "archived",
        )
        .values(current_version=new, status="draft", updated_at=_now(), **meta)
        .execution_options(synchronize_session=False)
    )
    if _rowcount(res) != 1:
        raise _conflict(scope)
    scope.db.add(
        FirewallRuleVersion(
            rule_id=rule.id, version=new, rule_content=content, content_sha256=sha,
            changed_by=p.user_id, change_reason=body.change_reason,
        )  # fmt: skip
    )
    _audit(scope, request, "rule.edit", p, rule, new, sha)  # commits both
    return _detail(scope, rule.id)


# ------------------------------------------------------------------ transitions

_NOT_ARCHIVED = ("draft", "pending_approval", "approved", "rejected", "disabled")


def _simple(
    scope: TenantScope,
    request: Request,
    p: Principal,
    rule_id: uuid.UUID,
    frm: tuple[str, ...],
    to: str,
    action: str,
    invalid_action: str | None = None,
) -> RuleDetail:
    rule = _get_rule(scope, rule_id)
    ver = _current(scope, rule)
    if rule.status not in frm:
        raise HTTPException(409, "Illegal transition")
    if invalid_action:
        errs = _check(request, rule, ver)
        if errs:
            key = f"rl:aud:rules:{invalid_action}:{p.user_id}:{rule.id}:{errs[0].code}"
            if _limiter(request).first(key, 300):  # one row per user+rule+reason per 5 minutes
                _audit(scope, request, invalid_action, p, rule, ver.version, ver.content_sha256)
            raise _invalid(errs)
    if not _cas(scope, rule, frm, to, ver.version):
        raise _conflict(scope)
    _audit(scope, request, action, p, rule, ver.version, ver.content_sha256)  # commits
    return _detail(scope, rule.id)


@router.post("/{rule_id}/submit", response_model=RuleDetail)
def submit_rule(
    rule_id: uuid.UUID,
    request: Request,
    p: Principal = _ADMIN_OP,
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    return _simple(
        scope, request, p, rule_id, ("draft",), "pending_approval", "rule.submit",
        "rule.submit_invalid",
    )  # fmt: skip


@router.post("/{rule_id}/disable", response_model=RuleDetail)
def disable_rule(
    rule_id: uuid.UUID,
    request: Request,
    p: Principal = _DISABLE,
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    return _simple(scope, request, p, rule_id, ("approved",), "disabled", "rule.disable")


@router.post("/{rule_id}/archive", response_model=RuleDetail)
def archive_rule(
    rule_id: uuid.UUID,
    request: Request,
    p: Principal = _ARCHIVE,
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    return _simple(scope, request, p, rule_id, _NOT_ARCHIVED, "archived", "rule.archive")


@router.post("/{rule_id}/approve", response_model=RuleDetail)
def approve_rule(
    rule_id: uuid.UUID,
    request: Request,
    pb: tuple[Principal, ApproveIn] = Depends(_approve_body),
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    p, body = pb
    rule = _get_rule(scope, rule_id)
    ver = _current(scope, rule)
    why = None
    if rule.status != "pending_approval":
        why = "wrong_status"
    elif body.version != ver.version:  # approval is pinned to the exact version AND hash
        why = "stale_version"
    elif body.content_sha256 != ver.content_sha256:
        why = "stale_hash"
    if why:
        _rejected(scope, request, p, rule, ver.version, why)
        raise HTTPException(409, "Not pending approval, or version/hash is not the current one")
    if ver.changed_by is None and ver.author_label is None:  # four-eyes cannot be evaluated
        _rejected(scope, request, p, rule, ver.version, "author_unknown")
        raise HTTPException(409, "Author unknown: edit the rule again and resubmit")
    # four-eyes: nobody who created the rule or authored ANY of its versions may approve
    authors = set(
        scope.db.scalars(
            select(FirewallRuleVersion.changed_by).where(FirewallRuleVersion.rule_id == rule.id)
        )
    )
    authors.add(rule.created_by_user)
    # whoever started an AI run that wrote a version is its author too (the AI itself never acts)
    authors |= set(
        scope.db.scalars(
            select(AiRuleRun.user_id)
            .join(AiRuleProvenance, AiRuleProvenance.run_id == AiRuleRun.id)
            .where(AiRuleProvenance.rule_id == rule.id)
        )
    )
    if p.user_id in authors:
        _rejected(scope, request, p, rule, ver.version, "four_eyes")
        raise HTTPException(403, "Approver must not have authored any version of this rule")
    errs = _check(request, rule, ver)
    if errs:
        why = "hash_mismatch" if errs[0].code == "integrity" else "validation_failed"
        _rejected(scope, request, p, rule, ver.version, why)
        raise _invalid(errs)
    if not _cas(scope, rule, ("pending_approval",), "approved", ver.version):
        raise _conflict(scope)
    scope.db.execute(
        update(FirewallRuleVersion)
        .where(FirewallRuleVersion.id == ver.id)
        .values(approved_by=p.user_id, approved_at=_now())
        .execution_options(synchronize_session=False)
    )
    _audit(scope, request, "rule.approve", p, rule, ver.version, ver.content_sha256)  # commits
    return _detail(scope, rule.id)


@router.post("/{rule_id}/reject", response_model=RuleDetail)
def reject_rule(
    rule_id: uuid.UUID,
    request: Request,
    pb: tuple[Principal, RejectIn] = Depends(_reject_body),
    scope: TenantScope = Depends(get_scope),
) -> RuleDetail:
    p, body = pb
    rule = _get_rule(scope, rule_id)
    ver = _current(scope, rule)
    if rule.status != "pending_approval":
        raise HTTPException(409, "Illegal transition")
    if not _cas(scope, rule, ("pending_approval",), "rejected", ver.version):
        raise _conflict(scope)
    scope.db.execute(
        update(FirewallRuleVersion)
        .where(FirewallRuleVersion.id == ver.id)
        .values(rejected_by=p.user_id, rejected_at=_now(), review_comment=body.comment)
        .execution_options(synchronize_session=False)
    )
    _audit(scope, request, "rule.reject", p, rule, ver.version, ver.content_sha256)  # commits
    return _detail(scope, rule.id)
