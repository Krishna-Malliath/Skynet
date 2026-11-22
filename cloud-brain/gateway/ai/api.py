"""AI rule writer API: start a run, read runs, and the per-org opt-in (admin only).

A run executes INLINE in the request (a threadpool worker under FastAPI), bounded by the provider's
wall-clock deadline plus its read timeout; there is no queue or worker. The run row is committed
BEFORE the model is called (so the session holds no transaction during the call) and is always
finished (succeeded or failed with a fixed error label) even if something unexpected happens. At
most one run per org is in flight: a partial unique index makes that atomic. Prompts and answers
are never stored or logged (hashes only). Every response carries no-store (RulesHeaders).
"""

import logging
import threading
import uuid
from datetime import UTC, datetime, timedelta
from typing import Annotated, Any

from fastapi import APIRouter, Depends, HTTPException, Path, Query, Request
from pydantic import BaseModel, ConfigDict, Field
from sqlalchemy import func, select, update
from sqlalchemy.exc import IntegrityError

from gateway.ai.prompt import PROMPT_VERSION, Prompt, build_prompt
from gateway.ai.provider import LlmError, LlmProvider
from gateway.ai.writer import InvalidOutput, process
from gateway.auth import (
    Principal,
    TenantScope,
    _limiter,
    audit,
    get_principal,
    get_scope,
    require_role,
)
from gateway.events import _utc
from gateway.intel.normalize import CVE_RE
from gateway.models import AiRuleProvenance, AiRuleRun, Organization
from gateway.rules.api import _json
from gateway.settings import Settings

log = logging.getLogger("gateway.ai")
router = APIRouter(prefix="/ai", tags=["ai"], dependencies=[Depends(get_principal)])
orgs_router = APIRouter(prefix="/orgs/me", tags=["orgs"], dependencies=[Depends(get_principal)])
UNAVAILABLE = "AI rule writer is not available"  # generic: never says why (key, provider, ...)


def _now() -> datetime:
    return datetime.now(UTC)


def _hit(request: Request, key: str, limit: int, window: int) -> None:
    d = _limiter(request).hit(key, limit, window)  # RateLimitUnavailable -> generic 503
    if not d.allowed:
        raise HTTPException(429, "Too many requests", headers={"Retry-After": str(d.retry_after)})


_ADMIN = Depends(require_role("admin"))
INT_MAX = 2**31 - 1


def _clamp(n: int) -> int:  # provider-reported usage is untrusted: keep it inside the column
    return max(0, min(int(n), INT_MAX))


def _run_gate(request: Request, p: Principal = _ADMIN) -> Principal:  # admin only: it spends money
    s: Settings = request.app.state.settings
    _hit(request, f"rl:ai:u:{p.user_id}", s.ai_rate_user_per_hour, 3600)
    _hit(request, f"rl:ai:o:{p.org_id}", s.ai_rate_org_per_hour, 3600)
    return p


def _set_gate(request: Request, p: Principal = _ADMIN) -> Principal:
    s: Settings = request.app.state.settings
    _hit(request, f"rl:ai:set:{p.user_id}", s.rate_rules_write_per_minute, 60)
    return p


def _read(request: Request, p: Principal = Depends(get_principal)) -> None:
    s: Settings = request.app.state.settings
    _hit(request, f"rl:ai:r:{p.user_id}", s.rate_ai_read_per_minute, 60)


def _read_admin(request: Request, p: Principal = _ADMIN) -> None:
    s: Settings = request.app.state.settings
    _hit(request, f"rl:ai:r:{p.user_id}", s.rate_ai_read_per_minute, 60)


# ------------------------------------------------------------------ schemas


class EventWindow(BaseModel):
    model_config = ConfigDict(extra="forbid")
    since: datetime  # inclusive
    until: datetime  # exclusive


class RunIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    events: EventWindow | None = None
    indicator_ids: list[uuid.UUID] = Field(default_factory=list, max_length=20)
    cve_ids: list[Annotated[str, Field(pattern=CVE_RE.pattern)]] = Field(
        default_factory=list, max_length=10
    )
    max_candidates: int = Field(default=3, ge=1, le=20)


class ProvOut(BaseModel):
    rule_id: uuid.UUID
    source_event_ids: list[str]
    indicator_ids: list[str]
    cve_ids: list[str]


class RunOut(BaseModel):
    id: uuid.UUID
    status: str
    user_id: uuid.UUID | None
    model_id: str
    max_candidates: int
    candidates: int
    accepted: int
    rejected: dict[str, int]  # fixed reason label -> count
    tokens_in: int
    tokens_out: int
    prompt_hash: str | None
    prompt_version: str | None
    error: str | None
    created_at: datetime
    finished_at: datetime | None
    rule_ids: list[uuid.UUID]  # the DRAFTS this run created (nothing else is ever created)


class RunDetail(RunOut):
    provenance: list[ProvOut]


class AiSettingsIn(BaseModel):
    model_config = ConfigDict(extra="forbid")
    enabled: bool | None = None
    daily_run_limit: int | None = Field(default=None, ge=1, le=10_000)
    daily_token_limit: int | None = Field(default=None, ge=1000, le=50_000_000)


class AiSettingsOut(BaseModel):
    enabled: bool
    daily_run_limit: int
    daily_token_limit: int
    daily_run_cap: int
    daily_token_cap: int
    configured: bool  # a provider key is present (says nothing else)


def _run_out(scope: TenantScope, runs: list[AiRuleRun]) -> list[RunOut]:
    ids = [r.id for r in runs]
    by_run: dict[uuid.UUID, list[uuid.UUID]] = {}
    if ids:
        for run_id, rule_id in scope.db.execute(
            select(AiRuleProvenance.run_id, AiRuleProvenance.rule_id)
            .where(AiRuleProvenance.org_id == scope.org_id, AiRuleProvenance.run_id.in_(ids))
            .order_by(AiRuleProvenance.created_at)
        ):
            by_run.setdefault(run_id, []).append(rule_id)
    return [
        RunOut(
            id=r.id, status=r.status, user_id=r.user_id, model_id=r.model_id,
            max_candidates=r.max_candidates, candidates=r.candidates, accepted=r.accepted,
            rejected={str(k): int(v) for k, v in (r.rejected or {}).items()},
            tokens_in=r.tokens_in, tokens_out=r.tokens_out, prompt_hash=r.prompt_hash,
            prompt_version=r.prompt_version, error=r.error, created_at=r.created_at,
            finished_at=r.finished_at, rule_ids=by_run.get(r.id, []),
        )  # fmt: skip
        for r in runs
    ]


def _get_run(scope: TenantScope, run_id: uuid.UUID) -> AiRuleRun:
    run: AiRuleRun | None = scope.db.scalars(
        scope.select(AiRuleRun)
        .where(AiRuleRun.id == run_id)
        .execution_options(populate_existing=True)
    ).first()
    if run is None:  # another tenant's id is indistinguishable from a missing one
        raise HTTPException(404, "Run not found")
    return run


def _org(scope: TenantScope) -> Organization:
    org: Organization | None = scope.db.scalars(
        select(Organization)
        .where(Organization.id == scope.org_id)
        .execution_options(populate_existing=True)
    ).first()
    if org is None:
        raise HTTPException(404, "Organization not found")
    return org


# ------------------------------------------------------------------ runs


def _provider(request: Request) -> LlmProvider:
    provider: LlmProvider | None = getattr(request.app.state, "llm_provider", None)
    if provider is None:  # no key configured
        raise HTTPException(503, UNAVAILABLE)
    return provider


def _budget(scope: TenantScope, org: Organization, s: Settings, est_in: int) -> None:
    """Rolling 24 h run + token budget (the admin's limit, never above the platform cap)."""
    since = _now() - timedelta(hours=24)
    runs, tokens = scope.db.execute(
        select(
            func.count(AiRuleRun.id),
            func.coalesce(func.sum(AiRuleRun.tokens_in + AiRuleRun.tokens_out), 0),
        ).where(AiRuleRun.org_id == scope.org_id, AiRuleRun.created_at >= since)
    ).one()
    run_cap = min(org.ai_daily_run_limit, s.ai_daily_runs_cap)
    token_cap = min(org.ai_daily_token_limit, s.ai_daily_tokens_cap)
    if runs >= run_cap or int(tokens) + est_in + s.ai_max_output_tokens > token_cap:
        raise HTTPException(429, "Daily AI budget exhausted", headers={"Retry-After": "3600"})


def _finish(
    scope: TenantScope, run_id: uuid.UUID, status: str, error: str | None = None, **vals: Any
) -> None:
    scope.db.rollback()  # never finish on top of a half-done transaction
    scope.db.execute(
        update(AiRuleRun)
        .where(AiRuleRun.id == run_id, AiRuleRun.org_id == scope.org_id)
        .values(status=status, error=error, finished_at=_now(), **vals)
        .execution_options(synchronize_session=False)
    )
    scope.db.commit()


@router.post("/rule-runs", response_model=RunDetail, status_code=201)
def create_run(
    request: Request,
    pb: tuple[Principal, RunIn] = Depends(_json(RunIn, _run_gate)),
    scope: TenantScope = Depends(get_scope),
) -> RunDetail:
    p, body = pb
    s: Settings = request.app.state.settings
    org = _org(scope)
    if not org.ai_rule_writer_enabled:  # opt-in: nothing is built, nothing is sent
        raise HTTPException(409, "AI rule writer is disabled for this organization")
    provider = _provider(request)
    if body.max_candidates > s.ai_max_candidates:
        raise HTTPException(422, "max_candidates is above the configured limit")
    since = until = None
    if body.events is not None:
        try:
            since, until = _utc(body.events.since), _utc(body.events.until)
        except ValueError:
            raise HTTPException(422, "Invalid events window") from None
        if until <= since or until - since > timedelta(days=s.ai_max_window_days):
            raise HTTPException(422, "Invalid events window")
    elif not (body.indicator_ids or body.cve_ids):
        raise HTTPException(422, "Give an events window, indicator_ids or cve_ids")
    prompt = build_prompt(scope, s, since, until, body.indicator_ids, body.cve_ids)
    est_in = (len(prompt.system) + len(prompt.user)) // 3
    _budget(scope, org, s, est_in)
    slots: threading.BoundedSemaphore = request.app.state.ai_slots
    if not slots.acquire(blocking=False):  # process-wide cap on simultaneous model calls
        raise HTTPException(503, "AI rule writer is busy", headers={"Retry-After": "10"})
    try:
        run = _start(scope, request, p, s, provider, prompt, body)
        return _execute(scope, request, p, s, provider, prompt, run, body.max_candidates, est_in)
    finally:
        slots.release()


def _start(
    scope: TenantScope,
    request: Request,
    p: Principal,
    s: Settings,
    provider: LlmProvider,
    prompt: Prompt,
    body: RunIn,
) -> AiRuleRun:
    # a run whose worker died must not block the org for ever
    scope.db.execute(
        update(AiRuleRun)
        .where(
            AiRuleRun.org_id == scope.org_id,
            AiRuleRun.status.in_(("queued", "running")),
            AiRuleRun.created_at < _now() - timedelta(seconds=s.ai_run_deadline_seconds + 120),
        )
        .values(status="failed", error="abandoned", finished_at=_now())
        .execution_options(synchronize_session=False)
    )
    run = AiRuleRun(
        org_id=scope.org_id, user_id=p.user_id, status="running",
        max_candidates=body.max_candidates, model_id=provider.model,
        prompt_hash=prompt.prompt_hash, prompt_version=PROMPT_VERSION,
        scope={
            "since": body.events.since.isoformat() if body.events else None,
            "until": body.events.until.isoformat() if body.events else None,
            "indicator_ids": [str(i) for i in body.indicator_ids], "cve_ids": body.cve_ids,
        },
    )  # fmt: skip
    scope.db.add(run)
    try:
        scope.db.flush()
        audit(
            scope.db, request, "ai.rule_run.start", p, resource_type="ai_rule_run",
            resource_id=run.id,
            meta={"model": provider.model, "prompt_hash": prompt.prompt_hash},
        )  # commits
    except IntegrityError as exc:
        scope.db.rollback()
        msg = str(exc.orig)  # never sent anywhere: only matched
        if "ix_ai_rule_runs_one_inflight" in msg or "ai_rule_runs.org_id" in msg:
            # the partial unique index: one in-flight run per org
            raise HTTPException(409, "A run is already in progress") from None
        raise  # anything else is a real fault: generic 500
    return run


class _Disabled(Exception):
    pass


def _execute(
    scope: TenantScope,
    request: Request,
    p: Principal,
    s: Settings,
    provider: LlmProvider,
    prompt: Prompt,
    run: AiRuleRun,
    max_candidates: int,
    est_in: int,
) -> RunDetail:
    run_id = run.id
    done = False
    # a failed or aborted call may still have cost money: charge the estimate, not zero
    charge = {"tokens_in": _clamp(est_in), "tokens_out": _clamp(s.ai_max_output_tokens)}
    try:
        scope.db.commit()  # no open transaction while the model is called
        try:
            res = provider.complete(prompt.system, prompt.user, max_tokens=s.ai_max_output_tokens)
        except LlmError as exc:
            _fail(scope, request, p, run_id, exc.label, **charge)
            done = True
        else:
            usage = {"tokens_in": _clamp(res.tokens_in), "tokens_out": _clamp(res.tokens_out)}
            try:
                if not _org(scope).ai_rule_writer_enabled:  # switched off while the call ran
                    raise _Disabled
                out = process(
                    scope, request, p, s, prompt, run_id, provider.model, res.text, max_candidates
                )
            except InvalidOutput:
                _fail(scope, request, p, run_id, "invalid_output", **usage)
            except _Disabled:
                _fail(scope, request, p, run_id, "disabled_during_run", **usage)
            else:
                _finish(
                    scope, run_id, "succeeded", None, candidates=out.candidates,
                    accepted=len(out.accepted), rejected=out.rejected, **usage,
                )
                audit(
                    scope.db, request, "ai.rule_run.finish", p, resource_type="ai_rule_run",
                    resource_id=run_id,
                    meta={"accepted": len(out.accepted), "rejected": out.rejected, **usage},
                )
            done = True
    except Exception as exc:
        # type only: a message could carry prompt or model text
        log.error("ai rule run failed unexpectedly (%s)", type(exc).__name__)
        if not done:
            _fail(scope, request, p, run_id, "internal", **charge)
        raise HTTPException(500, "Internal error") from None
    return _detail(scope, run_id)


def _fail(
    scope: TenantScope, request: Request, p: Principal, run_id: uuid.UUID, label: str, **usage: int
) -> None:
    _finish(scope, run_id, "failed", label, **usage)
    audit(
        scope.db, request, "ai.rule_run.failed", p, resource_type="ai_rule_run",
        resource_id=run_id, meta={"error": label},
    )


def _detail(scope: TenantScope, run_id: uuid.UUID) -> RunDetail:
    run = _get_run(scope, run_id)
    base = _run_out(scope, [run])[0]
    prov = [
        ProvOut(
            rule_id=x.rule_id, source_event_ids=x.source_event_ids,
            indicator_ids=x.indicator_ids, cve_ids=x.cve_ids,
        )
        for x in scope.db.scalars(
            select(AiRuleProvenance)
            .where(AiRuleProvenance.org_id == scope.org_id, AiRuleProvenance.run_id == run_id)
            .order_by(AiRuleProvenance.created_at)
        )
    ]
    return RunDetail(**base.model_dump(), provenance=prov)


@router.get("/rule-runs", response_model=list[RunOut], dependencies=[Depends(_read)])
def list_runs(
    scope: TenantScope = Depends(get_scope),
    limit: Annotated[int, Query(ge=1, le=100)] = 20,
) -> list[RunOut]:
    # shortcut: newest first, no cursor; add keyset paging if an org makes thousands of runs.
    runs = list(
        scope.db.scalars(
            scope.select(AiRuleRun).order_by(AiRuleRun.created_at.desc()).limit(limit)
        )
    )
    return _run_out(scope, runs)


@router.get("/rule-runs/{run_id}", response_model=RunDetail, dependencies=[Depends(_read)])
def get_run(
    run_id: Annotated[uuid.UUID, Path()], scope: TenantScope = Depends(get_scope)
) -> RunDetail:
    return _detail(scope, run_id)


# ------------------------------------------------------------------ org opt-in


def _settings_out(request: Request, org: Organization) -> AiSettingsOut:
    s: Settings = request.app.state.settings
    return AiSettingsOut(
        enabled=org.ai_rule_writer_enabled, daily_run_limit=org.ai_daily_run_limit,
        daily_token_limit=org.ai_daily_token_limit, daily_run_cap=s.ai_daily_runs_cap,
        daily_token_cap=s.ai_daily_tokens_cap,
        configured=getattr(request.app.state, "llm_provider", None) is not None,
    )  # fmt: skip


@orgs_router.get("/ai-settings", response_model=AiSettingsOut, dependencies=[Depends(_read_admin)])
def get_ai_settings(request: Request, scope: TenantScope = Depends(get_scope)) -> AiSettingsOut:
    return _settings_out(request, _org(scope))


@orgs_router.put("/ai-settings", response_model=AiSettingsOut)
def put_ai_settings(
    request: Request,
    pb: tuple[Principal, AiSettingsIn] = Depends(_json(AiSettingsIn, _set_gate)),
    scope: TenantScope = Depends(get_scope),
) -> AiSettingsOut:
    p, body = pb
    s: Settings = request.app.state.settings
    org = _org(scope)
    new = body.model_dump(exclude_unset=True, exclude_none=True)
    if new.get("daily_run_limit", 0) > s.ai_daily_runs_cap or (
        new.get("daily_token_limit", 0) > s.ai_daily_tokens_cap
    ):
        raise HTTPException(422, "Limit is above the platform cap")
    before = {
        "enabled": org.ai_rule_writer_enabled, "daily_run_limit": org.ai_daily_run_limit,
        "daily_token_limit": org.ai_daily_token_limit,
    }  # fmt: skip
    if "enabled" in new:
        org.ai_rule_writer_enabled = new["enabled"]
    if "daily_run_limit" in new:
        org.ai_daily_run_limit = new["daily_run_limit"]
    if "daily_token_limit" in new:
        org.ai_daily_token_limit = new["daily_token_limit"]
    after = {**before, **new}
    audit(
        scope.db, request, "org.ai_settings_update", p, resource_type="organization",
        resource_id=org.id, meta={"before": before, "after": after},
    )  # commits
    return _settings_out(request, _org(scope))
