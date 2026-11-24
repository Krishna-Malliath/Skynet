import logging
import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, cast

import jwt
import pyotp
from cryptography.fernet import InvalidToken
from fastapi import APIRouter, Depends, HTTPException, Request, Response
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import (
    CursorResult,
    Result,
    Select,
    and_,
    case,
    delete,
    or_,
    select,
    true,
    update,
)
from sqlalchemy.exc import IntegrityError, SQLAlchemyError
from sqlalchemy.orm import Session
from starlette.datastructures import MutableHeaders
from starlette.types import ASGIApp, Message, Receive, Scope, Send

from gateway.models import AuditLog, AuthSession, MfaTokenUse, Organization, RefreshToken, User
from gateway.ratelimit import Decision, RateLimiter, client_ip, source_bucket
from gateway.security import (
    DUMMY_HASH,
    create_mfa_token,
    create_token,
    decode_mfa_token,
    decode_token,
    decrypt_secret,
    encrypt_secret,
    hash_refresh_token,
    new_refresh_token,
    verify_password,
    verify_totp,
)
from gateway.settings import Settings


class AuthNoStore:
    """ASGI middleware: Cache-Control: no-store on EVERY /auth/* response, errors included
    (a dependency cannot set headers on a 401/422/429/503 answer)."""

    def __init__(self, app: ASGIApp) -> None:
        self.app = app

    async def __call__(self, scope: Scope, receive: Receive, send: Send) -> None:
        if scope["type"] != "http" or not scope.get("path", "").startswith("/auth/"):
            await self.app(scope, receive, send)
            return

        async def wrapped(message: Message) -> None:
            if message["type"] == "http.response.start":
                message.setdefault("headers", [])
                MutableHeaders(scope=message)["Cache-Control"] = "no-store"
            await send(message)

        await self.app(scope, receive, wrapped)


log = logging.getLogger("gateway.auth")
router = APIRouter(prefix="/auth", tags=["auth"])
_bearer = HTTPBearer(auto_error=False)
MFA_MAX_FAILURES = 5
MFA_LOCK = timedelta(minutes=15)


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as db:
        yield db


def _rowcount(res: Result[Any]) -> int:
    return cast("CursorResult[Any]", res).rowcount


def _unauthorized() -> HTTPException:
    return HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})


def _limiter(request: Request) -> RateLimiter:
    limiter: RateLimiter = request.app.state.limiter
    return limiter


def _too_many(
    db: Session,
    request: Request,
    actor: "User | Principal | None",
    key: str,
    d: Decision,
    scope: str,
    by: str,
) -> HTTPException:
    # One audit row per engagement: the dedupe key lives as long as the window has left.
    if _limiter(request).first("rl:aud:" + key, d.retry_after):
        audit(db, request, "auth.rate_limited", actor, meta={"scope": scope, "by": by})
    return HTTPException(429, "Too many requests", headers={"Retry-After": str(d.retry_after)})


def _gate_ip(db: Session, request: Request, scope: str) -> None:
    """Per-IP: counts ALL attempts (success included), so one source cannot hammer argon2."""
    s: Settings = request.app.state.settings
    key = f"rl:ip:{scope}:{client_ip(request, s.trusted_proxy_hops, s.trusted_proxies)}"
    d = _limiter(request).hit(key, s.rate_ip_per_minute, 60)
    if not d.allowed:
        raise _too_many(db, request, None, key, d, scope, "ip")


def _fail_key(request: Request, scope: str, subject: str) -> str:
    return f"rl:fail:{scope}:{_limiter(request).subject(subject)}"


def _reserve_fail(
    db: Session, request: Request, actor: "User | Principal | None", scope: str, subject: str
) -> str:
    """Per-account: atomically reserve one FAILED-attempt slot BEFORE any credential is evaluated.

    Reserve-before-verify closes the race where parallel requests all pass a read-only check
    while argon2 runs. Callers release the slot on success, so successes are never counted.
    Tradeoff: once the cap is hit even the correct password is refused until the window ends
    (otherwise the limiter would be a guessing oracle).
    """
    s: Settings = request.app.state.settings
    key = _fail_key(request, scope, subject)
    d = _limiter(request).hit(key, s.rate_fail_limit, s.rate_fail_window_seconds)
    if not d.allowed:
        raise _too_many(db, request, actor, key, d, scope, "account")
    return key


def _reserve_account_fail(
    db: Session, request: Request, actor: "User | Principal | None", scope: str, subject: str
) -> tuple[str, str]:
    """Two-tier reserve for login/setup: per (account, source bucket), then per account globally.

    The bucket tier means 5 wrong passwords lock the account only for that source /24 (/48); the
    global tier bounds guessing spread over many buckets. Residual DoS: once the global cap trips,
    the account is blocked for everyone until the window ends (it needs that many failures from
    many buckets). A rejection releases whatever this call counted, so no tier leaks a slot.
    """
    s: Settings = request.app.state.settings
    lim = _limiter(request)
    bucket = source_bucket(client_ip(request, s.trusted_proxy_hops, s.trusted_proxies))
    key_b = f"rl:fail:{scope}:b:{lim.subject(f'{subject}|{bucket}')}"
    key_g = f"rl:fail:{scope}:g:{lim.subject(subject)}"
    d = lim.hit(key_b, s.rate_fail_limit, s.rate_fail_window_seconds)
    if not d.allowed:
        lim.release(key_b)
        raise _too_many(db, request, actor, key_b, d, scope, "account")
    d = lim.hit(key_g, s.rate_fail_global_limit, s.rate_fail_window_seconds)
    if not d.allowed:
        lim.release(key_b)
        lim.release(key_g)
        # actor None: the row (scope only, no PII) is identical for unknown and known accounts
        if lim.first("rl:aud:atk:" + key_g, d.retry_after):
            audit(db, request, "auth.account_under_attack", None, meta={"scope": scope})
        raise _too_many(db, request, actor, key_g, d, scope, "account")
    return key_b, key_g


def audit(
    db: Session,
    request: Request,
    action: str,
    actor: "User | Principal | None",
    *,
    resource_type: str = "user",
    resource_id: uuid.UUID | None = None,
    meta: dict[str, Any] | None = None,
) -> None:
    # Never pass passwords/tokens/codes/secrets/request bodies here.
    s: Settings = request.app.state.settings
    ip = client_ip(request, s.trusted_proxy_hops, s.trusted_proxies)[:45]
    actor_id = actor.id if isinstance(actor, User) else actor.user_id if actor else None
    db.add(
        AuditLog(
            org_id=actor.org_id if actor else None,
            user_id=actor_id,
            action=action,
            resource_type=resource_type if actor else None,
            resource_id=resource_id or actor_id,
            ip_address=ip or None,
            user_agent=(request.headers.get("user-agent") or "")[:255] or None,
            meta=meta,
        )
    )
    db.commit()


class LoginIn(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)  # cap bounds argon2 work per request


class TokenOut(BaseModel):
    access_token: str
    refresh_token: str
    token_type: str = "bearer"  # noqa: S105


class RefreshIn(BaseModel):
    refresh_token: str = Field(min_length=1, max_length=128)  # cap before hashing


class MfaChallengeOut(BaseModel):
    mfa_required: bool = True
    mfa_token: str


class MfaLoginIn(BaseModel):
    mfa_token: str = Field(max_length=2048)
    code: str = Field(max_length=16)


class CodeIn(BaseModel):
    code: str = Field(max_length=16)


class PasswordIn(BaseModel):
    password: str = Field(max_length=256)


class MfaSetupOut(BaseModel):
    provisioning_uri: str


def _aware(dt: datetime) -> datetime:
    return dt if dt.tzinfo else dt.replace(tzinfo=UTC)  # SQLite returns naive datetimes


def _mint_refresh(
    db: Session, settings: Settings, sess: AuthSession, now: datetime, token_id: uuid.UUID
) -> str:
    """Add a refresh token row (no commit); returns the raw token, which is never stored."""
    raw = new_refresh_token()
    idle = now + timedelta(hours=settings.refresh_idle_hours)
    db.add(
        RefreshToken(
            id=token_id, family_id=sess.id, user_id=sess.user_id, org_id=sess.org_id,
            token_hash=hash_refresh_token(raw), issued_at=now,
            expires_at=min(idle, _aware(sess.expires_at)),
        )
    )  # fmt: skip
    return raw


def _start_session(db: Session, settings: Settings, user: User) -> tuple[TokenOut, str]:
    """New login session + first refresh token (no commit: the caller's audit() commits)."""
    now = datetime.now(UTC)
    sess = AuthSession(
        id=uuid.uuid4(), user_id=user.id, org_id=user.org_id, mfa=user.mfa_enabled,
        created_at=now, expires_at=now + timedelta(days=settings.refresh_ttl_days),
    )  # fmt: skip
    db.add(sess)
    db.flush()  # the family row must exist before its token (FK)
    raw = _mint_refresh(db, settings, sess, now, uuid.uuid4())
    live = list(
        db.scalars(
            select(AuthSession.id)
            .where(
                AuthSession.user_id == user.id,
                AuthSession.revoked_at.is_(None),
                AuthSession.expires_at > now,
            )
            .order_by(AuthSession.created_at.asc(), AuthSession.id.asc())
        )
    )
    over = live[: max(len(live) - settings.max_sessions_per_user, 0)]  # oldest first
    if over:  # cap live sessions per user: the oldest logins are signed out
        db.execute(
            update(AuthSession)
            .where(AuthSession.id.in_(over))
            .values(revoked_at=now, revoke_reason="session_cap")
        )
    access = create_token(settings, user.id, user.org_id, user.role, sid=sess.id)
    return TokenOut(access_token=access, refresh_token=raw), str(sess.id)


def revoke_user_sessions(
    db: Session, user_id: uuid.UUID, reason: str, keep: uuid.UUID | None = None
) -> int:
    """Revoke every live session of a user except `keep` (no commit). Used by MFA reset/enrol;
    call it from any future password change, role change or deactivation path too:
    get_principal then refuses their access tokens at once."""
    res = db.execute(
        update(AuthSession)
        .where(
            AuthSession.user_id == user_id,
            AuthSession.revoked_at.is_(None),
            AuthSession.id != keep if keep else true(),
        )
        .values(revoked_at=datetime.now(UTC), revoke_reason=reason)
    )
    return _rowcount(res)


def purge_expired_refresh_tokens(db: Session, now: datetime, chunk: int = 1000) -> int:
    """Delete expired tokens and sessions in chunks (an expired token is refused anyway).

    Non-fatal: a DB error is logged, rolled back, and the count so far returned. Runs only inside
    the intel scheduler service (python -m gateway.intel serve); without it the tables grow.
    """
    n = 0
    try:
        for model in (RefreshToken, AuthSession):
            while True:
                ids = list(
                    db.scalars(select(model.id).where(model.expires_at < now).limit(chunk))
                )
                if not ids:
                    break
                n += _rowcount(db.execute(delete(model).where(model.id.in_(ids))))
                db.commit()
    except SQLAlchemyError:
        db.rollback()
        log.warning("refresh token purge failed after %d rows", n)
    return n


@router.post("/login", response_model=TokenOut | MfaChallengeOut)
def login(
    body: LoginIn, request: Request, db: Session = Depends(get_db)
) -> TokenOut | MfaChallengeOut:
    settings: Settings = request.app.state.settings
    _gate_ip(db, request, "login")
    email = body.email.strip().lower()
    fail_keys = _reserve_account_fail(db, request, None, "login", email)  # None: unknown == known
    user = db.scalar(select(User).where(User.email == email))
    # Always run one argon2 verify so unknown email and wrong password look the same.
    ok = verify_password(user.password_hash if user else DUMMY_HASH, body.password)
    org = db.get(Organization, user.org_id) if user else None
    if not (ok and user and user.is_active and org and org.is_active):
        audit(db, request, "user.login_failed", user)  # the reserved slot stays counted
        raise _unauthorized()
    for k in fail_keys:
        _limiter(request).release(k)
    if user.mfa_enabled:
        audit(db, request, "user.login_mfa_challenge", user)
        return MfaChallengeOut(mfa_token=create_mfa_token(settings, user.id, user.org_id))
    user.last_login_at = datetime.now(UTC)
    out, sid = _start_session(db, settings, user)
    audit(db, request, "user.login", user, meta={"sid": sid})  # commit persists it all
    return out


def _mfa_reserve(db: Session, user: User) -> tuple[bool, bool]:
    """Reserve one attempt BEFORE the code is evaluated: (reserved, lock_engaged).

    One atomic conditional UPDATE refuses while locked, so parallel requests cannot all pass
    a stale check; an expired lock decays (counter restarts at 1). The 5th reserved attempt
    locks in the same transaction. Success resets the counter, so a correct reservation is free.
    """
    # The Redis limiter (gateway/ratelimit.py) fronts this per-user lock; it does not replace it.
    now = datetime.now(UTC)
    expired = and_(User.mfa_locked_until.is_not(None), User.mfa_locked_until <= now)
    unlocked = or_(User.mfa_locked_until.is_(None), User.mfa_locked_until <= now)
    res = db.execute(
        update(User)
        .where(User.id == user.id, unlocked)
        .values(
            mfa_failed_count=case((expired, 1), else_=User.mfa_failed_count + 1),
            mfa_locked_until=case((expired, None), else_=User.mfa_locked_until),
        )
        .execution_options(synchronize_session=False)
    )
    if _rowcount(res) != 1:
        db.rollback()
        return False, False
    lock = db.execute(
        update(User)
        .where(
            User.id == user.id,
            User.mfa_failed_count >= MFA_MAX_FAILURES,
            User.mfa_locked_until.is_(None),
        )
        .values(mfa_locked_until=now + MFA_LOCK)
        .execution_options(synchronize_session=False)
    )
    db.commit()
    return True, _rowcount(lock) == 1


def _mfa_reset(db: Session, user: User) -> None:
    """Clear the counter/lock; no commit (the caller commits with its own writes)."""
    db.execute(
        update(User)
        .where(User.id == user.id)
        .values(mfa_failed_count=0, mfa_locked_until=None)
        .execution_options(synchronize_session=False)
    )


def _consume_totp(db: Session, settings: Settings, user: User, code: str) -> bool:
    """Check the code and record its step (no commit: the caller commits with its own writes)."""
    if not user.mfa_secret:
        return False
    try:
        secret = decrypt_secret(settings, user.mfa_secret)
    except InvalidToken:
        return False
    step = verify_totp(secret, code, user.mfa_last_step)
    if step is None:
        return False
    # Conditional UPDATE so two concurrent requests cannot both consume the same step.
    res = db.execute(
        update(User)
        .where(User.id == user.id, or_(User.mfa_last_step.is_(None), User.mfa_last_step < step))
        .values(mfa_last_step=step)
    )
    return _rowcount(res) == 1


def _mfa_user(db: Session, settings: Settings, token: str) -> tuple[User, str, datetime] | None:
    try:
        claims = decode_mfa_token(settings, token)
        user_id, org_id = uuid.UUID(str(claims["sub"])), uuid.UUID(str(claims["org_id"]))
        jti, exp = str(claims["jti"]), datetime.fromtimestamp(int(claims["exp"]), UTC)
    except (jwt.PyJWTError, KeyError, ValueError):
        return None
    user = db.get(User, user_id)
    org = db.get(Organization, org_id)
    if not (user and org and user.is_active and org.is_active and user.org_id == org_id):
        return None
    return user, jti, exp


@router.post("/login/mfa", response_model=TokenOut)
def login_mfa(body: MfaLoginIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    settings: Settings = request.app.state.settings
    _gate_ip(db, request, "mfa")
    found = _mfa_user(db, settings, body.mfa_token)
    user = found[0] if found else None
    fail_key = _reserve_fail(db, request, user, "mfa", str(user.id)) if user else None
    ok = engaged = False
    if found and user and user.mfa_enabled:
        reserved, engaged = _mfa_reserve(db, user)
        if not reserved:  # locked: code not evaluated, response identical to a wrong code
            audit(db, request, "user.mfa_attempt_while_locked", user, meta={"stage": "mfa"})
            raise _unauthorized()
        ok = _consume_totp(db, settings, user, body.code)
        if ok:
            # Single use: the jti PK makes a second use fail, rolling the step back too.
            db.execute(delete(MfaTokenUse).where(MfaTokenUse.expires_at < datetime.now(UTC)))
            db.add(MfaTokenUse(jti=found[1], expires_at=found[2]))
            try:
                db.flush()
            except IntegrityError:
                db.rollback()
                ok = False
    if not (ok and user):
        if engaged:
            audit(db, request, "user.mfa_locked", user, meta={"stage": "mfa"})
        audit(db, request, "user.login_failed", user, meta={"stage": "mfa"})
        raise _unauthorized()
    if fail_key:
        _limiter(request).release(fail_key)
    _mfa_reset(db, user)
    user.last_login_at = datetime.now(UTC)
    out, sid = _start_session(db, settings, user)
    audit(db, request, "user.login", user, meta={"mfa": True, "sid": sid})
    return out


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    role: str
    email: str
    sid: uuid.UUID | None = None  # login session; None only for pre-refresh-token access tokens


def get_principal(
    request: Request,
    creds: HTTPAuthorizationCredentials | None = Depends(_bearer),
    db: Session = Depends(get_db),
) -> Principal:
    if creds is None:
        raise _unauthorized()
    try:
        claims = decode_token(request.app.state.settings, creds.credentials)
        user_id, org_id = uuid.UUID(str(claims["sub"])), uuid.UUID(str(claims["org_id"]))
        sid = uuid.UUID(str(claims["sid"])) if "sid" in claims else None
    except (jwt.PyJWTError, KeyError, ValueError):
        raise _unauthorized() from None
    # Re-check DB so deactivation takes effect and role/org come from the DB, not the token.
    user = db.get(User, user_id)
    org = db.get(Organization, org_id)
    if not (user and org and user.is_active and org.is_active and user.org_id == org_id):
        raise _unauthorized()
    if sid is None:
        if not request.app.state.settings.allow_sidless_access_tokens:
            raise _unauthorized()
    else:  # one primary-key lookup per request: logout / reuse detection bite immediately
        sess = db.get(AuthSession, sid)
        if (
            sess is None
            or sess.revoked_at is not None
            or sess.user_id != user.id
            or _aware(sess.expires_at) <= datetime.now(UTC)
            or sess.mfa != user.mfa_enabled  # MFA state changed since login: log in again
        ):
            raise _unauthorized()
    return Principal(user.id, user.org_id, user.role, user.email, sid)


class TenantScope:
    """Every tenant-owned query must be built via select(); it pins org_id to the token's."""

    def __init__(self, db: Session, org_id: uuid.UUID) -> None:
        self.db, self.org_id = db, org_id

    def select(self, model: Any) -> Select[Any]:
        if not hasattr(model, "org_id"):
            raise TypeError(f"{model!r} has no org_id; it is not tenant-scoped")
        return select(model).where(model.org_id == self.org_id)


def get_scope(
    principal: Principal = Depends(get_principal), db: Session = Depends(get_db)
) -> TenantScope:
    return TenantScope(db, principal.org_id)


def require_role(*roles: str) -> Callable[[Principal], Principal]:
    def dep(principal: Principal = Depends(get_principal)) -> Principal:
        if principal.role not in roles:
            raise HTTPException(403, "Forbidden")
        return principal

    return dep


@router.get("/me")
def me(p: Principal = Depends(get_principal)) -> dict[str, str]:
    return {"id": str(p.user_id), "org_id": str(p.org_id), "role": p.role, "email": p.email}


def _refresh_denied(
    db: Session, request: Request, sess: AuthSession, row: RefreshToken,
    action: str, reason: str, *, revoke: bool,
) -> HTTPException:  # fmt: skip
    """Optionally revoke the family, audit (deduped per session and action), generic 401.

    auth.refresh_reuse = a used token came back (possible theft). auth.refresh_denied is
    informational (revoked session, user/MFA state, grace). Meta: reason, family id and a hash
    fingerprint, never the token.
    """
    if revoke:
        db.execute(
            update(AuthSession)
            .where(AuthSession.id == sess.id, AuthSession.revoked_at.is_(None))
            .values(revoked_at=datetime.now(UTC), revoke_reason=reason[:32])
        )
    lim = _limiter(request)
    if lim.first(f"rl:aud:refresh:{action}:{lim.subject(str(sess.id))}", 300):
        user = db.get(User, sess.user_id)
        meta = {"reason": reason, "sid": str(sess.id), "fp": row.token_hash[:8]}
        audit(db, request, action, user, resource_type="auth_session",
              resource_id=sess.id, meta=meta)  # fmt: skip
    else:
        db.commit()  # persist the revoke; the repeat is not audited again
    return _unauthorized()


@router.post("/refresh", response_model=TokenOut)
def refresh(body: RefreshIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    """Rotate: the presented token dies, a new one (same family) and a new access JWT return.

    A used token revokes the whole family (unless it was used within the grace window and its
    child is still unused: then a plain 401). Every failure is the same generic 401.
    """
    settings: Settings = request.app.state.settings
    lim = _limiter(request)
    ip = client_ip(request, settings.trusted_proxy_hops, settings.trusted_proxies)
    key = f"rl:ip:refresh:{ip}"
    d = lim.hit(key, settings.rate_refresh_ip_per_minute, 60)
    if not d.allowed:
        raise _too_many(db, request, None, key, d, "refresh", "ip")
    row = db.scalar(
        select(RefreshToken).where(
            RefreshToken.token_hash == hash_refresh_token(body.refresh_token)
        )
    )
    sess = db.get(AuthSession, row.family_id) if row else None
    if row is None or sess is None:
        raise _unauthorized()
    # Per session, BEFORE the revoked/used branches: replaying a dead token cannot flood either.
    fam = f"rl:refresh:fam:{lim.subject(str(sess.id))}"
    d = lim.hit(fam, settings.rate_refresh_family_per_minute, 60)
    if not d.allowed:
        raise _too_many(db, request, None, fam, d, "refresh", "session")
    now = datetime.now(UTC)
    if sess.revoked_at is not None:
        raise _refresh_denied(
            db, request, sess, row, "auth.refresh_denied", "revoked", revoke=False
        )
    if row.used_at is not None:
        grace = timedelta(seconds=settings.refresh_grace_seconds)
        child = db.get(RefreshToken, row.replaced_by) if row.replaced_by else None
        if (
            grace > timedelta(0)
            and now - _aware(row.used_at) < grace
            and child is not None
            and child.used_at is None
        ):  # the response was probably lost: refuse, but do not punish the family
            raise _refresh_denied(
                db, request, sess, row, "auth.refresh_denied", "grace", revoke=False
            )
        raise _refresh_denied(db, request, sess, row, "auth.refresh_reuse", "reuse", revoke=True)
    if _aware(row.expires_at) <= now or _aware(sess.expires_at) <= now:
        raise _unauthorized()
    user = db.get(User, sess.user_id)
    org = db.get(Organization, sess.org_id)
    ok = bool(user and org and user.is_active and org.is_active and user.org_id == sess.org_id)
    if not (ok and user) or user.mfa_enabled != sess.mfa:  # MFA state changed: log in again
        raise _refresh_denied(
            db, request, sess, row, "auth.refresh_denied", "user_state", revoke=True
        )
    new_id = uuid.uuid4()
    # Atomic claim: only one of two concurrent refreshes matches, and never into a session that
    # a logout revoked (or that expired) after the checks above.
    live = (
        select(AuthSession.id)
        .where(
            AuthSession.id == sess.id,
            AuthSession.revoked_at.is_(None),
            AuthSession.expires_at > now,
        )
        .exists()
    )
    res = db.execute(
        update(RefreshToken)
        .where(RefreshToken.id == row.id, RefreshToken.used_at.is_(None), live)
        .values(used_at=now, replaced_by=new_id)
    )
    if _rowcount(res) != 1:
        db.rollback()
        fresh = db.get(AuthSession, sess.id)
        if fresh is None or fresh.revoked_at is not None or _aware(fresh.expires_at) <= now:
            raise _refresh_denied(
                db, request, sess, row, "auth.refresh_denied", "revoked", revoke=False
            )
        raise _refresh_denied(db, request, sess, row, "auth.refresh_reuse", "reuse", revoke=True)
    raw = _mint_refresh(db, settings, sess, now, new_id)
    db.commit()
    access = create_token(settings, user.id, user.org_id, user.role, sid=sess.id)  # role from DB
    return TokenOut(access_token=access, refresh_token=raw)


@router.post("/logout")
def logout(
    request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)
) -> dict[str, bool]:
    """Revoke the caller's session (its refresh family and this access token via `sid`).

    A 401 here means the session is already gone: clients treat it as logged out.
    """
    if p.sid is None:  # pre-refresh-token access token: there is no session to revoke
        raise HTTPException(400, "No session to revoke")
    db.execute(
        update(AuthSession)
        .where(AuthSession.id == p.sid, AuthSession.revoked_at.is_(None))
        .values(revoked_at=datetime.now(UTC), revoke_reason="logout")
    )
    audit(db, request, "auth.logout", p, resource_type="auth_session", resource_id=p.sid,
          meta={"sid": str(p.sid)})  # fmt: skip
    return {"logged_out": True}


@router.post("/logout-all")
def logout_all(
    request: Request, p: Principal = Depends(get_principal), db: Session = Depends(get_db)
) -> dict[str, int]:
    n = revoke_user_sessions(db, p.user_id, "logout_all")
    audit(db, request, "auth.logout_all", p, meta={"sessions": n})
    return {"revoked": n}


def _current_user(db: Session, p: Principal) -> User:
    user = db.get(User, p.user_id)
    if user is None:  # deleted between get_principal and here
        raise _unauthorized()
    return user


@router.post("/mfa/setup", response_model=MfaSetupOut)
def mfa_setup(
    body: PasswordIn,
    request: Request,
    response: Response,
    p: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> MfaSetupOut:
    _gate_ip(db, request, "setup")
    user = _current_user(db, p)  # 401 before reserving, so no slot can leak
    fail_keys = _reserve_account_fail(db, request, p, "setup", str(p.user_id))
    # Re-auth: a stolen bearer token alone must not be able to enrol an attacker's authenticator.
    if not verify_password(user.password_hash, body.password):
        audit(db, request, "user.mfa_setup_failed", user, meta={"reason": "bad_password"})
        raise HTTPException(403, "Invalid credentials")
    for k in fail_keys:  # password was correct: not a failure
        _limiter(request).release(k)
    if user.mfa_enabled:
        # No disable/reset yet; refusing stops a stolen access token from swapping the secret.
        audit(db, request, "user.mfa_setup_failed", user, meta={"reason": "already_enabled"})
        raise HTTPException(409, "MFA already enabled")
    restart = user.mfa_secret is not None  # pending secret; replacing it needs the password above
    secret = pyotp.random_base32()
    settings: Settings = request.app.state.settings
    user.mfa_secret = encrypt_secret(settings, secret)  # mfa_last_step stays monotonic
    response.headers["Cache-Control"] = "no-store"
    audit(db, request, "user.mfa_setup", user, meta={"restart": restart})
    uri = pyotp.TOTP(secret).provisioning_uri(name=user.email, issuer_name="SKYNET")
    return MfaSetupOut(provisioning_uri=uri)  # the only time the secret leaves the server


@router.post("/mfa/verify")
def mfa_verify(
    body: CodeIn,
    request: Request,
    p: Principal = Depends(get_principal),
    db: Session = Depends(get_db),
) -> dict[str, bool]:
    _gate_ip(db, request, "mfa")
    user = _current_user(db, p)
    if user.mfa_enabled or not user.mfa_secret:  # before reserve: key shared with login/mfa
        raise HTTPException(409, "MFA setup not pending")
    fail_key = _reserve_fail(db, request, p, "mfa", str(p.user_id))
    reserved, engaged = _mfa_reserve(db, user)
    if not reserved:
        audit(db, request, "user.mfa_attempt_while_locked", user, meta={"stage": "verify"})
        raise HTTPException(400, "Invalid code")
    if not _consume_totp(db, request.app.state.settings, user, body.code):
        if engaged:
            audit(db, request, "user.mfa_locked", user, meta={"stage": "verify"})
        audit(db, request, "user.mfa_verify_failed", user)
        raise HTTPException(400, "Invalid code")
    _limiter(request).release(fail_key)
    # Step burn + enable + counter reset commit together (audit() commits once).
    user.mfa_enabled = True
    _mfa_reset(db, user)
    # Password-only sessions (a stolen one included) must not outlive enrolment. The caller just
    # proved TOTP, so its own session is upgraded in place and kept.
    if p.sid is not None:
        db.execute(update(AuthSession).where(AuthSession.id == p.sid).values(mfa=True))
    revoke_user_sessions(db, user.id, "mfa_enabled", keep=p.sid)
    audit(db, request, "user.mfa_enabled", user)
    return {"mfa_enabled": True}
