import uuid
from collections.abc import Callable, Iterator
from dataclasses import dataclass
from datetime import UTC, datetime
from typing import Any

import jwt
from fastapi import APIRouter, Depends, HTTPException, Request
from fastapi.security import HTTPAuthorizationCredentials, HTTPBearer
from pydantic import BaseModel, Field
from sqlalchemy import Select, select
from sqlalchemy.orm import Session

from gateway.models import AuditLog, Organization, User
from gateway.security import DUMMY_HASH, create_token, decode_token, verify_password

router = APIRouter(prefix="/auth", tags=["auth"])
_bearer = HTTPBearer(auto_error=False)


def get_db(request: Request) -> Iterator[Session]:
    with request.app.state.session_factory() as db:
        yield db


def _unauthorized() -> HTTPException:
    return HTTPException(401, "Invalid credentials", headers={"WWW-Authenticate": "Bearer"})


def audit(db: Session, request: Request, action: str, user: User | None) -> None:
    # Never pass passwords/tokens/request bodies here.
    db.add(
        AuditLog(
            org_id=user.org_id if user else None,
            user_id=user.id if user else None,
            action=action,
            resource_type="user" if user else None,
            resource_id=user.id if user else None,
            ip_address=request.client.host if request.client else None,
            user_agent=(request.headers.get("user-agent") or "")[:255] or None,
        )
    )
    db.commit()


class LoginIn(BaseModel):
    email: str = Field(max_length=255)
    password: str = Field(max_length=256)  # cap bounds argon2 work per request


class TokenOut(BaseModel):
    access_token: str
    token_type: str = "bearer"  # noqa: S105


@router.post("/login", response_model=TokenOut)
def login(body: LoginIn, request: Request, db: Session = Depends(get_db)) -> TokenOut:
    user = db.scalar(select(User).where(User.email == body.email.strip().lower()))
    # Always run one argon2 verify so unknown email and wrong password look the same.
    ok = verify_password(user.password_hash if user else DUMMY_HASH, body.password)
    org = db.get(Organization, user.org_id) if user else None
    if not (ok and user and user.is_active and org and org.is_active):
        audit(db, request, "user.login_failed", user)
        raise _unauthorized()
    user.last_login_at = datetime.now(UTC)
    audit(db, request, "user.login", user)  # commit also persists last_login_at
    return TokenOut(
        access_token=create_token(request.app.state.settings, user.id, user.org_id, user.role)
    )


@dataclass(frozen=True)
class Principal:
    user_id: uuid.UUID
    org_id: uuid.UUID
    role: str
    email: str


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
    except (jwt.PyJWTError, KeyError, ValueError):
        raise _unauthorized() from None
    # Re-check DB so deactivation takes effect and role/org come from the DB, not the token.
    user = db.get(User, user_id)
    org = db.get(Organization, org_id)
    if not (user and org and user.is_active and org.is_active and user.org_id == org_id):
        raise _unauthorized()
    return Principal(user.id, user.org_id, user.role, user.email)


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
