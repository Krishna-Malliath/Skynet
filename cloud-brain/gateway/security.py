import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError

from gateway.settings import Settings

_ph = PasswordHasher()
# Synthetic hash verified for unknown emails so timing matches the real-user path.
DUMMY_HASH = _ph.hash("synthetic-dummy-not-a-credential")
_ALG = "HS256"


def hash_password(password: str) -> str:
    return _ph.hash(password)


def verify_password(password_hash: str, password: str) -> bool:
    try:
        return _ph.verify(password_hash, password)
    except (VerificationError, InvalidHashError):
        return False


def create_token(
    settings: Settings,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    role: str,
    ttl_seconds: int | None = None,
) -> str:
    now = datetime.now(UTC)
    ttl = timedelta(seconds=settings.jwt_ttl_minutes * 60 if ttl_seconds is None else ttl_seconds)
    claims = {
        "sub": str(user_id),
        "org_id": str(org_id),
        "role": role,
        "iat": now,
        "exp": now + ttl,
    }
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=_ALG)


def decode_token(settings: Settings, token: str) -> dict[str, Any]:
    """Raises jwt.PyJWTError on bad signature, expiry, or missing claims."""
    claims: dict[str, Any] = jwt.decode(
        token,
        settings.jwt_secret.get_secret_value(),
        algorithms=[_ALG],  # pinned: rejects alg=none / alg confusion
        options={"require": ["exp", "sub", "org_id"]},
    )
    return claims
