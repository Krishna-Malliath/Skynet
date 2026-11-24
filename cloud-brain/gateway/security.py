import hashlib
import hmac
import secrets
import time
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import jwt
import pyotp
from argon2 import PasswordHasher
from argon2.exceptions import InvalidHashError, VerificationError
from cryptography.fernet import Fernet

from gateway.settings import Settings

_ph = PasswordHasher()
# Synthetic hash verified for unknown emails so timing matches the real-user path.
DUMMY_HASH = _ph.hash("synthetic-dummy-not-a-credential")
_ALG = "HS256"
MFA_TOKEN_TTL_SECONDS = 300
_TOTP_STEP = 30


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
    sid: uuid.UUID | None = None,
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
    if sid is not None:  # login session id: lets logout / reuse detection kill this token
        claims["sid"] = str(sid)
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=_ALG)


def create_mfa_token(
    settings: Settings,
    user_id: uuid.UUID,
    org_id: uuid.UUID,
    ttl_seconds: int = MFA_TOKEN_TTL_SECONDS,
) -> str:
    """Password-step proof; typ='mfa' makes it unusable as an access token."""
    now = datetime.now(UTC)
    claims = {
        "sub": str(user_id),
        "org_id": str(org_id),
        "typ": "mfa",
        "jti": uuid.uuid4().hex,
        "iat": now,
        "exp": now + timedelta(seconds=ttl_seconds),
    }
    return jwt.encode(claims, settings.jwt_secret.get_secret_value(), algorithm=_ALG)


def _decode(settings: Settings, token: str, required: list[str]) -> dict[str, Any]:
    claims: dict[str, Any] = jwt.decode(
        token,
        settings.jwt_secret.get_secret_value(),
        algorithms=[_ALG],  # pinned: rejects alg=none / alg confusion
        options={"require": required},
    )
    return claims


def decode_token(settings: Settings, token: str) -> dict[str, Any]:
    """Access tokens only. Raises jwt.PyJWTError on bad signature, expiry, or missing claims."""
    claims = _decode(settings, token, ["exp", "sub", "org_id"])
    if "typ" in claims:  # e.g. an mfa token
        raise jwt.InvalidTokenError("not an access token")
    return claims


def decode_mfa_token(settings: Settings, token: str) -> dict[str, Any]:
    claims = _decode(settings, token, ["exp", "sub", "org_id", "typ", "jti"])
    if claims["typ"] != "mfa":
        raise jwt.InvalidTokenError("not an mfa token")
    return claims


def encrypt_secret(settings: Settings, plaintext: str) -> str:
    fernet = Fernet(settings.mfa_encryption_key.get_secret_value())
    return fernet.encrypt(plaintext.encode()).decode()


def decrypt_secret(settings: Settings, token: str) -> str:
    """Raises cryptography.fernet.InvalidToken on a wrong key or corrupt value."""
    fernet = Fernet(settings.mfa_encryption_key.get_secret_value())
    return fernet.decrypt(token.encode()).decode()


def verify_totp(secret: str, code: str, last_step: int | None) -> int | None:
    """Return the matched time step (+-1 step of clock skew) if newer than last_step."""
    totp = pyotp.TOTP(secret)
    now_step = int(time.time()) // _TOTP_STEP
    matched: int | None = None
    for step in (now_step - 1, now_step, now_step + 1):
        if hmac.compare_digest(totp.at(step * _TOTP_STEP).encode(), code.encode()):
            matched = step
    if matched is None or (last_step is not None and matched <= last_step):
        return None
    return matched


def new_refresh_token() -> str:
    return "rt_" + secrets.token_urlsafe(32)  # 256 random bits, shown to the client once


def hash_refresh_token(token: str) -> str:
    # sha256 is enough for a 256-bit random value and allows lookup by hash (as sensor keys).
    return hashlib.sha256(token.encode()).hexdigest()


def new_sensor_key() -> str:
    return "sk_" + secrets.token_urlsafe(32)


def hash_sensor_key(key: str) -> str:
    # Plain sha256 (no salt/KDF) is fine here: the key is 256 bits of randomness, so there is
    # nothing to brute-force; it also allows lookup by hash. Do not reuse for passwords.
    return hashlib.sha256(key.encode()).hexdigest()
