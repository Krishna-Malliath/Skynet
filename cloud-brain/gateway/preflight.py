"""Production boot gate. Fixed labels only: a message never contains a secret or a setting value."""

from typing import Any
from urllib.parse import urlsplit

from sqlalchemy.engine import make_url

from gateway.settings import Settings

_WEAK_WORDS = ("change_me", "changeme", "secret", "password", "synthetic", "example")
MIN_REDIS_PASSWORD = 24
_SSL_MODES = ("require", "verify-ca", "verify-full")
MIN_JWT_SECRET = 48  # secrets.token_urlsafe(48) is 64 chars


def problems(settings: Settings, app: Any = None) -> list[str]:
    """Labels of every production rule the settings break; empty outside prod."""
    if settings.env != "prod":
        return []
    out: list[str] = []
    jwt = settings.jwt_secret.get_secret_value()
    weak = any(w in jwt.lower() for w in _WEAK_WORDS)
    if len(jwt) < MIN_JWT_SECRET or len(set(jwt)) < 10 or weak:
        out.append("jwt_secret_weak")
    if settings.rule_signing_key is None:
        out.append("rule_signing_key_missing")
    if bool(settings.trusted_proxies) != (settings.trusted_proxy_hops > 0):
        out.append("trusted_proxy_config_inconsistent")  # hops without CIDRs, or CIDRs unused
    if app is not None and (app.docs_url or app.redoc_url or app.openapi_url):
        out.append("docs_enabled")
    if urlsplit(settings.database_url.get_secret_value()).scheme.startswith("sqlite"):
        out.append("database_url_sqlite")
    redis = urlsplit(settings.redis_url.get_secret_value())
    if not redis.password:
        out.append("redis_password_missing")
    elif len(redis.password) < MIN_REDIS_PASSWORD:
        out.append("redis_password_short")
    if not settings.allow_insecure_transport:
        if redis.scheme != "rediss":
            out.append("redis_not_tls")
        db = make_url(settings.database_url.get_secret_value())
        if db.drivername.startswith("postgres") and db.query.get("sslmode") not in _SSL_MODES:
            out.append("database_sslmode_missing")
    return out


def enforce(settings: Settings, app: Any = None) -> None:
    found = problems(settings, app)
    if found:
        raise RuntimeError("preflight failed: " + ", ".join(found))


def main() -> int:
    """`python -m gateway`: validate the environment without starting anything (exit 0/1)."""
    try:
        settings = Settings()
    except ValueError:  # pydantic errors can echo values
        print("preflight failed: invalid_settings")
        return 1
    found = problems(settings)
    print("preflight failed: " + ", ".join(found) if found else "preflight ok")
    return 1 if found else 0
