"""DEV ONLY local server: `python -m gateway.devserver [--port 8000] [--seed]`.

Runs the real FastAPI app on this PC with a throwaway SQLite file and an in-memory fake Redis.
Secrets are random, generated once into `.devdata/dev.env`, and worthless outside this folder.
It refuses to start against anything that looks like production (SKYNET_ENV other than dev, a
non-SQLite DATABASE_URL, a non-local Redis host) and binds to loopback only.
"""

import argparse
import base64
import ipaddress
import os
import secrets
import sys
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

import fakeredis
import uvicorn
from cryptography.fernet import Fernet
from fastapi import FastAPI
from sqlalchemy import event

from gateway.app import create_app
from gateway.models import Base
from gateway.ratelimit import RateLimiter
from gateway.settings import Settings

DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / ".devdata"
BANNER = """\
==========================================================================
  SKYNET DEV SERVER  -  DEV ONLY, synthetic data, NOT SECURE
  Do not expose this to a network and never put real data in it.
  API docs page:  http://{host}:{port}/docs
  Stop it with Ctrl+C.
=========================================================================="""


class DevRefused(RuntimeError):
    """The environment looks unsafe for a dev-only server."""


def _is_loopback(host: str) -> bool:
    if host.lower() == "localhost":
        return True
    try:
        return ipaddress.ip_address(host.strip("[]")).is_loopback
    except ValueError:
        return False


def check_host(host: str) -> None:
    if not _is_loopback(host):
        raise DevRefused("dev server only binds to loopback (127.0.0.1)")


def check_env(environ: Mapping[str, str]) -> None:
    """Refuse (fixed labels, never values: URLs can hold passwords) on anything non-dev."""
    env = environ.get("SKYNET_ENV", "").strip().lower()
    if env not in ("", "dev"):
        raise DevRefused("SKYNET_ENV is not dev")
    db = environ.get("SKYNET_DATABASE_URL", "").strip()
    if db and not db.lower().startswith("sqlite"):
        raise DevRefused("SKYNET_DATABASE_URL is not sqlite")
    redis = environ.get("SKYNET_REDIS_URL", "").strip()
    if redis and not _is_loopback(urlsplit(redis).hostname or ""):
        raise DevRefused("SKYNET_REDIS_URL host is not local")


def load_secrets(data_dir: Path) -> dict[str, str]:
    """KEY=VALUE lines in dev.env; created once (0600 where the OS supports it), then reused."""
    path = data_dir / "dev.env"
    if not path.exists():
        data_dir.mkdir(parents=True, exist_ok=True)
        vals = {
            "JWT_SECRET": secrets.token_urlsafe(48),
            "MFA_KEY": Fernet.generate_key().decode(),
            "RULE_SIGNING_KEY": base64.b64encode(os.urandom(32)).decode(),
            "DEV_PASSWORD": "Dev-" + secrets.token_urlsafe(12),
        }
        path.write_text("".join(f"{k}={v}\n" for k, v in vals.items()), encoding="utf-8")
        path.chmod(0o600)  # no-op for other users on Windows; the folder is yours anyway
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        k, _, v = line.partition("=")
        if k and v:
            out[k] = v
    return out


def build_app(
    data_dir: Path = DEFAULT_DATA_DIR, environ: Mapping[str, str] | None = None
) -> FastAPI:
    check_env(os.environ if environ is None else environ)
    sec = load_secrets(data_dir)
    settings = Settings.model_validate(
        {
            "env": "dev",
            "jwt_secret": sec["JWT_SECRET"],
            "mfa_encryption_key": sec["MFA_KEY"],
            "rule_signing_key": sec["RULE_SIGNING_KEY"],
            "rule_signing_key_id": "dev-key-1",
            "database_url": f"sqlite:///{(data_dir / 'skynet-dev.db').as_posix()}",
            "redis_url": "redis://localhost:6379/0",  # never connected: fake Redis is injected
            "anthropic_api_key": None,  # AI endpoints answer 503
            "nvd_api_key": None,
            "abuseipdb_api_key": None,
            "rate_ip_per_minute": 200,  # click-around friendly; still real limits
            "rate_dashboard_read_per_minute": 600,
        }
    )
    redis = fakeredis.FakeRedis(decode_responses=True)
    redis.info = lambda *a, **k: {"redis_version": "7.2.0"}  # type: ignore[method-assign]
    app = create_app(settings, RateLimiter(redis, sec["JWT_SECRET"].encode()))
    app.state.dev_secrets = sec
    event.listen(app.state.engine, "connect", lambda c, _r: c.execute("PRAGMA foreign_keys=ON"))
    Base.metadata.create_all(app.state.engine)
    return app


def main(argv: Sequence[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m gateway.devserver", description=__doc__)
    ap.add_argument("--port", type=int, default=8000)
    ap.add_argument("--host", default="127.0.0.1", help="loopback addresses only")
    ap.add_argument("--seed", action="store_true", help="fill with synthetic demo data first")
    args = ap.parse_args(argv)
    try:
        check_host(args.host)
        app = build_app()
        if args.seed:
            from gateway.devseed import seed

            seed(app)
    except DevRefused as exc:
        print(f"REFUSED: {exc}. This server is for local dev only.", file=sys.stderr)
        return 2
    print(BANNER.format(host=args.host, port=args.port), flush=True)
    uvicorn.run(app, host=args.host, port=args.port, log_level="info")
    return 0


if __name__ == "__main__":
    sys.exit(main())
