"""DEV ONLY local server: `python -m gateway.devserver [--port 8000] [--seed]`.

Runs the real FastAPI app on this PC with a throwaway SQLite file and an in-memory fake Redis.
Secrets are random, generated once into `.devdata/dev.env`, and worthless outside this folder.
It refuses to start against anything that looks like production (SKYNET_ENV other than dev, a
non-SQLite DATABASE_URL, a non-local Redis host) and binds to loopback only.
"""

import argparse
import base64
import ipaddress
import math
import os
import secrets
import sys
import uuid
from collections.abc import Mapping, Sequence
from pathlib import Path
from urllib.parse import urlsplit

import fakeredis
import uvicorn
from cryptography.fernet import Fernet
from fastapi import APIRouter, Depends, FastAPI, HTTPException, Request
from fastapi.responses import Response
from fastapi.staticfiles import StaticFiles
from sqlalchemy import event, select
from starlette.middleware.trustedhost import TrustedHostMiddleware

from gateway.app import create_app
from gateway.auth import Principal, TenantScope, get_scope, require_role
from gateway.devfake_llm import DemoLlm
from gateway.models import Base, DeploymentAck, DeploymentPull, RuleDeployment
from gateway.ratelimit import RateLimiter
from gateway.settings import Settings

WEBAPP_DIR = Path(__file__).resolve().parent / "webapp"
APP_CSP = (
    "default-src 'self'; script-src 'self'; style-src 'self'; img-src 'self' data:; "
    "connect-src 'self'; object-src 'none'; base-uri 'none'; form-action 'self'; "
    "frame-ancestors 'none'"
)
DEFAULT_DATA_DIR = Path(__file__).resolve().parent.parent / ".devdata"
BANNER = """\
==========================================================================
  SKYNET DEV SERVER  -  DEV ONLY, synthetic data, NOT SECURE
  Do not expose this to a network and never put real data in it.
  Demo app:       http://{host}:{port}/app/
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
    if any(k.upper().startswith("SKYNET_TRUSTED_PROX") for k in environ):
        raise DevRefused("a trusted-proxy setting is present; the dev server never trusts proxies")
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
        # O_EXCL: never follow or overwrite an existing file. 0600 is honoured on POSIX only;
        # Windows ACLs are NOT set (dev only, throwaway secrets).
        fd = os.open(path, os.O_CREAT | os.O_EXCL | os.O_WRONLY, 0o600)
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            fh.write("".join(f"{k}={v}\n" for k, v in vals.items()))
    out = {}
    for line in path.read_text(encoding="utf-8").splitlines():
        k, _, v = line.partition("=")
        if k and v:
            out[k] = v
    if not {"JWT_SECRET", "MFA_KEY", "RULE_SIGNING_KEY", "DEV_PASSWORD"} <= out.keys():
        raise DevRefused("dev.env incomplete: delete .devdata")
    return out


dev_router = APIRouter(prefix="/dev", tags=["dev-only"])
_ADMIN = Depends(require_role("admin"))


@dev_router.post("/simulate-acks/{dep_id}")
def simulate_acks(
    dep_id: uuid.UUID,
    _p: Principal = _ADMIN,
    scope: TenantScope = Depends(get_scope),
) -> dict[str, int]:
    """Demo only: pretend the sensors of the current stage pulled and applied the bundle."""
    dep = scope.db.scalars(scope.select(RuleDeployment).where(RuleDeployment.id == dep_id)).first()
    if dep is None:
        raise HTTPException(404, "Deployment not found")
    if dep.status not in ("canary", "rolling") or not dep.fleet:
        raise HTTPException(409, "Only a canary or rolling rollout can receive simulated reports")
    n = max(1, math.ceil(dep.stage_percent * len(dep.fleet) / 100))
    have = set(scope.db.scalars(select(DeploymentAck.asset_id).where(
        DeploymentAck.deployment_id == dep.id)))
    done = 0
    for aid in (uuid.UUID(x) for x in dep.fleet[:n]):  # the fleet was frozen from this org's assets
        if aid not in have:
            scope.db.add(DeploymentPull(deployment_id=dep.id, asset_id=aid, org_id=dep.org_id,
                                        seq=dep.seq))
            scope.db.add(DeploymentAck(deployment_id=dep.id, asset_id=aid, org_id=dep.org_id,
                                       state="applied", reason="ok"))
            done += 1
    scope.db.commit()
    return {"acked": done}


def _mount_webapp(app: FastAPI) -> None:
    """The clickable demo UI lives ONLY here, never in create_app (production)."""

    @app.middleware("http")
    async def app_headers(request: Request, call_next):  # type: ignore[no-untyped-def]
        resp: Response = await call_next(request)
        if request.url.path == "/app" or request.url.path.startswith("/app/"):
            resp.headers["Content-Security-Policy"] = APP_CSP
            resp.headers["X-Content-Type-Options"] = "nosniff"
            resp.headers["Referrer-Policy"] = "no-referrer"
            resp.headers["Cache-Control"] = "no-cache"
        return resp

    app.include_router(dev_router)
    app.mount("/app", StaticFiles(directory=WEBAPP_DIR, html=True), name="webapp")


def build_app(
    data_dir: Path = DEFAULT_DATA_DIR, environ: Mapping[str, str] | None = None,
    host: str = "127.0.0.1",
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
            "trusted_proxies": [], "trusted_proxy_hops": 0,  # never believe X-Forwarded-For
            "rollout_soak_seconds": 0,  # no 5-minute wait between demo stages
        }
    )
    redis = fakeredis.FakeRedis(decode_responses=True)
    redis.info = lambda *a, **k: {"redis_version": "7.2.0"}  # type: ignore[method-assign]
    app = create_app(settings, RateLimiter(redis, sec["JWT_SECRET"].encode()))
    app.state.dev_secrets = sec
    # DNS-rebinding guard: a web page on another name that resolves to 127.0.0.1 is refused
    app.add_middleware(
        TrustedHostMiddleware,
        allowed_hosts=["127.0.0.1", "localhost", "[::1]", host.strip("[]") or "127.0.0.1"],
    )
    app.state.llm_provider = DemoLlm()  # fake, offline: the real provider path is untouched
    _mount_webapp(app)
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
        app = build_app(host=args.host)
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
