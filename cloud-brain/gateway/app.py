import base64
import logging
import threading
import time

from fastapi import FastAPI, Request
from fastapi.exceptions import RequestValidationError
from fastapi.responses import JSONResponse
from sqlalchemy import create_engine, text
from sqlalchemy.orm import sessionmaker

from gateway.ai.api import orgs_router as ai_orgs_router
from gateway.ai.api import router as ai_router
from gateway.ai.provider import build_provider
from gateway.assets import router as assets_router
from gateway.auth import AuthNoStore
from gateway.auth import router as auth_router
from gateway.dashboard import router as dashboard_router
from gateway.events import router as events_router
from gateway.intel.api import router as intel_router
from gateway.preflight import enforce
from gateway.ratelimit import RateLimiter, RateLimitUnavailable
from gateway.rules.api import RulesHeaders
from gateway.rules.api import router as rules_router
from gateway.rules.bundle import Ed25519Signer
from gateway.rules.deploy import agent as deploy_agent_router
from gateway.rules.deploy import router as deploy_router
from gateway.sensor import router as sensor_router
from gateway.settings import Settings


def create_app(settings: Settings | None = None, limiter: RateLimiter | None = None) -> FastAPI:
    settings = settings or Settings()
    dev = settings.env == "dev"  # no interactive docs / schema outside dev
    app = FastAPI(
        title=f"skynet-{settings.service_name}",
        docs_url="/docs" if dev else None,
        redoc_url="/redoc" if dev else None,
        openapi_url="/openapi.json" if dev else None,
    )
    app.state.settings = settings
    app.state.ready_ttl = 2.0  # seconds; tests set 0 to disable the readiness cache
    app.state.deploy_ok = {}  # integrity-check cache, see gateway/rules/deploy.py
    app.state.ready_cache = None  # (monotonic timestamp, ok)
    # lazy: connects on first use
    app.state.engine = create_engine(
        settings.database_url.get_secret_value(), hide_parameters=True  # no values in errors
    )
    app.state.session_factory = sessionmaker(app.state.engine, expire_on_commit=False)
    # Injectable so tests need no real Redis. Lazy connection, like the DB engine.
    app.state.limiter = limiter or RateLimiter.from_url(
        settings.redis_url.get_secret_value(), settings.jwt_secret.get_secret_value().encode()
    )

    enforce(settings, app)  # prod only: refuses to boot on unsafe settings (labels, no values)

    key = settings.rule_signing_key  # None: dev boots, but deployment endpoints answer 503
    if key is None and not dev:  # a control plane that cannot sign must not start in production
        raise RuntimeError("SKYNET_RULE_SIGNING_KEY is required outside dev")
    app.state.signer = (
        Ed25519Signer(base64.b64decode(key.get_secret_value()), settings.rule_signing_key_id or "")
        if key is not None
        else None
    )

    # None without SKYNET_ANTHROPIC_API_KEY: the AI endpoints answer 503, the app still boots.
    # Tests assign a fake provider here.
    app.state.llm_provider = build_provider(settings)
    # process-wide cap on simultaneous model calls (each holds a worker thread for up to a minute)
    app.state.ai_slots = threading.BoundedSemaphore(settings.ai_max_concurrent_runs)

    @app.exception_handler(RateLimitUnavailable)
    async def _limiter_down(_: Request, __: Exception) -> JSONResponse:
        # Fail closed, generic body, no audit row (the DB path is not touched).
        return JSONResponse({"detail": "Service unavailable"}, status_code=503)

    @app.exception_handler(RequestValidationError)
    async def _invalid(_: Request, exc: Exception) -> JSONResponse:
        # Keep only loc/msg/type: the default body echoes submitted input (passwords) and
        # can fail JSON encoding on NaN/inf.
        errs = exc.errors() if isinstance(exc, RequestValidationError) else []
        detail = [{"loc": list(e["loc"]), "msg": e["msg"], "type": e["type"]} for e in errs]
        return JSONResponse({"detail": detail}, status_code=422)

    if settings.allow_sidless_access_tokens and not dev:
        logging.getLogger("gateway.auth").warning(
            "SKYNET_ALLOW_SIDLESS_ACCESS_TOKENS is on: access tokens without a session id "
            "cannot be revoked; turn it off after one token lifetime"
        )
    app.add_middleware(AuthNoStore)  # no-store on every /auth/* response
    app.add_middleware(RulesHeaders)  # no-store + nosniff on /rules, /deployments, /sensor/deploy
    app.include_router(auth_router)
    app.include_router(assets_router)
    app.include_router(sensor_router)
    app.include_router(events_router)
    app.include_router(dashboard_router)
    app.include_router(intel_router)
    app.include_router(rules_router)
    app.include_router(deploy_router)
    app.include_router(deploy_agent_router)
    app.include_router(ai_router)
    app.include_router(ai_orgs_router)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> JSONResponse:
        # Cached so an unauthenticated flood cannot hit the DB/Redis on every call.
        now = time.monotonic()
        cached: tuple[float, bool] | None = app.state.ready_cache
        if cached is not None and now - cached[0] < app.state.ready_ttl:
            ok = cached[1]
        else:
            try:
                app.state.limiter.ping()
                with app.state.engine.connect() as conn:
                    conn.execute(text("SELECT 1"))
                ok = True
            except Exception:  # noqa: BLE001 - any failure means not ready; never leak detail
                ok = False
            app.state.ready_cache = (now, ok)
        if not ok:
            return JSONResponse({"status": "unavailable"}, status_code=503)  # no detail
        return JSONResponse({"status": "ok"})

    return app
