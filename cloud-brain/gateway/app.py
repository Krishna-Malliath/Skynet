from fastapi import FastAPI
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker

from gateway.assets import router as assets_router
from gateway.auth import router as auth_router
from gateway.settings import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI(title=f"skynet-{settings.service_name}")
    app.state.settings = settings
    # lazy: connects on first use
    app.state.engine = create_engine(settings.database_url.get_secret_value())
    app.state.session_factory = sessionmaker(app.state.engine, expire_on_commit=False)
    app.include_router(auth_router)
    app.include_router(assets_router)

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        # shortcut: always ready, upgrade to check DB/Redis once they are wired in.
        return {"status": "ok"}

    return app
