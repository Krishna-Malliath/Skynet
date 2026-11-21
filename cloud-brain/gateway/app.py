from fastapi import FastAPI

from gateway.settings import Settings


def create_app(settings: Settings | None = None) -> FastAPI:
    settings = settings or Settings()
    app = FastAPI(title=f"skynet-{settings.service_name}")
    app.state.settings = settings

    @app.get("/healthz")
    def healthz() -> dict[str, str]:
        return {"status": "ok"}

    @app.get("/readyz")
    def readyz() -> dict[str, str]:
        # shortcut: always ready, upgrade to check DB/Redis once they are wired in.
        return {"status": "ok"}

    return app
