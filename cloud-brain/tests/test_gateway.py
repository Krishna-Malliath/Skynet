from pathlib import Path
from typing import Any

import fakeredis
import pytest
from fastapi.testclient import TestClient

from gateway.app import create_app
from gateway.ratelimit import RateLimiter, RateLimitUnavailable
from gateway.settings import Settings

client = TestClient(create_app())


def test_healthz() -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_readyz(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKYNET_DATABASE_URL", f"sqlite:///{tmp_path / 'ready.db'}")
    redis = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(redis, "info", lambda *a, **k: {"redis_version": "7.2.0"})
    c = TestClient(create_app(Settings(), RateLimiter(redis, b"k" * 32)))
    r = c.get("/readyz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_settings_load_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKYNET_ENV", "test")
    assert Settings().env == "test"


def test_readyz_cached_and_broad_exception(tmp_path: Path, monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKYNET_DATABASE_URL", f"sqlite:///{tmp_path / 'c.db'}")
    redis = fakeredis.FakeRedis(decode_responses=True)
    broken = False

    def info(*a: Any, **k: Any) -> dict[str, str]:
        if broken:
            raise RuntimeError("boom")  # not a RedisError: the broad catch must still give 503
        return {"redis_version": "7.2.0"}

    monkeypatch.setattr(redis, "info", info)
    app = create_app(Settings(), RateLimiter(redis, b"k" * 32))
    c = TestClient(app)
    assert c.get("/readyz").status_code == 200
    broken = True
    assert c.get("/readyz").status_code == 200  # served from the 2 s cache
    app.state.ready_cache = None  # clear
    r = c.get("/readyz")
    assert r.status_code == 503 and r.json() == {"status": "unavailable"}


def test_ping_non_numeric_version_is_not_ready(monkeypatch: pytest.MonkeyPatch) -> None:
    redis = fakeredis.FakeRedis(decode_responses=True)
    monkeypatch.setattr(redis, "info", lambda *a, **k: {"redis_version": "unstable"})
    with pytest.raises(RateLimitUnavailable):
        RateLimiter(redis, b"k" * 32).ping()
