import pytest
from fastapi.testclient import TestClient

from gateway.app import create_app
from gateway.settings import Settings

client = TestClient(create_app())


def test_healthz() -> None:
    r = client.get("/healthz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_readyz() -> None:
    r = client.get("/readyz")
    assert r.status_code == 200
    assert r.json() == {"status": "ok"}


def test_settings_load_from_env(monkeypatch: pytest.MonkeyPatch) -> None:
    monkeypatch.setenv("SKYNET_ENV", "test")
    assert Settings().env == "test"
