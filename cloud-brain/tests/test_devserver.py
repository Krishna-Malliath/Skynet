"""Dev server + demo seed. Uses its own throwaway SQLite dir (never the shared test DB)."""

from pathlib import Path

import pytest
import uvicorn
from fastapi import FastAPI
from fastapi.testclient import TestClient
from sqlalchemy import func, select

from gateway import devserver
from gateway.devseed import ADMIN, EVENT_COUNT, VIEWER, seed
from gateway.models import AttackEvent, FirewallRule, Organization, RuleDeployment


@pytest.fixture(scope="module")
def seeded(tmp_path_factory: pytest.TempPathFactory) -> tuple[FastAPI, Path, str]:
    data = tmp_path_factory.mktemp("devdata")
    app = devserver.build_app(data, {})
    out = seed(app)
    assert out is not None
    return app, data, str(out["password"])


def _auth(app: FastAPI, email: str, pw: str) -> tuple[TestClient, dict[str, str]]:
    c = TestClient(app, base_url="http://127.0.0.1", client=("192.0.2.1", 50000))
    r = c.post("/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200
    return c, {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_seed_is_idempotent(seeded: tuple[FastAPI, Path, str]) -> None:
    app, _, _ = seeded
    assert seed(app) is None
    with app.state.session_factory() as db:
        assert db.scalar(select(func.count()).select_from(Organization)) == 1
        assert db.scalar(select(func.count()).select_from(AttackEvent)) == EVENT_COUNT
        deps = list(db.scalars(select(RuleDeployment)))
        assert [(d.status, d.signature != "") for d in deps] == [("active", True)]
        assert db.scalar(select(func.count()).select_from(FirewallRule)) == 5


def test_dashboard_endpoints_have_data(seeded: tuple[FastAPI, Path, str]) -> None:
    app, _, pw = seeded
    c, h = _auth(app, VIEWER, pw)
    ov = c.get("/dashboard/overview?window=7d", headers=h)
    assert ov.status_code == 200 and ov.json()["total_events"] > 1000
    for path, key in (("top-attackers", "items"), ("top-targets", "items"),
                      ("timeseries?window=7d", "points"), ("live-feed", "items")):
        r = c.get(f"/dashboard/{path}", headers=h)
        assert r.status_code == 200, path
        assert r.json()[key], path
    assert c.get("/dashboard/threat-score", headers=h).json()["score"] > 0
    assert c.get("/dashboard/attack-map", headers=h).status_code == 200


def test_admin_sees_rules_and_deployment(seeded: tuple[FastAPI, Path, str]) -> None:
    app, _, pw = seeded
    c, h = _auth(app, ADMIN, pw)
    rules = c.get("/rules", headers=h).json()["items"]
    assert {r["status"] for r in rules} == {"approved", "draft"}
    deps = c.get("/deployments", headers=h).json()
    assert [d["status"] for d in deps] == ["active"]
    assert c.get("/assets", headers=h).status_code == 200
    # the dev server uses the offline fake AI (no key, no network)
    assert app.state.llm_provider.model == "demo-fake-llm"


def test_secrets_only_once_and_not_in_output(
    tmp_path: Path, capsys: pytest.CaptureFixture[str]
) -> None:
    app = devserver.build_app(tmp_path, {})
    out = seed(app)
    assert out is not None
    text = capsys.readouterr()
    shown = text.out + text.err
    sec = app.state.dev_secrets
    assert sec["DEV_PASSWORD"] in shown  # the documented one-time password
    for name in ("JWT_SECRET", "MFA_KEY", "RULE_SIGNING_KEY"):
        assert sec[name] not in shown
    seed(app)  # second run: password is not printed again
    assert sec["DEV_PASSWORD"] not in capsys.readouterr().out


@pytest.mark.parametrize(
    "env",
    [
        {"SKYNET_ENV": "prod"},
        {"SKYNET_ENV": "test"},
        {"SKYNET_DATABASE_URL": "postgresql://u:p@db.internal/x"},
        {"SKYNET_REDIS_URL": "redis://:p@cache.example.com:6379/0"},
    ],
)
def test_refuses_unsafe_environment(tmp_path: Path, env: dict[str, str]) -> None:
    with pytest.raises(devserver.DevRefused):
        devserver.build_app(tmp_path / "d", env)
    assert not (tmp_path / "d").exists()  # nothing was created


def test_allows_local_dev_environment(tmp_path: Path) -> None:
    env = {"SKYNET_ENV": "dev", "SKYNET_DATABASE_URL": "sqlite:///x.db",
           "SKYNET_REDIS_URL": "redis://localhost:6379/0"}
    assert devserver.build_app(tmp_path, env) is not None


def test_main_refuses_prod_and_public_bind(
    monkeypatch: pytest.MonkeyPatch, capsys: pytest.CaptureFixture[str]
) -> None:
    called: list[object] = []
    monkeypatch.setattr(uvicorn, "run", lambda *a, **k: called.append(a))
    assert devserver.main(["--host", "0.0.0.0"]) == 2  # noqa: S104 - proves it is refused
    monkeypatch.setenv("SKYNET_ENV", "prod")
    assert devserver.main([]) == 2
    assert not called
    assert "REFUSED" in capsys.readouterr().err


@pytest.mark.parametrize("host", ["127.0.0.1", "localhost", "::1"])
def test_loopback_hosts_ok(host: str) -> None:
    devserver.check_host(host)


@pytest.mark.parametrize("host", ["0.0.0.0", "192.168.1.5", "example.com", ""])  # noqa: S104
def test_public_hosts_refused(host: str) -> None:
    with pytest.raises(devserver.DevRefused):
        devserver.check_host(host)
