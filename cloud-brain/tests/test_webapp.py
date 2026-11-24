"""The dev-only clickable demo: static files, CSP, safety scans of the JS/CSS, and the whole story
(fake AI -> human approval -> staged rollout) through the real API."""

import re
import shutil
import subprocess
from datetime import UTC, datetime, timedelta
from pathlib import Path

import pytest
from fastapi import FastAPI
from fastapi.testclient import TestClient

from gateway import devserver
from gateway.app import create_app
from gateway.devseed import ADMIN, DEPLOYER, PROMOTER, RELEASER, VIEWER, seed
from gateway.devserver import WEBAPP_DIR

JS = sorted(WEBAPP_DIR.glob("js/**/*.js"))
TEXT = [WEBAPP_DIR / "index.html", WEBAPP_DIR / "app.css", WEBAPP_DIR / "theme.css", *JS]


@pytest.fixture(scope="module")
def seeded(tmp_path_factory: pytest.TempPathFactory) -> tuple[FastAPI, str]:
    app = devserver.build_app(tmp_path_factory.mktemp("devdata"), {})
    out = seed(app)
    assert out is not None
    return app, str(out["password"])


def _login(app: FastAPI, email: str, pw: str) -> tuple[TestClient, dict[str, str]]:
    c = TestClient(app, base_url="http://127.0.0.1", client=("192.0.2.1", 50000))
    r = c.post("/auth/login", json={"email": email, "password": pw})
    assert r.status_code == 200
    return c, {"Authorization": f"Bearer {r.json()['access_token']}"}


def test_static_files_and_headers(seeded: tuple[FastAPI, str]) -> None:
    c = TestClient(seeded[0], base_url="http://127.0.0.1")
    pages = (("/app/", "text/html"), ("/app/theme.css", "text/css"),
             ("/app/js/app.js", "javascript"), ("/app/js/pages/rollout.js", "javascript"))
    for path, kind in pages:
        r = c.get(path)
        assert r.status_code == 200 and kind in r.headers["content-type"], path
        csp = r.headers["content-security-policy"]
        assert "default-src 'self'" in csp and "frame-ancestors 'none'" in csp
        assert "unsafe-inline" not in csp and "script-src 'self'" in csp
        assert r.headers["x-content-type-options"] == "nosniff"
        assert r.headers["referrer-policy"] == "no-referrer"
    assert "content-security-policy" not in c.get("/healthz").headers


def test_prod_app_has_no_webapp(tmp_path: Path) -> None:
    app = devserver.build_app(tmp_path, {})
    prod = create_app(app.state.settings, None)
    pc = TestClient(prod)
    assert pc.get("/app/").status_code == 404
    nil = "00000000-0000-0000-0000-000000000000"
    assert pc.post(f"/dev/simulate-acks/{nil}").status_code == 404
    src = Path(devserver.__file__).with_name("app.py").read_text(encoding="utf-8")
    assert "webapp" not in src and "devfake_llm" not in src and "StaticFiles" not in src


def test_no_external_urls() -> None:
    for f in TEXT:
        for url in re.findall(r"https?://[^\s\"'`)]+", f.read_text(encoding="utf-8")):
            assert url == "http://www.w3.org/2000/svg", (f.name, url)  # the SVG namespace id
    for f in TEXT:
        assert "@import" not in f.read_text(encoding="utf-8")


def test_js_has_no_unsafe_sinks() -> None:
    bad = re.compile(
        r"innerHTML|outerHTML|insertAdjacentHTML|\beval\s*\(|new Function|document\.write"
        r"|setAttribute\(\s*[\"']on|\.on[a-z]+\s*=[^=]|\son[a-z]+=\"|dangerouslySet"
        r"|Function\s*\(|[\"'`]inner|[\"'`]outer|javascript:"  # el["innerHTML"] aliasing
    )
    for f in JS:
        for n, line in enumerate(f.read_text(encoding="utf-8").splitlines(), 1):
            assert not bad.search(line), f"{f.name}:{n}: {line.strip()}"


def test_only_theme_defines_colours() -> None:
    lit = re.compile(r"#[0-9a-fA-F]{3,8}\b|rgba?\(|hsla?\(")
    for f in (WEBAPP_DIR / "app.css", WEBAPP_DIR / "index.html", *JS):
        assert not lit.search(f.read_text(encoding="utf-8")), f.name
    theme = (WEBAPP_DIR / "theme.css").read_text(encoding="utf-8")
    assert "prefers-color-scheme: dark" in theme
    used = set(re.findall(r"var\((--[\w-]+)\)", (WEBAPP_DIR / "app.css").read_text("utf-8")))
    assert used <= set(re.findall(r"(--[\w-]+):", theme))  # every colour name is defined


@pytest.mark.skipif(shutil.which("node") is None, reason="node not installed")
@pytest.mark.parametrize("f", JS, ids=lambda p: p.name)
def test_js_syntax(f: Path) -> None:
    node = shutil.which("node") or "node"
    r = subprocess.run([node, "--check", str(f)], capture_output=True, text=True, check=False)  # noqa: S603
    assert r.returncode == 0, r.stderr


def test_fake_llm_only_wired_by_devserver(seeded: tuple[FastAPI, str]) -> None:
    app, _ = seeded
    assert app.state.llm_provider.model == "demo-fake-llm"
    for f in Path(devserver.__file__).parent.rglob("*.py"):
        if f.name not in ("devserver.py", "devfake_llm.py"):
            assert "devfake_llm" not in f.read_text(encoding="utf-8"), f.name


def test_story_end_to_end(seeded: tuple[FastAPI, str]) -> None:
    app, pw = seeded
    c, admin = _login(app, ADMIN, pw)
    assert c.post("/ai/rule-runs", headers=admin, json={"max_candidates": 4, "events": {
        "since": "2020-01-01T00:00:00Z", "until": "2020-01-02T00:00:00Z"}}).status_code == 409
    assert c.put("/orgs/me/ai-settings", headers=admin, json={"enabled": True}).json()["enabled"]
    now = datetime.now(UTC)
    body = {"max_candidates": 4, "events": {"since": (now - timedelta(hours=24)).isoformat(),
                                            "until": (now + timedelta(minutes=1)).isoformat()}}
    r = c.post("/ai/rule-runs", headers=admin, json=body)
    assert r.status_code == 201, r.text
    run = r.json()
    assert run["status"] == "succeeded" and run["model_id"] == "demo-fake-llm"
    assert run["accepted"] >= 2 and len(run["rule_ids"]) == run["accepted"]
    assert {p["rule_id"] for p in run["provenance"]} == set(run["rule_ids"])
    assert all(p["source_event_ids"] for p in run["provenance"])
    again = c.post("/ai/rule-runs", headers=admin, json=body).json()
    assert again["accepted"] == 0 and again["rejected"].get("duplicate")  # same ideas are dropped
    rule = c.get(f"/rules/{run['rule_ids'][0]}", headers=admin).json()
    assert rule["is_ai_generated"] and rule["status"] == "draft"
    assert rule["current"]["author_label"] == "ai:rule-writer"
    for rid in run["rule_ids"]:
        assert c.post(f"/rules/{rid}/submit", headers=admin).status_code == 200
    cur = c.get(f"/rules/{run['rule_ids'][0]}", headers=admin).json()["current"]
    ok = {"version": cur["version"], "content_sha256": cur["content_sha256"]}
    # four-eyes: whoever started the AI run may not approve what it wrote
    assert c.post(f"/rules/{run['rule_ids'][0]}/approve", headers=admin, json=ok).status_code == 403
    _, dep = _login(app, DEPLOYER, pw)
    for rid in run["rule_ids"]:
        cur = c.get(f"/rules/{rid}", headers=dep).json()["current"]
        ok = {"version": cur["version"], "content_sha256": cur["content_sha256"]}
        assert c.post(f"/rules/{rid}/approve", headers=dep, json=ok).status_code == 200
    approved = [x["id"] for x in c.get("/rules?status=approved", headers=dep).json()["items"]]
    assert c.post("/deployments", headers=dep, json={"rule_ids": approved}).status_code == 403
    _, rel = _login(app, RELEASER, pw)
    d = c.post("/deployments", headers=rel, json={"rule_ids": approved})
    assert d.status_code == 201, d.text
    did = d.json()["id"]
    _, prom = _login(app, PROMOTER, pw)
    for want in ("canary", "rolling", "active"):
        r = c.post(f"/deployments/{did}/promote", headers=prom)
        assert r.status_code == 200 and r.json()["status"] == want, r.text
        if want != "active":
            assert c.post(f"/dev/simulate-acks/{did}", headers=prom).json()["acked"] >= 0
    assert c.post(f"/deployments/{did}/rollback", headers=prom).status_code == 201


def test_viewer_cannot_run_ai_or_simulate(seeded: tuple[FastAPI, str]) -> None:
    app, pw = seeded
    c, v = _login(app, VIEWER, pw)
    assert c.post("/ai/rule-runs", headers=v, json={}).status_code == 403
    deps = c.get("/dashboard/overview", headers=v).json()["deployment"]
    assert deps["serving_status"] in ("active", "superseded", "canary", "rolling", None)
    nil = "00000000-0000-0000-0000-000000000000"
    assert c.post(f"/dev/simulate-acks/{nil}", headers=v).status_code == 403


def test_api_path_ids_are_encoded_and_router_validates_ids() -> None:
    for f in JS:
        text = f.read_text(encoding="utf-8")
        for expr in re.findall(r"`/[a-z-]+/\$\{([^}]+)\}", text):
            assert expr.startswith("enc("), (f.name, expr)
        for expr in re.findall(r"\"/[a-z/-]+/\"\s*\+\s*([^\s,;)]+\)?)", text):
            assert expr.startswith("enc("), (f.name, expr)
    assert "[0-9a-f-]{36}" in (WEBAPP_DIR / "js" / "app.js").read_text(encoding="utf-8")


def test_key_dialog_wipes_clipboard() -> None:
    src = (WEBAPP_DIR / "js" / "pages" / "sensors.js").read_text(encoding="utf-8")
    assert 'writeText("")' in src and "onClose" in src


def test_host_header_guard(seeded: tuple[FastAPI, str]) -> None:
    app, _ = seeded
    assert TestClient(app, base_url="http://evil.example").get("/healthz").status_code == 400
    assert TestClient(app, base_url="http://localhost").get("/healthz").status_code == 200
    assert TestClient(app, base_url="http://127.0.0.1:8780").get("/healthz").status_code == 200


def test_simulate_acks_only_for_canary_or_rolling(seeded: tuple[FastAPI, str]) -> None:
    app, pw = seeded
    c, h = _login(app, ADMIN, pw)
    active = next(d for d in c.get("/deployments", headers=h).json() if d["status"] == "active")
    assert c.post(f"/dev/simulate-acks/{active['id']}", headers=h).status_code == 409


def test_partial_dev_env_is_refused(tmp_path: Path) -> None:
    (tmp_path / "dev.env").write_text("JWT_SECRET=x\n", encoding="utf-8")
    with pytest.raises(devserver.DevRefused, match="incomplete"):
        devserver.load_secrets(tmp_path)


def test_dev_env_created_once_and_reused(tmp_path: Path) -> None:
    first = devserver.load_secrets(tmp_path)
    assert devserver.load_secrets(tmp_path) == first
    assert len(first) == 4


@pytest.mark.parametrize("name", ["SKYNET_TRUSTED_PROXIES", "SKYNET_TRUSTED_PROXY_HOPS"])
def test_trusted_proxy_env_refused(tmp_path: Path, name: str) -> None:
    with pytest.raises(devserver.DevRefused):
        devserver.build_app(tmp_path / "d", {name: "10.0.0.0/8"})


def test_devserver_ignores_proxy_headers(seeded: tuple[FastAPI, str]) -> None:
    s = seeded[0].state.settings
    assert s.trusted_proxies == [] and s.trusted_proxy_hops == 0
