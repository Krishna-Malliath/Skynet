"""Static checks of the deployment files. Docker is never run: this only guards the structure."""

import re
from pathlib import Path
from typing import Any

import yaml

ROOT = Path(__file__).resolve().parents[2]
COMPOSE = yaml.safe_load((ROOT / "docker-compose.yml").read_text(encoding="utf-8"))
SVC: dict[str, Any] = COMPOSE["services"]


def test_compose_services_and_networks() -> None:
    assert {"postgres", "redis", "gateway", "scheduler"} <= set(SVC)
    assert COMPOSE["networks"]["backend"]["internal"] is True
    for name in ("postgres", "redis"):
        assert "ports" not in SVC[name] and SVC[name]["networks"] == ["backend"]
    assert "ports" not in SVC["scheduler"]
    (port,) = SVC["gateway"]["ports"]
    assert port.startswith("127.0.0.1:")


def test_compose_hardening() -> None:
    for name, s in SVC.items():
        assert s["cap_drop"] == ["ALL"], name
        assert "no-new-privileges:true" in s["security_opt"], name
        assert s["read_only"] is True and s["restart"] == "unless-stopped", name
        assert s["mem_limit"] and s["cpus"] and s["pids_limit"], name
    for name in ("gateway", "scheduler"):
        assert set(SVC[name]["cap_drop"]) == {"ALL"} and "cap_add" not in SVC[name]
        deps = SVC[name]["depends_on"]
        assert deps["postgres"]["condition"] == deps["redis"]["condition"] == "service_healthy"
    assert SVC["scheduler"]["command"] == ["python", "-m", "gateway.intel", "serve"]


def test_compose_secrets_required_and_no_defaults() -> None:
    raw = (ROOT / "docker-compose.yml").read_text(encoding="utf-8")
    for var in (
        "POSTGRES_PASSWORD", "REDIS_PASSWORD", "SKYNET_JWT_SECRET", "SKYNET_MFA_ENCRYPTION_KEY",
    ):
        assert f"${{{var}:?" in raw, var
        assert not re.search(rf"\${{{var}:-", raw), var  # no default value for a secret


def test_dockerfiles() -> None:
    for d, user in (("cloud-brain", "10001"), ("guard-post", "10002")):
        text = (ROOT / d / "Dockerfile").read_text(encoding="utf-8")
        assert len(re.findall(r"^FROM ", text, re.M)) == 2  # multi-stage
        assert f"USER {user}:{user}" in text and "PYTHONDONTWRITEBYTECODE=1" in text
        assert "FROM python:3.11-slim" in text and "apt-get" not in text and "gcc" not in text
        cmd = re.findall(r"^(?:CMD|ENTRYPOINT) (.*)$", text, re.M)
        assert cmd and all(c.startswith("[") for c in cmd)  # exec form, no shell
        assert (ROOT / d / ".dockerignore").read_text(encoding="utf-8").count(".env") >= 1
    gw = (ROOT / "cloud-brain" / "Dockerfile").read_text(encoding="utf-8")
    assert "HEALTHCHECK" in gw and "/healthz" in gw and "--no-proxy-headers" in gw
    assert "UVICORN_WORKERS" in gw


def test_redis_password_not_in_argv_and_images_pinned() -> None:
    assert "REDIS_PASSWORD" not in str(SVC["redis"]["command"])
    assert "requirepass ${REDIS_PASSWORD:?" in COMPOSE["configs"]["redis_conf"]["content"]
    for name in ("postgres", "redis"):
        assert re.fullmatch(r"[a-z]+:\d+\.\d+", SVC[name]["image"]), name  # minor tag, not floating


def test_env_example_has_no_usable_defaults() -> None:
    lines = (ROOT / ".env.example").read_text(encoding="utf-8").splitlines()
    active = dict(ln.split("=", 1) for ln in lines if re.match(r"^[A-Z_]+=", ln))
    assert "SKYNET_ENV" not in active  # unset = prod; dev is an explicit local choice
    for k in ("POSTGRES_PASSWORD", "REDIS_PASSWORD", "SKYNET_JWT_SECRET"):
        assert active[k] == "", k  # blank: compose `:?` refuses to start
    assert not [ln for ln in lines if "CHANGE_ME" in ln and not ln.startswith("#")]


def test_lockfiles_pin_every_runtime_dependency_with_hashes() -> None:
    for d, names in (
        ("cloud-brain", {"fastapi", "uvicorn", "sqlalchemy", "alembic", "psycopg", "redis"}),
        ("guard-post", {"httpx", "cryptography"}),
    ):
        text = (ROOT / d / "requirements.txt").read_text(encoding="utf-8")
        pins = re.findall(r"^([A-Za-z0-9_.-]+)==[0-9][^\s]* \\$", text, re.M)
        assert names <= set(pins), d
        blocks = re.split(r"^(?=[A-Za-z0-9_.-]+==)", text, flags=re.M)[1:]
        assert len(blocks) == len(pins)
        assert all(len(re.findall(r"--hash=sha256:[0-9a-f]{64}", b)) >= 1 for b in blocks)
        assert not (ROOT / d / "requirements.lock").exists()
        assert "--require-hashes -r requirements.txt" in (ROOT / d / "Dockerfile").read_text(
            encoding="utf-8"
        )
