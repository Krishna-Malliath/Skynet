"""CLI entry points: offline verify-bundle and `run --once`."""

import json
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from conftest import Env, manifest, sign

from guard_post import __main__ as cli
from guard_post.fetch import Fetcher


def fresh() -> dict[str, Any]:  # the CLI uses the real clock
    now = datetime.now(UTC)
    f = "%Y-%m-%dT%H:%M:%SZ"
    return {"issued_at": now.strftime(f), "expires_at": (now + timedelta(days=1)).strftime(f)}


def save(env: Env, name: str, m: dict[str, Any], sig: str) -> Path:
    p = env.root / name
    p.write_text(json.dumps({"status": "bundle", "bundle": m, "signature": sig}))
    return p


def test_verify_bundle_ok_and_rejected(env: Env, capsys: Any) -> None:
    cfg = str(env.root / "gp.toml")
    m = manifest(5, **fresh())
    good = save(env, "good.json", m, sign(m, env.priv))
    assert cli.main(["--config", cfg, "verify-bundle", str(good), "--min-seq", "0"]) == 0
    assert "OK: seq=5 kind=rules rules=1" in capsys.readouterr().out
    assert cli.main(["--config", cfg, "verify-bundle", str(good), "--min-seq", "5"]) == 1
    assert "REJECTED: replay" in capsys.readouterr().out
    m["org_id"] = "x"
    bad = save(env, "bad.json", m, sign(manifest(5, **fresh()), env.priv))
    assert cli.main(["--config", cfg, "verify-bundle", str(bad), "--min-seq", "0"]) == 1
    out = capsys.readouterr().out
    assert "REJECTED: bad_signature" in out and "union" not in out
    junk = env.root / "junk.json"
    junk.write_text("{")
    assert cli.main(["--config", cfg, "verify-bundle", str(junk), "--min-seq", "0"]) == 1


def test_run_once_applies_and_exits(env: Env, monkeypatch: Any) -> None:
    env.serve(5, **fresh())
    monkeypatch.setattr(
        "guard_post.__main__.Fetcher", lambda cfg: Fetcher(cfg, httpx.MockTransport(env.cloud))
    )
    assert cli.main(["--config", str(env.root / "gp.toml"), "run", "--once"]) == 0
    assert "seq=5" in env.text() and env.cloud.acks[0]["state"] == "applied"


def test_bad_config_exits_2_without_leaking(env: Env, capsys: Any) -> None:
    bad = env.root / "bad.toml"
    bad.write_text("cloud_url = 'http://evil.example'\n")
    assert cli.main(["--config", str(bad), "run", "--once"]) == 2
    assert "evil.example" not in capsys.readouterr().err
