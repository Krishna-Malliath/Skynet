"""Shared fixtures: synthetic keys (generated per run), a fake cloud (httpx MockTransport) and
fake validate/reload commands (tiny python scripts run through sys.executable)."""

import base64
import hashlib
import json
import sys
import uuid
from collections.abc import Callable
from dataclasses import dataclass, field
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guard_post.agent import Agent
from guard_post.config import Config, load_config
from guard_post.fetch import Fetcher

NOW = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
ORG = str(uuid.uuid4())
SENSOR_KEY = "sk_test_" + uuid.uuid4().hex  # synthetic; the secrets-in-logs test greps for it
BODY = (
    r"""SecRule ARGS "@rx union\s+select" "id:{id},phase:2,block,status:403,capture,t:none,"""
    r"""t:urlDecodeUni,t:lowercase,msg:'SKYNET: SQLi',severity:'CRITICAL'" """
).strip()
LIMITS = {
    "SecPcreMatchLimit": 100_000,
    "SecPcreMatchLimitRecursion": 10_000,
    "SecRequestBodyLimit": 1_048_576,
    "SecRequestBodyNoFilesLimit": 131_072,
}
VALIDATE = """import pathlib, sys
d = pathlib.Path(__file__).parent / "flags"
rules = [x for x in pathlib.Path(sys.argv[1]).read_text().splitlines() if x[:1] != "#"]
with open(d / "calls.log", "a") as f:
    f.write(f"validate {len(rules)}\\n")
sys.exit(1 if (d / "validate_fail").exists() else 0)
"""
RELOAD = """import hashlib, pathlib, sys
d = pathlib.Path(__file__).parent / "flags"
sha = hashlib.sha256(pathlib.Path(sys.argv[1]).read_bytes()).hexdigest()[:12]
with open(d / "calls.log", "a") as f:
    f.write(f"reload {sha}\\n")
once = d / "reload_fail_once"
if once.exists():
    once.unlink()
    sys.exit(1)
sys.exit(1 if (d / "reload_fail").exists() else 0)
"""


def resp(code: int, body: bytes = b"", headers: dict[str, str] | None = None) -> httpx.Response:
    """A response whose body is still a stream (iter_raw works; `content=` is pre-consumed)."""
    return httpx.Response(code, headers=headers, stream=httpx.ByteStream(body))


def sha12(text: str) -> str:
    return hashlib.sha256(text.encode()).hexdigest()[:12]


def _v(x: Any) -> str:
    if isinstance(x, datetime):
        return x.isoformat()  # TOML datetime (unquoted)
    if isinstance(x, bool):
        return "true" if x else "false"
    if isinstance(x, int | float):
        return repr(x)
    if isinstance(x, str):
        return f"'{x}'"  # TOML literal string: no escapes (Windows paths)
    if isinstance(x, list):
        return "[" + ", ".join(_v(i) for i in x) + "]"
    return "{ " + ", ".join(f"{k} = {_v(i)}" for k, i in x.items()) + " }"


def write_toml(path: Path, d: dict[str, Any]) -> None:
    path.write_text("\n".join(f"{k} = {_v(v)}" for k, v in d.items()) + "\n", encoding="utf-8")


def canon(manifest: dict[str, Any]) -> bytes:  # independent of guard_post.verify
    body = json.dumps(manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return b"skynet-rule-bundle-v1\n" + body.encode()


def rule(n: int = 1, body: str | None = None, **kw: Any) -> dict[str, Any]:
    text = body if body is not None else BODY.format(id=1_000_000 + n)
    r = {
        "rule_id": str(uuid.uuid4()), "rule_ref": f"SKYNET-{100000 + n}", "version": 1,
        "content_sha256": hashlib.sha256(text.encode()).hexdigest(), "type": "modsecurity",
        "body": text,
    }  # fmt: skip
    return {**r, **kw}


def manifest(
    seq: int = 5, kind: str = "rules", rules: list[dict[str, Any]] | None = None, **kw: Any
) -> dict[str, Any]:
    m: dict[str, Any] = {
        "kind": kind, "org_id": ORG, "seq": seq,
        "issued_at": NOW.strftime("%Y-%m-%dT%H:%M:%SZ"),
        "expires_at": (NOW + timedelta(days=7)).strftime("%Y-%m-%dT%H:%M:%SZ"),
        "key_id": "k1", "required_node_settings": dict(LIMITS),
        "rules": ([] if kind == "killswitch" else [rule()]) if rules is None else rules,
    }  # fmt: skip
    return {**m, **kw}


def sign(m: dict[str, Any], priv: Ed25519PrivateKey) -> str:
    return base64.b64encode(priv.sign(canon(m))).decode()


@dataclass
class Cloud:
    """Fake cloud: answers /sensor/deploy/current with `current`, records requests and acks."""

    current: dict[str, Any] = field(default_factory=lambda: {"status": "none"})
    current_status: int = 200
    ack_status: int = 200
    headers: dict[str, str] = field(default_factory=dict)
    requests: list[httpx.Request] = field(default_factory=list)
    acks: list[dict[str, Any]] = field(default_factory=list)
    pull_body: bytes | None = None

    def __call__(self, req: httpx.Request) -> httpx.Response:
        self.requests.append(req)
        if req.url.path.endswith("/ack"):
            if self.ack_status == 200:
                self.acks.append(json.loads(req.content))
            return resp(self.ack_status, b'{"status": "recorded"}')
        body = self.pull_body if self.pull_body is not None else json.dumps(self.current).encode()
        return resp(self.current_status, body, self.headers)

    def serve(self, m: dict[str, Any], sig: str) -> None:
        self.current = {
            "status": "bundle", "seq": m["seq"], "bundle": m, "signature": sig,
            "bundle_sha256": hashlib.sha256(canon(m)).hexdigest(),
        }  # fmt: skip

    @property
    def pulls(self) -> list[httpx.Request]:
        return [r for r in self.requests if r.method == "GET"]


@dataclass
class Env:
    root: Path
    cfg: Config
    cloud: Cloud
    priv: Ed25519PrivateKey
    clock: list[float]
    agent: Agent
    flags: Path
    rules: Path

    def serve(self, seq: int = 5, kind: str = "rules", n: int = 1, **kw: Any) -> dict[str, Any]:
        rules = kw.pop("rules", None)
        if rules is None and kind != "killswitch":
            rules = [rule(n)]
        m = manifest(seq, kind, rules, **kw)
        self.cloud.serve(m, sign(m, self.priv))
        return m

    def calls(self) -> list[str]:
        p = self.flags / "calls.log"
        return p.read_text().splitlines() if p.exists() else []

    def flag(self, name: str) -> None:
        (self.flags / name).write_text("1")

    def text(self) -> str:
        return self.rules.read_text()

    def new_agent(self) -> Agent:
        return make_agent(self.cfg, self.cloud, self.clock)


def make_agent(cfg: Config, cloud: Cloud, clock: list[float]) -> Agent:
    return Agent(
        cfg, Fetcher(cfg, httpx.MockTransport(cloud)), now=lambda: NOW, mono=lambda: clock[0],
    )


@pytest.fixture
def make_env(tmp_path: Path) -> Callable[..., Env]:
    def build(**over: Any) -> Env:
        priv = Ed25519PrivateKey.generate()
        (tmp_path / "flags").mkdir(exist_ok=True)
        (tmp_path / "validate.py").write_text(VALIDATE)
        (tmp_path / "reload.py").write_text(RELOAD)
        pub = base64.b64encode(priv.public_key().public_bytes_raw()).decode()
        (tmp_path / "k1.pub").write_text(pub)
        (tmp_path / "sensor.key").write_text(SENSOR_KEY)
        (tmp_path / "sensor.key").chmod(0o600)
        rules = tmp_path / "conf" / "skynet-rules.conf"
        d: dict[str, Any] = {
            "cloud_url": "https://cloud.example", "org_id": ORG, "sensor_key_file": "sensor.key",
            "trusted_keys": {"k1": "k1.pub"}, "state_dir": "state", "rules_path": str(rules),
            "validate_cmd": [sys.executable, str(tmp_path / "validate.py"), "{file}"],
            "reload_cmd": [sys.executable, str(tmp_path / "reload.py"), str(rules)],
            "poll_interval": 10, "jitter": 0, "command_timeout": 60,
        }  # fmt: skip
        d.update(over)
        for k in [k for k, v in d.items() if v is None]:
            del d[k]
        write_toml(tmp_path / "gp.toml", d)
        cfg = load_config(tmp_path / "gp.toml")
        cloud, clock = Cloud(), [1000.0]
        return Env(tmp_path, cfg, cloud, priv, clock, make_agent(cfg, cloud, clock),
                   tmp_path / "flags", rules)  # fmt: skip

    return build


@pytest.fixture
def env(make_env: Callable[..., Env]) -> Env:
    return make_env()
