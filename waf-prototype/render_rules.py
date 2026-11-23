"""Drive the REAL guard-post agent against a fake cloud, so the rules file nginx loads is produced
by the production code path: cloud-brain build_bundle (signs, test key) -> guard_post Fetcher ->
verify_bundle -> render -> apply_rules (validate_cmd, atomic swap, reload_cmd) -> ack.
Only the HTTP transport (httpx.MockTransport) and the signing key are synthetic."""

import base64
import hashlib
import json
import os
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey
from guard_post.agent import Agent
from guard_post.config import Config, load_config
from guard_post.fetch import Fetcher

from gateway.rules.bundle import Ed25519Signer, RuleSpec, SignedBundle, build_bundle
from gateway.rules.validate import content_sha256

ORG = str(uuid.uuid4())
KEY_ID = "k1"
_ACT = "id:{id},phase:2,block,status:403,capture,t:none,t:urlDecodeUni,t:lowercase"
# n -> (variable, operator, actions). Every shape is one the cloud validator accepts (build_bundle
# re-validates and would raise otherwise).
RULE_DEFS: dict[int, tuple[str, str, str]] = {
    1: ("ARGS", r"@rx union\s+select", _ACT),
    2: ("REQUEST_FILENAME", "@beginsWith /admin", _ACT),
    3: ("REMOTE_ADDR", "@ipMatch 45.33.32.156,185.199.108.0/24",
        "id:{id},phase:1,deny,status:403,log"),
    # ReDoS-shaped but validator-accepted: one unbounded + three bounded repeats (product 243).
    4: ("ARGS", r"@rx a+a{0,8}a{0,8}a{0,2}aaaaaaab", "id:{id},phase:2,block,status:403,t:none"),
}  # fmt: skip


def rule_spec(n: int) -> RuleSpec:
    var, op, act = RULE_DEFS[n]
    body = f'SecRule {var} "{op}" "{act.format(id=1_000_000 + n)}"'
    return RuleSpec(str(uuid.uuid4()), f"SKYNET-{100000 + n}", 1, "modsecurity", body,
                    content_sha256(body))  # fmt: skip


def _toml(d: dict[str, Any]) -> str:
    def v(x: Any) -> str:
        if isinstance(x, bool):
            return "true" if x else "false"
        if isinstance(x, int | float):
            return repr(x)
        if isinstance(x, list):
            return "[" + ", ".join(v(i) for i in x) + "]"
        if isinstance(x, dict):
            return "{ " + ", ".join(f"{k} = {v(i)}" for k, i in x.items()) + " }"
        return f"'{x}'"  # TOML literal string

    return "\n".join(f"{k} = {v(x)}" for k, x in d.items()) + "\n"


class Node:
    """A guard-post agent wired to a fake cloud and to the container commands."""

    def __init__(self, root: Path, rules_dir: Path, validate_cmd: list[str], reload_cmd: list[str]):
        self._priv = Ed25519PrivateKey.generate()
        self.signer = Ed25519Signer(self._priv.private_bytes_raw(), KEY_ID)
        (root / "k1.pub").write_text(base64.b64encode(self.signer.public_key).decode())
        key_file = root / "sensor.key"  # synthetic, per run
        fd = os.open(key_file, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
        with os.fdopen(fd, "w") as f:
            f.write("sk_proto_" + uuid.uuid4().hex)
        self.rules_path = rules_dir / "skynet-rules.conf"
        cfg_file = root / "gp.toml"
        cfg_file.write_text(_toml({
            "cloud_url": "https://cloud.example", "org_id": ORG, "sensor_key_file": "sensor.key",
            "trusted_keys": {KEY_ID: "k1.pub"}, "state_dir": "state",
            "rules_path": str(self.rules_path), "file_mode": 0o644,
            "validate_cmd": validate_cmd, "reload_cmd": reload_cmd,
            "command_timeout": 60, "poll_interval": 10, "jitter": 0,
        }), encoding="utf-8")  # fmt: skip
        self.cfg: Config = load_config(cfg_file)
        self.served: dict[str, Any] = {"status": "none"}
        self.acks: list[dict[str, Any]] = []
        self.seq = 0
        self.agent = Agent(self.cfg, Fetcher(self.cfg, httpx.MockTransport(self._cloud)), init=True)
        self.agent.start()

    def _cloud(self, req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/ack"):
            self.acks.append(json.loads(req.content))
            body = b'{"status": "recorded"}'
        else:
            body = json.dumps(self.served).encode()
        return httpx.Response(200, stream=httpx.ByteStream(body))

    def deploy(self, rule_ids: list[int]) -> str:
        """Sign the FULL rule set as the next seq, let the agent pull and apply it. Returns the
        agent's detail ('ok' on success) after one cycle."""
        self.seq += 1
        b: SignedBundle = build_bundle(
            self.signer, ORG, self.seq, "rules", [rule_spec(n) for n in rule_ids],
            datetime.now(UTC), timedelta(days=7),
        )  # fmt: skip
        self.served = {
            "status": "bundle", "seq": self.seq, "bundle": b.manifest, "signature": b.signature,
            "bundle_sha256": b.bundle_sha256,
        }  # fmt: skip
        self.agent.step()
        return str(self.agent.detail)

    @property
    def applied_seq(self) -> int:
        return int(self.agent.state.applied_seq)

    def file_sha(self) -> str:
        return hashlib.sha256(self.rules_path.read_bytes()).hexdigest()

    def close(self) -> None:
        self.agent.close()
        self.agent.fetcher.close()
