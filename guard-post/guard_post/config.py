"""Agent configuration: a TOML file, validated strictly. Any bad value refuses to start (fail
closed). The sensor key is read from a file or GUARD_POST_SENSOR_KEY and never logged."""

import base64
import binascii
import ipaddress
import os
import sys
import tomllib
from collections.abc import Mapping
from dataclasses import dataclass, field
from datetime import UTC, datetime
from pathlib import Path
from typing import TYPE_CHECKING, Any
from urllib.parse import urlsplit

from guard_post.verify import NODE_LIMITS

if TYPE_CHECKING:
    from guard_post.telemetry import TelemetryConfig

KEY_ENV = "GUARD_POST_SENSOR_KEY"
CONFIG_ENV = "GUARD_POST_CONFIG"
_LOCAL = ("localhost", "127.0.0.1", "::1")
_FOREVER = datetime.max.replace(tzinfo=UTC)


class ConfigError(Exception):
    """Message names the offending setting, never a value."""


@dataclass(frozen=True)
class Config:
    base_url: str
    host: str  # pinned: every response must come from exactly this host and port
    port: int
    secure: bool  # https (False only with allow_http_localhost on a loopback host)
    org_id: str
    sensor_key: str = field(repr=False)
    public_keys: dict[str, bytes] = field(repr=False)
    state_dir: Path
    rules_path: Path
    file_mode: int
    validate_cmd: tuple[str, ...]
    allow_no_validate: bool
    reload_cmd: tuple[str, ...]
    command_timeout: float
    node_limits: dict[str, int]
    max_response_bytes: int
    poll_interval: float
    jitter: float
    backoff_max: float
    http_timeout: float
    status_path: Path
    telemetry: "TelemetryConfig | None" = None  # None: no heartbeat, no event shipping
    audit_every: int = 10  # re-check the rules file against the stored bundle every N cycles
    key_expiry: Mapping[str, datetime] = field(default_factory=dict)  # key_id -> not_after

    def active_keys(self, now: datetime) -> dict[str, bytes]:
        """Pinned keys that are not past their not_after at `now`."""
        return {k: v for k, v in self.public_keys.items() if now < self.key_expiry.get(k, _FOREVER)}

    @property
    def state_path(self) -> Path:
        return self.state_dir / "state.json"


_KEYS = {
    "cloud_url", "allow_http_localhost", "org_id", "sensor_key_file", "trusted_keys", "state_dir",
    "rules_path", "file_mode", "validate_cmd", "allow_no_validate", "reload_cmd",
    "command_timeout", "node_limits", "max_response_bytes", "poll_interval", "jitter",
    "backoff_max", "http_timeout", "audit_every", "telemetry",
}  # fmt: skip


def _bad(name: str) -> ConfigError:
    return ConfigError(f"invalid setting: {name}")


def _num(raw: dict[str, Any], name: str, default: float, lo: float, hi: float) -> float:
    v = raw.get(name, default)
    if isinstance(v, bool) or not isinstance(v, int | float) or not lo <= v <= hi:
        raise _bad(name)
    return float(v)


def _argv(raw: dict[str, Any], name: str) -> tuple[str, ...]:
    v = raw.get(name, [])
    if not isinstance(v, list) or not all(isinstance(x, str) and x and "\0" not in x for x in v):
        raise _bad(name)
    if v and not os.path.isabs(v[0]):  # no PATH lookup: exactly the binary the operator named
        raise _bad(name)
    return tuple(v)


def _flag(raw: dict[str, Any], name: str) -> bool:
    v = raw.get(name, False)
    if not isinstance(v, bool):
        raise _bad(name)
    return v


def unsafe_owner_or_mode(mode: int, uid: int, euid: int, private: bool) -> bool:
    """POSIX: a trusted file/dir must belong to root or us and not be group/world writable
    (`private`: not group/world accessible at all, for secrets)."""
    return uid not in (0, euid) or bool(mode & (0o077 if private else 0o022))


def check_path(path: Path, name: str, private: bool = False) -> None:
    """Refuse a config/key/state path another local user could tamper with. No-op on Windows
    (ACLs are not checked there; see README)."""
    if sys.platform == "win32":
        return
    try:
        s = path.stat()
    except OSError:
        raise _bad(name) from None
    if unsafe_owner_or_mode(s.st_mode, s.st_uid, os.geteuid(), private):
        raise _bad(name)


def _read_key_file(path: Path, name: str) -> str:
    try:
        text = path.read_text(encoding="ascii").strip()
    except (OSError, UnicodeError):
        raise _bad(name) from None
    return text


def load_public_key(path: Path) -> bytes:
    """A trusted key file holds the base64 of the raw 32-byte Ed25519 public key."""
    try:
        raw = base64.b64decode(path.read_text(encoding="ascii").strip(), validate=True)
    except (OSError, UnicodeError, binascii.Error):
        raise _bad("trusted_keys") from None
    if len(raw) != 32:
        raise _bad("trusted_keys")
    return raw


_TEL = {
    "audit_log", "from_start", "real_ip_header", "trusted_proxies", "max_line_bytes",
    "snippet_bytes", "batch_size", "batch_bytes", "spool_max_bytes", "heartbeat_interval",
    "health_cmd", "step_budget", "block_statuses",
}  # fmt: skip


def _telemetry(raw: Any, base: Path) -> "TelemetryConfig | None":
    from guard_post.telemetry import TelemetryConfig  # lazy: telemetry imports this module

    if raw is None:
        return None
    if not isinstance(raw, dict) or set(raw) - _TEL:
        raise _bad("telemetry")
    log = raw.get("audit_log")
    if log is not None and (not isinstance(log, str) or not log or "\0" in log):
        raise _bad("telemetry.audit_log")
    rip, nets = raw.get("real_ip_header", ""), raw.get("trusted_proxies", [])
    if not isinstance(rip, str) or len(rip) > 64 or not isinstance(nets, list):
        raise _bad("telemetry.real_ip_header")
    try:
        for n in nets:
            ipaddress.ip_network(n, strict=False)
    except (ValueError, TypeError):
        raise _bad("telemetry.trusted_proxies") from None
    if rip and not nets:
        raise _bad("telemetry.trusted_proxies")  # never trust a client-supplied header blindly
    bs = raw.get("block_statuses", [403])
    if not isinstance(bs, list) or not all(type(x) is int and 100 <= x <= 599 for x in bs):
        raise _bad("telemetry.block_statuses")
    fs = raw.get("from_start", False)
    if not isinstance(fs, bool):
        raise _bad("telemetry.from_start")
    q = Path(log) if log else None
    return TelemetryConfig(
        audit_log=(q if q.is_absolute() else base / q) if q else None, from_start=fs,
        real_ip_header=rip, trusted_proxies=tuple(nets),
        max_line_bytes=int(_num(raw, "max_line_bytes", 262_144, 1024, 4_194_304)),
        snippet_bytes=int(_num(raw, "snippet_bytes", 200, 0, 500)),
        batch_size=int(_num(raw, "batch_size", 100, 1, 100)),
        batch_bytes=int(_num(raw, "batch_bytes", 512_000, 4096, 900_000)),
        spool_max_bytes=int(_num(raw, "spool_max_bytes", 52_428_800, 4096, 2_147_483_648)),
        heartbeat_interval=_num(raw, "heartbeat_interval", 60, 0, 86_400),
        health_cmd=_argv(raw, "health_cmd"), step_budget=_num(raw, "step_budget", 20, 1, 300),
        block_statuses=tuple(bs),
    )  # fmt: skip


def load_config(path: Path) -> Config:
    try:
        raw: dict[str, Any] = tomllib.loads(path.read_text(encoding="utf-8"))
    except (OSError, UnicodeError, tomllib.TOMLDecodeError):
        raise ConfigError("cannot read config file") from None
    if set(raw) - _KEYS:
        raise ConfigError("unknown setting")  # typos must not silently weaken a setting
    base = path.parent  # relative paths in the file are relative to the file

    def p(name: str) -> Path:
        v = raw.get(name)
        if not isinstance(v, str) or not v or "\0" in v:
            raise _bad(name)
        q = Path(v)
        return q if q.is_absolute() else base / q

    url = raw.get("cloud_url")
    dev = _flag(raw, "allow_http_localhost")
    try:
        u = urlsplit(url) if isinstance(url, str) else None
        port = u.port if u else None
    except ValueError:
        u = port = None
    if (
        u is None or not u.hostname or u.username or u.password or u.query or u.fragment
        or u.path not in ("", "/") or u.scheme not in ("https", "http")
    ):  # fmt: skip
        raise _bad("cloud_url")
    if u.scheme == "http" and not (dev and u.hostname in _LOCAL):
        raise _bad("cloud_url")  # plain http only for loopback AND the explicit dev flag
    secure = u.scheme == "https"
    org = raw.get("org_id")
    if not isinstance(org, str) or not org or len(org) > 64:
        raise _bad("org_id")
    key = os.environ.get(KEY_ENV) or (
        _read_key_file(p("sensor_key_file"), "sensor_key_file") if "sensor_key_file" in raw else ""
    )
    if not key or len(key) > 256 or not key.isascii() or not key.isprintable():
        raise _bad("sensor_key")
    if "sensor_key_file" in raw and not os.environ.get(KEY_ENV):
        check_path(p("sensor_key_file"), "sensor_key_file", private=True)
    check_path(path, "config_file")
    tk = raw.get("trusted_keys")
    if not isinstance(tk, dict) or not tk or not all(
        isinstance(k, str) and k and isinstance(v, str | dict) for k, v in tk.items()
    ):
        raise _bad("trusted_keys")
    keys: dict[str, bytes] = {}
    expiry: dict[str, datetime] = {}
    for k, v in tk.items():
        f, na = (v, None) if isinstance(v, str) else (v.get("file"), v.get("not_after"))
        if not isinstance(f, str) or set(v if isinstance(v, dict) else ()) - {"file", "not_after"}:
            raise _bad("trusted_keys")
        if na is not None:
            if not isinstance(na, datetime) or na.tzinfo is None:
                raise _bad("trusted_keys")
            expiry[k] = na.astimezone(UTC)
        check_path(base / f, "trusted_keys")
        keys[k] = load_public_key(base / f)  # base / absolute = absolute
    if len(keys) > 1 and set(keys) - set(expiry):
        raise _bad("trusted_keys")  # several keys: every one needs a not_after (rotation window)
    validate = _argv(raw, "validate_cmd")
    allow_nv = _flag(raw, "allow_no_validate")
    reload_cmd = _argv(raw, "reload_cmd")
    if (not validate and not allow_nv) or not reload_cmd:
        raise _bad("validate_cmd" if not validate and not allow_nv else "reload_cmd")
    limits = raw.get("node_limits", dict(NODE_LIMITS))
    if (
        not isinstance(limits, dict)
        or set(limits) != set(NODE_LIMITS)
        or not all(type(v) is int and v > 0 for v in limits.values())
    ):
        raise _bad("node_limits")
    mode = raw.get("file_mode", 0o640)
    if isinstance(mode, bool) or not isinstance(mode, int) or mode & ~0o644 or not mode & 0o400:
        raise _bad("file_mode")
    state_dir = p("state_dir")
    if state_dir.exists():
        check_path(state_dir, "state_dir")
    return Config(
        base_url=f"{u.scheme}://{u.netloc}", host=u.hostname, port=port or (443 if secure else 80),
        secure=secure, org_id=org, sensor_key=key, public_keys=keys, state_dir=state_dir,
        rules_path=p("rules_path"), file_mode=mode, validate_cmd=validate,
        allow_no_validate=allow_nv, reload_cmd=reload_cmd,
        command_timeout=_num(raw, "command_timeout", 30, 1, 600), node_limits=dict(limits),
        max_response_bytes=int(_num(raw, "max_response_bytes", 8_388_608, 1024, 33_554_432)),
        poll_interval=_num(raw, "poll_interval", 60, 5, 86_400),
        jitter=_num(raw, "jitter", 0.2, 0, 0.9),
        backoff_max=_num(raw, "backoff_max", 900, 5, 86_400),
        http_timeout=_num(raw, "http_timeout", 10, 1, 120), status_path=state_dir / "status.json",
        audit_every=int(_num(raw, "audit_every", 10, 1, 10_000)), key_expiry=expiry,
        telemetry=_telemetry(raw.get("telemetry"), base),
    )  # fmt: skip
