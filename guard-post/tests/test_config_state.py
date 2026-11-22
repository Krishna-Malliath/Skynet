"""Config validation (fail closed) and the crash-safe, monotonic state file."""

import os
from collections.abc import Callable
from pathlib import Path
from typing import Any

import pytest
from conftest import Env

from guard_post import state as state_mod
from guard_post.config import KEY_ENV, ConfigError, load_config
from guard_post.state import State, StateError

MakeEnv = Callable[..., Env]


@pytest.mark.parametrize(
    "over",
    [
        {"cloud_url": "http://cloud.example"},  # not https
        {"cloud_url": "http://localhost:8000"},  # loopback http needs the dev flag
        {"cloud_url": "http://cloud.example", "allow_http_localhost": True},  # flag, not loopback
        {"cloud_url": "ftp://cloud.example"},
        {"cloud_url": "https://user:pw@cloud.example"},
        {"cloud_url": "https://cloud.example/some/path"},
        {"cloud_url": "https://cloud.example?x=1"},
        {"cloud_url": "https://"},
        {"org_id": ""},
        {"trusted_keys": {}},
        {"trusted_keys": {"k1": "missing.pub"}},
        {"validate_cmd": None},  # no validate command and no dev flag
        {"validate_cmd": "apachectl -t"},  # a string would need a shell
        {"reload_cmd": None},
        {"reload_cmd": []},
        {"node_limits": {"SecPcreMatchLimit": 1}},
        {"node_limits": {"SecPcreMatchLimit": 1, "SecPcreMatchLimitRecursion": 1,
                         "SecRequestBodyLimit": 1, "SecRequestBodyNoFilesLimit": True}},
        {"poll_interval": 0},
        {"poll_interval": "60"},
        {"jitter": 5},
        {"file_mode": 0o777},
        {"max_response_bytes": 10},
        {"typo_setting": 1},
        {"sensor_key_file": "missing.key"},
    ],
)  # fmt: skip
def test_bad_config_refuses_to_start(make_env: MakeEnv, over: dict[str, Any]) -> None:
    with pytest.raises(ConfigError):
        make_env(**over)


def test_dev_flag_allows_loopback_http_only(make_env: MakeEnv) -> None:
    e = make_env(cloud_url="http://127.0.0.1:8000", allow_http_localhost=True)
    assert (e.cfg.base_url, e.cfg.port, e.cfg.secure) == ("http://127.0.0.1:8000", 8000, False)


def test_sensor_key_from_env_and_never_in_error_or_repr(
    make_env: MakeEnv, monkeypatch: Any
) -> None:
    monkeypatch.setenv(KEY_ENV, "sk_env_synthetic_value")
    e = make_env(sensor_key_file=None)
    assert e.cfg.sensor_key == "sk_env_synthetic_value"
    assert "sk_env_synthetic_value" not in repr(e.cfg)
    monkeypatch.setenv(KEY_ENV, "bad key\nwith newline")
    with pytest.raises(ConfigError) as err:
        make_env(sensor_key_file=None)
    assert "newline" not in str(err.value)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_world_readable_sensor_key_file_refused(make_env: MakeEnv, tmp_path: Path) -> None:
    make_env()
    (tmp_path / "sensor.key").chmod(0o644)  # make_env would re-chmod: load directly
    with pytest.raises(ConfigError):
        load_config(tmp_path / "gp.toml")


def test_state_roundtrip_and_fresh_default(tmp_path: Path) -> None:
    p = tmp_path / "s" / "state.json"
    assert state_mod.load(p) == State()
    s = state_mod.save(p, State(applied_seq=3, min_seq=3, bundle_sha256="a" * 64), None)
    assert state_mod.load(p) == s


def test_min_seq_never_decreases(tmp_path: Path) -> None:
    p = tmp_path / "state.json"
    old = state_mod.save(p, State(applied_seq=9, min_seq=9), None)
    new = state_mod.save(p, State(applied_seq=2, min_seq=2), old)
    assert new.min_seq == 9 and state_mod.load(p).min_seq == 9


@pytest.mark.parametrize(
    "text",
    ["", "{", "[]", '{"applied_seq": 1}', '{"applied_seq": "1"}', "null",
     '{"applied_seq":0,"min_seq":0,"last_good_seq":0,"bundle_sha256":"zz","file_sha256":"",'
     '"last_failed":"","pending_acks":[]}',
     '{"applied_seq":5,"min_seq":1,"last_good_seq":0,"bundle_sha256":"","file_sha256":"",'
     '"last_failed":"","pending_acks":[]}'],
)  # fmt: skip
def test_corrupt_state_is_an_error_not_a_reset(tmp_path: Path, text: str) -> None:
    p = tmp_path / "state.json"
    p.write_text(text)
    with pytest.raises(StateError):
        state_mod.load(p)


def test_state_write_is_atomic(tmp_path: Path, monkeypatch: Any) -> None:
    p = tmp_path / "state.json"
    good = state_mod.save(p, State(applied_seq=1, min_seq=1), None)

    def die(*a: Any, **k: Any) -> None:
        raise OSError("disk gone")

    monkeypatch.setattr(os, "replace", die)  # crash at the rename
    with pytest.raises(StateError):
        state_mod.save(p, State(applied_seq=2, min_seq=2), good)
    monkeypatch.undo()
    assert state_mod.load(p) == good  # the old file is intact
    assert [x.name for x in tmp_path.iterdir()] == ["state.json"]  # no temp litter
