"""Security-review fixes: encodings, first-start floor, backoff, perms, audit, lock, clock, keys."""

import base64
import gzip
import json
import logging
import os
import subprocess
import sys
from collections.abc import Callable
from datetime import UTC, datetime, timedelta
from pathlib import Path
from typing import Any

import httpx
import pytest
from conftest import NOW, Env, manifest, resp, rule, sign
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guard_post import apply as apply_mod
from guard_post import state as state_mod
from guard_post.agent import Agent
from guard_post.config import ConfigError, check_path, unsafe_owner_or_mode
from guard_post.fetch import Fetcher, FetchError
from guard_post.verify import _too_big

MakeEnv = Callable[..., Env]


def status(env: Env) -> dict[str, Any]:
    d: dict[str, Any] = json.loads(env.cfg.status_path.read_text())
    return d


# ---- H1: compressed responses
def test_nested_gzip_bomb_is_refused_unread(env: Env) -> None:
    bomb = gzip.compress(gzip.compress(b"\0" * 50_000_000))
    seen: list[httpx.Request] = []

    def h(req: httpx.Request) -> httpx.Response:
        seen.append(req)
        return resp(200, bomb, {"content-encoding": "gzip, gzip"})

    f = Fetcher(env.cfg, httpx.MockTransport(h))
    with pytest.raises(FetchError, match="encoding_refused"):
        f.pull(None)
    assert seen[0].headers["accept-encoding"] == "identity"
    assert f.ack(5, "applied", "ok") == "retry"  # same guard on the ack path


def test_raw_cap_counts_wire_bytes_even_if_mislabelled(make_env: MakeEnv) -> None:
    e = make_env(max_response_bytes=2048)
    big = gzip.compress(b"\0" * 10_000) + b"x" * 5000  # no content-encoding header at all
    with pytest.raises(FetchError, match="response_too_large"):
        Fetcher(e.cfg, httpx.MockTransport(lambda r: resp(200, big))).pull(None)


# ---- M1: lost state file
def test_missing_state_with_rules_file_floors_min_seq(env: Env) -> None:
    env.rules.parent.mkdir(parents=True)
    env.rules.write_text("# header\n# seq=9 kind=rules rules=1\nSecRule x\n")
    env.agent.start()
    assert env.agent.state.min_seq == 9
    env.serve(9)
    env.agent.step()  # not newer than the floor: replay
    assert env.agent.state.applied_seq == 0
    env.serve(10)
    env.agent.step()
    assert env.agent.state.applied_seq == 10
    env.agent.close()


def test_missing_state_with_unknown_rules_file_needs_init(env: Env) -> None:
    env.rules.parent.mkdir(parents=True)
    env.rules.write_text("SecRule hand written\n")
    with pytest.raises(state_mod.StateError, match="state_missing_rules_exist"):
        env.agent.start()
    ok = Agent(env.cfg, env.agent.fetcher, now=lambda: NOW, init=True)
    ok.start()
    ok.close()


# ---- M2 / M3: backoff
def test_2000_consecutive_failures_stay_bounded(env: Env) -> None:
    env.cloud.current_status = 503
    delays = [env.agent.step() for _ in range(2000)]
    assert max(delays) == env.cfg.backoff_max and all(d > 0 for d in delays)


def test_unexpected_exception_does_not_kill_the_loop(env: Env, caplog: Any) -> None:
    def boom(have: Any) -> Any:
        raise ValueError("secret detail")

    env.agent.fetcher.pull = boom  # type: ignore[assignment,method-assign]
    with caplog.at_level(logging.ERROR):
        assert env.agent.safe_step() > 0
    assert "ValueError" in caplog.text and "secret detail" not in caplog.text


def test_retry_after_zero_is_not_a_hot_loop(env: Env) -> None:
    env.cloud.current_status = 429
    env.cloud.headers = {"retry-after": "0"}
    assert env.agent.step() >= env.cfg.poll_interval
    assert env.agent.step() > env.cfg.poll_interval  # and it backs off


# ---- M4: permissions
def test_check_path_with_simulated_posix_stat(tmp_path: Path, monkeypatch: Any) -> None:
    """check_path on a faked POSIX stat/euid, so Windows runs the same logic Linux does."""
    f = tmp_path / "x"
    f.write_text("x")
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)

    def fake(mode: int, uid: int) -> Callable[..., Any]:
        real = os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))
        return lambda self, **kw: real

    for mode, uid, private, bad in [
        (0o40755, 1000, False, False),  # state_dir 0755 owned by us: fine (created 0700)
        (0o40775, 1000, False, True),
        (0o100600, 1000, True, False),
        (0o100644, 1000, True, True),  # sensor key readable by others
        (0o100644, 0, False, False),  # root-owned config
        (0o100644, 4242, False, True),
    ]:
        monkeypatch.setattr(Path, "stat", fake(mode, uid))
        if bad:
            with pytest.raises(ConfigError):
                check_path(f, "n", private)
        else:
            check_path(f, "n", private)


def test_ownership_and_mode_rule() -> None:
    assert not unsafe_owner_or_mode(0o100644, 0, 1000, False)
    assert not unsafe_owner_or_mode(0o100600, 1000, 1000, True)
    assert unsafe_owner_or_mode(0o100664, 1000, 1000, False)  # group writable
    assert unsafe_owner_or_mode(0o100602, 1000, 1000, False)  # world writable
    assert unsafe_owner_or_mode(0o100640, 1000, 1000, True)  # secret readable by group
    assert unsafe_owner_or_mode(0o100644, 2000, 1000, False)  # someone else's file


@pytest.mark.parametrize("mode", [0o660, 0o664, 0o666, 0o642])
def test_group_or_world_writable_rules_file_mode_refused(make_env: MakeEnv, mode: int) -> None:
    with pytest.raises(ConfigError):
        make_env(file_mode=mode)


# ---- M5: periodic audit against the verified, stored bundle
def test_deleted_or_edited_rules_file_is_restored_at_start_and_periodically(
    make_env: MakeEnv,
) -> None:
    e = make_env(audit_every=2)
    e.serve(5)
    e.agent.step()
    good = e.text()
    e.rules.unlink()
    a2 = e.new_agent()
    a2.start()  # deleted: rebuilt from the verified stored bundle (no refetch)
    assert e.text() == good
    e.rules.write_text("# evil\n")
    e.cloud.current = {"status": "unchanged", "seq": 5}
    a2.step()  # cycle 1: not audited yet
    assert e.text() == "# evil\n"
    a2.step()  # cycle 2: audit
    assert e.text() == good
    a2.close()


def test_audit_ignores_a_tampered_stored_bundle(env: Env) -> None:
    env.serve(5)
    env.agent.step()
    env.rules.write_text("# evil\n")
    p = env.cfg.state_dir / "bundle.json"
    p.write_text(p.read_text().replace("union", "UNION"))  # breaks the signature
    (env.rules.parent / (env.rules.name + ".lkg")).unlink()
    a2 = env.new_agent()
    a2.start()
    assert env.text() == "# evil\n" and a2.repair  # not re-applied from an unverified copy
    a2.close()


# ---- M7: single instance, disk min_seq
def test_second_instance_is_refused(env: Env) -> None:
    env.agent.start()
    with pytest.raises(state_mod.StateError, match="another_instance_running"):
        env.new_agent().start()
    env.agent.close()
    b = env.new_agent()
    b.start()  # the lock is free again
    b.close()


def test_save_never_lowers_min_seq_below_what_is_on_disk(tmp_path: Path) -> None:
    p = tmp_path / "state.json"
    state_mod.save(p, state_mod.State(applied_seq=9, min_seq=9), None)
    stale = state_mod.State(applied_seq=3, min_seq=3)  # an agent holding an old copy in memory
    assert state_mod.save(p, stale, stale).min_seq == 9


def test_state_dir_is_private(env: Env) -> None:
    env.agent.start()
    assert env.cfg.state_dir.is_dir()
    if os.name != "nt":
        assert env.cfg.state_dir.stat().st_mode & 0o077 == 0
    env.agent.close()


# ---- L1..L4
def test_failure_after_rename_restores_previous_file(env: Env, monkeypatch: Any) -> None:
    env.serve(5)
    env.agent.step()
    five = env.text()
    env.serve(6, n=2)

    def die(_: Any) -> None:
        raise OSError("fsync")

    monkeypatch.setattr(apply_mod, "fsync_dir", die)
    env.agent.step()
    assert env.text() == five
    assert env.cloud.acks[-1]["reason"] == "apply_failed"


def test_child_env_is_minimal_and_argv0_must_be_absolute(
    make_env: MakeEnv, monkeypatch: Any
) -> None:
    monkeypatch.setenv("GUARD_POST_SENSOR_KEY", "sk_should_not_leak_synthetic")
    e = make_env(sensor_key_file=None)
    seen: list[dict[str, str]] = []
    real = subprocess.Popen

    def spy(args: Any, **kw: Any) -> Any:
        seen.append(kw["env"])
        return real(args, **kw)

    monkeypatch.setattr("guard_post.apply.subprocess.Popen", spy)
    e.serve(5)
    e.agent.step()
    assert seen and all("sk_should_not_leak" not in str(x) for x in seen)
    assert all(set(x) <= {"PATH", "SYSTEMROOT"} for x in seen)
    with pytest.raises(ConfigError):
        make_env(reload_cmd=["apachectl", "graceful"])


def test_timeout_kills_the_command() -> None:
    argv = (sys.executable, "-c", "import time; time.sleep(30)")
    assert apply_mod.run_cmd(argv, 0.5) is False


def test_flat_huge_list_is_rejected_before_it_is_walked() -> None:
    assert _too_big({"a": [0] * 30_000}) is True
    assert _too_big({"a": [0] * 100}) is False


# ---- L6, L7, L9, L10
@pytest.mark.parametrize("code", [401, 403, 408, 425])
def test_ack_auth_and_timeout_errors_are_retried(env: Env, code: int) -> None:
    f = Fetcher(env.cfg, httpx.MockTransport(lambda r: resp(code, b"{}")))
    assert f.ack(5, "applied", "ok") == "retry"


def test_dns_block_rules_are_counted_not_enforced(env: Env) -> None:
    dns = rule(2, body="evil-domain-example.net", type="dns_block")
    env.serve(5, rules=[rule(1), dns])
    env.agent.step()
    assert "evil-domain" not in env.text()
    assert status(env)["dns_block_skipped"] == 1


def test_clock_behind_the_newest_applied_bundle_refuses(env: Env) -> None:
    env.serve(5)
    env.agent.step()
    behind = Agent(env.cfg, env.agent.fetcher, now=lambda: NOW - timedelta(hours=1))
    behind.state = env.agent.state
    env.serve(6, n=2)
    behind.step()
    assert behind.detail == "clock_behind" and behind.state.applied_seq == 5
    within = Agent(env.cfg, env.agent.fetcher, now=lambda: NOW - timedelta(minutes=4))
    within.state = env.agent.state
    within.step()
    assert within.state.applied_seq == 6  # small skew is tolerated


def test_several_keys_need_not_after_and_expired_key_is_unknown(
    make_env: MakeEnv, tmp_path: Path
) -> None:
    other = Ed25519PrivateKey.generate()
    pub = base64.b64encode(other.public_key().public_bytes_raw()).decode()
    (tmp_path / "k2.pub").write_text(pub)
    with pytest.raises(ConfigError):
        make_env(trusted_keys={"k1": "k1.pub", "k2": "k2.pub"})
    old = datetime(2029, 1, 1, tzinfo=UTC)
    late = datetime(2040, 1, 1, tzinfo=UTC)
    e = make_env(
        trusted_keys={
            "k1": {"file": "k1.pub", "not_after": old},
            "k2": {"file": "k2.pub", "not_after": late},
        }
    )
    assert set(e.cfg.active_keys(NOW)) == {"k2"}
    m = manifest(5)  # signed by the retired k1
    e.cloud.serve(m, sign(m, e.priv))
    e.agent.step()
    assert not e.rules.exists() and e.cloud.acks == []
    m = manifest(6, key_id="k2")
    e.cloud.serve(m, sign(m, other))
    e.agent.step()
    assert e.agent.state.applied_seq == 6
    with pytest.raises(ConfigError):
        make_env(trusted_keys={"k1": {"file": "k1.pub", "not_after": "2030-01-01"}})


def test_state_dir_hardening_with_simulated_posix(tmp_path: Path, monkeypatch: Any) -> None:
    monkeypatch.setattr(sys, "platform", "linux")
    monkeypatch.setattr(os, "geteuid", lambda: 1000, raising=False)
    chmods: list[tuple[Any, int]] = []
    monkeypatch.setattr(os, "chmod", lambda p, m: chmods.append((p, m)))

    def fake(mode: int, uid: int) -> Callable[..., Any]:
        return lambda *a, **k: os.stat_result((mode, 0, 0, 1, uid, 0, 0, 0, 0, 0))

    monkeypatch.setattr(os, "stat", fake(0o40755, 1000))
    state_mod.secure_dir(tmp_path)  # ours and open to others: tightened
    assert chmods == [(tmp_path, 0o700)]
    chmods.clear()
    monkeypatch.setattr(os, "stat", fake(0o40755, 0))
    state_mod.secure_dir(tmp_path)  # root's dir: left alone
    assert chmods == []
    (tmp_path / "state.json").write_text("{}")
    for mode, uid, bad in [(0o100600, 1000, False), (0o100664, 1000, True),
                           (0o100600, 4242, True), (0o120777, 1000, True)]:  # fmt: skip
        monkeypatch.setattr(os, "lstat", fake(mode, uid))
        if bad:
            with pytest.raises(state_mod.StateError, match="state_dir_unsafe"):
                state_mod.check_files(tmp_path)
        else:
            state_mod.check_files(tmp_path)


@pytest.mark.skipif(os.name == "nt", reason="POSIX permission bits")
def test_real_posix_state_dir_adopted_tightened_and_lock_private(env: Env) -> None:
    env.cfg.state_dir.mkdir(mode=0o755)
    env.cfg.state_dir.chmod(0o755)
    env.agent.start()
    assert env.cfg.state_dir.stat().st_mode & 0o077 == 0
    assert (env.cfg.state_dir / "lock").stat().st_mode & 0o077 == 0
    env.agent.close()
    (env.cfg.state_dir / "state.json").write_text("{}")
    (env.cfg.state_dir / "state.json").chmod(0o666)
    with pytest.raises(state_mod.StateError, match="state_dir_unsafe"):
        env.new_agent().start()
