"""The agent end to end against a fake cloud and fake validate/reload commands."""

import copy
import json
import logging
import subprocess
import threading
from collections.abc import Callable
from typing import Any

import pytest
from conftest import LIMITS, SENSOR_KEY, Env, manifest, rule, sha12, sign
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guard_post import apply as apply_mod
from guard_post import state as state_mod
from guard_post.config import ConfigError

MakeEnv = Callable[..., Env]


class Crash(BaseException):
    """Simulated power loss (not an Exception: nothing in the agent may swallow it)."""


def status(env: Env) -> dict[str, Any]:
    d: dict[str, Any] = json.loads(env.cfg.status_path.read_text())
    return d


def reloads(env: Env) -> list[str]:
    return [c for c in env.calls() if c.startswith("reload")]


def test_happy_path_applies_and_acks(env: Env) -> None:
    m = env.serve(5)
    env.agent.step()
    text = env.text()
    assert m["rules"][0]["body"] in text and "seq=5 kind=rules rules=1" in text
    assert env.calls() == ["validate 1", f"reload {sha12(text)}"]
    assert env.cloud.acks == [{"seq": 5, "state": "applied", "reason": "ok"}]
    s = state_mod.load(env.cfg.state_path)
    assert (s.applied_seq, s.min_seq, s.pending_acks) == (5, 5, [])
    assert status(env)["state"] == "ok" and status(env)["applied_seq"] == 5
    assert env.cloud.pulls[0].headers["x-skynet-sensor-key"] == SENSOR_KEY
    env.agent.step()  # unchanged: nothing runs again
    assert env.cloud.pulls[1].url.params["have_seq"] == "5"
    assert len(env.calls()) == 2


def test_unchanged_and_none_are_noops(env: Env) -> None:
    env.cloud.current = {"status": "none"}
    env.agent.step()
    env.cloud.current = {"status": "unchanged", "seq": 5}
    env.agent.step()
    assert not env.rules.exists() and env.calls() == [] and env.cloud.acks == []


@pytest.mark.parametrize(
    "mutate",
    [
        lambda m: m["rules"][0].update(body=m["rules"][0]["body"] + " "),  # tampered after signing
        lambda m: m.update(org_id="x"),
    ],
)
def test_tampered_bundle_keeps_rules_and_acks_failed(
    env: Env, mutate: Callable[[dict[str, Any]], Any]
) -> None:
    env.serve(5)
    env.agent.step()
    before = env.text()
    m = env.serve(6)
    t = copy.deepcopy(m)
    mutate(t)
    env.cloud.current["bundle"] = t
    env.cloud.current["bundle_sha256"] = None
    env.agent.step()
    assert env.text() == before
    assert len(env.cloud.acks) == 1  # forged/unsigned: nothing is acked (only the earlier apply)
    assert status(env)["state"] == "degraded"
    env.agent.step()  # the very same response is not re-verified
    assert len(env.cloud.acks) == 1


def test_wrong_key_and_unknown_key_id(env: Env) -> None:
    m = manifest(5)
    env.cloud.serve(m, sign(m, Ed25519PrivateKey.generate()))
    env.agent.step()
    assert not env.rules.exists()
    m = manifest(6, key_id="unpinned")
    env.cloud.serve(m, sign(m, env.priv))
    env.agent.step()
    assert not env.rules.exists() and env.calls() == []
    assert env.cloud.acks == []  # bad signature / unknown key: never acked


def test_replay_and_rollback_by_old_bundle(env: Env) -> None:
    env.serve(6)
    env.agent.step()
    good = env.text()
    env.serve(5, n=2)  # an older, validly signed bundle must not roll the node back
    env.agent.step()
    assert env.text() == good
    env.serve(6, n=2)  # same seq, different content
    env.agent.step()
    assert env.text() == good and state_mod.load(env.cfg.state_path).min_seq == 6


@pytest.mark.parametrize(
    "kw",
    [
        {"expires_at": "2030-01-01T11:00:00Z", "issued_at": "2029-12-30T11:00:00Z"},  # expired
        {"issued_at": "2030-01-01T13:00:00Z", "expires_at": "2030-01-08T13:00:00Z"},  # future
        {"required_node_settings": {**LIMITS, "SecPcreMatchLimit": 1}},
    ],
)
def test_expired_future_and_weak_bundles_refused(env: Env, kw: dict[str, Any]) -> None:
    env.serve(5, **kw)
    env.agent.step()
    assert not env.rules.exists() and env.calls() == []
    assert env.cloud.acks[0]["reason"] == "verification_failed"


def test_invalid_rule_body_refused(env: Env) -> None:
    bad = rule(1, body='SecRule ARGS "@rx .*" "id:1000001,phase:2,deny"')
    env.serve(5, rules=[bad])
    env.agent.step()
    assert not env.rules.exists() and env.calls() == []


def test_cloud_expired_status_keeps_rules_and_degrades(env: Env, caplog: Any) -> None:
    env.serve(5)
    env.agent.step()
    before = env.text()
    env.cloud.current = {"status": "expired", "seq": 5}
    with caplog.at_level(logging.ERROR, logger="guard_post"):
        env.agent.step()
    assert env.text() == before
    assert status(env)["state"] == "degraded" and status(env)["detail"] == "degraded_expired"
    assert any("expired" in r.message for r in caplog.records)
    env.cloud.current = {"status": "unchanged", "seq": 5}
    env.agent.step()
    assert status(env)["state"] == "ok"


def test_validate_failure_restores_and_acks(env: Env) -> None:
    env.serve(5)
    env.agent.step()
    before = env.text()
    env.flag("validate_fail")
    env.serve(6, n=2)
    env.agent.step()
    leftovers = [p for p in env.rules.parent.iterdir() if p.name.startswith(".gp-")]
    assert env.text() == before and not leftovers
    assert env.cloud.acks[-1] == {"seq": 6, "state": "failed", "reason": "apachectl_test_failed"}
    assert len(reloads(env)) == 1  # the failed candidate was never reloaded
    assert state_mod.load(env.cfg.state_path).applied_seq == 5


def test_reload_failure_restores_previous_and_reloads_again(env: Env) -> None:
    env.serve(5)
    env.agent.step()
    before = env.text()
    env.flag("reload_fail_once")
    env.serve(6, n=2)
    env.agent.step()
    assert env.text() == before
    r = reloads(env)
    assert len(r) == 3 and r[2] == r[0] and r[1] != r[0]  # the restore reloaded the old file
    assert env.cloud.acks[-1] == {"seq": 6, "state": "failed", "reason": "health_check_failed"}
    assert state_mod.load(env.cfg.state_path).applied_seq == 5


def test_first_apply_failure_leaves_header_only_file(env: Env) -> None:
    env.flag("reload_fail_once")
    env.serve(5)
    env.agent.step()
    assert env.text() == apply_mod.HEADER
    assert env.cloud.acks[-1]["reason"] == "health_check_failed"


def test_crash_between_rename_and_state_write_reconciles(env: Env, monkeypatch: Any) -> None:
    env.serve(5)
    env.agent.step()
    five = env.text()
    env.serve(6, n=2)
    real = state_mod.save

    def boom(*a: Any, **k: Any) -> Any:
        raise Crash

    monkeypatch.setattr("guard_post.agent.st.save", boom)
    with pytest.raises(Crash):
        env.agent.step()
    monkeypatch.setattr("guard_post.agent.st.save", real)
    assert env.text() != five  # the file moved on, the state did not
    assert state_mod.load(env.cfg.state_path).applied_seq == 5
    agent2 = env.new_agent()
    agent2.start()
    assert env.text() == five  # reconcile restored the last-known-good copy
    agent2.step()  # and the bundle is simply applied again
    assert "seq=6" in env.text() and state_mod.load(env.cfg.state_path).applied_seq == 6


def test_state_write_failure_after_apply_undoes_it(env: Env, monkeypatch: Any) -> None:
    env.serve(5)
    env.agent.step()
    five = env.text()
    env.serve(6, n=2)
    real = state_mod.save

    def flaky(path: Any, new: Any, old: Any = None) -> Any:
        if new.applied_seq == 6:
            raise state_mod.StateError("state_write_failed")
        return real(path, new, old)

    monkeypatch.setattr("guard_post.agent.st.save", flaky)
    env.agent.step()
    assert env.text() == five and env.agent.state.applied_seq == 5


def test_unmatched_rules_file_triggers_refetch_of_same_bundle(env: Env) -> None:
    env.serve(5)
    env.agent.step()
    env.rules.write_text("tampered")
    (env.rules.parent / (env.rules.name + ".lkg")).unlink()
    (env.cfg.state_dir / "bundle.json").unlink()
    agent2 = env.new_agent()
    agent2.start()
    assert agent2.repair
    agent2.step()  # same seq, same bundle: accepted once, in repair mode only
    assert "seq=5" in env.text() and not agent2.repair
    assert "have_seq" not in env.cloud.pulls[-1].url.params
    agent2.close()
    env.rules.write_text("tampered")
    (env.rules.parent / (env.rules.name + ".lkg")).unlink()
    (env.cfg.state_dir / "bundle.json").unlink()
    agent3 = env.new_agent()
    agent3.start()
    env.serve(5, n=2)  # a DIFFERENT bundle with the same seq is still a replay
    agent3.step()
    assert env.text() == "tampered"


def test_killswitch_applies_empty_rules_file(env: Env, caplog: Any) -> None:
    env.serve(5)
    env.agent.step()
    env.serve(6, kind="killswitch")
    with caplog.at_level(logging.WARNING, logger="guard_post"):
        env.agent.step()
    assert "KILLSWITCH" in caplog.text
    assert not [x for x in env.text().splitlines() if not x.startswith("#")]
    assert env.cloud.acks[-1] == {"seq": 6, "state": "applied", "reason": "ok"}
    assert state_mod.load(env.cfg.state_path).applied_seq == 6


def test_empty_non_killswitch_bundle_refused(env: Env) -> None:
    env.serve(5, rules=[])
    env.agent.step()
    assert not env.rules.exists() and env.cloud.acks[0]["reason"] == "verification_failed"
    dns = rule(1, body="evil-domain-example.net", type="dns_block")
    env.serve(6, rules=[dns])  # valid, but nothing the WAF can load: never an empty file
    env.agent.step()
    assert not env.rules.exists() and env.cloud.acks[-1]["reason"] == "other"
    assert env.calls() == []


def test_ack_failure_is_retried_without_blocking_pulls(env: Env) -> None:
    env.cloud.ack_status = 503
    env.serve(5)
    env.agent.step()
    assert "seq=5" in env.text()
    assert state_mod.load(env.cfg.state_path).pending_acks[0]["seq"] == 5
    n = len(env.cloud.requests)
    env.agent.step()  # backoff not elapsed: no ack attempt, the pull still happens
    assert len(env.cloud.requests) == n + 1
    env.cloud.ack_status = 200
    env.clock[0] += 10_000
    agent2 = env.new_agent()  # even a restarted agent still owes the ack
    agent2.start()
    agent2.step()
    assert env.cloud.acks == [{"seq": 5, "state": "applied", "reason": "ok"}]
    assert state_mod.load(env.cfg.state_path).pending_acks == []


def test_final_ack_rejection_is_dropped(env: Env) -> None:
    env.cloud.ack_status = 409
    env.serve(5)
    env.agent.step()
    assert state_mod.load(env.cfg.state_path).pending_acks == []


def test_pull_errors_back_off_exponentially(env: Env) -> None:
    env.cloud.current_status = 503
    d1 = env.agent.step()
    d2 = env.agent.step()
    assert (d1, d2) == (20, 40) and status(env)["detail"] == "pull_failed"
    env.cloud.current_status = 200
    assert env.agent.step() == 10 and status(env)["state"] == "ok"


def test_429_retry_after_is_honoured_and_capped(env: Env) -> None:
    env.cloud.current_status = 429
    env.cloud.headers = {"retry-after": "7"}
    assert env.agent.step() == 20  # a 429 counts as a failure: never below the backoff
    env.cloud.headers = {"retry-after": "99999"}
    assert env.agent.step() == 300


def test_secrets_never_logged(env: Env, caplog: Any) -> None:
    with caplog.at_level(logging.DEBUG):
        m = env.serve(5)
        env.agent.step()
        env.cloud.current_status = 503
        env.agent.step()
        env.cloud.current_status = 200
        bad = copy.deepcopy(m)
        bad["seq"] = 7
        env.cloud.current = {"status": "bundle", "seq": 7, "bundle": bad, "signature": "AAAA"}
        env.agent.step()
    blob = caplog.text + env.cfg.status_path.read_text() + repr(env.cfg)
    assert SENSOR_KEY not in blob and m["rules"][0]["body"] not in blob
    assert "union" not in blob


def test_commands_run_without_a_shell(env: Env, monkeypatch: Any) -> None:
    seen: list[dict[str, Any]] = []
    real = subprocess.Popen

    def spy(args: Any, **kw: Any) -> Any:
        seen.append({"args": args, **kw})
        return real(args, **kw)

    monkeypatch.setattr("guard_post.apply.subprocess.Popen", spy)
    env.serve(5)
    env.agent.step()
    assert len(seen) == 2
    assert all(isinstance(s["args"], list) and s["shell"] is False for s in seen)
    assert all("union" not in " ".join(s["args"]) for s in seen)  # nothing from the bundle


def test_corrupt_state_refuses_to_run(env: Env) -> None:
    env.cfg.state_dir.mkdir(parents=True)
    env.cfg.state_path.write_text("{not json")
    with pytest.raises(state_mod.StateError):
        env.agent.run(threading.Event(), once=True)
    assert status(env)["state"] == "failed"


def test_no_validate_needs_dev_flag(make_env: MakeEnv) -> None:
    with pytest.raises(ConfigError):
        make_env(validate_cmd=None)
    e = make_env(validate_cmd=None, allow_no_validate=True)
    e.serve(5)
    e.agent.step()
    assert "seq=5" in e.text() and e.calls()[0].startswith("reload")
