"""The standalone verifier: every refusal path, with the cloud's fixed labels."""

import copy
from datetime import timedelta
from typing import Any

import pytest
from conftest import LIMITS, NOW, ORG, manifest, rule, sign
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guard_post.verify import NODE_LIMITS, BundleError, verify_bundle

PRIV = Ed25519PrivateKey.generate()
KEYS = {"k1": PRIV.public_key().public_bytes_raw()}


def check(m: dict[str, Any], sig: str | None = None, **kw: Any) -> None:
    args: dict[str, Any] = {"org_id": ORG, "min_seq": 4, "now": NOW, "limits": LIMITS, **kw}
    verify_bundle(m, sig if sig is not None else sign(m, PRIV), KEYS, **args)


def refused(label: str, m: dict[str, Any], sig: str | None = None, **kw: Any) -> None:
    with pytest.raises(BundleError) as e:
        check(m, sig, **kw)
    assert e.value.label == label


def test_good_bundle_and_killswitch_pass() -> None:
    check(manifest())
    check(manifest(kind="killswitch"))
    check(manifest(kind="rollback"))


def test_pinned_defaults_match_cloud_constants() -> None:
    assert dict(NODE_LIMITS) == LIMITS


def test_tampered_body_or_field_breaks_signature() -> None:
    m = manifest()
    sig = sign(m, PRIV)
    t = copy.deepcopy(m)
    t["rules"][0]["body"] += " "
    refused("bad_signature", t, sig)
    t = copy.deepcopy(m)
    t["seq"] = 99
    refused("bad_signature", t, sig)
    refused("bad_signature", m, sig[:-4] + "AAAA")
    refused("bad_signature", m, "not base64!!")


def test_wrong_key_and_unknown_key_id() -> None:
    m = manifest()
    refused("bad_signature", m, sign(m, Ed25519PrivateKey.generate()))
    m2 = manifest(key_id="other")
    refused("unknown_key", m2)


def test_wrong_org() -> None:
    refused("wrong_org", manifest(org_id="someone-else"))


@pytest.mark.parametrize("seq", [3, 4])
def test_replay_and_rollback_by_old_bundle(seq: int) -> None:
    refused("replay", manifest(seq=seq))


def test_expired_future_and_lifetime() -> None:
    refused("expired", manifest(), now=NOW + timedelta(days=8))
    refused("future_dated", manifest(), now=NOW - timedelta(minutes=6))
    check(manifest(), now=NOW - timedelta(minutes=4))
    refused("malformed", manifest(expires_at="2030-03-01T12:00:00Z"))  # > 30 days
    refused("malformed", manifest(issued_at="yesterday"))


def test_weaker_or_different_limits() -> None:
    weak = {**LIMITS, "SecPcreMatchLimit": 10_000_000}
    refused("weak_settings", manifest(required_node_settings=weak))
    refused("weak_settings", manifest(), limits={**LIMITS, "SecPcreMatchLimit": 50_000})
    refused("malformed", manifest(required_node_settings={"SecPcreMatchLimit": 100_000}))
    bool_limit = {**LIMITS, "SecRequestBodyLimit": True}
    refused("weak_settings", manifest(required_node_settings=bool_limit))


def test_oversized_and_deeply_nested() -> None:
    deep: Any = "x"
    for _ in range(2000):
        deep = [deep]
    refused("malformed", manifest(required_node_settings=deep), "AAAA")  # cannot even be signed
    refused("malformed", manifest(rules=[rule(i) for i in range(1, 502)]))
    big = manifest(extra="x" * 5_000_000)
    refused("malformed", big)


def test_invalid_rule_body_and_hash() -> None:
    bad = rule(1, body='SecRule ARGS "@rx .*" "id:1000001,phase:2,deny"')
    refused("invalid_rule", manifest(rules=[bad]))
    refused("hash_mismatch", manifest(rules=[rule(1, content_sha256="0" * 64)]))
    refused("malformed", manifest(rules=[rule(1), rule(1)]))  # duplicate rule_id/ref


def test_empty_and_unexpected_rules() -> None:
    refused("empty_bundle", manifest(rules=[]))
    refused("unexpected_rules", manifest(kind="killswitch", rules=[rule()]))
    refused("malformed", manifest(kind="bogus"))
    refused("malformed", {"kind": "rules"})
