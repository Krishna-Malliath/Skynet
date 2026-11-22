"""Bundle signing and agent-side verification (pure; synthetic keys generated per run)."""

import base64
import copy
import uuid
from datetime import UTC, datetime, timedelta
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from gateway.rules.bundle import (
    DOMAIN,
    NODE_LIMITS,
    BundleError,
    Ed25519Signer,
    RuleSpec,
    build_bundle,
    canonical,
    verify_bundle,
)
from gateway.rules.validate import content_sha256

NOW = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
TTL = timedelta(days=7)
ORG = str(uuid.uuid4())
GOOD = (
    r"""SecRule ARGS "@rx union\s+select" "id:1000001,phase:2,block,status:403,capture,t:none,"""
    r"""t:urlDecodeUni,t:lowercase,msg:'SKYNET: SQLi',severity:'CRITICAL'" """
).strip()


def new_signer(key_id: str = "k1") -> Ed25519Signer:
    return Ed25519Signer(Ed25519PrivateKey.generate().private_bytes_raw(), key_id)


def spec(n: int = 1, body: str = GOOD, sha: str | None = None) -> RuleSpec:
    return RuleSpec(
        str(uuid.uuid4()), f"SKYNET-{100000 + n}", 1, "modsecurity", body,
        sha or content_sha256(body),
    )  # fmt: skip


def make(signer: Ed25519Signer, seq: int = 5, kind: str = "rules", **kw: Any) -> Any:
    rules = [] if kind == "killswitch" else [spec()]
    return build_bundle(signer, ORG, seq, kind, kw.pop("rules", rules), NOW, TTL, **kw)


def check(
    signer: Ed25519Signer, b: Any, *, org: str = ORG, min_seq: int = 4, now: datetime = NOW,
    keys: dict[str, bytes] | None = None, manifest: dict[str, Any] | None = None,
    sig: str | None = None,
) -> None:  # fmt: skip
    verify_bundle(
        manifest if manifest is not None else b.manifest, sig if sig is not None else b.signature,
        keys if keys is not None else {signer.key_id: signer.public_key}, org, min_seq, now,
        NODE_LIMITS,
    )


def resign(signer: Ed25519Signer, manifest: dict[str, Any]) -> str:
    return base64.b64encode(signer.sign(canonical(manifest))).decode()


def label(fn: Any) -> str:
    with pytest.raises(BundleError) as e:
        fn()
    return e.value.label


def test_round_trip_and_canonical_form() -> None:
    s = new_signer()
    b = make(s)
    check(s, b)
    raw = canonical(b.manifest)
    assert raw.startswith(DOMAIN) and b" " not in raw[len(DOMAIN):].split(b'"body"')[0][:40]
    assert canonical(copy.deepcopy(b.manifest)) == raw  # deterministic
    assert b.manifest["required_node_settings"] == NODE_LIMITS and b.manifest["seq"] == 5
    assert b.manifest["rules"][0]["content_sha256"] == content_sha256(GOOD)


def test_killswitch_bundle_is_empty_and_valid() -> None:
    s = new_signer()
    b = make(s, kind="killswitch")
    check(s, b)
    assert b.manifest["rules"] == [] and b.manifest["kind"] == "killswitch"


def test_any_tampered_field_is_rejected() -> None:
    s = new_signer()
    b = make(s)
    cases: list[dict[str, Any]] = []
    for k, v in b.manifest.items():
        if k in ("rules", "required_node_settings"):
            continue
        m = copy.deepcopy(b.manifest)
        m[k] = v + 1 if isinstance(v, int) else v + "x"
        cases.append(m)
    for k in b.manifest["rules"][0]:
        m = copy.deepcopy(b.manifest)
        r = m["rules"][0]
        r[k] = r[k] + 1 if isinstance(r[k], int) else r[k] + "x"
        cases.append(m)
    for k in NODE_LIMITS:
        m = copy.deepcopy(b.manifest)
        m["required_node_settings"][k] += 1
        cases.append(m)
    m = copy.deepcopy(b.manifest)
    m["extra"] = 1
    cases.append(m)
    m = copy.deepcopy(b.manifest)
    del m["seq"]
    cases.append(m)
    m = copy.deepcopy(b.manifest)
    m["rules"].append(m["rules"][0])
    cases.append(m)
    for m in cases:
        with pytest.raises(BundleError):
            check(s, b, manifest=m)
    flipped = bytearray(base64.b64decode(b.signature))
    flipped[0] ^= 1
    bad_sig = base64.b64encode(bytes(flipped)).decode()
    assert label(lambda: check(s, b, sig=bad_sig)) == "bad_signature"
    for junk in ("", "!!!", base64.b64encode(b"short").decode()):
        assert label(lambda j=junk: check(s, b, sig=j)) == "bad_signature"


def test_wrong_key_unknown_key_and_wrong_org() -> None:
    s, other = new_signer(), new_signer()
    b = make(s)
    assert label(lambda: check(s, b, keys={"k1": other.public_key})) == "bad_signature"
    assert label(lambda: check(s, b, keys={"k2": s.public_key})) == "unknown_key"
    assert label(lambda: check(s, b, org=str(uuid.uuid4()))) == "wrong_org"
    # a bundle signed for one org cannot be re-labelled for another without the key
    m = copy.deepcopy(b.manifest)
    m["org_id"] = str(uuid.uuid4())
    assert label(lambda: check(s, b, org=m["org_id"], manifest=m)) == "bad_signature"


def test_replay_expiry_and_future_dating() -> None:
    s = new_signer()
    b = make(s, seq=5)
    assert label(lambda: check(s, b, min_seq=5)) == "replay"
    assert label(lambda: check(s, b, min_seq=9)) == "replay"
    check(s, b, min_seq=4)
    assert label(lambda: check(s, b, now=NOW + TTL)) == "expired"
    check(s, b, now=NOW + TTL - timedelta(seconds=1))
    assert label(lambda: check(s, b, now=NOW - timedelta(minutes=6))) == "future_dated"
    check(s, b, now=NOW - timedelta(minutes=4))
    m = copy.deepcopy(b.manifest)  # signed but absurdly long-lived
    m["expires_at"] = "2099-01-01T00:00:00Z"
    assert label(lambda: check(s, b, manifest=m, sig=resign(s, m))) == "malformed"
    m = copy.deepcopy(b.manifest)
    m["issued_at"] = "not a date"
    assert label(lambda: check(s, b, manifest=m, sig=resign(s, m))) == "malformed"


def test_node_settings_must_equal_the_agent_pinned_values() -> None:
    s = new_signer()
    b = make(s)
    for k, v in NODE_LIMITS.items():
        for bad in (v + 1, v - 1, 0, -1, True, "1", None, 1.5):  # signed, yet not what is pinned
            m = copy.deepcopy(b.manifest)
            m["required_node_settings"][k] = bad
            assert label(lambda m=m: check(s, b, manifest=m, sig=resign(s, m))) == "weak_settings"
        m = copy.deepcopy(b.manifest)
        del m["required_node_settings"][k]
        assert label(lambda m=m: check(s, b, manifest=m, sig=resign(s, m))) == "malformed"
    m = copy.deepcopy(b.manifest)
    m["required_node_settings"][1] = 5
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    other = {k: v // 2 for k, v in NODE_LIMITS.items()}  # a node that pins other values
    assert label(
        lambda: verify_bundle(b.manifest, b.signature, {"k1": s.public_key}, ORG, 4, NOW, other)
    ) == "weak_settings"


def test_hostile_shapes_never_crash_the_verifier() -> None:
    s = new_signer()
    b = make(s)
    deep: Any = "x"
    for _ in range(100_000):  # would blow the recursion limit in json.dumps / deepcopy
        deep = [deep]
    m = dict(b.manifest)
    m["rules"] = deep
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    m = copy.deepcopy(b.manifest)
    m["required_node_settings"]["SecPcreMatchLimit"] = deep
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    m = copy.deepcopy(b.manifest)
    m["rules"] = [m["rules"][0]] * 100_000  # list length bounded before canonical()
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    m = copy.deepcopy(b.manifest)
    m["required_node_settings"] = {1: 1}
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    pub: Any = {"k1": s.public_key}

    def run(sig: Any, keys: Any) -> str:
        return label(lambda: verify_bundle(b.manifest, sig, keys, ORG, 4, NOW, NODE_LIMITS))

    assert run(5, pub) in ("bad_signature", "malformed")
    assert run(b.signature, {"k1": 5}) in ("bad_signature", "malformed")


def test_signed_but_bad_rules_are_rejected_by_the_agent() -> None:
    s = new_signer()
    b = make(s)
    m = copy.deepcopy(b.manifest)
    m["rules"][0]["body"] = GOOD.replace("union", "drop")  # hash no longer matches
    assert label(lambda: check(s, b, manifest=m, sig=resign(s, m))) == "hash_mismatch"
    bad = 'SecRule ARGS "@rx a" "id:1000001,phase:2,deny,status:403"'
    m = copy.deepcopy(b.manifest)
    m["rules"][0]["body"], m["rules"][0]["content_sha256"] = bad, content_sha256(bad)
    assert label(lambda: check(s, b, manifest=m, sig=resign(s, m))) == "invalid_rule"
    m = copy.deepcopy(b.manifest)
    m["rules"] = []
    assert label(lambda: check(s, b, manifest=m, sig=resign(s, m))) == "empty_bundle"
    k = make(s, kind="killswitch")
    m = copy.deepcopy(k.manifest)
    m["rules"] = b.manifest["rules"]
    assert label(lambda: check(s, k, manifest=m, sig=resign(s, m))) == "unexpected_rules"
    m = copy.deepcopy(b.manifest)
    m["kind"] = "bogus"
    assert label(lambda: check(s, b, manifest=m, sig=resign(s, m))) == "malformed"
    junk: Any
    for junk in ({}, [], "x", 5):
        assert label(lambda j=junk: check(s, b, manifest=j)) == "malformed"


def test_refuses_to_sign_bad_input() -> None:
    s = new_signer()
    stale = spec(sha="0" * 64)  # stored hash differs from the body (edited after approval)
    assert label(lambda: make(s, rules=[stale])) == "hash_mismatch"
    mutated = spec(body=GOOD.replace("union", "drop"), sha=content_sha256(GOOD))
    assert label(lambda: make(s, rules=[mutated])) == "hash_mismatch"
    bad = 'SecRule ARGS "@rx a" "id:1000001,phase:2,deny,status:403"'
    assert label(lambda: make(s, rules=[spec(body=bad)])) == "invalid_rule"
    assert label(lambda: make(s, rules=[])) == "empty_bundle"
    assert label(lambda: make(s, kind="killswitch", rules=[spec()])) == "unexpected_rules"
    assert label(lambda: make(s, kind="nope")) == "malformed"
    assert label(lambda: make(s, seq=0)) == "malformed"
    dup = spec()
    assert label(lambda: make(s, rules=[dup, dup])) == "malformed"
    # one bad rule among good ones refuses the WHOLE bundle
    assert label(lambda: make(s, rules=[spec(1), spec(2, body=bad)])) == "invalid_rule"


def test_size_and_node_caps_apply_before_canonicalization() -> None:
    s = new_signer()
    b = make(s)
    m = copy.deepcopy(b.manifest)
    m["rules"][0]["body"] = "A" * 5_000_000  # raw size
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    m = copy.deepcopy(b.manifest)
    m["required_node_settings"].update({f"k{i}": 1 for i in range(25_000)})  # node count
    assert label(lambda: check(s, b, manifest=m)) == "malformed"
    check(s, b)  # a normal bundle is nowhere near the caps
