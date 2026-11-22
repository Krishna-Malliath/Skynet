"""Drift guard: the agent's vendored verifier and rule validator against cloud-brain's originals.

`gateway` is imported ONLY here (via ../cloud-brain on sys.path); the agent never imports it.
Skipped, with a reason, when cloud-brain or its dependencies are not available."""

import base64
import copy
import hashlib
import importlib
import os
import random
import sys
import uuid
from datetime import UTC, datetime, timedelta
from pathlib import Path
from types import ModuleType
from typing import Any

import pytest
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey

from guard_post import rules_check as av
from guard_post import verify as aver

CLOUD = Path(__file__).resolve().parents[2] / "cloud-brain"
gw_bundle: ModuleType
gw_validate: ModuleType
gw_normalize: ModuleType
try:
    if not (CLOUD / "gateway").is_dir():
        raise ImportError(f"{CLOUD} not found")
    sys.path.insert(0, str(CLOUD))
    gw_bundle = importlib.import_module("gateway.rules.bundle")
    gw_validate = importlib.import_module("gateway.rules.validate")
    gw_normalize = importlib.import_module("gateway.intel.normalize")
except ImportError as exc:
    if os.environ.get("REQUIRE_CROSSCHECK"):  # CI sets it: a missing cloud-brain must not pass
        pytest.fail(f"REQUIRE_CROSSCHECK is set but cloud-brain is not importable: {exc}")
    pytest.skip(f"cloud-brain gateway not importable: {exc}", allow_module_level=True)
finally:
    if str(CLOUD) in sys.path:
        sys.path.remove(str(CLOUD))

NOW = datetime(2030, 1, 1, 12, 0, tzinfo=UTC)
ORG = str(uuid.uuid4())
GOOD = (
    r"""SecRule ARGS "@rx union\s+select" "id:{id},phase:2,block,status:403,capture,t:none,"""
    r"""t:urlDecodeUni,t:lowercase,msg:'SKYNET: SQLi',severity:'CRITICAL'" """
).strip()


def body(n: int = 1) -> str:
    return GOOD.format(id=1_000_000 + n)


def spec(n: int = 1, text: str | None = None, rtype: str = "modsecurity") -> Any:
    t = text if text is not None else body(n)
    return gw_bundle.RuleSpec(
        str(uuid.uuid4()), f"SKYNET-{100000 + n}", 1, rtype, t, gw_validate.content_sha256(t)
    )


def signer() -> Any:
    return gw_bundle.Ed25519Signer(Ed25519PrivateKey.generate().private_bytes_raw(), "k1")


def outcome(fn: Any, *args: Any, **kw: Any) -> str | None:
    try:
        fn(*args, **kw)
    except (gw_bundle.BundleError, aver.BundleError) as e:
        return str(e.label)
    return None


def both(m: dict[str, Any], sig: str, s: Any, **kw: Any) -> str | None:
    a = {"org_id": ORG, "min_seq": 4, "now": NOW, "limits": gw_bundle.NODE_LIMITS, **kw}
    keys = {s.key_id: s.public_key}
    cloud = outcome(gw_bundle.verify_bundle, m, sig, keys, **a)
    agent = outcome(aver.verify_bundle, m, sig, keys, **a)
    assert cloud == agent, f"verifiers disagree: cloud={cloud} agent={agent}"
    return agent


def resign(m: dict[str, Any], s: Any) -> str:
    return base64.b64encode(s.sign(gw_bundle.canonical(m))).decode()


def test_constants_have_not_drifted() -> None:
    assert aver.DOMAIN == gw_bundle.DOMAIN and aver.KINDS == gw_bundle.KINDS
    assert aver.NODE_LIMITS == gw_bundle.NODE_LIMITS
    for n in ("MAX_RULES", "MAX_SKEW", "MAX_LIFETIME", "MAX_NODES", "MAX_CHARS", "_TOP", "_RULE",
              "_TS"):  # fmt: skip
        assert getattr(aver, n) == getattr(gw_bundle, n), n
    for n in dir(gw_validate):
        if n.isupper() and isinstance(getattr(gw_validate, n), frozenset | int | str | tuple):
            a, b = getattr(av, n), getattr(gw_validate, n)
            # derived range tuples follow frozenset iteration order: compare as sets
            assert (set(a) == set(b)) if n.endswith("_R") else (a == b), n
    for n in ("NON_PUBLIC_EXTRA", "PROTECTED_IPS", "PROTECTED_SUFFIXES", "PROTECTED_HOSTS",
              "DNS_BLOCK_NEVER", "PROTECTED_BUILTIN", "FEED_HOSTS"):  # fmt: skip
        assert getattr(av, n) == getattr(gw_normalize, n), n
    assert av._NON_PUBLIC == gw_validate._NON_PUBLIC  # noqa: SLF001


def test_cloud_signed_bundle_verifies_in_the_agent_and_canonical_matches() -> None:
    s = signer()
    b = gw_bundle.build_bundle(
        s, ORG, 5, "rules", [spec(1), spec(2)], NOW, timedelta(days=7)
    )
    assert aver.canonical(b.manifest) == gw_bundle.canonical(b.manifest)
    assert aver.bundle_sha256(b.manifest) == b.bundle_sha256
    assert both(b.manifest, b.signature, s) is None
    k = gw_bundle.build_bundle(s, ORG, 6, "killswitch", [], NOW, timedelta(days=1))
    assert both(k.manifest, k.signature, s) is None


# (name, mutation applied to a deepcopy; True = re-sign afterwards so later checks are reached)
MUTATIONS: list[tuple[str, Any, bool]] = [
    ("body", lambda m: m["rules"][0].update(body=m["rules"][0]["body"] + " "), False),
    ("seq", lambda m: m.update(seq=m["seq"] + 1), False),
    ("org", lambda m: m.update(org_id="other"), False),
    ("kind", lambda m: m.update(kind="rollback"), False),
    ("key_id", lambda m: m.update(key_id="zz"), False),
    ("extra_key", lambda m: m.update(extra=1), False),
    ("drop_rule", lambda m: m["rules"].clear(), False),
    ("limit_value", lambda m: m["required_node_settings"].update(SecPcreMatchLimit=1), False),
    ("wrong_org", lambda m: m.update(org_id="other"), True),
    ("expired", lambda m: m.update(expires_at="2030-01-01T11:00:00Z",
                                   issued_at="2029-12-30T11:00:00Z"), True),
    ("future", lambda m: m.update(issued_at="2030-01-01T13:00:00Z",
                                  expires_at="2030-01-02T13:00:00Z"), True),
    ("too_long_life", lambda m: m.update(expires_at="2031-01-01T12:00:00Z"), True),
    ("bad_ts", lambda m: m.update(issued_at="2030-01-01 12:00"), True),
    ("weak", lambda m: m["required_node_settings"].update(SecPcreMatchLimit=10**9), True),
    ("bool_limit", lambda m: m["required_node_settings"].update(SecRequestBodyLimit=True), True),
    ("missing_limit", lambda m: m["required_node_settings"].pop("SecRequestBodyLimit"), True),
    ("extra_limit", lambda m: m["required_node_settings"].update(Other=1), True),
    ("hash", lambda m: m["rules"][0].update(content_sha256="0" * 64), True),
    ("bad_rule", lambda m: m["rules"][0].update(
        body='SecRule ARGS "@rx .*" "id:1000001,phase:2,deny"',
        content_sha256=hashlib.sha256(
            b'SecRule ARGS "@rx .*" "id:1000001,phase:2,deny"'
        ).hexdigest(),
    ), True),
    ("dup_ref", lambda m: m["rules"].append(copy.deepcopy(m["rules"][0])), True),
    ("ks_with_rules", lambda m: m.update(kind="killswitch"), True),
    ("empty", lambda m: m.update(rules=[]), True),
    ("bad_type", lambda m: m["rules"][0].update(type="iptables"), True),
    ("str_seq", lambda m: m.update(seq="5"), True),
    ("deep", lambda m: m.update(required_node_settings={"a": [[[[[[[[1]]]]]]]]}), True),
    ("many", lambda m: m["rules"].extend(copy.deepcopy(m["rules"][0]) for _ in range(600)), True),
]  # fmt: skip


@pytest.mark.parametrize(("name", "mutate", "resign_it"), MUTATIONS, ids=[x[0] for x in MUTATIONS])
def test_tamper_cases_agree_in_both_directions(name: str, mutate: Any, resign_it: bool) -> None:
    s = signer()
    b = gw_bundle.build_bundle(s, ORG, 5, "rules", [spec(1)], NOW, timedelta(days=7))
    m = copy.deepcopy(b.manifest)
    mutate(m)
    try:
        sig = resign(m, s) if resign_it else b.signature
    except (ValueError, RecursionError):
        sig = "AAAA"
    result = both(m, sig, s)
    assert result is not None, f"{name} was accepted by both verifiers"


def test_replay_and_wrong_key_agree() -> None:
    s = signer()
    b = gw_bundle.build_bundle(s, ORG, 5, "rules", [spec(1)], NOW, timedelta(days=7))
    assert both(b.manifest, b.signature, s, min_seq=5) == "replay"
    assert both(b.manifest, b.signature, s, min_seq=6) == "replay"
    other = signer()
    assert both(b.manifest, resign(b.manifest, other), s) == "bad_signature"
    assert both(b.manifest, b.signature, s, org_id="x") == "wrong_org"


RULE_CORPUS = [
    body(1),
    'SecRule ARGS "@rx .*" "id:1000001,phase:2,deny"',
    'SecRule REQUEST_HEADERS "@contains evilbot" "id:1000001,phase:1,deny"',
    'SecRule REQUEST_HEADERS:User-Agent "@contains evil-bot-1.0" "id:1000001,phase:1,deny"',
    'SecRule REMOTE_ADDR "@ipMatch 8.8.8.0/24" "id:1000001,phase:1,deny"',
    'SecRule REMOTE_ADDR "@ipMatch 203.0.114.0/24" "id:1000001,phase:1,deny"',
    'SecRule REMOTE_ADDR "@ipMatch 10.0.0.0/24" "id:1000001,phase:1,deny"',
    'SecRule REMOTE_ADDR "@ipMatch ::ffff:1.2.3.0/120" "id:1000001,phase:1,deny"',
    'SecRule ARGS "@pm select union insert drop" "id:1000001,phase:2,deny,status:403"',
    'SecRule ARGS "@rx (a|b)+select" "id:1000001,phase:2,deny"',
    'SecRule ARGS "@rx (?=union)select" "id:1000001,phase:2,deny"',
    r'SecRule ARGS "@rx ^(a+)+$union" "id:1000001,phase:2,deny"',
    r'SecRule ARGS "@rx union\x20select" "id:1000001,phase:2,deny"',
    r'SecRule ARGS "@rx \bunion\b.{0,10}select" "id:1000001,phase:2,deny"',
    'SecRule ARGS "@rx [[:alpha:]]union" "id:1000001,phase:2,deny"',
    'SecRule ARGS "@detectSQLi" "id:1000001,phase:2,deny,t:none"',
    'SecRule ARGS "@detectSQLi x" "id:1000001,phase:2,deny"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,pass,setvar:tx.anomaly_score=+5"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny,setvar:tx.anomaly_score=+9"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny,exec:/bin/sh"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny,ctl:ruleEngine=Off"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny,msg:\'%{tx.x}\'"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny,logdata:\'%{MATCHED_VAR}\'"',
    'SecRule ARGS "@streq abcd" "id:1000002,phase:2,deny"',
    'SecRule ARGS "@streq abcd" "id:${ENV},phase:2,deny"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny" "id:1000009,phase:2,deny"',
    'SecRule ARGS "@streq abcd" "id:1000001,phase:2,deny"\nSecRule ARGS "@streq a" "id:2"',
    'SecAction "id:1000001,phase:1,pass"',
    "SecRule ARGS \"@streq abcd\" \"id:1000001,phase:2,deny\" ",
    "SecRule ARGS \"@streq ébcd\" \"id:1000001,phase:2,deny\"",
    "",
    "   ",
    "x" * 5000,
    "evil-domain-example.net",
    "EVIL-domain-example.net",
    "localhost",
    "foo.localhost",
    "google.com",
    "www.google.com",
    "github.com",
    "x.s3.amazonaws.com",
    "s3.eu-west-1.amazonaws.com",
    "co.uk",
    "1.2.3.4",
    "0x7f.1",
    "evil.example.com.",
    "a" * 70 + ".com",
]
POOL = list("abcdefgh()[]{}|*+?^$\\.-_/:;,<>=!@#%&~` '\"0123456789xs") + ["\\x41", "(?:", "{2,3}"]


@pytest.mark.parametrize("rtype", ["modsecurity", "dns_block"])
def test_validator_corpus_identical(rtype: str) -> None:
    for text in RULE_CORPUS:
        for extra in (frozenset(), frozenset({"evil-domain-example.net"})):
            want = gw_validate.validate_rule(rtype, text, "SKYNET-100001", extra)
            got = av.validate_rule(rtype, text, "SKYNET-100001", extra)
            assert [(e.code, e.message, e.position) for e in got] == [
                (e.code, e.message, e.position) for e in want
            ], text[:60]
    for ref in ("SKYNET-100001", "SKYNET-99", "SKYNET-1999999", "nope"):
        assert [e.code for e in av.validate_rule(rtype, body(1), ref)] == [
            e.code for e in gw_validate.validate_rule(rtype, body(1), ref)
        ]


def test_validator_seeded_mutation_fuzz_identical() -> None:
    rnd = random.Random(20301)  # noqa: S311  # fixed seed: deterministic, no flakiness
    seeds = [body(1), RULE_CORPUS[3], RULE_CORPUS[8], RULE_CORPUS[13], "evil-domain-example.net"]
    checked = valid = 0
    for _ in range(1500):
        t = list(rnd.choice(seeds))
        for _ in range(rnd.randint(1, 3)):
            i = rnd.randrange(len(t) + 1)
            op = rnd.choice("ird")
            if op == "i" or not t:
                t.insert(i, rnd.choice(POOL))
            elif op == "r":
                t[min(i, len(t) - 1)] = rnd.choice(POOL)
            else:
                del t[min(i, len(t) - 1)]
        text = "".join(t)
        for rtype in ("modsecurity", "dns_block"):
            want = gw_validate.validate_rule(rtype, text, "SKYNET-100001", frozenset())
            got = av.validate_rule(rtype, text, "SKYNET-100001", frozenset())
            assert [(e.code, e.position) for e in got] == [(e.code, e.position) for e in want], text
            checked += 1
            valid += not want
    assert checked == 3000 and valid > 0  # the corpus really hits both outcomes
