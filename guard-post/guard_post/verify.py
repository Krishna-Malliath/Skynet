"""Bundle verification (pure: no I/O, no cloud imports).

VENDORED from cloud-brain gateway/rules/bundle.py (verify side only). tests/test_crosscheck.py
signs with the cloud signer and mutation-tests both verifiers, so the two cannot drift silently.
Failures carry a fixed label (BundleError.label) and never echo bundle content.
"""

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from datetime import UTC, datetime, timedelta
from typing import Any, Literal

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PublicKey

from guard_post.rules_check import content_sha256, validate_rule

DOMAIN = b"skynet-rule-bundle-v1\n"
KINDS = ("rules", "rollback", "killswitch")
MAX_RULES = 500
MAX_SKEW = timedelta(minutes=5)
MAX_LIFETIME = timedelta(days=30)
# Default pins: must equal the cloud's NODE_LIMITS (a test checks it). The node's own config
# may override them (lockstep rollout); verify_bundle always demands exact equality.
NODE_LIMITS: dict[str, int] = {
    "SecPcreMatchLimit": 100_000,
    "SecPcreMatchLimitRecursion": 10_000,
    "SecRequestBodyLimit": 1_048_576,
    "SecRequestBodyNoFilesLimit": 131_072,
}
_TOP = frozenset(
    {"kind", "org_id", "seq", "issued_at", "expires_at", "key_id", "rules",
     "required_node_settings"}  # fmt: skip
)
_RULE = frozenset({"rule_id", "rule_ref", "version", "content_sha256", "type", "body"})
_TS = "%Y-%m-%dT%H:%M:%SZ"
MAX_NODES = 20_000
MAX_CHARS = 4_194_304

Label = Literal[
    "malformed", "unknown_key", "bad_signature", "wrong_org", "replay", "expired", "future_dated",
    "weak_settings", "invalid_rule", "hash_mismatch", "empty_bundle", "unexpected_rules",
    "too_many_rules",
]  # fmt: skip


class BundleError(Exception):
    """Bundle refused. `label` is a fixed, safe string (never bundle content)."""

    def __init__(self, label: Label) -> None:
        super().__init__(label)
        self.label = label


def canonical(manifest: Mapping[str, Any]) -> bytes:
    body = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return DOMAIN + body.encode()


def bundle_sha256(manifest: Mapping[str, Any]) -> str:
    return hashlib.sha256(canonical(manifest)).hexdigest()


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


def _too_big(v: Any, limit: int = 6) -> bool:
    """Iterative (no recursion): deeper than `limit`, or too many nodes / characters."""
    stack = [(v, 1)]
    nodes = chars = 0
    while stack:
        item, depth = stack.pop()
        nodes += 1
        if nodes > MAX_NODES:
            return True
        if isinstance(item, str):
            chars += len(item)
            if chars > MAX_CHARS:
                return True
        elif isinstance(item, dict | list):
            if depth > limit:
                return True
            kids = item.values() if isinstance(item, dict) else item
            if nodes + len(kids) > MAX_NODES:  # before extend: a huge flat list never grows `stack`
                return True
            stack.extend((x, depth + 1) for x in kids)
            if isinstance(item, dict):
                nodes += len(item)  # keys
    return False


def _shape(b: Mapping[str, Any]) -> None:
    """Exact keys and types; anything else is malformed."""
    if isinstance(b, dict) and (
        _too_big(b) or (isinstance(b.get("rules"), list) and len(b["rules"]) > MAX_RULES)
    ):  # bounded BEFORE canonical() or any recursion-prone work
        raise BundleError("malformed")
    ok = (
        isinstance(b, dict)
        and set(b) == _TOP
        and b["kind"] in KINDS
        and all(isinstance(b[k], str) for k in ("org_id", "issued_at", "expires_at", "key_id"))
        and _is_int(b["seq"])
        and isinstance(b["rules"], list)
        and isinstance(b["required_node_settings"], dict)
        and all(isinstance(k, str) for k in b["required_node_settings"])
    )
    if not ok:
        raise BundleError("malformed")
    for r in b["rules"]:
        good = (
            isinstance(r, dict)
            and set(r) == _RULE
            and _is_int(r["version"])
            and all(isinstance(r[k], str) for k in ("rule_id", "rule_ref", "content_sha256", "type"))  # noqa: E501
            and isinstance(r["body"], str)
        )
        if not good:
            raise BundleError("malformed")


def check_rules(rules: Sequence[Mapping[str, Any]], extra_protected: frozenset[str]) -> None:
    """Re-validate every rule and re-check its hash."""
    if len(rules) > MAX_RULES:
        raise BundleError("too_many_rules")
    if len({r["rule_id"] for r in rules}) != len(rules) or len(
        {r["rule_ref"] for r in rules}
    ) != len(rules):
        raise BundleError("malformed")
    for r in rules:
        if not hmac.compare_digest(
            content_sha256(r["body"]).encode(), r["content_sha256"].encode()
        ):
            raise BundleError("hash_mismatch")
        if validate_rule(r["type"], r["body"], r["rule_ref"], extra_protected):
            raise BundleError("invalid_rule")


def _ts(v: str) -> datetime:
    try:
        return datetime.strptime(v, _TS).replace(tzinfo=UTC)
    except ValueError:
        raise BundleError("malformed") from None


def verify_bundle(
    bundle: Mapping[str, Any],
    signature: str,
    public_keys: Mapping[str, bytes],
    org_id: str,
    min_seq: int,
    now: datetime,
    limits: Mapping[str, int],
    *,
    extra_protected: frozenset[str] = frozenset(),
    skip_time: bool = False,
) -> None:
    """Returns None if the bundle may be applied, else raises BundleError(label).

    public_keys: key_id -> raw 32-byte Ed25519 key, pinned locally. min_seq: highest seq ever
    applied; the bundle must be strictly newer. `limits`: the node's own pinned values; the
    bundle must carry exactly these. skip_time (agent-only, for re-checking an already applied
    bundle): skip the replay, expiry and issued_at checks; everything else still runs.
    """
    try:
        _shape(bundle)
        pub = public_keys.get(bundle["key_id"])
        if pub is None:
            raise BundleError("unknown_key")
        try:
            sig = base64.b64decode(signature, validate=True)
            Ed25519PublicKey.from_public_bytes(pub).verify(sig, canonical(bundle))
        except (InvalidSignature, binascii.Error, ValueError, TypeError):
            raise BundleError("bad_signature") from None
        # Only authenticated data is looked at from here on.
        if not hmac.compare_digest(bundle["org_id"].encode(), org_id.encode()):
            raise BundleError("wrong_org")
        if bundle["seq"] <= min_seq and not skip_time:
            raise BundleError("replay")
        issued, expires = _ts(bundle["issued_at"]), _ts(bundle["expires_at"])
        if expires <= issued or expires - issued > MAX_LIFETIME:
            raise BundleError("malformed")
        if issued > now + MAX_SKEW and not skip_time:
            raise BundleError("future_dated")
        if now >= expires and not skip_time:
            raise BundleError("expired")
        nodes = bundle["required_node_settings"]
        if set(nodes) != set(limits):
            raise BundleError("malformed")
        for k, pinned in limits.items():
            v = nodes[k]
            if not _is_int(v) or v != pinned:
                raise BundleError("weak_settings")
        rules = bundle["rules"]
        if bundle["kind"] == "killswitch":
            if rules:
                raise BundleError("unexpected_rules")
        elif not rules:
            raise BundleError("empty_bundle")
        check_rules(rules, extra_protected)
    except BundleError:
        raise
    except Exception:  # noqa: BLE001 - incl. RecursionError: hostile input never crashes the agent
        raise BundleError("malformed") from None
