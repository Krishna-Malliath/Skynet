"""Rule bundle signing (cloud side) and verification (AGENT side: pure, no DB, no I/O).

A bundle is a manifest (plain dict) signed with Ed25519 over DOMAIN + canonical JSON (sorted
keys, no whitespace, ASCII-escaped UTF-8). Rule bodies are UNTRUSTED text: both signing and
verifying re-run the rule validator and re-check every content hash, and refuse the WHOLE bundle
on any problem. Failures carry a fixed label (BundleError.label) and never echo bundle content.

The agent MUST call verify_bundle() before touching any config, with its own pinned public keys,
org id and last applied seq, and must apply the result atomically (see README, Rule deployment).
"""

import base64
import binascii
import hashlib
import hmac
import json
from collections.abc import Mapping, Sequence
from dataclasses import dataclass
from datetime import UTC, datetime, timedelta
from typing import Any, Literal, Protocol

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives.asymmetric.ed25519 import Ed25519PrivateKey, Ed25519PublicKey

from gateway.rules.validate import content_sha256, validate_rule

DOMAIN = b"skynet-rule-bundle-v1\n"  # domain separation: a signature is never valid for other data
KINDS = ("rules", "rollback", "killswitch")
MAX_RULES = 500
MAX_SKEW = timedelta(minutes=5)  # issued_at may be this far ahead of the agent clock
MAX_LIFETIME = timedelta(days=30)
# Values the node must enforce (the agent pins its own copy; exact match required). PROPOSED:
# calibrate with load tests on a real ModSecurity node (R-05); these, not the validator,
# cap a regex's real cost.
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


class Signer(Protocol):
    """Everything the cloud needs from a signing key. Swap for a KMS/Vault client later."""

    key_id: str
    public_key: bytes

    def sign(self, data: bytes) -> bytes: ...


class Ed25519Signer:
    # shortcut: the seed lives in process memory (from env); move signing into KMS/Vault (R-13).
    def __init__(self, seed: bytes, key_id: str) -> None:
        self._key = Ed25519PrivateKey.from_private_bytes(seed)
        self.key_id = key_id
        self.public_key = self._key.public_key().public_bytes_raw()

    def sign(self, data: bytes) -> bytes:
        return self._key.sign(data)


@dataclass(frozen=True)
class RuleSpec:
    rule_id: str
    rule_ref: str
    version: int
    rule_type: str
    body: str
    content_sha256: str  # the STORED hash; compared with the body's real hash before signing


@dataclass(frozen=True)
class SignedBundle:
    manifest: dict[str, Any]
    signature: str  # base64
    bundle_sha256: str  # sha256 of the canonical signed bytes


def canonical(manifest: Mapping[str, Any]) -> bytes:
    body = json.dumps(
        manifest, sort_keys=True, separators=(",", ":"), ensure_ascii=True, allow_nan=False
    )
    return DOMAIN + body.encode()


def fmt_ts(dt: datetime) -> str:
    return dt.astimezone(UTC).strftime(_TS)


def _is_int(v: Any) -> bool:
    return isinstance(v, int) and not isinstance(v, bool)


MAX_NODES = 20_000  # containers + leaves in a whole manifest (a real 500-rule one has ~4,000)
MAX_CHARS = 4_194_304  # total string length (500 rules x 4 KB bodies + overhead is ~2.5 MB)


def _too_big(v: Any, limit: int = 6) -> bool:
    """Iterative (no recursion): True if containers nest deeper than `limit` (a real bundle: 4)
    or hold more than MAX_NODES items / MAX_CHARS characters. Runs BEFORE canonical()."""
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
            stack.extend((x, depth + 1) for x in kids)
            if isinstance(item, dict):
                nodes += len(item)  # keys
    return False


def _shape(b: Mapping[str, Any]) -> None:
    """Exact keys and types; anything else is malformed (the signature covers extras anyway)."""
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
    """Re-validate every rule and re-check its hash (shared by signing and verifying)."""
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
) -> None:
    """Agent side. Returns None if the bundle may be applied, else raises BundleError(label).

    public_keys: key_id -> raw 32-byte Ed25519 public key (pinned on the node, never fetched
    from the cloud). min_seq: the highest seq this node ever applied (0 if none): a bundle must be
    strictly newer, which also stops replay of an old bundle after a newer one. `limits` are the
    node's own PINNED values (required, no default): the bundle must carry exactly these, so a
    validly signed but weaker (or different) value is refused.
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
        if bundle["seq"] <= min_seq:
            raise BundleError("replay")
        issued, expires = _ts(bundle["issued_at"]), _ts(bundle["expires_at"])
        if expires <= issued or expires - issued > MAX_LIFETIME:
            raise BundleError("malformed")
        if issued > now + MAX_SKEW:
            raise BundleError("future_dated")
        if now >= expires:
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


def build_bundle(
    signer: Signer,
    org_id: str,
    seq: int,
    kind: str,
    rules: Sequence[RuleSpec],
    now: datetime,
    ttl: timedelta,
    extra_protected: frozenset[str] = frozenset(),
) -> SignedBundle:
    """Cloud side. Re-validates everything, signs, then verifies its own output (fail closed)."""
    if kind not in KINDS or seq < 1:
        raise BundleError("malformed")
    if (kind == "killswitch") != (not rules):
        raise BundleError("unexpected_rules" if rules else "empty_bundle")
    entries = [
        {
            "rule_id": r.rule_id, "rule_ref": r.rule_ref, "version": r.version,
            "content_sha256": r.content_sha256, "type": r.rule_type, "body": r.body,
        }  # fmt: skip
        for r in sorted(rules, key=lambda r: r.rule_ref)
    ]
    check_rules(entries, extra_protected)  # before anything is signed
    manifest: dict[str, Any] = {
        "kind": kind,
        "org_id": org_id,
        "seq": seq,
        "issued_at": fmt_ts(now),
        "expires_at": fmt_ts(now + ttl),
        "key_id": signer.key_id,
        "rules": entries,
        "required_node_settings": dict(NODE_LIMITS),
    }
    data = canonical(manifest)
    sig = base64.b64encode(signer.sign(data)).decode()
    verify_bundle(
        manifest, sig, {signer.key_id: signer.public_key}, org_id, seq - 1, now, NODE_LIMITS,
        extra_protected=extra_protected,
    )  # fmt: skip
    return SignedBundle(manifest, sig, hashlib.sha256(data).hexdigest())
