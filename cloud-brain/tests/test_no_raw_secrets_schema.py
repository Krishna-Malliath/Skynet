"""ADR-004: no column may hold a recoverable raw secret. A secret-looking column name must be
allow-listed with a reason (hash / ciphertext / not a credential), so adding one forces a review."""

import re

from gateway.models import Base

PATTERN = re.compile(r"api_key|secret|token|password|key", re.IGNORECASE)

# (table, column) -> why it is not a raw secret
ALLOWED = {
    ("users", "password_hash"): "argon2 hash",
    ("users", "mfa_secret"): "Fernet ciphertext, key lives in env",
    ("assets", "sensor_key_hash"): "sha256 of a 256-bit random key, unique for lookup",
    ("assets", "key_rotated_at"): "timestamp of the last rotation, not a credential",
    ("ai_rule_runs", "tokens_in"): "LLM usage counter, not a credential",
    ("ai_rule_runs", "tokens_out"): "LLM usage counter, not a credential",
    ("organizations", "ai_daily_token_limit"): "LLM usage quota, not a credential",
    ("attack_events", "event_id"): "sensor-chosen idempotency key, not a credential",
    ("refresh_tokens", "token_hash"): "sha256 of a 256-bit random token, unique for lookup",
    ("mfa_token_uses", "jti"): "token id only (single-use marker), never the token",
}


def test_no_secret_like_column_without_justification() -> None:
    found = {
        (t.name, c.name)
        for t in Base.metadata.sorted_tables
        for c in t.columns
        if PATTERN.search(c.name)
    }
    unexplained = sorted(found - ALLOWED.keys())
    msg = f"secret-like columns need a hash/ciphertext design + ALLOWED entry: {unexplained}"
    assert not unexplained, msg


def test_allow_list_has_no_stale_entries() -> None:
    existing = {(t.name, c.name) for t in Base.metadata.sorted_tables for c in t.columns}
    assert not sorted(ALLOWED.keys() - existing)

