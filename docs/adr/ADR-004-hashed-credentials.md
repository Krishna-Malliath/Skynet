# ADR-004: All credentials are stored as hashes or verifiers, with rotation

Status: Accepted (owner sign-off pending). Addresses R-04. "Decided" is not "verified".

## Context
The source schema shows `organizations.api_key` and `assets.sensor_key` as raw values, while the security text says API keys are SHA-256 hashed with a prefix shown, and sensor keys are hashed and rotatable.

## Decision
- No recoverable credential is stored. Passwords: argon2. MFA secrets: Fernet ciphertext (key in env). Sensor keys: SHA-256 of a 256-bit random key (`sk_` + 32 random bytes), shown once. Org API keys (if ever added): same pattern plus a display prefix.
- Plain SHA-256 is acceptable only for high-entropy random keys (lookup by hash). Never for passwords.
- Rotation: admin-only `POST /assets/{id}/rotate-key` returns the new key once and overwrites the stored hash in the same transaction (the old key stops working immediately) under a row lock, and stamps `assets.key_rotated_at` (migration 0012), after which that node's acks no longer count for open rollouts (ADR-005). The audit row carries the first 8 hex characters of the old and new key HASHES (never key material) and whether the asset was active; rotating a deactivated asset is allowed. It is audited (`asset.rotate_key`, no key in the row), `Cache-Control: no-store`, tenant scoped (another org's id is 404) and rate limited per admin (`SKYNET_RATE_DEPLOY_WRITE_PER_MINUTE`, default 20/min; asset writes had no limiter before).
- Guard: a schema test fails if a column name looks like a secret (`api_key`, `secret`, `token`, `password`, `key`) and is not in an allow-list with a justification.

## Alternatives
1. Encrypt sensor keys (recoverable): needs a KMS; DB plus key leaks everything. Rejected.
2. Overlap window with two valid keys during rotation: friendlier, weaker on compromise. Deferred; rotation is a hard cut-over.
3. Per-key salt/KDF: pointless for 256-bit random keys.

## Consequences
A leaked DB does not leak working sensor keys. After rotation a sensor with the old key gets 401 until reconfigured (its already-installed rule set keeps running).

## What changed in code/tests
- Confirmed: only `assets.sensor_key_hash` exists (`gateway/models.py`, `gateway/assets.py`); there is no `organizations.api_key` column.
- `gateway/assets.py`: `rotate_key` endpoint; the `POST /assets` response is now `no-store` too.
- `tests/test_asset_rotate_key.py`: old key 401, new key 200, hash only, audit row has no key, admin only, cross-tenant and unknown id 404, rate limit 429, no-store.
- `tests/test_no_raw_secrets_schema.py`.
- Docs: the schema-review notes in `data-model-and-database.md` now state the hashed design.

## What stays open
Org-level API keys and mobile device JWTs do not exist yet. Rotation of the JWT secret, MFA key and rule signing key (R-13) is not built. No overlap-window rotation. Owner sign-off.
