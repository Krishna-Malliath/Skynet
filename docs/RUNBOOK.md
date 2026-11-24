# SKYNET operations runbook

Plain steps for whoever runs the cloud API. Honest status: there is **no production deployment, no
monitoring stack and no alerting yet**. Everything below is procedure on paper. Items marked
**(unverified)** were not run end to end. Placeholders are in `<angle brackets>`.

License: not chosen (TODO owner decides; no LICENSE file exists on purpose).

## 1. Postgres backup and restore

Backup (custom format, compressed, restorable in parallel). Use a plain `postgresql://` URL (drop
the `+psycopg` part of `SKYNET_DATABASE_URL`):

```
pg_dump --format=custom --no-owner --file=skynet-<date>.dump "<DATABASE_URL>"
```

Restore into an EMPTY database:

```
createdb skynet_restore
pg_restore --no-owner --dbname=skynet_restore --jobs=4 skynet-<date>.dump
```

Restore test (schedule TO-DECIDE; a backup never restored is a guess):
1. Restore the latest dump into a scratch database as above.
2. From `cloud-brain`, run `SKYNET_DATABASE_URL=postgresql+psycopg://.../skynet_restore alembic current`. It must print the head revision (see `cloud-brain/alembic/versions`).
3. Compare row counts of the main tables (names in `cloud-brain/gateway/models.py`) with production.
4. Drop the scratch database.

Dumps hold password hashes and MFA secrets encrypted with `SKYNET_MFA_ENCRYPTION_KEY`. That key is
NOT in the dump: back it up separately or restored MFA enrollments are unusable. Encrypt dumps at
rest.

- RPO (data we may lose): **TO-DECIDE**
- RTO (time we may be down): **TO-DECIDE**
- Redis holds rate-limit counters and similar short-lived state: no backup needed. If Redis is
  down the API fails closed and `/readyz` goes not-ready.

## 2. Rule-signing key rotation

Verified in code: the cloud signer is env `SKYNET_RULE_SIGNING_KEY` (base64 of a 32-byte Ed25519
seed) plus `SKYNET_RULE_SIGNING_KEY_ID` (`[A-Za-z0-9._-]{1,64}`); required outside dev. The agent
pins public keys in `trusted_keys` of its TOML config (`guard-post/README.md`, section "Config").
With more than one key EVERY key needs `not_after`; a key past it is no longer trusted. No
signing-key recovery process exists (risk R-13).

1. Generate an Ed25519 key pair with any trusted tool (the `cryptography` package works). Seed = 32 random bytes, base64. Public key = base64 of the raw 32 bytes. Store the seed in a secret manager, never in git or chat. **(no helper script exists; unverified)**
2. Give the new PUBLIC key to every agent first, e.g. `trusted_keys = { k1 = { file = "k1.pub", not_after = <date> }, k2 = { file = "k2.pub", not_after = <later date> } }`. Restart the agents. Check with `python -m guard_post verify-bundle <saved bundle file>`.
3. Only when every agent trusts k2: set `SKYNET_RULE_SIGNING_KEY` and `SKYNET_RULE_SIGNING_KEY_ID=k2` on the cloud and restart the API.
4. Create and promote a new deployment so nodes receive a k2-signed bundle.
5. Retire k1: after its `not_after` (or by removing it from agent configs) restart agents, then destroy the old seed.
6. Suspected leak: do steps 2-3 at once with a short k1 `not_after`, engage the killswitch if forged rules are possible, then roll out fresh rules.

## 3. Incident response

- **Bad rules live**: an admin calls `POST /deployments/killswitch` (webapp "emergency stop"). Sensors get a signed EMPTY rule set, so sites are UNPROTECTED until you release (`POST /deployments/killswitch/release`) and roll out a new deployment. A different admin may release at once. The admin who triggered it may release only after `SKYNET_KILLSWITCH_COOLDOWN_HOURS` (default 24), audited as `deploy.killswitch_release_breakglass`.
- **Roll back**: `POST /deployments/{id}/rollback` creates a NEW higher-seq bundle that re-signs the last known good rules. Cancel a staged one: `POST /deployments/{id}/abort`. The system also rolls back by itself (`deploy.auto_rollback`). If it cannot, it audits `deploy.auto_unrecoverable`: act by hand.
- **Sensor key leaked**: `POST /assets/{asset_id}/rotate-key` (admin). Put the new key in that agent's `sensor_key_file`. Acks from the node stop counting for open rollouts.
- **JWT secret leaked**: set a new `SKYNET_JWT_SECRET` (min 32 chars) on every API instance and restart. There are no key ids, so ALL logins end at once; users sign in again (tokens live `SKYNET_JWT_TTL_MINUTES`, default 15). Refresh tokens do not exist yet.
- **MFA encryption key leaked**: no rotation procedure exists (R-04). TODO.
- **Login attack**: look for `auth.account_under_attack` and `auth.rate_limited` in `audit_log`.

## 4. Upgrade procedure

1. Back up Postgres (section 1).
2. CI (`ci` workflow) must be green on the commit.
3. Migrate FIRST, from `cloud-brain`: `SKYNET_DATABASE_URL=... alembic upgrade head`. `cloud-brain/README.md` lists each migration and its rollback (`alembic downgrade <rev>`); some downgrades drop tables, so back up first.
4. Roll the API containers. Liveness `/healthz`; readiness `/readyz` (DB and Redis).
5. Upgrade guard-post agents last, so no agent expects a format the cloud does not serve yet.
6. Rolling upgrade with several API replicas (old code on new schema): **(unverified)**.

## 5. What to monitor (nothing does this automatically today)

- `GET /healthz` and `GET /readyz`.
- 5xx rate; 429 rate (answers carry `Retry-After`); 503 on `/deployments` means no signing key.
- Deployments stuck in `staged`, `canary` or `rolling`; any in `killswitch`.
- Agent liveness: `assets.last_seen_at` stale. Threshold TO-DECIDE.
- Alert on `audit_log.action`:
  - `deploy.auto_unrecoverable`, `deploy.killswitch_limiter_down`, `deploy.killswitch`, `deploy.killswitch_release_breakglass`, `deploy.auto_rollback`, `deploy.ack_failed_active`
  - `auth.account_under_attack`, `auth.rate_limited`
  - `auth.refresh_reuse`: a used refresh token came back (possible theft, family revoked, meta has reason/sid/fingerprint). One row per session per 5 min. `auth.refresh_denied` is informational only (revoked-session replay, user or MFA state change, lost-response grace; meta `reason`), do not page on it.
  - Refresh-token tables are purged ONLY by the intel scheduler service (`python -m gateway.intel serve`, every tick, chunks of 1000, non-fatal). If that service is not running, `refresh_tokens` and `auth_sessions` grow without bound.

Deployment list paging: `GET /deployments?limit=N&cursor=C`; the `X-Next-Cursor` response header holds the next cursor when more remain.

## 6. Not built yet

No metrics, dashboards or alert delivery. No log shipping. No automated backups or restore test.
No MFA or JWT key rotation. No staging environment. No on-call. Nothing here has been used on a
real deployment.
