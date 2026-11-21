# SKYNET Cloud Brain

Currently only the `gateway/` service (FastAPI): `/healthz` (liveness), `/readyz` (pings Redis, requires server >= 7, and runs `SELECT 1`; `503 {"status":"unavailable"}` on any failure). `/docs`, `/redoc`, `/openapi.json` exist only when `SKYNET_ENV=dev`.

Local run (from this directory, Python 3.11):

1. `python -m venv .venv` then activate it
2. `pip install -e ".[dev]"`
3. `uvicorn gateway.app:create_app --factory --reload`
4. Check `http://127.0.0.1:8000/healthz`
5. Tests/lint: `pytest`, `ruff check .`, `mypy`
6. Local Postgres/Redis (dev only): copy `../.env.example` to `../.env`, set your own password, then `docker compose up -d` from the repo root.
7. Settings are env vars prefixed `SKYNET_` (e.g. `SKYNET_ENV`). Never commit `.env`.

## Auth (Increment 1, unit 1)

- `POST /auth/login` (email + password -> 15 min JWT access token; generic 401 on any failure), `GET /auth/me`.
- Required env (no defaults, app refuses to start without them): `SKYNET_JWT_SECRET` (>= 32 chars), `SKYNET_DATABASE_URL`, `SKYNET_MFA_ENCRYPTION_KEY` (Fernet key), `SKYNET_REDIS_URL` (see `../.env.example`).
- Roles: `admin`, `operator`, `viewer`. Use `require_role(...)` for role checks and `get_scope` / `TenantScope.select(Model)` for every tenant-owned query.
- Migrations: `SKYNET_DATABASE_URL=... alembic upgrade head` (from this directory); rollback with `alembic downgrade base`.
- No registration/seed yet: create the first org and user out of band (hash with `gateway.security.hash_password`).
- Tests use SQLite; tenant isolation still needs a run on real Postgres. Postgres needs a driver (e.g. `psycopg`) installed.

## MFA and assets (Increment 1, unit 2)

- TOTP MFA: `POST /auth/mfa/setup` (returns the provisioning URI once; secret stored Fernet-encrypted, not yet active), `POST /auth/mfa/verify {code}` (enables MFA). With MFA on, `POST /auth/login` returns `{mfa_required, mfa_token}` (5 min, not usable as a bearer); finish with `POST /auth/login/mfa {mfa_token, code}`. A code is accepted once (replay-protected per time step).
- Not yet: backup codes, MFA disable/reset, key rotation. Losing `SKYNET_MFA_ENCRYPTION_KEY` invalidates all MFA enrollments.
- Assets (tenant-scoped): `POST /assets` (admin/operator; returns `sensor_key` once, only its sha256 is stored), `GET /assets`, `GET /assets/{id}`, `PATCH /assets/{id}` (name/hostname/config/is_active; only sent fields change, `hostname: null` clears it, null name/config/is_active is 422; `config` max 16384 bytes of JSON). Other tenants' ids return 404. No delete.
- Migration 0002: `alembic upgrade head`; rollback `alembic downgrade 0001` (drops assets and MFA enrollments).

## Auth rate limiting (Increment 1, unit 3)

Redis fixed-window limiter (`gateway/ratelimit.py`, Redis >= 7) on `/auth/login`, `/auth/login/mfa`, `/auth/mfa/verify`, `/auth/mfa/setup`. Over limit: `429 {"detail":"Too many requests"}` + `Retry-After`, identical for known and unknown accounts.

- Per IP (default 10/min, max 1000, `SKYNET_RATE_IP_PER_MINUTE`): counts ALL attempts, per endpoint group (login, mfa, setup).
- Per account, two tiers of FAILED attempts (window `SKYNET_RATE_FAIL_WINDOW_SECONDS`, default 15 min), on `/auth/login` and `/auth/mfa/setup`:
  - Per (account, source bucket) (default 5, `SKYNET_RATE_FAIL_LIMIT`): bucket = client IP reduced to IPv4 /24 or IPv6 /48 (the per-IP rate limit stays on /64). After the cap even the correct password gets 429 from that bucket until the window ends (otherwise the limiter is a guessing oracle), but a legitimate user in a DIFFERENT bucket is not affected.
  - Per account globally (default 15, `SKYNET_RATE_FAIL_GLOBAL_LIMIT`, >= the bucket limit, max 10000): bounds guessing spread over many buckets. Residual DoS: once it trips, the account is blocked for everyone until the window ends; that now needs 15 failures spread over many networks (different /24s or /48s). The first trip per window writes one `auth.account_under_attack` audit row (no actor, meta `{"scope"}` only), identical for unknown and known accounts.
  - Keys are an HMAC of the lowercased email (login) or user id (setup), plus the bucket for the first tier. Slots are reserved atomically (INCR) BEFORE any credential is evaluated (bucket tier, then global), given back (DECR) on success so successful logins are never counted, and a rejection by either tier gives back what that request counted.
  - `/auth/login/mfa` and `/auth/mfa/verify` keep one per-user counter (`SKYNET_RATE_FAIL_LIMIT`) plus the DB lockout; they require the password first.
- Redis keys/values hold no raw emails, passwords or codes (IPs are stored as-is).
- One `auth.rate_limited` audit row per limit engagement (deduped by a short-TTL Redis key), not per rejected request.
- Fail closed: if Redis is unreachable these endpoints return a generic `503` (no audit row). OPEN decision: availability vs. brute-force safety.
- Client IP is the direct peer. `X-Forwarded-For` is honored only when the peer is inside `SKYNET_TRUSTED_PROXIES` (comma-separated CIDRs, default empty = never) and `SKYNET_TRUSTED_PROXY_HOPS=N` > 0 (N > 0 with no proxies fails startup): the Nth entry from the right is used, never the leftmost. IPv6 zone ids are stripped, `::ffff:a.b.c.d` is treated as IPv4, and IPv6 is keyed on its /64. Audit rows store the same resolved address (truncated to 45 chars). Proxy trust is OPEN in the docs.
- Tests use `fakeredis` (dev dependency); `create_app(settings, limiter)` accepts an injected limiter.

## Sensor ingestion (Increment 2, unit 1)

Sensors authenticate with header `X-SKYNET-Sensor-Key` (only its sha256 is looked up). Unknown key, inactive asset and inactive org return the same `401`. org_id/asset_id come from the authenticated asset; bodies with unknown fields (incl. `org_id`/`asset_id`) are `422`. User JWTs are not accepted on `/sensor/*`, sensor keys are not accepted as bearer tokens.

- `POST /sensor/heartbeat {agent_version<=64, status ok|degraded, counters?}`: sets `assets.last_seen_at` and `agent_version` (status/counters are validated, not stored yet). Max 6/min per sensor (`SKYNET_RATE_SENSOR_HEARTBEAT_PER_MINUTE`), body cap 4 KB.
- `POST /sensor/events {events: [1..100]}`: per-event idempotency on `(asset, event_id)`; response `{accepted, duplicate, rejected:[{index,event_id,reason}]}`. Timestamps > 5 min in the future or > 7 days old are rejected per event; any schema violation (bad IP/severity/method, too long, unknown field) is `422` for the whole batch, so sensors must truncate before sending. Control chars are stripped, `payload_snippet` is cut to 500 chars, `source_ip` is stored normalized. Max 60 posts/min per sensor (`SKYNET_RATE_SENSOR_EVENTS_PER_MINUTE`), body cap 1 MiB (`SKYNET_SENSOR_MAX_BODY_BYTES`, `413`, enforced while streaming; malformed `Content-Length` is `400`), whole-body read deadline 10 s (`SKYNET_SENSOR_BODY_TIMEOUT_SECONDS`, 1-60, `408`). Per-asset daily quota 200000 events (`SKYNET_SENSOR_EVENTS_PER_DAY`, fixed 24 h window from the first event, counts every event eligible for storage incl. duplicate resends; over it the whole batch is `429` + `Retry-After`, nothing stored; a refused batch stays counted). Timestamps outside the datetime range are rejected per event as `timestamp_out_of_range`. Bidi/zero-width/line-separator characters are stripped with the control chars. `/events` responses carry `X-Content-Type-Options: nosniff`; `since`/`until`/`cursor` outside the datetime range are `400`.
- Failed-key brute force: the key hash is looked up first; only INVALID attempts count per IP (`SKYNET_RATE_SENSOR_FAIL_PER_MINUTE`, default 20/min); over it invalid attempts get `429` + `Retry-After` and one deduped `auth.rate_limited` audit row (scope `sensor`). A valid key is never limited by this (shared NAT/LB IPs). The DB transaction ends right after authentication. No audit rows per event/heartbeat.
- Tenant read API (user JWT, all roles): `GET /events?asset_id&attack_type&severity&source_ip&action_taken&since&until&limit&cursor` (newest first, keyset cursor over `(timestamp, id)`, limit default 50 / max 200, `since` inclusive, `until` exclusive) and `GET /events/{id}`; other tenants' ids are `404`. Event fields are untrusted sensor data: escape them in any UI.
- Migration 0005: `alembic upgrade head`; rollback `alembic downgrade 0004` (drops `attack_events` and `assets.agent_version`).
- Shortcuts: no raw_log, no partitioning, no Redis Streams hop (add before high volume); no retention/purge job yet (deferred; the daily quota only bounds growth per asset). Deferred: sensor key rotation/revocation, rule distribution, live feed, correlation.

## Threat intelligence (Increment 3, unit 1)

Global tables (`threat_indicators`, `indicator_sources`, `cves`, `intel_sources`; migration 0006) have NO `org_id`: tenant isolation does not apply, every authenticated user of every org reads the same data, and rows are written only by the ingestion job. All feed content is UNTRUSTED (escape it in any UI). `description`, `tags`, `category` and `title` are attacker-writable text: the AI engine must only ever treat them as DATA, never as instructions, and must quote/wrap them if they are ever placed into a prompt.

- Feeds (hard-coded https URLs in `gateway/intel/feeds.py`; not configurable by users, settings or feed content): `cisa_kev` (JSON, no key), `nvd` (CVE API 2.0, last 3 days modified, max 10 pages x 200; optional `SKYNET_NVD_API_KEY`, sent only in the `apiKey` header), `urlhaus` (abuse.ch recent URLs CSV, no key). No redirects are followed (any 3xx fails the run), response size is capped while streaming, connect/read timeouts apply, nothing found inside a feed is ever fetched.
- Run by hand or cron: `python -m gateway.intel run <cisa_kev|nvd|urlhaus|all>` (same `SKYNET_*` env as the gateway; exit 1 if any feed failed). One feed failing does not stop the others; the result is on `intel_sources` (`last_error` is a short fixed label, never headers or keys). Upserts are idempotent, committed in batches of 500, capped by `SKYNET_INTEL_MAX_ROWS_PER_RUN` (default 50000, all feeds together). Feeds never delete rows; `expiry` only flips `is_active` (URLhaus rows always get an expiry: dateadded + 30 d, or now + 30 d when the date is unparseable). `run_feed` never raises (setup, a concurrent first-run insert race and failure recording are all inside the guard); a poisoned record is skipped and counted, a CSV error mid-file records the run as `partial (N skipped)`, HTTP 429 is the label `rate_limited` (Retry-After honored once, capped at 30 s). NVD without `SKYNET_NVD_API_KEY` waits 6.5 s between pages. After the feeds `python -m gateway.intel run` runs `recompute_stale` (confidence of indicators not seen for 30 days is recomputed so it decays; never deletes).
- Validation: control/bidi/zero-width chars stripped, over-long fields dropped or trimmed, IPs must be globally routable (private/loopback/reserved/0.0.0.0 rejected), domains must be real multi-label names (no IP-literals, `localhost`, `.local`...), URLs http/https without userinfo and with a valid public host (stored canonical: lowercase scheme/host, no trailing dot, no fragment, default port dropped; `/check` normalizes the same way), hashes md5/sha1/sha256 hex. Rejected too: IPv6 forms embedding IPv4 (NAT64, 6to4, `::a.b.c.d`, Teredo), scoped `%zone` addresses, numeric/hex host labels (`0x7f.0x1`), numeric TLDs. Text is NFKC-normalized, then control/bidi/zero-width, soft hyphen, variation selectors and U+E0000-E007F tag characters are stripped; CVE/CWE ids are ASCII digits only. PROTECTED destinations are never ingested (counted, not stored): public resolvers (8.8.8.8, 8.8.4.4, 1.1.1.1, 1.0.0.1, 9.9.9.9), shared suffixes used as the whole domain (`co.uk`, `github.io`, `amazonaws.com`...), the three feed hosts, and anything in `SKYNET_PROTECTED_DOMAINS` (comma-separated domains/IPs, subdomains included; default empty).
- Confidence (`gateway/intel/confidence.py`, all weights PROPOSED): best source weight + 0.15 if >= 2 distinct sources whose OWN last sighting is within 30 days (PROPOSED window) + 0.10 if the newest sighting is < 24 h ago / -0.20 if > 30 days (computed from the real per-source `last_seen`, so scores decay and re-sightings never stack bonuses); internal-sensor bonus is 0 for now. `urlhaus` = 0.60, so no single community feed can reach the 0.8 BLOCK threshold.
- Read API (user JWT, all roles, `X-Content-Type-Options: nosniff`): `GET /intel/indicators?type&category&severity&min_confidence&source&since&limit&cursor` (active only, newest `last_seen` first, keyset), `POST /intel/check {type, value}` -> `{found, category, severity, confidence, sources, recommendation}` (`BLOCK` if confidence >= 0.8 and severity >= high, else `MONITOR`; `NONE` if unknown; private/invalid values are 422), `GET /intel/cves?cvss_min&exploited&kev&include_rejected&since&limit&cursor` (NVD-`Rejected` CVEs are kept with `rejected=true` and hidden unless `include_rejected=true`; `cisa_kev`/`exploited_in_wild` are sticky by design; an NVD update without metrics never erases a known score), `GET /intel/cves/{cve_id}`, `GET /intel/feeds` (admin only). No write endpoints, no endpoint triggers a fetch.
- Settings: `SKYNET_NVD_API_KEY` (optional), `SKYNET_INTEL_MAX_ROWS_PER_RUN`, `SKYNET_INTEL_MAX_RESPONSE_BYTES` (default 8 MiB), `SKYNET_INTEL_HTTP_TIMEOUT_SECONDS` (default 20), `SKYNET_INTEL_FETCH_DEADLINE_SECONDS` (total wall clock per fetch, default 60, 5-600), `SKYNET_PROTECTED_DOMAINS`.
- Migration 0006: `alembic upgrade head`; rollback `alembic downgrade 0005` (drops the four intel tables and their data; it is re-fetchable). 0006 is not yet released, so it was edited in place (`cves.rejected`, index `ix_threat_indicators_active_category`); any dev DB already at 0006 must be downgraded to 0005 and upgraded again.
- Deferred: Postgres advisory lock for concurrent runs, pagination snapshot stability, scheduler (Celery/cron), AbuseIPDB/VirusTotal/Shodan/GreyNoise/OpenPhish/PhishTank/MITRE adapters, WHOIS/GeoIP enrichment, correlation and internal-sensor confidence, AI summaries/rule generation, custom customer feeds (Enterprise), raw-data storage, dashboard UI, stale-row purge, NVD first-run backfill.

## Postgres tests

By default tests use a per-test SQLite file. To run the whole suite (incl. `tests/test_migrations.py`) on Postgres, start it with `docker compose up -d postgres` from the repo root, then from this directory:

`SKYNET_TEST_DATABASE_URL=postgresql+psycopg://<POSTGRES_USER>:<POSTGRES_PASSWORD>@localhost:5432/<POSTGRES_DB> pytest`

Each test gets its own throwaway schema (via `search_path`), dropped afterwards; the database itself is not touched. CI runs this in the `postgres` job.
