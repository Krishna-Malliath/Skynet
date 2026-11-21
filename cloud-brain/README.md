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
- Per account (default 5 FAILED attempts / 15 min, `SKYNET_RATE_FAIL_LIMIT`, `SKYNET_RATE_FAIL_WINDOW_SECONDS`): keyed on an HMAC of the lowercased email (login) or the user id (mfa/setup). The slot is reserved atomically (INCR) BEFORE any credential is evaluated, so parallel guesses cannot all slip past a stale check, and given back (DECR) on success, so successful logins are never counted. Tradeoff: after the cap, even the correct password gets 429 until the window ends (otherwise the limiter is a guessing oracle), so someone who can reach the cap can lock a known email out for up to 15 min; the per-IP limit bounds how fast a single source can do that.
- Redis keys/values hold no raw emails, passwords or codes (IPs are stored as-is).
- One `auth.rate_limited` audit row per limit engagement (deduped by a short-TTL Redis key), not per rejected request.
- Fail closed: if Redis is unreachable these endpoints return a generic `503` (no audit row). OPEN decision: availability vs. brute-force safety.
- Client IP is the direct peer. `X-Forwarded-For` is honored only when the peer is inside `SKYNET_TRUSTED_PROXIES` (comma-separated CIDRs, default empty = never) and `SKYNET_TRUSTED_PROXY_HOPS=N` > 0 (N > 0 with no proxies fails startup): the Nth entry from the right is used, never the leftmost. IPv6 zone ids are stripped, `::ffff:a.b.c.d` is treated as IPv4, and IPv6 is keyed on its /64. Audit rows store the same resolved address (truncated to 45 chars). Proxy trust is OPEN in the docs.
- Tests use `fakeredis` (dev dependency); `create_app(settings, limiter)` accepts an injected limiter.

## Postgres tests

By default tests use a per-test SQLite file. To run the whole suite (incl. `tests/test_migrations.py`) on Postgres, start it with `docker compose up -d postgres` from the repo root, then from this directory:

`SKYNET_TEST_DATABASE_URL=postgresql+psycopg://<POSTGRES_USER>:<POSTGRES_PASSWORD>@localhost:5432/<POSTGRES_DB> pytest`

Each test gets its own throwaway schema (via `search_path`), dropped afterwards; the database itself is not touched. CI runs this in the `postgres` job.
