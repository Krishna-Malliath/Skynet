# SKYNET Cloud Brain

Currently only the `gateway/` service (FastAPI): `/healthz`, `/readyz`.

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
- Required env (no defaults, app refuses to start without them): `SKYNET_JWT_SECRET` (>= 32 chars), `SKYNET_DATABASE_URL`, `SKYNET_MFA_ENCRYPTION_KEY` (Fernet key, see `../.env.example`).
- Roles: `admin`, `operator`, `viewer`. Use `require_role(...)` for role checks and `get_scope` / `TenantScope.select(Model)` for every tenant-owned query.
- Migrations: `SKYNET_DATABASE_URL=... alembic upgrade head` (from this directory); rollback with `alembic downgrade base`.
- No registration/seed yet: create the first org and user out of band (hash with `gateway.security.hash_password`).
- Tests use SQLite; tenant isolation still needs a run on real Postgres. Postgres needs a driver (e.g. `psycopg`) installed.

## MFA and assets (Increment 1, unit 2)

- TOTP MFA: `POST /auth/mfa/setup` (returns the provisioning URI once; secret stored Fernet-encrypted, not yet active), `POST /auth/mfa/verify {code}` (enables MFA). With MFA on, `POST /auth/login` returns `{mfa_required, mfa_token}` (5 min, not usable as a bearer); finish with `POST /auth/login/mfa {mfa_token, code}`. A code is accepted once (replay-protected per time step).
- Not yet: backup codes, MFA disable/reset, key rotation, rate limiting. Losing `SKYNET_MFA_ENCRYPTION_KEY` invalidates all MFA enrollments.
- Assets (tenant-scoped): `POST /assets` (admin/operator; returns `sensor_key` once, only its sha256 is stored), `GET /assets`, `GET /assets/{id}`, `PATCH /assets/{id}` (name/config/is_active). Other tenants' ids return 404. No delete.
- Migration 0002: `alembic upgrade head`; rollback `alembic downgrade 0001` (drops assets and MFA enrollments).
