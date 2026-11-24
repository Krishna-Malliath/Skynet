# SKYNET

A firewall and threat-detection product in early build: a cloud API that signs and rolls out WAF
rules, plus a small agent that applies them on a customer web server. Pre-release, not deployed,
unaudited. License: not chosen (TODO owner).

## Folders

- `cloud-brain/`: FastAPI cloud API, Postgres/Redis, Alembic migrations, demo web app, tests.
- `guard-post/`: agent that pulls, verifies and applies signed rule bundles (own README).
- `waf-prototype/`: NGINX + ModSecurity evidence for ADR-001 (runs in CI).
- `scripts/`: repo checks (`check_lock.py`: lockfile drift).
- `docs/`: overview, runbook, security, ADRs. `docs-pack/`: longer planning documents.

## Tests

```
cd cloud-brain && pip install -e ".[dev]" && python -m pytest -q
cd guard-post && pip install -e ".[dev]" -e ../cloud-brain && python -m pytest -q
python scripts/check_lock.py cloud-brain guard-post
```

Python 3.11 is required (the rule validator uses `re._parser`). Postgres tests need
`SKYNET_TEST_DATABASE_URL` (see `.github/workflows/ci.yml`).

## Demo

Fake data, local only: `docs/RUN_LOCALLY.md`.

## Docs

- `docs/PROJECT_OVERVIEW.md`: plain-English overview and risk register
- `docs/RUNBOOK.md`: backup, key rotation, incidents, upgrades
- `docs/SECURITY.md`: reporting, threat model, known gaps
- `docs/adr/`: ADR-001 to ADR-008

## Status

R-01..R-08 are decided but await owner sign-off, and some are unproven. No monitoring, alerting
or production deployment exists.
