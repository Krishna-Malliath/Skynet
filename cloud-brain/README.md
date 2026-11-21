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
