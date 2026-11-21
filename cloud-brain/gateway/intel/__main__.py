"""python -m gateway.intel run <feed|all>  (reads the same SKYNET_* env as the gateway).

shortcut: manual/cron entry point only; scheduling via Celery or cron comes later.
After the feeds, a recompute_stale pass decays the confidence of indicators not seen for 30 days
(never deletes). Exit code 1 if any feed failed or that pass failed.
Output never contains headers, keys or response bodies.
"""

import argparse
import logging
import sys

from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import sessionmaker

from gateway.intel.feeds import FEEDS
from gateway.intel.ingest import recompute_stale, run
from gateway.settings import Settings


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m gateway.intel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run").add_argument("feed", choices=[*FEEDS, "all"])
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    settings = Settings()  # required fields come from the environment
    engine = create_engine(settings.database_url.get_secret_value())
    try:
        names = list(FEEDS) if args.feed == "all" else [args.feed]
        factory = sessionmaker(engine, expire_on_commit=False)
        results = run(factory, settings, names)
        try:
            stale: int | None = recompute_stale(factory)
        except SQLAlchemyError:
            stale = None  # fixed label only: never the exception text
    finally:
        engine.dispose()
    for r in results:
        print(f"{r.feed}: {'ok' if r.ok else 'FAILED'} rows={r.rows} {r.error or ''}".strip())
    print(f"recompute_stale: {'FAILED (database error)' if stale is None else f'updated={stale}'}")
    return 0 if stale is not None and all(r.ok for r in results) else 1


if __name__ == "__main__":
    sys.exit(main())
