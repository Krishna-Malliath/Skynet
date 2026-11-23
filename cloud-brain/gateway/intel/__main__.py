"""python -m gateway.intel run <feed|all>  (reads the same SKYNET_* env as the gateway).

`serve [--once]` is the scheduler loop (gateway.intel.scheduler); `run` is the manual entry point.
After the feeds, a recompute_stale pass decays the confidence of indicators not seen for 30 days
(never deletes). Exit code 1 if any feed failed or that pass failed.
Output never contains headers, keys or response bodies.
"""

import argparse
import logging
import os
import signal
import sys
import threading
from collections.abc import Callable
from types import FrameType
from typing import Any

from sqlalchemy import create_engine
from sqlalchemy.exc import SQLAlchemyError
from sqlalchemy.orm import Session, sessionmaker

from gateway.intel.feeds import FEEDS
from gateway.intel.ingest import recompute_stale, release_held, run
from gateway.intel.scheduler import serve
from gateway.preflight import enforce
from gateway.settings import Settings


def _handler(
    stop: threading.Event, factory: sessionmaker[Session]
) -> Callable[[int, FrameType | None], None]:
    def handle(signum: int, frame: FrameType | None) -> None:
        if stop.is_set():  # second signal: do not wait for the feed, free our leases and go
            release_held(factory)
            os._exit(1)
        # Event.set takes an internal lock; a handler runs in the main thread, so this could in
        # theory deadlock if the signal lands while that thread holds it. It is the only way to
        # wake stop.wait(), and the lock is held only for a few instructions.
        stop.set()

    return handle


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="python -m gateway.intel")
    sub = ap.add_subparsers(dest="cmd", required=True)
    sub.add_parser("run").add_argument("feed", choices=[*FEEDS, "all"])
    sub.add_parser("serve").add_argument("--once", action="store_true")
    args = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO)
    settings = Settings()  # required fields come from the environment
    enforce(settings)  # prod only: same boot gate as the gateway
    engine = create_engine(settings.database_url.get_secret_value())
    if args.cmd == "serve":
        old: dict[signal.Signals, Any] = {}
        try:
            factory = sessionmaker(engine, expire_on_commit=False)
            stop = threading.Event()
            # first SIGINT/SIGTERM: finish the current feed, exit 0; the second one forces exit 1
            for sig in (signal.SIGINT, signal.SIGTERM):
                old[sig] = signal.signal(sig, _handler(stop, factory))
            return serve(factory, settings, once=args.once, stop=stop)
        finally:
            for sig, prev in old.items():
                if prev is not None:  # None = installed from C, cannot be restored from Python
                    signal.signal(sig, prev)
            engine.dispose()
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
