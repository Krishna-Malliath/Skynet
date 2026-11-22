"""CLI: `python -m guard_post run [--once]` and `python -m guard_post verify-bundle <file>`."""

import argparse
import json
import logging
import os
import signal
import sys
import threading
from datetime import UTC, datetime
from pathlib import Path

from guard_post import state as st
from guard_post.agent import Agent
from guard_post.config import CONFIG_ENV, ConfigError, load_config
from guard_post.fetch import Fetcher
from guard_post.verify import BundleError, verify_bundle

MAX_FILE = 33_554_432


def _verify_file(config: Path, file: Path, min_seq: int | None) -> int:
    """Offline check of a saved /sensor/deploy/current response (or {bundle, signature})."""
    cfg = load_config(config)
    if file.stat().st_size > MAX_FILE:
        print("REJECTED: file too large")
        return 1
    try:
        d = json.loads(file.read_text(encoding="utf-8"))
        bundle, sig = d["bundle"], d["signature"]
    except (OSError, ValueError, KeyError, TypeError, RecursionError):
        print("REJECTED: unreadable file")
        return 1
    if min_seq is None:
        try:
            min_seq = st.load(cfg.state_path).min_seq
        except st.StateError:
            print("REJECTED: state file unreadable (pass --min-seq)")
            return 1
    try:
        now = datetime.now(UTC)
        verify_bundle(bundle, sig, cfg.active_keys(now), cfg.org_id, min_seq, now, cfg.node_limits)
    except BundleError as e:
        print(f"REJECTED: {e.label}")
        return 1
    print(f"OK: seq={bundle['seq']} kind={bundle['kind']} rules={len(bundle['rules'])}")
    return 0


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(prog="guard_post")
    ap.add_argument("--config", type=Path, default=os.environ.get(CONFIG_ENV))
    sub = ap.add_subparsers(dest="cmd", required=True)
    run = sub.add_parser("run")
    run.add_argument("--once", action="store_true")
    run.add_argument("--init", action="store_true", help="first install: no state, any rules file")
    vb = sub.add_parser("verify-bundle")
    vb.add_argument("file", type=Path)
    vb.add_argument("--min-seq", type=int, default=None)
    a = ap.parse_args(argv)
    logging.basicConfig(level=logging.INFO, format="%(asctime)s %(levelname)s %(message)s")
    for noisy in ("httpx", "httpcore"):  # their INFO lines carry full request URLs
        logging.getLogger(noisy).setLevel(logging.WARNING)
    if a.config is None:
        print("error: --config or GUARD_POST_CONFIG is required", file=sys.stderr)
        return 2
    try:
        if a.cmd == "verify-bundle":
            return _verify_file(a.config, a.file, a.min_seq)
        cfg = load_config(a.config)
        stop = threading.Event()
        for sig in (signal.SIGINT, signal.SIGTERM):
            signal.signal(sig, lambda *_: stop.set())
        fetcher = Fetcher(cfg)
        try:
            Agent(cfg, fetcher, init=a.init).run(stop, a.once)
        finally:
            fetcher.close()
    except (ConfigError, st.StateError) as e:
        print(f"error: {e}", file=sys.stderr)  # fixed labels only
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
