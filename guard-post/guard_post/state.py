"""Persistent agent state: one small JSON file, written crash-safe (temp file, fsync, rename).

min_seq only ever increases. A state file that exists but cannot be parsed is NOT treated as
empty (that would reopen replay of old bundles): the agent refuses to run until an operator
looks at it."""

import contextlib
import json
import logging
import os
import re
import sys
import tempfile
from dataclasses import asdict, dataclass, field, replace
from pathlib import Path
from typing import Any

from guard_post.config import unsafe_owner_or_mode

log = logging.getLogger("guard_post")

_SHA = re.compile(r"^[0-9a-f]{64}$")
_TS = re.compile(r"^[0-9]{4}-[0-9]{2}-[0-9]{2}T[0-9]{2}:[0-9]{2}:[0-9]{2}Z$")
_REASONS = frozenset(
    {"ok", "apachectl_test_failed", "verification_failed", "apply_failed", "health_check_failed",
     "other"}  # fmt: skip
)
MAX_PENDING = 8


class StateError(Exception):
    """Fixed label only."""


@dataclass(frozen=True)
class State:
    applied_seq: int = 0  # seq of the rules file in effect
    min_seq: int = 0  # highest seq ever applied: a bundle must be strictly newer
    last_good_seq: int = 0  # seq of the previous rules file kept as the on-disk copy (.lkg)
    bundle_sha256: str = ""  # of the applied bundle's canonical bytes
    file_sha256: str = ""  # of the rules file written for it
    max_issued_at: str = ""  # highest issued_at ever applied: the clock must not be behind it
    last_failed: str = ""  # "<seq>:<sha256 of the rejected response>": not retried until it changes
    pending_acks: list[dict[str, Any]] = field(default_factory=list)  # {seq, state, reason}


def atomic_write(path: Path, data: bytes, mode: int) -> None:
    """Write `data` to `path` so a crash leaves either the old or the new file, never a mix."""
    fd, tmp = tempfile.mkstemp(dir=path.parent, prefix=".gp-", suffix=".tmp")
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        os.chmod(tmp, mode)
        os.replace(tmp, path)
    except BaseException:
        with contextlib.suppress(OSError):
            os.unlink(tmp)
        raise
    fsync_dir(path.parent)


def fsync_dir(d: Path) -> None:
    if os.name == "nt":  # directories cannot be opened on Windows
        return
    fd = os.open(d, os.O_RDONLY)
    try:
        os.fsync(fd)
    finally:
        os.close(fd)


def _check(d: Any) -> State:
    ints = ("applied_seq", "min_seq", "last_good_seq")
    pend = d["pending_acks"]
    if (
        set(d) != set(asdict(State()))
        or not all(isinstance(d[k], int) and not isinstance(d[k], bool) and d[k] >= 0 for k in ints)
        or d["min_seq"] < d["applied_seq"]
        or not all(
            isinstance(d[k], str)
            for k in ("bundle_sha256", "file_sha256", "last_failed", "max_issued_at")
        )
        or not (not d["max_issued_at"] or _TS.fullmatch(d["max_issued_at"]))
        or not all(not d[k] or _SHA.fullmatch(d[k]) for k in ("bundle_sha256", "file_sha256"))
        or not isinstance(pend, list) or len(pend) > MAX_PENDING
        or not all(
            isinstance(a, dict) and set(a) == {"seq", "state", "reason"}
            and isinstance(a["seq"], int) and not isinstance(a["seq"], bool)
            and a["state"] in ("applied", "failed") and a["reason"] in _REASONS
            for a in pend
        )
    ):  # fmt: skip
        raise StateError("state_invalid")
    return State(**d)


def load(path: Path) -> State:
    """Missing file: a fresh state. Present but unreadable/invalid: StateError (fail closed)."""
    try:
        text = path.read_text(encoding="utf-8")
    except FileNotFoundError:
        return State()
    except (OSError, UnicodeError):
        raise StateError("state_unreadable") from None
    try:
        return _check(json.loads(text))
    except (ValueError, KeyError, TypeError, RecursionError):
        raise StateError("state_invalid") from None


def save(path: Path, new: State, old: State | None = None) -> State:
    """Persist `new`; min_seq is clamped so it can never go down."""
    old = old or State()
    disk = load(path)  # another writer (or a restored backup) may have moved min_seq on
    new = replace(new, min_seq=max(new.min_seq, old.min_seq, disk.min_seq, new.applied_seq))
    try:
        path.parent.mkdir(mode=0o700, parents=True, exist_ok=True)
        atomic_write(path, json.dumps(asdict(new), sort_keys=True).encode(), 0o600)
    except OSError:
        raise StateError("state_write_failed") from None
    return new


def secure_dir(d: Path) -> None:
    """POSIX: a state dir we own with any group/other bit is tightened to 0700 (logged once)."""
    if sys.platform == "win32":
        return
    try:
        s = os.stat(d)
        if s.st_uid == os.geteuid() and s.st_mode & 0o077:
            os.chmod(d, 0o700)
            log.warning("state_dir permissions tightened to 0700")
    except OSError:
        raise StateError("state_dir_unsafe") from None


def check_files(d: Path) -> None:
    """POSIX: existing lock/state/bundle files must belong to root or us, not group/world
    writable (a symlink fails: lstat shows mode 0777)."""
    if sys.platform == "win32":
        return
    for name in ("lock", "state.json", "bundle.json"):
        try:
            s = os.lstat(d / name)
        except FileNotFoundError:
            continue
        except OSError:
            raise StateError("state_dir_unsafe") from None
        if unsafe_owner_or_mode(s.st_mode, s.st_uid, os.geteuid(), False):
            raise StateError("state_dir_unsafe")


def acquire_lock(state_dir: Path) -> Any:
    """Exclusive, non-blocking lock on <state_dir>/lock for the life of the process (the OS drops
    it on exit or crash). Returns the open handle; keep it referenced. StateError if held."""
    state_dir.mkdir(mode=0o700, parents=True, exist_ok=True)
    secure_dir(state_dir)
    check_files(state_dir)
    fd = os.open(state_dir / "lock", os.O_RDWR | os.O_CREAT, 0o600)
    f = os.fdopen(fd, "a+b")  # held for the process lifetime
    try:
        if sys.platform == "win32":
            import msvcrt

            f.seek(0)
            msvcrt.locking(f.fileno(), msvcrt.LK_NBLCK, 1)
        else:
            import fcntl

            fcntl.flock(f.fileno(), fcntl.LOCK_EX | fcntl.LOCK_NB)
    except OSError:
        f.close()
        raise StateError("another_instance_running") from None
    return f
