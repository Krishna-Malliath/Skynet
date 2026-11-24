"""Fail if a requirements.txt no longer pins every pyproject runtime dependency with ==  and hashes.

Cheap drift check (no network): `python scripts/check_lock.py cloud-brain guard-post`.
shortcut: checks presence/pin/hash only, not that versions satisfy pyproject specifiers or that
nothing extra is locked; rerun pip-compile when this fails.
"""

import re
import sys
import tomllib
from pathlib import Path


def norm(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def dep_name(spec: str) -> str:
    m = re.match(r"\s*([A-Za-z0-9][A-Za-z0-9._-]*)", spec)
    if not m:
        raise ValueError(f"unparseable dependency: {spec!r}")
    return norm(m.group(1))


def locked(text: str) -> dict[str, bool]:
    """name -> has at least one --hash, for every `name==version` entry."""
    out: dict[str, bool] = {}
    for block in re.split(r"\n(?=\S)", text.replace("\\n", " ")):
        m = re.match(r"([A-Za-z0-9][A-Za-z0-9._-]*)(\[[^\]]*\])?==\S+", block)
        if m:
            out[norm(m.group(1))] = "--hash=sha256:" in block
    return out


def check(folder: Path) -> list[str]:
    deps = tomllib.loads((folder / "pyproject.toml").read_text("utf-8"))["project"]["dependencies"]
    lock = locked((folder / "requirements.txt").read_text("utf-8"))
    errs = []
    for d in map(dep_name, deps):
        if d not in lock:
            errs.append(f"{folder}: {d} not pinned with == in requirements.txt")
        elif not lock[d]:
            errs.append(f"{folder}: {d} has no --hash in requirements.txt")
    return errs


if __name__ == "__main__":
    problems = [e for f in sys.argv[1:] for e in check(Path(f))]
    print("\n".join(problems) or "lockfiles ok")
    sys.exit(1 if problems else 0)
