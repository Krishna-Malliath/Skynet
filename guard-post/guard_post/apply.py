"""Apply a verified bundle to the ModSecurity include file, atomically, keeping the previous file.

Order: write candidate (temp file, same dir, fsync) -> validate command on the candidate ->
copy the current file to `<rules>.lkg` -> atomic rename -> reload command. A failed validate
removes the candidate; a failed reload restores the previous file and reloads again. Commands come
from config only, run as an argv list WITHOUT a shell; nothing from the bundle reaches them.
"""

import contextlib
import hashlib
import logging
import os
import signal
import subprocess  # noqa: S404 - argv only, from config
import sys
import tempfile
from collections.abc import Mapping
from pathlib import Path
from typing import Any, Literal

from guard_post.config import Config
from guard_post.state import atomic_write, fsync_dir

log = logging.getLogger("guard_post")
Reason = Literal["apachectl_test_failed", "apply_failed", "health_check_failed", "other"]
HEADER = "# SKYNET guard-post managed file. Do not edit: it is rewritten on every deployment.\n"


class ApplyError(Exception):
    def __init__(self, reason: Reason) -> None:
        super().__init__(reason)
        self.reason: Reason = reason


def sha256_file(path: Path) -> str:
    try:
        return hashlib.sha256(path.read_bytes()).hexdigest()
    except FileNotFoundError:
        return ""


def lkg_path(cfg: Config) -> Path:
    return cfg.rules_path.with_name(cfg.rules_path.name + ".lkg")


def render(manifest: Mapping[str, Any]) -> str:
    """The include file text. Only `modsecurity` rules are written (dns_block needs a resolver
    integration that does not exist); each body is a validated single printable-ASCII line."""
    kind, seq = manifest["kind"], manifest["seq"]
    lines = [r["body"] for r in manifest["rules"] if r["type"] == "modsecurity"]
    if kind != "killswitch" and not lines:
        raise ApplyError("other")  # never write an empty rules file for a non-killswitch bundle
    if kind == "killswitch":
        log.warning("KILLSWITCH bundle seq=%d: applying an EMPTY rules file", seq)
    head = HEADER + f"# seq={seq} kind={kind} rules={len(lines)}\n"
    return head + "".join(x + "\n" for x in lines)


def _child_env() -> dict[str, str]:
    """Minimal explicit environment: no inherited secrets (the sensor key may be in ours)."""
    if sys.platform == "win32":
        return {"SYSTEMROOT": os.environ.get("SYSTEMROOT", ""), "PATH": ""}
    return {"PATH": "/usr/sbin:/usr/bin:/sbin:/bin"}


def run_cmd(argv: tuple[str, ...], timeout: float) -> bool:
    """True on exit code 0. Never a shell; no output kept (it could echo anything); own session
    so a timeout kills the whole process group."""
    try:
        p = subprocess.Popen(  # noqa: S603 - argv from config, shell=False
            list(argv), shell=False, stdin=subprocess.DEVNULL, stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL, env=_child_env(),
            start_new_session=sys.platform != "win32",
        )  # fmt: skip
    except (OSError, subprocess.SubprocessError):
        log.error("command failed to run")
        return False
    try:
        rc = p.wait(timeout)
    except subprocess.TimeoutExpired:
        log.error("command timed out")
        if sys.platform != "win32":
            with contextlib.suppress(OSError):
                os.killpg(p.pid, signal.SIGKILL)
        else:
            p.kill()
        p.wait()
        return False
    if rc != 0:
        log.error("command exited with code %d", rc)
    return rc == 0


def _reload(cfg: Config) -> bool:
    return run_cmd(cfg.reload_cmd, cfg.command_timeout)


def restore(cfg: Config) -> bool:
    """Put the last-known-good copy back and reload. True if both worked."""
    try:
        atomic_write(cfg.rules_path, lkg_path(cfg).read_bytes(), cfg.file_mode)
    except OSError:
        log.error("restore of the last-known-good file failed")
        return False
    return _reload(cfg)


def apply_rules(cfg: Config, text: str) -> str:
    """Returns the sha256 of the new file. Raises ApplyError; the previous file stays live."""
    out = cfg.rules_path
    data = text.encode("ascii")
    try:
        out.parent.mkdir(parents=True, exist_ok=True)
        fd, tmp_name = tempfile.mkstemp(dir=out.parent, prefix=".gp-rules-", suffix=".new")
    except OSError:
        raise ApplyError("apply_failed") from None
    tmp = Path(tmp_name)
    replaced = False
    try:
        with os.fdopen(fd, "wb") as f:
            f.write(data)
            f.flush()
            os.fsync(f.fileno())
        cmd = tuple(str(tmp) if a == "{file}" else a for a in cfg.validate_cmd)
        if cmd and not run_cmd(cmd, cfg.command_timeout):  # candidate is still 0600 (mkstemp)
            raise ApplyError("apachectl_test_failed")
        os.chmod(tmp, cfg.file_mode)  # only after validate: nothing else could read it earlier
        # A missing file is baselined as "no SKYNET rules" so there is always something to restore.
        prev = out.read_bytes() if out.exists() else HEADER.encode()
        atomic_write(lkg_path(cfg), prev, cfg.file_mode)
        os.replace(tmp, out)
        replaced = True
        fsync_dir(out.parent)
    except OSError:
        if replaced:  # the new file is live but we cannot vouch for it: put the old one back
            restore(cfg)
        raise ApplyError("apply_failed") from None
    finally:
        with contextlib.suppress(OSError):
            tmp.unlink()
    if not _reload(cfg):
        log.error("reload failed: restoring the previous rules")
        restore(cfg)
        raise ApplyError("health_check_failed")
    return hashlib.sha256(data).hexdigest()
