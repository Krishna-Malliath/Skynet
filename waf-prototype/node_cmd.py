"""validate_cmd / reload_cmd for the containerised node (stdlib only; guard-post runs it with a
minimal environment). `validate <candidate>`: `nginx -t` on a copy of the LIVE nginx.conf that
includes the candidate rules file instead of the live one. `reload`: `nginx -s reload`.
usage: node_cmd.py <docker> validate <file> | node_cmd.py <docker> reload"""

# ruff: noqa: S404, S603
import subprocess
import sys
from pathlib import Path

CONTAINER = "skynet-waf"
MOUNT = "/etc/nginx/modsec/skynet"  # host rules dir, bind-mounted read-only
LIVE_CONF = "/etc/nginx/nginx.conf"
LIVE_MAIN = "/etc/nginx/modsec/main.conf"


def _exec(docker: str, *args: str) -> subprocess.CompletedProcess[str]:
    return subprocess.run(
        [docker, "exec", CONTAINER, *args], capture_output=True, text=True, timeout=60, check=False
    )


def validate(docker: str, cand: Path) -> int:
    live = _exec(docker, "cat", LIVE_CONF)
    if live.returncode != 0 or LIVE_MAIN not in live.stdout:
        return 2
    main_c, conf_c = cand.parent / ".cand-main.conf", cand.parent / ".cand-nginx.conf"
    try:
        main_c.write_text(
            "Include /etc/nginx/modsec/modsecurity.conf\n"
            f"Include {MOUNT}/{cand.name}\n"
            "Include /etc/nginx/modsec/pcre-guard.conf\n",
            encoding="ascii",
        )
        new = live.stdout.replace(LIVE_MAIN, f"{MOUNT}/{main_c.name}")
        conf_c.write_text(new, encoding="ascii")
        return _exec(docker, "nginx", "-t", "-c", f"{MOUNT}/{conf_c.name}").returncode
    finally:
        main_c.unlink(missing_ok=True)
        conf_c.unlink(missing_ok=True)


def main(argv: list[str]) -> int:
    if len(argv) == 3 and argv[2] == "reload":
        return _exec(argv[1], "nginx", "-s", "reload").returncode
    if len(argv) == 4 and argv[2] == "validate":
        return validate(argv[1], Path(argv[3]))
    return 64


if __name__ == "__main__":
    sys.exit(main(sys.argv))
