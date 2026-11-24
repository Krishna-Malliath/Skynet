"""ReDoS experiment: does ANY validator-accepted @rx shape get slow on libmodsecurity/PCRE in the
image, and do SecPcreMatchLimit/Recursion bound it? Results are DATA, not assertions; the only fatal
outcome is UNBOUNDED (see classify). Driven by run_prototype.py (docker exec / HTTP helpers passed in).
Rules are written straight into the mounted rules file (the validator is only used to ASSERT that every
shape is one it accepts); node limits are rewritten in the container's modsecurity.conf and reloaded."""

# ruff: noqa: S603, S607, E501
import time
from collections.abc import Callable
from pathlib import Path
from typing import Any

from gateway.rules.validate import check_regex

CONF = "/etc/nginx/modsec/modsecurity.conf"
PROD = {"match": 100000, "recursion": 10000}
CONFIGS = {  # name -> (match limit, recursion limit)
    "production": (PROD["match"], PROD["recursion"]),
    "very_high": (100_000_000, 100_000_000),
    "very_low": (1000, 100),
}
NOFILES_EXPERIMENT = 1_048_576  # raised so 1MB bodies reach the rules; the prod value is 131072
IN_SCOPE_MAX = 100_000  # largest size that the PRODUCTION body limits allow; 1MB is exploratory
SIZES = (10_000, 100_000, 1_000_000)
TIMEOUT = 20.0
BUDGET_SECONDS = 420.0  # whole experiment; remaining cells are recorded as skipped_budget
SLOW, UNBOUNDED_SECONDS = 1.0, 5.0
_ALT = "a+(?:" + "|".join(f"{chr(97 + i)}aaaaaaac" for i in range(16)) + ")"
# name -> (pattern, filler char, tail). The tail supplies the pattern's last required character
# without completing a match, so a required-char pre-check cannot reject the subject instantly.
SHAPES: dict[str, tuple[str, str, str]] = {
    "ctrl_literal": ("zzzzqqqq", "a", "cb"),
    "plus_bounded": ("a+a{0,8}a{0,8}a{0,2}aaaaaaab", "a", "cb"),
    "plus_bounded_anch": ("^a+a{0,8}a{0,8}a{0,2}aaaaaaab", "a", "cb"),
    "star_prod256": ("a*a{0,15}a{0,15}aaaaaaab", "a", "cb"),
    "star_prod256_anch": ("^a*a{0,15}a{0,15}aaaaaaab", "a", "cb"),
    "star_63_3": ("a*a{0,63}a{0,3}aaaaaaab", "a", "cb"),
    "bounded_only_256": ("a{0,15}a{0,15}aaaaaaab", "a", "cb"),
    "w_plus_bounded": (r"\w+\w{0,15}\w{0,15}foobarb", "a", "cb"),
    "w_plus_lit": (r"\w+foobarb", "a", "cb"),
    "s_plus_bounded": (r"\s+\s{0,15}\s{0,15}selectx", "+", "x"),  # '+' decodes to a space
    "s_plus_lit": (r"\s+selectx", "+", "x"),
    "dot_star": (".*a{0,15}a{0,15}aaaaaab", "a", "cb"),
    "alt16_prefix": (_ALT, "a", "xc"),
}


def classify(rows: list[dict[str, Any]]) -> dict[str, Any]:
    """Pure: rows -> redos_bound_status. Only rows with size <= IN_SCOPE_MAX count; 1MB is exploratory."""

    def slow(r: dict[str, Any], limit: float) -> bool:
        return r["outcome"] == "timeout" or (r["outcome"] == "done" and r["seconds"] > limit)

    def key(r: dict[str, Any]) -> tuple[str, int]:
        return r["shape"], r["size"]

    inscope = [r for r in rows if r["size"] <= IN_SCOPE_MAX]
    prod = {key(r): r for r in inscope if r["config"] == "production"}
    high = [r for r in inscope if r["config"] == "very_high" and slow(r, SLOW)]
    unbounded = [key(r) for r in prod.values() if slow(r, UNBOUNDED_SECONDS)]
    bounded = [
        key(r) for r in high
        if key(r) in prod and prod[key(r)]["outcome"] == "done"
        and prod[key(r)]["seconds"] <= UNBOUNDED_SECONDS
        and (prod[key(r)]["seconds"] < SLOW or prod[key(r)]["limit_log_lines"] > 0)
    ]  # fmt: skip
    expl = [key(r) for r in rows if r["size"] > IN_SCOPE_MAX and r["config"] == "production"
            and slow(r, UNBOUNDED_SECONDS)]  # fmt: skip
    if unbounded:
        status = "UNBOUNDED"
    elif not high:
        status = "NO_SLOW_SHAPE_FOUND"
    elif bounded:
        status = "PROVEN_BOUNDED"
    else:
        status = "INCONCLUSIVE_SLOW_UNDER_PRODUCTION"  # slow with high limits, 1-5s with prod, no log
    return {"redos_bound_status": status, "unbounded_cells": unbounded,
            "bounded_cells": bounded, "slow_with_high_limits": [key(r) for r in high],
            "exploratory_1mb_unbounded": expl}  # fmt: skip


def run_experiments(
    docker: str, container: str, rules_dir: Path, header: str,
    req: Callable[..., tuple[int, float]], sh: Callable[..., Any],
    wait_ready: Callable[[], bool], waf_port: int, evidence_cmd: str,
) -> dict[str, Any]:  # fmt: skip
    out: dict[str, Any] = {"rows": [], "restarts": 0, "diag": {}}
    rules_file = rules_dir / "skynet-rules.conf"
    ex = (docker, "exec", container)

    def shx(cmd: str) -> str:
        r = sh(*ex, "sh", "-c", cmd)
        return (r.stdout + r.stderr).strip()

    # PCRE build diagnostics: which library, JIT symbols, versions (informational)
    mod = "/usr/lib/nginx/modules/ngx_http_modsecurity_module.so"
    out["diag"] = {
        "nginx_V": sh(*ex, "nginx", "-V").stderr.strip()[:800],
        "ldd_module": shx(f"ldd {mod} | grep -iE 'pcre|modsec'"),
        "pkgs": shx("dpkg -l | grep -iE 'pcre|modsecurity' | tr -s ' ' | cut -d' ' -f2,3"),
        "jit_symbols": shx(
            f"for f in $(ldd {mod} | grep -iE 'modsec' | cut -d' ' -f3); do "
            "grep -a -o -E 'pcre2?_(jit_[a-z_]+|set_match_limit[a-z_]*|study)' $f | sort -u; done"
        ),
        "apt_modsec_policy": shx("apt-cache policy libmodsecurity3 2>/dev/null | head -3"),
    }
    print("----- PCRE diagnostics\n" + "\n".join(f"{k}: {v}" for k, v in out["diag"].items()))

    def set_limits(m: int, rec: int) -> None:
        shx(
            f"sed -i -E -e 's/^SecPcreMatchLimit .*/SecPcreMatchLimit {m}/' "
            f"-e 's/^SecPcreMatchLimitRecursion .*/SecPcreMatchLimitRecursion {rec}/' "
            f"-e 's/^SecRequestBodyNoFilesLimit .*/SecRequestBodyNoFilesLimit {NOFILES_EXPERIMENT}/' {CONF}"
        )

    def set_rule(i: int, pattern: str | None) -> None:
        body = header
        if pattern:
            body += f'SecRule ARGS "@rx {pattern}" "id:{1_000_100 + i},phase:2,pass,nolog,t:none"\n'
        rules_file.write_text(body, encoding="ascii")

    def reload() -> None:
        sh(*ex, "nginx", "-s", "reload")
        time.sleep(1.5)

    def restart() -> None:
        out["restarts"] += 1
        sh(docker, "restart", "-t", "1", container)
        if not wait_ready():
            print("WARN: nginx not ready after restart", flush=True)

    def healthy() -> bool:
        return req(waf_port, "/?q=ok", timeout=5)[0] == 200

    def limit_lines() -> int:
        return len(sh(*ex, "sh", "-c", evidence_cmd).stdout.splitlines())

    for name, (pat, _, _) in SHAPES.items():
        errs = check_regex(pat)
        out.setdefault("validator_accepts", {})[name] = not errs
        if errs:
            print(f"WARN: validator REJECTS shape {name}: {[e.code for e in errs]}", flush=True)
    t_start = time.monotonic()
    names = list(SHAPES)
    for cfg, (m, rec) in CONFIGS.items():
        set_limits(m, rec)
        shown = shx(f"grep -E '^SecPcreMatch|^SecRequestBodyNoFiles' {CONF}")
        out.setdefault("conf_in_effect", {})[cfg] = shown.splitlines()
        for i, name in enumerate(names):
            pat, fill, tail = SHAPES[name]
            if not out["validator_accepts"][name]:
                continue
            set_rule(i, pat)
            reload()
            timed_out = False
            for size in SIZES:
                row: dict[str, Any] = {"config": cfg, "shape": name, "size": size, "seconds": 0.0,
                                       "status": 0, "limit_log_lines": 0, "outcome": "done"}  # fmt: skip
                if time.monotonic() - t_start > BUDGET_SECONDS:
                    row["outcome"] = "skipped_budget"
                elif timed_out:
                    row["outcome"] = "skipped_after_timeout"
                else:
                    body = "q=" + fill * (size - 2 - len(tail)) + tail
                    before = limit_lines()
                    st, secs = req(waf_port, "/", "POST",
                                   {"Content-Type": "application/x-www-form-urlencoded"}, body,
                                   timeout=TIMEOUT)  # fmt: skip
                    row.update(status=st, seconds=round(secs, 3),
                               limit_log_lines=limit_lines() - before)  # fmt: skip
                    if st == 0 and secs >= TIMEOUT - 0.5:
                        row["outcome"] = "timeout"
                        timed_out = True
                    elif st == 0:
                        row["outcome"] = "conn_error"
                out["rows"].append(row)
                print(f"exp {cfg:10} {name:18} {size:8} {row['outcome']:9} {row['status']} "
                      f"{row['seconds']}s limit_log={row['limit_log_lines']}", flush=True)  # fmt: skip
            if timed_out or not healthy():  # a stuck worker may spin: start from a clean node
                restart()
                row_ok = healthy()
                out.setdefault("restart_log", []).append(
                    {"config": cfg, "shape": name, "healthy_after": row_ok})  # fmt: skip
    # restore the production node config and an empty rule set
    set_limits(PROD["match"], PROD["recursion"])
    shx(f"sed -i -E 's/^SecRequestBodyNoFilesLimit .*/SecRequestBodyNoFilesLimit 131072/' {CONF}")
    set_rule(0, None)
    restart()
    out["healthy_at_end"] = healthy()
    out["elapsed_seconds"] = round(time.monotonic() - t_start, 1)
    out.update(classify(out["rows"]))
    return out


def table(rows: list[dict[str, Any]]) -> str:
    """Markdown: one line per shape x size, seconds under production / very_high / very_low."""
    cell: dict[tuple[str, int], dict[str, str]] = {}
    for r in rows:
        v = r["outcome"] if r["outcome"] != "done" else f"{r['seconds']}s"
        if r["limit_log_lines"] > 0:
            v += "*"
        cell.setdefault((r["shape"], r["size"]), {})[r["config"]] = v
    lines = ["| shape | body bytes | production | very_high | very_low |", "|---|---|---|---|---|"]
    for (shape, size), c in cell.items():
        lines.append(f"| {shape} | {size} | {c.get('production', '-')} | "
                     f"{c.get('very_high', '-')} | {c.get('very_low', '-')} |")  # fmt: skip
    return "\n".join(lines) + "\n\n`*` = a PCRE-limit line appeared in the nginx/audit log.\n"
