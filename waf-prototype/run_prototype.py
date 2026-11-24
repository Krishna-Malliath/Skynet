"""R-01 prototype: ModSecurity v3 in-process in NGINX is the only inspector; guard-post is a
control-plane sidecar. Needs Docker. Run from the repo root after
`pip install -e "cloud-brain[dev]" -e "guard-post[dev]"`:  python waf-prototype/run_prototype.py
Writes waf-prototype/results.json (and $GITHUB_STEP_SUMMARY when set). Exit 1 if any check fails.
Latency numbers from a shared runner are INDICATIVE ONLY. No secrets are used or printed."""

# ruff: noqa: S404, S603, S607, E402, I001
import http.client
import json
import os
import shutil
import statistics
import subprocess
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

HERE = Path(__file__).resolve().parent
sys.path.insert(0, str(HERE))

import experiments
import telemetry_proof
import render_rules
from node_cmd import CONTAINER

from guard_post.apply import HEADER, ApplyError, apply_rules
from guard_post.verify import NODE_LIMITS

IMAGE = "skynet-waf-proto:ci"
BASES = ("debian:bookworm-slim", "ubuntu:22.04")  # tried in order
WAF, BASE = 18080, 18090  # host ports: ModSecurity on / off
N_LAT, N_WARM, N_BENIGN = 300, 30, 20
# q=<value> so ARGS sees a value. The trailing "cb" gives the regex's required last char 'b' (so a
# required-char pre-check cannot reject the subject instantly) without ever forming "aaaaaaab".
REDOS_BODY = "q=" + "a" * 100_000 + "cb"  # under SecRequestBodyNoFilesLimit (131072)
EVIDENCE = (
    "cat /var/log/nginx/error.log /var/log/nginx/modsec_audit.log 2>/dev/null"
    " | grep -iE 'PCRE limits exceeded|MSC_PCRE_LIMITS_EXCEEDED|match limit|Rule processing failed'"
    " ; true"
)
REDOS_MAX_SECONDS = 10.0
results: dict[str, Any] = {"checks": [], "latency_ms": {}, "notes": {}}
failed = False


def check(name: str, ok: bool, detail: str = "", fatal: bool = True) -> None:
    """A non-fatal check that does not pass is a WARN and never fails the run."""
    global failed
    status = "PASS" if ok else ("FAIL" if fatal else "WARN")
    failed |= status == "FAIL"
    results["checks"].append({"name": name, "ok": ok, "status": status, "detail": detail})
    print(f"[{status}] {name} {detail}", flush=True)


def sh(*args: str, timeout: float = 300) -> subprocess.CompletedProcess[str]:
    return subprocess.run(args, capture_output=True, text=True, timeout=timeout, check=False)


def req(
    port: int,
    path: str = "/",
    method: str = "GET",
    headers: dict[str, str] | None = None,
    body: str | None = None,
    timeout: float = 30,
) -> tuple[int, float]:
    """(status, seconds); status 0 on a connection error or timeout."""
    t0 = time.perf_counter()
    try:
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=timeout)
        c.request(method, path, body=body, headers=headers or {})
        r = c.getresponse()
        r.read()
        c.close()
        return r.status, time.perf_counter() - t0
    except (OSError, http.client.HTTPException):
        return 0, time.perf_counter() - t0


def build_image(docker: str) -> str:
    for base in BASES:
        r = sh(docker, "build", "--build-arg", f"BASE={base}", "-t", IMAGE, str(HERE), timeout=900)
        if r.returncode == 0:
            return base
        print(f"image build failed on {base}:\n{r.stderr[-1500:]}", flush=True)
    raise SystemExit("could not build the NGINX+ModSecurity image on any base")


def wait_ready() -> bool:
    for _ in range(60):
        if req(WAF, timeout=2)[0] == 200 and req(BASE, timeout=2)[0] == 200:
            return True
        time.sleep(0.5)
    return False


def pct(xs: list[float], p: float) -> float:
    s = sorted(xs)
    return s[min(len(s) - 1, int(p * len(s)))]


def stats(xs: list[float]) -> dict[str, float]:
    return {
        "p50": round(pct(xs, 0.5), 3),
        "p95": round(pct(xs, 0.95), 3),
        "mean": round(statistics.fmean(xs), 3),
    }


def functional(label: str) -> None:
    """benign -> 200; SQLi in ARGS, path rule, blocked IP -> 403."""
    attacks = {
        "sqli_args": ("/?id=1+union+select+password+from+users", {}),
        "path_rule": ("/admin/panel", {}),
        "blocked_ip": ("/?q=hello", {"X-Forwarded-For": "45.33.32.156"}),
    }
    codes = [req(WAF, f"/?q=hello{i}")[0] for i in range(N_BENIGN)]
    codes.append(req(WAF, "/?q=hello", headers={"X-Forwarded-For": "203.0.113.9"})[0])
    check(f"{label}: {len(codes)} benign requests -> 200", set(codes) == {200}, str(set(codes)))
    for name, (path, hdr) in attacks.items():
        st, _ = req(WAF, path, headers=hdr)
        check(f"{label}: {name} -> 403", st == 403, f"got {st}")


def limits_in_conf() -> dict[str, int]:
    out: dict[str, int] = {}
    for line in (HERE / "modsec" / "modsecurity.conf").read_text().splitlines():
        parts = line.split()
        if len(parts) == 2 and parts[0] in NODE_LIMITS:
            out[parts[0]] = int(parts[1])
    return out


def run(docker: str, node: render_rules.Node, rules_dir: Path) -> None:
    r = sh(docker, "run", "-d", "--name", CONTAINER, "-p", f"127.0.0.1:{WAF}:8080",
           "-p", f"127.0.0.1:{BASE}:8090", "-v", f"{rules_dir}:/etc/nginx/modsec/skynet:ro",
           IMAGE)  # fmt: skip
    check("container started", r.returncode == 0, r.stderr[-300:])
    if r.returncode != 0:
        return
    if not wait_ready():
        check("nginx ready", False, sh(docker, "logs", CONTAINER).stderr[-1500:])
        return
    check("nginx ready with empty SKYNET rules", True)
    t = sh(docker, "exec", CONTAINER, "nginx", "-t")
    check("nginx -t passes on the baseline config", t.returncode == 0, t.stderr[-300:])

    # 1. deploy through the real agent; functional behaviour
    d = node.deploy([1, 2, 3])
    check("agent applied bundle seq=1 (verify, render, nginx -t, swap, reload)",
          d == "ok" and node.applied_seq == 1, f"detail={d}")  # fmt: skip
    ack = {"seq": 1, "state": "applied", "reason": "ok"}
    check("ack applied/ok sent", node.acks[-1:] == [ack], str(node.acks[-1:]))
    time.sleep(1)  # reload is asynchronous: let the new workers take over
    functional("modsec ON")
    base_codes = [
        req(BASE, p, headers=h)[0]
        for p, h in (
            ("/?id=1+union+select+password+from+users", {}),
            ("/admin/panel", {}),
            ("/?q=x", {"X-Forwarded-For": "45.33.32.156"}),
        )
    ]
    check("baseline (ModSecurity off) lets the same attacks through", base_codes == [200] * 3,
          str(base_codes))  # fmt: skip

    # 2. latency, interleaved so drift hits both equally
    on: list[float] = []
    off: list[float] = []
    for i in range(N_WARM + N_LAT):
        a, ta = req(WAF, f"/?q=item{i}&page=2")
        b, tb = req(BASE, f"/?q=item{i}&page=2")
        if a != 200 or b != 200:
            check("latency loop saw only 200s", False, f"{a}/{b} at {i}")
            break
        if i >= N_WARM:
            on.append(ta * 1000)
            off.append(tb * 1000)
    if len(on) == N_LAT:
        results["latency_ms"] = {
            "requests": N_LAT,
            "modsec_on": stats(on),
            "modsec_off": stats(off),
            "overhead_p50": round(pct(on, 0.5) - pct(off, 0.5), 3),
            "overhead_p95": round(pct(on, 0.95) - pct(off, 0.95), 3),
            "rules": 3,
            "caveat": "shared CI runner, loopback, indicative only",
        }
    check("latency measured", len(on) == N_LAT, json.dumps(results["latency_ms"]))

    # 3. ReDoS-shaped but validator-accepted rule: bounded by SecPcreMatchLimit
    d = node.deploy([1, 2, 3, 4])
    check("agent applied bundle seq=2 (adds ReDoS-shaped rule)",
          d == "ok" and node.applied_seq == 2, f"detail={d}")  # fmt: skip
    time.sleep(1)
    form = {"Content-Type": "application/x-www-form-urlencoded"}

    def guard_hits() -> int:
        """Lines in the nginx error log / audit log that show a PCRE limit (tolerant match)."""
        out = sh(docker, "exec", CONTAINER, "sh", "-c", EVIDENCE)
        return len(out.stdout.splitlines())

    # 3a. control: POST bodies ARE inspected, also a 100KB one (rule 1 is a plain @rx on ARGS)
    st, _ = req(WAF, "/", "POST", form, "q=1+union+select+2")
    check("control: small POST body with SQLi -> 403 (body is scanned)", st == 403, f"got {st}")
    st, _ = req(WAF, "/", "POST", form, "z=" + "a" * 100_000 + "&q=union+select+1")
    check("control: 100KB POST body with SQLi at the end -> 403", st == 403, f"got {st}")
    # 3b. same rule, SHORT all-'a' body: the regex runs, stays under the limit, nothing is logged
    st, secs = req(WAF, "/", "POST", form, "q=" + "a" * 10)
    ok = st == 200 and guard_hits() == 0
    check("short body on the ReDoS rule -> 200, no PCRE-limit log", ok, f"{st} {secs:.3f}s")
    # 3c. pathological body. With NO limit this is catastrophic: one unbounded + three bounded
    # repeats on an all-'a' subject (no 'b') costs ~N*243 steps per start position. Python re,
    # same pattern: 800 chars 1.2s, 1600 chars 4.9s (quadratic); 100000 chars would take hours.
    before = guard_hits()
    st, secs = req(WAF, "/", "POST", form, REDOS_BODY, timeout=REDOS_MAX_SECONDS * 3)
    hits = guard_hits() - before
    results["notes"]["redos_request"] = {
        "status": st,
        "seconds": round(secs, 3),
        "pcre_limit_log_lines": hits,
    }
    ok = st == 200 and secs < REDOS_MAX_SECONDS
    check("ReDoS body: ends < 10s with 200 (fail-open on match limit), no hang", ok,
          f"{st} {secs:.3f}s")  # fmt: skip
    # UNPROVEN, not fatal: CI showed no PCRE-limit log line, so it is not known that the limit
    # (rather than a regex optimisation or JIT) is what ended this request quickly.
    results["redos_limit_proven"] = hits >= 1
    check("UNPROVEN: ModSecurity logged the PCRE limit being hit", hits >= 1,
          f"{hits} line(s)", fatal=False)  # fmt: skip
    st2, _ = req(WAF, "/?q=after", timeout=5)
    check("nginx still serves right after the ReDoS request", st2 == 200, f"got {st2}")
    # 3d. a request that definitely matches rule 4 (7 'a' + 'a+' + 'b'): proves the rule is
    # loaded and evaluated on ARGS:q (fatal), and times a non-pathological match.
    st, secs = req(WAF, "/", "POST", form, "q=" + "a" * 8 + "b")
    check("rule 4 matches ARGS:q 'aaaaaaaab' -> 403 (loaded and evaluated)", st == 403,
          f"{st} {secs:.3f}s")  # fmt: skip
    # 3e. evidence for the next run: repeat the pathological request with the debug log on.
    debug_conf = rules_dir / "debug.conf"
    debug_conf.write_text(
        "SecDebugLog /var/log/nginx/modsec_debug.log\nSecDebugLogLevel 5\n", encoding="ascii"
    )
    sh(docker, "exec", CONTAINER, "nginx", "-s", "reload")
    time.sleep(2)
    st, secs = req(WAF, "/", "POST", form, REDOS_BODY, timeout=REDOS_MAX_SECONDS * 3)
    dbg = sh(
        docker, "exec", CONTAINER, "sh", "-c",
        "grep -iE 'id \"?1000004|Executing operator|PCRE|Rule returned|limit' "
        "/var/log/nginx/modsec_debug.log | cut -c1-300 | tail -n 60",
    ).stdout  # fmt: skip
    results["notes"]["redos_debug_second_run"] = {
        "status": st, "seconds": round(secs, 3), "debug_lines": dbg.splitlines()
    }  # fmt: skip
    print(f"----- debug log (rule 4 / PCRE) for the second ReDoS run: {st} {secs:.3f}s\n{dbg}")
    debug_conf.write_text("# debug off\n", encoding="ascii")
    sh(docker, "exec", CONTAINER, "nginx", "-s", "reload")
    time.sleep(2)
    st, _ = req(WAF, "/?q=after-debug", timeout=5)
    check("nginx serves after the debug-log run", st == 200, f"got {st}")

    # 4. an invalid candidate never reaches the live file (real agent apply path)
    live = node.file_sha()
    try:
        apply_rules(node.cfg, HEADER + "SecRuleBogusDirective on\n")
        check("invalid candidate refused by nginx -t", False, "no error raised")
    except ApplyError as e:
        ok = e.reason == "apachectl_test_failed"
        check("invalid candidate refused by nginx -t", ok, e.reason)
    check("live rules file unchanged after the refused candidate", node.file_sha() == live)
    functional("after refused candidate")

    # 5. a failed reload (file broken behind the agent's back) keeps the last-good config running
    good = node.rules_path.read_bytes()
    node.rules_path.write_bytes(good + b"SecRuleBogusDirective on\n")
    t = sh(docker, "exec", CONTAINER, "nginx", "-t")
    check("nginx -t fails on a broken live rules file", t.returncode != 0, t.stderr[-200:])
    sh(docker, "exec", CONTAINER, "nginx", "-s", "reload")  # exit 0 even if the reload fails
    time.sleep(3)
    log = sh(docker, "exec", CONTAINER, "cat", "/var/log/nginx/error.log").stdout
    results["notes"]["emerg_logged_on_failed_reload"] = "[emerg]" in log
    functional("after FAILED reload (old workers keep serving)")
    node.rules_path.write_bytes(good)
    sh(docker, "exec", CONTAINER, "nginx", "-s", "reload")
    time.sleep(2)
    functional("after restore")

    # 6. telemetry: informational only (the audit write is synchronous and in-process)
    wc = sh(docker, "exec", CONTAINER, "sh", "-c", "wc -l < /var/log/nginx/modsec_audit.log")
    results["notes"]["audit_log_json_lines"] = wc.stdout.strip()
    # 6b. M1 proof: real telemetry reader/spool/sender on the container's audit log
    telemetry_proof.run(docker, CONTAINER, node.cfg, WAF, req, sh, check, results)

    # 7. ReDoS experiment (data, not assertions; fatal only if UNBOUNDED). Runs last: it rewrites
    # the node limits and the rules file, then restores production limits.
    exp = experiments.run_experiments(
        docker, CONTAINER, rules_dir, HEADER, req, sh, wait_ready, WAF, EVIDENCE
    )
    results["experiments"] = exp
    results["redos_bound_status"] = exp["redos_bound_status"]
    print(experiments.table(exp["rows"]))
    check("nginx healthy after the ReDoS experiments", exp["healthy_at_end"])
    check(
        "ReDoS experiment: no accepted shape is UNBOUNDED under production limits",
        exp["redos_bound_status"] != "UNBOUNDED", str(exp["unbounded_cells"]),
    )  # fmt: skip


def finish(docker: str) -> int:
    ex = (docker, "exec", CONTAINER)
    results["notes"]["nginx_version"] = sh(*ex, "nginx", "-v").stderr.strip()
    dpkg = "dpkg -l 'libmodsecurity*' | grep '^ii' | tr -s ' ' | cut -d' ' -f2,3"
    results["notes"]["modsec_lib"] = sh(*ex, "sh", "-c", dpkg).stdout.strip()
    if failed:
        print(sh(docker, "logs", "--tail", "40", CONTAINER).stderr[-3000:])
        for logf in ("/var/log/nginx/error.log", "/var/log/nginx/modsec_audit.log"):
            tail = sh(*ex, "tail", "-n", "30", logf)
            print(f"----- last 30 lines of {logf}")
            print((tail.stdout or tail.stderr)[-6000:])
        print("----- PCRE/limit evidence lines")
        print(sh(*ex, "sh", "-c", EVIDENCE).stdout[-3000:])
    sh(docker, "rm", "-f", CONTAINER)
    results["passed"] = not failed
    (HERE / "results.json").write_text(json.dumps(results, indent=2) + "\n", encoding="utf-8")
    lat = results["latency_ms"]
    rows = "\n".join(f"| {c['status']} | {c['name']} |" for c in results["checks"])
    md = f"## WAF prototype (R-01)\n\n| result | check |\n|---|---|\n{rows}\n\n"
    status = results.get("redos_bound_status", "NOT_RUN")
    md += f"### redos_bound_status: **{status}**\n\n"
    exp = results.get("experiments")
    if exp:
        md += experiments.table(exp["rows"]) + "\n"
        md += f"slow with very high limits: {exp['slow_with_high_limits']}\n\n"
        md += f"exploratory 1MB cells >5s under production: {exp['exploratory_1mb_unbounded']}\n\n"
        md += "PCRE build: " + json.dumps(exp["diag"].get("ldd_module", "")) + "\n\n"
    tel = results["notes"].get("telemetry")
    if tel:
        md += "### Telemetry (M1)\n\n```json\n" + json.dumps(tel, indent=1) + "\n```\n\n"
    if lat:
        md += (
            f"Latency over {lat['requests']} requests (ms, shared runner, indicative only): "
            f"ON p50 {lat['modsec_on']['p50']} p95 {lat['modsec_on']['p95']}; "
            f"OFF p50 {lat['modsec_off']['p50']} p95 {lat['modsec_off']['p95']}\n"
        )
    print(md)
    if os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(os.environ["GITHUB_STEP_SUMMARY"], "a", encoding="utf-8") as f:
            f.write(md)
    return 1 if failed else 0


def main() -> int:
    docker = shutil.which("docker")
    if not docker:
        print("docker not found; this prototype needs Docker", file=sys.stderr)
        return 2
    # the node settings in modsecurity.conf must be the ones guard-post pins
    have = limits_in_conf()
    check("modsecurity.conf limits == guard-post NODE_LIMITS", have == NODE_LIMITS, str(have))
    results["notes"]["image_base"] = build_image(docker)
    sh(docker, "rm", "-f", CONTAINER)
    root = Path(tempfile.mkdtemp(prefix="skynet-waf-"))
    rules_dir = root / "rules"
    rules_dir.mkdir()
    rules_dir.chmod(0o755)  # the container (root) reads it; guard-post wants it not group-writable
    live = rules_dir / "skynet-rules.conf"
    live.write_text(HEADER, encoding="ascii")  # empty baseline so nginx can start
    live.chmod(0o644)
    (rules_dir / "debug.conf").write_text("# debug off\n", encoding="ascii")
    (rules_dir / "debug.conf").chmod(0o644)
    node_cmd = str(HERE / "node_cmd.py")
    node = render_rules.Node(
        root, rules_dir,
        [sys.executable, node_cmd, docker, "validate", "{file}"],
        [sys.executable, node_cmd, docker, "reload"],
    )  # fmt: skip
    try:
        run(docker, node, rules_dir)
    except Exception as e:  # noqa: BLE001 - any harness error is a failed run, not a crash
        check("harness ran without exceptions", False, f"{type(e).__name__}: {e}")
    finally:
        node.close()
        code = finish(docker)
        shutil.rmtree(root, ignore_errors=True)
    return code


if __name__ == "__main__":
    sys.exit(main())
