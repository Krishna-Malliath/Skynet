# ADR-001: WAF inspection boundary (NGINX/ModSecurity vs Python sidecar)

Status: Accepted (owner sign-off pending)
Resolves: risk R-01 ("NGINX/ModSecurity vs Python sidecar inspection boundary unclear"; needed: ADR and working prototype)
Evidence: `waf-prototype/` and the `waf-prototype` job in `.github/workflows/ci.yml`

## Context

The source architecture describes a WAF node as "NGINX + ModSecurity + Python sidecar" but never says
which component inspects a request. Its Python pseudocode (reputation, rules, rate limiting, bot
detection, telemetry) suggests per-request logic in Python, with no hook between NGINX and Python.
That choice decides latency, correctness and failure behaviour of every protected request.

What already exists: the cloud signs bundles of ModSecurity `SecRule` text only (single-line,
allowlist-validated); the guard-post agent verifies them, writes one include file, runs a configurable
`validate_cmd` and `reload_cmd`, keeps a last-known-good copy and acks `applied`/`failed`. Nothing in
the bundle format needs a Python rule engine.

## Decision

1. **ModSecurity v3 (libmodsecurity, loaded by the ModSecurity-nginx connector) runs in-process inside
   NGINX and is the ONLY component that inspects or blocks requests.** OWASP CRS and the SKYNET rules
   are both ModSecurity rules in the same engine.
2. **No Python component sits in the request path** (no auth_request/ext_authz hop, no proxy chain
   through Python).
3. **The guard-post agent is a control-plane sidecar only.** It pulls and verifies signed bundles,
   writes the rules include file (`skynet-rules.conf`), runs `nginx -t` as `validate_cmd` on the
   candidate and `nginx -s reload` as `reload_cmd`, and reports acks. It never sees a request.
4. **Telemetry is asynchronous.** ModSecurity writes its audit log (JSON) in the worker; a separate
   shipper (not built) reads that file and sends events to the cloud. Shipping can lag, fail or be
   down without affecting traffic. (The audit-log write itself is a synchronous append in the worker;
   that cost is inside the measured numbers.)
5. Reputation, rate limiting and bot detection are expressed as ModSecurity rules or NGINX features
   (`limit_req`, `geo`/`map` fed by the same signed bundle path) until a measured need justifies more.

## Options considered

| Option | Latency | Failure mode | Verdict |
|---|---|---|---|
| A. In-process connector (chosen) | One engine, no extra hop. Cost is rule evaluation inside the worker (measured below). | Engine bugs/ReDoS stay in the NGINX worker; bounded by PCRE limits (below). Config errors are caught by `nginx -t`; a failed reload keeps the old workers. | Chosen |
| B. Python sidecar via `auth_request`/ext_authz | Extra local HTTP round trip and Python scheduling per request; body inspection needs buffering or a second copy. | Sidecar down/slow stalls or fails every request: you must pick fail-open (bypass) or fail-closed (outage) per request. A second, un-reviewed rule engine with different semantics from ModSecurity. | Rejected |
| C. Reverse-proxy chain (NGINX -> Python WAF -> app) | Extra hop and extra TLS/HTTP parsing; two parsers can disagree (request smuggling class of bugs). | Python process is a single point of failure in the data path; resource limits are ours to build. | Rejected |

Option B/C may return only as a separate, explicitly measured design if a capability appears that
ModSecurity cannot express. They are not the default.

## Fail-open vs fail-closed policy

- **Config or rule problem at deploy time: keep last good, never drop traffic.** Candidate rules are
  tested with `nginx -t` before the swap. If the test fails the agent does not swap the file and acks
  `failed/apachectl_test_failed`. If the reload fails the agent restores the previous file and reloads
  again (`health_check_failed`). If a reload is triggered with a broken file anyway, NGINX keeps its
  old worker processes and config (the prototype proves this: attacks keep getting 403 and benign
  traffic keeps getting 200 after a deliberately failed reload).
- **Engine in a protecting state:** `SecRuleEngine On`, rules deny with an explicit `status:403`.
  Request bodies over the limit are rejected (`SecRequestBodyLimitAction Reject`), not skipped.
- **Regex engine error (match limit hit): UNPROVEN; owner decision needed.** The node limits are
  configured and the prototype asserts they equal `NODE_LIMITS`, but it has NOT demonstrated that
  they bound a pathological regex. In CI a validator-accepted rule on a 100 KB body returned 200 in
  milliseconds with no PCRE-limit log line, so it is unknown whether the limit fired or the regex
  never ran long (a regex optimisation or PCRE JIT). A debug-log run is captured in results.json to
  settle it. Until then do not claim ReDoS is bounded. If the limit does fire, ModSecurity is
  expected to treat the rule as not matching (fail-open for that rule on that input, so an attacker
  could evade one regex rule). Mitigations: body-size limits, non-regex operators (`@detectSQLi`,
  `@pm`, CRS), alerting on `TX:MSC_PCRE_LIMITS_EXCEEDED` (`modsec/pcre-guard.conf`, `pass,log`).
  Policy (open, owner): keep `pass` (availability first) or `deny,status:503` (fail-closed, the CRS
  default for this variable).
- **Agent/cloud down:** traffic is unaffected; the node keeps enforcing the last applied bundle. A
  bundle expires in the agent's accounting, but the file on disk keeps being enforced (the killswitch
  bundle is the only way rules are emptied, and only deliberately).

## Resource limits (node settings)

These are already pinned by the cloud and agent (`NODE_LIMITS`, exact match required) and are set in
`waf-prototype/modsec/modsecurity.conf`, which the prototype checks against the agent's pins:

- `SecPcreMatchLimit 100000` and `SecPcreMatchLimitRecursion 10000`: cap the cost of one regex match.
  These, not the rule validator, bound an O(n^2) `@rx`.
- `SecRequestBodyLimit 1048576` and `SecRequestBodyNoFilesLimit 131072`: cap buffered body size.
- NGINX `client_max_body_size` must be at or below the ModSecurity body limit in production.
- The values are PROPOSED, not calibrated (R-05). The prototype is one data point, not calibration.

## What the prototype measured

Run in GitHub Actions (job `waf-prototype`, results in the `waf-prototype-results` artifact and the
job summary). It builds a container from distro packages (NGINX + libnginx-mod-http-modsecurity),
drives the real cloud `build_bundle` and the real guard-post `Agent` (fetch, verify, render, validate,
swap, reload, ack) against a fake cloud transport, and asserts:

- benign requests return 200; SQLi in ARGS, a path rule and a blocked IP (`@ipMatch`) return 403; the
  same attacks pass on an identical NGINX port with ModSecurity off, so the 403 comes from ModSecurity;
- a ReDoS-shaped rule that the cloud validator accepts (`a+a{0,8}a{0,8}a{0,2}aaaaaaab`) against a 100 KB
  body finishes within 10 s with 200 and NGINX keeps serving afterwards (that the PCRE limit was the
  cause is NOT asserted: status UNPROVEN, reported as WARN); a short body that matches rule 4 is
  blocked (403), proving the rule is loaded and evaluated;
- an invalid rules file fails `nginx -t`, the agent refuses it and the live file is unchanged;
- after a failed reload NGINX keeps serving with the previous rules;
- p50/p95 request latency with and without ModSecurity over 300 interleaved requests.

Honest limits: latency was taken on a shared CI runner over loopback with 3 trivial rules, no CRS and
a trivial backend. Treat it as "no pathological overhead", not as a capacity number. Do not quote it
externally. Numbers are in `results.json`; this ADR deliberately does not copy a figure that a later
run would contradict.

## Experiment results (ReDoS bound, R-01/R-05)

Observed in CI run 45360005057 (commit 1ef257a, green): `redos_bound_status = NO_SLOW_SHAPE_FOUND`.
libmodsecurity is linked against libpcre2-8 10.42-1+deb12u2 (Debian bookworm). All 13 shapes ran fast
in all three configs. Slowest cell: `bounded_only_256` at 1,000,000 bytes, 0.532 s production, 0.449 s
very_high, 0.426 s very_low. Most shapes took < 0.05 s even at 1 MB. Timings were identical across the
three limit configs (very_low 1000/100 changed nothing).

Conclusions:
- (a) Confidence medium: within this 13-shape catalogue the validator's structural caps keep every
  accepted rule cheap on bodies up to 1 MB, so the validator is the effective ReDoS protection.
- (b) Confidence high that no effect was measured, low on the cause: `SecPcreMatchLimit` and
  `SecPcreMatchLimitRecursion` made NO measurable difference in this build (very_low behaved like
  production). They must NOT be described as the protection. "The limits bound the work" stays
  UNPROVEN: no case was produced where the limits changed the outcome (likely PCRE2 JIT ignoring
  them, or simply no slow case).
- (c) Not shown: shapes outside the catalogue, other PCRE builds or versions, CPU under concurrent
  load, non-body variables, header-heavy requests.

R-05 regex point: mitigated by validator caps; node limits not shown effective. Recommendation: keep
the limits configured (belt and braces) and keep the validator caps pinned by tests.

Next experiment ideas: fuzz validator-accepted regexes (random shapes within the caps) against
libpcre2 and report the slowest; a concurrency test (parallel pathological requests, measure latency
of benign traffic); header- and cookie-variable variants; a build with JIT disabled.

Method (one CI run, nothing asserted except UNBOUNDED): 13 `@rx` shapes, each checked to be accepted by
the cloud validator (unbounded repeat plus bounded repeats, bounded product 256, `\w+`/`\s+`/`.*`
before a literal that never completes, 16-way alternation with a shared tail, anchored and
unanchored, plus a literal control), each as a urlencoded POST of 10 KB, 100 KB and 1 MB on `ARGS`,
single request, 20 s client timeout, under three node configs reached by rewriting
`modsecurity.conf` and reloading: production (match 100000 / recursion 10000), very high
(100000000 / 100000000), very low (1000 / 100). `SecRequestBodyNoFilesLimit` is raised to 1 MB during
the experiment so 1 MB bodies reach the rules; only sizes <= 100 KB (what production allows) count for
the classification, 1 MB is exploratory. The PCRE library, JIT symbols and package versions are
recorded (`diag`); libmodsecurity has no runtime JIT switch, so JIT on/off is not compared.

`redos_bound_status` meanings:
- `PROVEN_BOUNDED`: a shape took > 1 s (or timed out) with very high limits and was < 1 s, or logged a
  limit hit, with production limits. The node limits bound that shape.
- `NO_SLOW_SHAPE_FOUND`: nothing > 1 s even with very high limits. Limits are irrelevant for accepted
  shapes in this build; says nothing about other builds, or about CRS patterns.
- `INCONCLUSIVE_SLOW_UNDER_PRODUCTION`: slow with high limits, 1-5 s with production and no limit log.
- `UNBOUNDED`: a shape > 5 s (or timeout) under production limits at <= 100 KB. A real finding: the
  validator caps are insufficient or the node limits are ineffective. The only fatal outcome; the job
  fails after results and summary are written.

## Consequences

- One inspection engine and one rule language (ModSecurity) end to end; the cloud validator,
  signer, agent and node already match this. R-01 is resolved at design level; the prototype evidences the control-plane flow and in-process blocking, but not the regex-limit bound (UNPROVEN).
- The installer/node image must ship NGINX and the connector built together (distro packages or a
  pinned image). The version matrix (R-09/R-10 area) is still open.
- The "Python sidecar" wording in the source architecture is superseded: the sidecar is the
  guard-post agent plus a (future) log shipper.
- Anything that needs per-request Python (bot scoring, ML) is out of scope until a new ADR.

## Open items

- Owner sign-off (status stays "pending" until given).
- Calibrate PCRE and body limits on representative hardware and with OWASP CRS loaded (R-05).
- The prototype ran only in CI the first time it was written: confirm a green run before relying on
  this ADR; if the image base or an assumption below fails, fix the prototype, not the decision.
- PCRE limit bounding a pathological regex is UNPROVEN (risk R-05 stays open for this point). Read
  `redos_debug_second_run` in results.json, then build an input that provably exercises PCRE
  (or test with JIT off) before claiming a bound. Owner decision on fail-open vs deny is also open.
- Real client IP: production NGINX must set the real client address (`real_ip` from a trusted proxy
  list only). The prototype trusts any `X-Forwarded-For` for test purposes; never copy that.
- Build the audit-log shipper (async, bounded queue, drop-on-overflow rather than block).
- Add OWASP CRS to the prototype and re-measure latency and false positives.
- Reload cost: `nginx -s reload` re-parses all rules; measure with CRS plus a few hundred SKYNET rules.
