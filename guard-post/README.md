# SKYNET guard-post agent

A small daemon for a customer's web server. It pulls signed rule bundles from the SKYNET cloud, verifies them with a **pinned** public key, writes them atomically to a ModSecurity-style include file, reloads the WAF, and acks. On ANY problem it keeps the last-known-good rules (fail closed).

Dependencies: `httpx`, `cryptography`. Python 3.11. No shell, no auto-update, no remote command execution.

## Install

```
python -m venv /opt/guard-post/venv
/opt/guard-post/venv/bin/pip install ./guard-post
GUARD_POST_CONFIG=/etc/guard-post/guard-post.toml /opt/guard-post/venv/bin/python -m guard_post run
```

Include the rules file from the WAF config, for example `IncludeOptional /etc/modsecurity/skynet-rules.conf`. Run the agent as its own user that may write that file and run the reload command (for example via a narrow sudo rule).

## Commands

- `python -m guard_post run [--once] [--init]`: the pull loop (SIGINT/SIGTERM stop it cleanly). `--once` does one cycle. `--init` is the explicit FIRST install: see "State" below. A second instance on the same `state_dir` exits with `another_instance_running` (lock file).
- `python -m guard_post verify-bundle <file> [--min-seq N]`: offline check of a saved `/sensor/deploy/current` response (or `{bundle, signature}`) against the same pinned keys, org and limits. Prints `OK ...` or `REJECTED: <label>`; never prints rule text.
- Config: `--config <file>` or `GUARD_POST_CONFIG`.

## Config (TOML, validated; unknown or bad values refuse to start)

```toml
cloud_url = "https://cloud.example.com"        # https only; host AND port are pinned per response
org_id = "<organization uuid>"
sensor_key_file = "/etc/guard-post/sensor.key" # or env GUARD_POST_SENSOR_KEY; file must be 0600 (POSIX)
trusted_keys = { k1 = "/etc/guard-post/k1.pub" } # key_id -> file with base64 of the raw 32-byte Ed25519 public key
# Rotation: with more than one key EVERY key needs a not_after (TOML datetime); a key past it is no longer trusted:
# trusted_keys = { k1 = { file = "k1.pub", not_after = 2031-01-01T00:00:00Z }, k2 = { file = "k2.pub", not_after = 2033-01-01T00:00:00Z } }
state_dir = "/var/lib/guard-post"
rules_path = "/etc/modsecurity/skynet-rules.conf"
file_mode = 0o640                              # rules file mode (default 0o640; never group/world writable)
validate_cmd = ["/usr/local/bin/skynet-validate", "{file}"]  # {file} = the candidate; required
reload_cmd = ["/usr/sbin/apachectl", "graceful"]              # required
# allow_no_validate = true       # dev only: without it a missing validate_cmd is a config error
# allow_http_localhost = true    # dev only: lets cloud_url be http://localhost|127.0.0.1|::1
# poll_interval = 60  jitter = 0.2  backoff_max = 900  http_timeout = 10  command_timeout = 30
# audit_every = 10               # re-check the rules file against the stored verified bundle every N cycles
# max_response_bytes = 8388608
# node_limits = { ... }          # defaults equal the cloud's NODE_LIMITS (exact match is required)
```

`validate_cmd` and `reload_cmd` need an ABSOLUTE first element (no PATH lookup) and run with a minimal fixed environment (no sensor key), in their own process group (a timeout kills the group), output discarded. `validate_cmd` must make the WAF parse the candidate file (for example a wrapper that runs `apachectl -t` or `nginx -t` with the candidate included). They run as an argv list without a shell, from config only.

## What the agent verifies (before touching any file)

Ed25519 signature over `b"skynet-rule-bundle-v1\n"` + canonical JSON; `key_id` pinned locally; org matches; `seq > min_seq` (replay and rollback by an old bundle); not expired; `issued_at` at most 5 minutes ahead; lifetime <= 30 days; `required_node_settings` exactly equal to the node's pinned `node_limits`; size/depth/node caps before hashing; every rule hash recomputed and every rule body re-validated by the vendored strict validator (`rules_check.py`). Only `modsecurity` rules are written. **`dns_block` rules are NOT enforced** (no resolver integration exists): they are skipped, logged, and counted in `status.json` as `dns_block_skipped`. A bundle with only `dns_block` rules is refused (ack `other`) rather than treated as applied, because nothing in the signed manifest says that is intended. A non-killswitch bundle that would produce an empty file is refused; a signed `killswitch` bundle writes an empty rules file (logged loudly).

## Apply and recovery

Write temp file (same dir, fsync) -> validate command -> copy the current file to `<rules>.lkg` -> atomic rename -> reload. If validate or reload fails the previous file is restored (reload runs again) and a `failed` ack is sent (`apachectl_test_failed`, `health_check_failed`, `apply_failed`, `verification_failed`, `other`; never free text). State (`applied_seq`, `min_seq`, `last_good_seq`, hashes, queued acks) is a JSON file written crash-safely; `min_seq` never decreases. On start, if the rules file does not match the state hash, the `.lkg` copy is restored, or (no copy matches) the same bundle is re-fetched once. A corrupt state file stops the agent: it never resets `min_seq`.

**State.** `state.json` is never silently reset. If it is missing but the rules file exists, `min_seq` is floored from the `# seq=N` header of our own file; if the file has no such header the agent refuses to start (`state_missing_rules_exist`) unless `run --init` is given (explicit first install). `bundle.json` holds the last applied signed bundle: at start and every `audit_every` cycles it is re-verified (signature, org, rules; not seq/expiry), re-rendered and compared with the rules file, and the file is re-applied if it was deleted or edited. The newest applied `issued_at` is stored too: if the system clock is more than 5 minutes behind it, no bundle is applied (`clock_behind`).

Acks are queued in the state file and retried with backoff after every pull; they never block pulling. A failed ack is sent only for bundles whose signature verified (an unsigned/forged response never produces one), and for apply failures after verification. HTTP 401/403/408/425 and 429/5xx answers to an ack are retried; other 4xx are final. Pull failures, 429 (Retry-After never shortens the backoff) and unexpected exceptions all back off exponentially (capped at `backoff_max`); the loop never dies on one. A bundle that was rejected is not re-processed or re-acked until the cloud serves a different response.

Responses must be uncompressed (`Accept-Encoding: identity`; any other Content-Encoding is refused) and are capped on raw bytes.

Health: `<state_dir>/status.json` (`state` ok|degraded|failed, `detail`, `last_pull`, `last_apply`, `applied_seq`, no secrets). A cloud `expired` answer keeps the current rules and reports `degraded` / `degraded_expired`.

## File permissions (POSIX)

At start the agent refuses a config file, pinned key file or `state_dir` that is not owned by root or the agent user, or is group/world writable; the sensor key file must be 0600; `state_dir` is created 0700; `file_mode` may not be group/world writable; the candidate rules file stays 0600 until validate has passed. **These checks are skipped on Windows** (ACLs are not inspected), and were only unit-tested as a pure function there.

## Threat model

Trusted: the operator's config, the pinned public keys, the local validate/reload commands. Untrusted: the network, the cloud response, every byte of a bundle (even a validly signed one: bodies are re-validated and cannot reach any command or path). The sensor key can only pull and ack; it cannot sign. Not defended: a compromised signing key, a compromised host, the WAF's own parser bugs (the validate command is the guard), regex cost beyond what the node limits cap.

## Tests

`pip install -e ".[dev]"`, then `python -m pytest -q`, `python -m mypy guard_post tests`, `python -m ruff check .`. `tests/test_crosscheck.py` imports cloud-brain's `gateway` (from `../cloud-brain`, tests only) to pin the vendored verifier and validator against the originals; it is skipped with a reason if cloud-brain is not importable, unless `REQUIRE_CROSSCHECK=1` (set in CI), when it fails instead. `tests/test_pins.py` pins the sha256 of `rules_check.py` and `verify.py`: any edit fails it until the pin is updated together with a green cross-check. When cloud-brain's `validate.py`/`bundle.py` change, re-vendor `rules_check.py`/`verify.py` until that test is green.

## Deferred / not done

- R-01..R-08: decisions are recorded in `docs/adr/` (owner sign-off pending; R-01 awaits WAF prototype CI proof; R-06 deferred), but none is verified or closed (see cloud-brain README): do not point this at real customer servers yet. R-01 (how the WAF loads/inspects rules) and R-05 (uncalibrated node limits) matter most here.
- Not built: Android agent, auto-update, `dns_block` application, per-org extra protected domains (the agent validates with the built-in protected set only, so for `dns_block` it is LOOSER than the cloud; harmless today because `dns_block` is not applied, but fix before it is), systemd unit/installer (R-15), key rotation (trusted_keys may list several key ids), heartbeat/event upload.
- Deferred supply-chain hardening: GitHub Actions SHA pinning and a hashed lockfile (`pip --require-hashes`). `.github/dependabot.yml` (pip for both packages, github-actions) is in place.
- Unverified: behaviour against a real Apache/nginx ModSecurity, POSIX permission and directory-fsync paths (developed and tested on Windows; CI runs Linux).
