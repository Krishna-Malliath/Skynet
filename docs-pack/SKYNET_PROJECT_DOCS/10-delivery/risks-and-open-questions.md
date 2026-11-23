# Risk Register, Contradictions and Open Architecture Decisions

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. High-priority risks and open questions

| ID | Issue | Why it matters | Required resolution |
|---|---|---|---|
| R-01 | NGINX/ModSecurity vs Python sidecar inspection boundary unclear | Determines latency, correctness and integration design | ADR and working prototype |
| R-02 | Auth architecture mentions JWT and NextAuth.js | Conflicting or overlapping session ownership | Select a single authoritative flow |
| R-03 | Database role names conflict with RBAC matrix | Permission mismatch and migration risk | Define permission model and migration |
| R-04 | Raw API/sensor key columns conflict with hashed-key policy | Credential exposure risk | Store hashes/verifiers and rotate |
| R-05 | Auto-deploy thresholds are illustrative | Potential global customer impact | Risk model, limits, approval matrix, test evidence |
| R-06 | Android packet/VPN pseudocode is conceptual | Incorrect forwarding or privacy behavior | Production packet engine design and device tests |
| R-07 | SNI visibility can be limited by encrypted ClientHello | Detection coverage claims could be misleading | Define measurable coverage and disclosure |
| R-08 | Redis Streams and Celery overlap is unspecified | Duplicate work, operational complexity | Assign clear workload boundaries |
| R-09 | Vector store is not selected | RAG interface and operations impact | ADR and retrieval evaluation |
| R-10 | Retention and data residency are unspecified | Legal, privacy and storage cost risk | Data inventory and policy approval |
| R-11 | RPO/RTO and availability SLOs absent | Disaster and SLA risk | Business impact analysis and SLO decision |
| R-12 | Support, billing and entitlement processes underspecified | Customer operations cannot be run safely | Define lifecycle and back-office workflows |
| R-13 | Rule signing key recovery/rotation absent | Critical control-plane trust dependency | Design, test and rehearse recovery |
| R-14 | Threat-feed licenses and redistribution terms unknown | Legal and commercial risk | Provider-by-provider terms review |
| R-15 | Production installer uses curl-to-shell example | Supply-chain and customer-host risk | Signed installer/package and dry-run design |
| R-16 | Multi-tenant global identity semantics unclear | User uniqueness and membership constraints | Decide single-org vs multi-org identity |

### Status of R-01 to R-08 (decisions recorded in `docs/adr/`)

"Decided, owner sign-off pending" is NOT "verified". Nothing below is closed until the owner signs off and the listed evidence exists.

| ID | ADR | Status | Evidence / what is still open |
|---|---|---|---|
| R-01 | ADR-001 | Accepted (owner sign-off pending); prototype proof: see CI | Not resolved until the WAF prototype CI job proves the boundary |
| R-02 | ADR-002 | Decided, sign-off pending | Single SKYNET-issued JWT authority. Refresh tokens NOT built |
| R-03 | ADR-003 | Decided, sign-off pending | admin/operator/viewer mapped to org_admin/analyst/viewer; `super_admin` only via CLI. Route/role matrix test exists |
| R-04 | ADR-004 | Decided, partly implemented | Sensor keys hashed; `rotate-key` endpoint and schema test exist. Org API keys, JWT/MFA/signing key rotation not built |
| R-05 | ADR-005 | Decided, thresholds uncalibrated | No auto-deploy of new rules; synthetic simulation exists (not production evidence); small-fleet canary and cumulative-ack gaps fixed (rank cohorts over a frozen trusted fleet, stage-specific acks, soak 300 s, key-rotation and node-age trust rules); calibration open; admin-registered fake nodes are a residual risk |
| R-06 | ADR-006 | Deferred by decision (owner sign-off required) | Android VPN engine descoped from v1; no protection claims allowed |
| R-07 | ADR-007 | Decided (definition only) | No host/SNI field in events, so no coverage metric or number yet; no coverage claims |
| R-08 | ADR-008 | Decided, sign-off pending | Redis Streams only, Celery not adopted; nothing built (ingestion is synchronous) |

## 2. Source contradictions or gaps

- The database example uses `admin`, `operator`, `viewer`; the security matrix uses `super_admin`, `org_admin`, `security_operator`, `analyst`, `viewer`, `sensor`.
- The organizations table shows an `api_key` value while security guidance says store only a hash.
- The assets table shows a `sensor_key` value while security guidance says hash and rotate sensor keys.
- Dashboard stack mentions both JWT and NextAuth.js without explaining which component issues, stores and refreshes tokens.
- WAF request handling is shown in Python pseudocode, but actual integration of NGINX/ModSecurity request processing and Python sidecar is not defined.
- The Compose example is labelled development while a Kubernetes layout is proposed for Phase 2+; initial production topology is not finalized.
- Thresholds and example scores for confidence, FP/TP and rollback require calibration; they are not validated facts.

## 3. Release-blocking decisions

Resolve (verified, signed off) at minimum R-01 through R-08 before building production rule deployment and customer VPN protection. Resolve R-09 through R-16 before scaling the product or making formal commercial/security claims.

## 4. Risk treatment fields

Every risk should carry severity, likelihood, exposure, customer impact, control, owner, due date, residual risk, acceptance authority and verification evidence.
