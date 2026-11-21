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

## 2. Source contradictions or gaps

- The database example uses `admin`, `operator`, `viewer`; the security matrix uses `super_admin`, `org_admin`, `security_operator`, `analyst`, `viewer`, `sensor`.
- The organizations table shows an `api_key` value while security guidance says store only a hash.
- The assets table shows a `sensor_key` value while security guidance says hash and rotate sensor keys.
- Dashboard stack mentions both JWT and NextAuth.js without explaining which component issues, stores and refreshes tokens.
- WAF request handling is shown in Python pseudocode, but actual integration of NGINX/ModSecurity request processing and Python sidecar is not defined.
- The Compose example is labelled development while a Kubernetes layout is proposed for Phase 2+; initial production topology is not finalized.
- Thresholds and example scores for confidence, FP/TP and rollback require calibration; they are not validated facts.

## 3. Release-blocking decisions

Resolve at minimum R-01 through R-08 before building production rule deployment and customer VPN protection. Resolve R-09 through R-16 before scaling the product or making formal commercial/security claims.

## 4. Risk treatment fields

Every risk should carry severity, likelihood, exposure, customer impact, control, owner, due date, residual risk, acceptance authority and verification evidence.
