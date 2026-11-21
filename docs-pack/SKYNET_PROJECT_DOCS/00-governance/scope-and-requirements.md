# Product Scope, Functional Requirements and Non-Functional Requirements

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Requirement model

Use stable identifiers so requirements can be linked to APIs, tests, release criteria and operational controls. The identifiers below are a documentation framework; they are not identifiers in the original architecture.

## 2. Functional requirements

### Platform and tenant management

- **FR-PLAT-001 (BASELINE):** support organizations as the multi-tenant root entity.
- **FR-PLAT-002 (BASELINE):** support users belonging to organizations.
- **FR-PLAT-003 (BASELINE):** support assets representing websites, VPS/server nodes, APIs and mobile agents.
- **FR-PLAT-004 (DERIVED):** enforce organization scoping consistently in all customer-facing APIs, database queries, websocket subscriptions, reports and exports.
- **FR-PLAT-005 (OPEN):** decide whether one user may belong to multiple organizations and whether an organization can have multiple teams/projects.

### Threat intelligence and correlation

- **FR-INTEL-001 (BASELINE):** ingest CVE, government advisory, malware IOC, domain blocklist, IP reputation, OSINT, internal sensor and research sources.
- **FR-INTEL-002 (BASELINE):** normalize threats to a common model containing identity, type, title, description, severity, confidence, affected technologies, IOCs, ATT&CK patterns, source and timestamps.
- **FR-INTEL-003 (BASELINE):** enrich IOCs with GeoIP, ASN, WHOIS, historical context and configured third-party lookups.
- **FR-CORR-001 (BASELINE):** correlate events by shared indicators, sensor diversity, geography, time distribution and sensor type.
- **FR-CORR-002 (DERIVED):** retain evidence and provenance behind each correlation so analysts can inspect why a cluster was created.

### AI rule generation

- **FR-AI-001 (BASELINE):** generate rule candidates from threat context, similar rules, related CVEs, sensor samples, affected technologies and false-positive baselines.
- **FR-AI-002 (BASELINE):** use retrieval over existing rules and attack patterns as context for generation.
- **FR-AI-003 (BASELINE):** return structured rule metadata and rule content.
- **FR-AI-004 (BASELINE):** validate syntax, false positives, true positives, performance and conflicts before release.
- **FR-AI-005 (BASELINE):** require human approval for high-impact rules and use only explicitly approved low-risk confidence policies for any automated deployment.
- **FR-AI-006 (DERIVED):** record model/provider, prompt or template version, retrieved references, validation dataset version and approval evidence for each generated rule.

### WAF and deployment

- **FR-WAF-001 (BASELINE):** use NGINX, ModSecurity v3, OWASP CRS and SKYNET rules.
- **FR-WAF-002 (BASELINE):** provide rate limiting, bot detection, threat lookups, IP reputation checks and telemetry reporting through the WAF agent architecture.
- **FR-DEP-001 (BASELINE):** let authorized administrators initiate deployments from web or mobile surfaces.
- **FR-DEP-002 (BASELINE):** validate syntax, conflicts and staging behavior before production rollout.
- **FR-DEP-003 (BASELINE):** sign rule bundles with Ed25519 and have agents verify signatures before applying them.
- **FR-DEP-004 (BASELINE):** support staged rollout, deployment status reporting and rollback.
- **FR-DEP-005 (DERIVED):** prevent replay of stale or revoked signed bundles through versioning, expiry or monotonic sequence controls.

### Dashboard and mobile

- **FR-WEB-001 (BASELINE):** provide Overview, Rules, Threat Intelligence, Assets, Reports, Deploy and Settings pages.
- **FR-MOB-001 (BASELINE):** provide Android protection status, threat log, network information, settings, onboarding and alert notifications.
- **FR-MOB-002 (BASELINE):** inspect metadata such as DNS, destination IP, ports, protocol, connection frequency and volume patterns without decrypting HTTPS payloads.

## 3. Non-functional requirements

| Area | Requirement | Status |
|---|---|---|
| Security | Zero-trust service-to-service authentication | BASELINE |
| Transport | TLS 1.3 minimum | BASELINE |
| Passwords | bcrypt cost 12 in source specification | BASELINE; review parameters at implementation time |
| Secrets | Vault-backed secret references | BASELINE |
| Availability | 24/7 service intent is implied; numeric SLO is absent | OPEN |
| Performance | Redis-backed reputation/cache lookups are described as low latency; measured targets absent | OPEN |
| Scalability | Horizontal API scaling, queue-depth scaling, event partitioning and regional caches | BASELINE |
| Privacy | Sanitize attack samples and mask/truncate PII in logs | BASELINE |
| Reliability | Signed rule artifacts, staged rollout and automatic rollback behavior | BASELINE |
| Accessibility | No conformance target specified | OPEN |
| Localization | No language/locale policy specified | OPEN |
| Recovery | No RPO/RTO specified | OPEN |

## 4. Requirement lifecycle

Each requirement must have: owner, rationale, status, acceptance criteria, linked design document, API or schema impact, test evidence, release version and change history. Requirements should move through `proposed → accepted → implemented → verified → released`.

## 5. Out-of-scope until explicitly approved

Do not assume the product performs full HTTPS interception, endpoint malware scanning, host EDR, packet-content inspection on Android, autonomous arbitrary firewall configuration, or automatic sharing of customer-identifiable data. The architecture emphasizes metadata collection, rule distribution and opt-in anonymized cross-customer sharing in a later phase.
