# Database Design, Data Model and Data Lifecycle

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Source data model

The architecture specifies PostgreSQL tables for: `organizations`, `users`, `assets`, `threat_indicators`, `cves`, `firewall_rules`, `firewall_rule_versions`, `attack_events`, `correlation_clusters`, `rule_deployments`, `intel_sources`, `reports`, `audit_log` and `notifications`.

These tables are the baseline domain inventory, not a final migration-ready schema. Column constraints, key management, tenant policy, retention, indexes and partition maintenance require implementation review.

## 2. Entity responsibilities

| Entity | Purpose | Important relationships |
|---|---|---|
| Organization | Tenant root, plan and settings | Has users, assets, rules, reports and notifications |
| User | Human identity, role and MFA state | Belongs to an organization in source model |
| Asset | Website, VPS/server, API or mobile agent | Belongs to organization; has events, rules and deployments |
| Threat Indicator | IP, domain, URL, hash or user-agent IOC | May be linked to rules and correlations |
| CVE | Vulnerability record and enrichment | Can trigger rule research/generation |
| Firewall Rule | Versioned rule definition and state | Has versions, approvals, deployments and source evidence |
| Attack Event | Sensor observation and classification | Belongs to asset and organization; may join a correlation cluster |
| Correlation Cluster | Related attack pattern/campaign | References indicator, observations and generated rules |
| Rule Deployment | Rollout state and result per scope | References rule, target asset/org and rollback relation |
| Intel Source | Feed configuration and health | References secret by Vault reference, not by plaintext secret |
| Report | Generated customer report | Belongs to organization |
| Audit Log | Evidence of sensitive actions | References organization/user/resource |
| Notification | User-facing operational alert | Belongs to organization and optionally user |

## 3. Tenant isolation

**DERIVED:** every tenant-owned row must be scoped by organization. Enforce tenant authorization in the application and, where appropriate, with PostgreSQL row-level security. Never trust an `org_id` supplied by a client without deriving/validating it from the authenticated principal or authorized service identity.

Review unique constraints. For example, the source defines `users.email` as globally unique while users also have `org_id`; decide whether global identity with organization memberships or tenant-local identity is the intended product model.

## 4. Data classification and handling

- Credentials and cryptographic material: never store plaintext; use approved secret manager/KMS workflows.
- Authentication/session data: tightly scoped, short-lived where possible, revocable and audited.
- Security telemetry: minimize fields; sanitize payload samples; classify IPs, user agents, URLs and device identifiers as potentially sensitive.
- Threat intelligence: retain source, retrieval time, license/terms and confidence provenance.
- Rule artifacts: immutable version history, signing metadata, validation evidence and deployment history.
- Audit events: append-only design is recommended; privileged mutation should be restricted.
- Reports/exports: access-controlled object storage and time-limited download URLs are recommended.

## 5. Indexing and scale baseline

The source calls for indexes on IOC type/value, confidence, severity and last-seen; CVE score, publication and exploited flags; rule status/org/category; and attack event asset/time, source IP, type and correlation cluster. `attack_events` is range-partitioned by timestamp with monthly partitions in the example. Plan partition creation and archival jobs; a static sample partition is not a complete lifecycle strategy.

## 6. Schema review issues to resolve

1. `organizations.api_key` is shown as a value in the source; the design (ADR-004) is a `api_key_hash` (SHA-256 of a random key) plus a short `api_key_prefix` for display. The implementation has no organization API key column yet. Never persist a recoverable raw key.
2. `assets.sensor_key` in the source is raw; the implemented and decided design (ADR-004) is `assets.sensor_key_hash` (SHA-256, unique, 64 hex chars), the key shown once at creation, and admin-only rotation via `POST /assets/{id}/rotate-key`.
3. Source roles differ between the users table comment (`admin`, `operator`, `viewer`) and RBAC matrix (`super_admin`, `org_admin`, `security_operator`, `analyst`, `viewer`, `sensor`). Decided in ADR-003: keep admin/operator/viewer (= org_admin/analyst/viewer), sensor is a key not a role, `super_admin` is CLI only.
4. `users.email` global uniqueness may not match organization membership requirements.
5. `references` is a potentially problematic SQL identifier and should be reviewed/renamed in migration design.
6. Define tenant behavior for global rules (`org_id IS NULL`) and who may publish them.
7. Define immutable audit behavior, event partition retention and deletion/anonymization policy.
8. Define how secret references and encryption keys are rotated.

## 7. Migration policy

- Use versioned migrations and reviewed rollback/forward-fix strategies.
- Test migrations against production-like data volume.
- Avoid destructive migration in a single deploy when an expand-migrate-contract approach is possible.
- Back up before high-risk changes and verify restore paths.
- Do not store sample production credentials or customer data in migration fixtures.
