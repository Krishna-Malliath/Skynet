# Acceptance Criteria, Verification Matrix and Definition of Done

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Acceptance criteria

### Tenant and identity

- A user can authenticate and complete MFA where required.
- Every customer API action is authorized against both permission and tenant/resource ownership.
- Cross-tenant access tests fail safely for IDs, exports, websocket topics and background jobs.
- Sensor identities can report only for their registered asset and can be revoked/rotated.

### WAF and telemetry

- A supported customer node installs without destroying existing config.
- Local NGINX/ModSecurity configuration tests pass before activation.
- Agent registers, sends heartbeat and reports synthetic security events.
- Cloud Brain persists events and displays them only to the correct tenant.
- Cloud outage does not silently delete last-known-good rules.

### Threat intelligence

- Provider ingestion is incremental, deduplicated and attributed.
- Provider outages and rate limits are visible.
- Confidence score components are explainable.
- Feed content cannot execute code or override agent instructions.

### AI rule generation

- Candidate output is schema-valid and carries provenance.
- Retrieved context is tenant-scoped and sanitized.
- Candidate remains inactive until validation/approval policy permits transition.
- Validator produces reproducible syntax, FP, TP, performance and conflict evidence.
- Prompt/model changes run regression evaluation.

### Deployment

- Rule bundle signature verifies on the target agent.
- Invalid, expired, revoked, stale or wrong-target bundles are rejected.
- Canary rollout reports per-node status.
- Failed rollout can be paused and rolled back.
- Audit history captures actor, target, version, bundle hash and result.

### Dashboard and mobile

- Each dashboard page supports loading, empty, stale, partial and error states.
- Live feed reconnects and reconciles without duplicate counters.
- Mobile app explains metadata collection, requests VPN permission and exposes pause/stop.
- App does not inspect HTTPS payload contents or claim universal SNI visibility.

### Production operations

- Alerts, dashboards and runbooks exist for every critical dependency.
- Backup restore has been rehearsed.
- Security findings are triaged and accepted risks documented.
- Deployment and rollback procedures are tested in staging.
- Customer onboarding, incident support and offboarding are documented.

## 2. Definition of done

A feature is complete only when requirement, design, implementation, tests, security/privacy review, observability, documentation, deployment/migration strategy and rollback/recovery are covered. High-impact production actions require explicit human authorization.

## 3. Evidence

Attach test reports, screenshots where useful, API contract checks, migration results, security scan output, load-test data, operator walkthrough and sign-off. Do not use a checkbox without evidence for critical controls.
