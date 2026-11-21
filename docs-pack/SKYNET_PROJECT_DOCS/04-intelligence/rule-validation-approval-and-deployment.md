# Rule Validation, Approval, Signing, Rollout and Rollback

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Lifecycle

`draft → generated → validating → validation_failed | validation_passed → pending_approval | policy_eligible → approved → signed → staged → canary → rolling_out → active → disabled | rolled_back | archived`

The state names above are a recommended normalized lifecycle. Map them to the source database statuses (`pending`, `testing`, `approved`, `active`, `disabled`, `archived`) through an accepted schema decision.

## 2. Validation checks in source

1. Syntax validation for ModSecurity v3 or NGINX configuration.
2. False-positive testing using known-good traffic.
3. True-positive testing using a corpus of known attack samples.
4. Performance impact testing.
5. Conflict checking with existing rules.

The source gives illustrative thresholds (false positives below 0.01%, detection above 95%) and a sample of 10,000 legitimate requests. These are proposed targets, not measured guarantees. Confirm statistically meaningful sample sizes and confidence intervals for each attack class and deployment context.

## 3. Validator isolation

**PROPOSED:** run candidate rules in a disposable, network-restricted sandbox with pinned engine versions, resource limits and no access to production credentials or customer networks. Capture input corpus version, engine version, configuration, output, timing and resource usage. Treat rule content as executable configuration and therefore untrusted.

## 4. Approval policy

- High-impact rules require authorized human review.
- Analysts may create/recommend rules but cannot deploy, consistent with the source RBAC matrix.
- Security operators may manage/deploy within permitted organization scope.
- Platform-wide/global rules require a separate elevated approval policy (OPEN).
- Auto-deployment is permitted only for risk classes and confidence thresholds approved in an ADR and tested with rollback.
- Approval must be bound to an immutable rule hash/version; any later edit invalidates prior approval.

## 5. Signing and bundle verification

The source specifies Ed25519 signing and agent-side verification. Production bundle format should include:
- schema version and bundle version;
- target engine and compatible versions;
- issue time and expiry;
- monotonic sequence or anti-replay value;
- rule IDs, versions and content hashes;
- target scope;
- signer key ID and signature;
- rollback/supersedes metadata.

Private signing keys must be isolated from normal application runtime where possible. Maintain key rotation, revocation and recovery procedures. Agents must reject invalid signatures, expired bundles, unsupported schema, stale sequence, wrong target scope and revoked signer keys.

## 6. Deployment strategy

The source describes staging, 10% canary rollout, rolling deployment and automatic rollback if the error rate increases by more than 5%. The 5% threshold is a source example; define metric, baseline, observation window, minimum traffic and exceptions before production.

Recommended stages:
1. Validate package and target compatibility.
2. Deploy to internal staging.
3. Deploy to a canary cohort.
4. Observe error rate, latency, blocked/allowed distribution and customer impact.
5. Expand in controlled waves.
6. Confirm every node result.
7. Mark active only after required cohort success.

## 7. Rollback

Rollback must restore the previous known-good bundle, preserve audit history and verify node health. A rollback is itself a new deployment event referencing the original deployment; never erase history. Define behavior for offline nodes and nodes that later reconnect with stale state.

## 8. Emergency controls

Provide an operator kill switch to pause rule distribution, revoke a signing key, disable a rule family or halt a rollout. Emergency actions require strict authorization, reason capture, alerting and post-incident review.
