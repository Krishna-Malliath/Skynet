# Platform Administration, Back Office and Super-Admin Console

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Purpose and separation

The source architecture defines `super_admin` as having full system access and mentions team management, billing and settings. It does not fully design a platform back office. This document defines a recommended separate control plane for SKYNET staff and platform operators.

The platform admin console must be isolated from tenant-facing customer workspaces by route, authorization policy, service permissions and audit coverage. A tenant administrator must never gain global visibility through a manipulated organization ID or hidden frontend route.

## 2. Administrative domains

### Platform overview

- Service health, queue backlog, provider/feed freshness and error rates.
- Sensor fleet totals and unhealthy node counts.
- Active deployments and failed rollout summary.
- Security incidents and operational alerts.
- Global capacity and cost indicators.

### Tenant administration

- Search organizations by immutable ID, name and status.
- View plan, entitlements, lifecycle state and service usage.
- Suspend or reactivate only under documented policy and audited approval.
- Inspect tenant-level health without exposing unnecessary customer content.
- Record support access reason, scope and duration when staff access customer data.

### Identity and access administration

- View platform operators and role assignments.
- Enforce MFA for privileged accounts.
- Review last login, active sessions and access changes.
- Revoke sessions and rotate credentials.
- Separate break-glass accounts from routine operator accounts.

### Global intelligence and rules

- Manage provider adapters and source health.
- Review globally distributed intelligence.
- Maintain global rule catalogue and provenance.
- Approve global policy changes with peer review.
- Control global rule rollout thresholds and emergency disable procedures.

### Deployment operations

- View fleet rollout waves, canary status and failures.
- Pause rollout, cancel pending work and invoke rollback under policy.
- Inspect signature/version errors and agent compatibility.
- Never manually mark an unconfirmed node as successfully deployed.

### Billing and entitlements

- View subscription state, invoice/payment status and entitlement application.
- Handle plan changes and credit adjustments through a controlled billing workflow.
- Keep payment-card data with the payment provider; SKYNET should store provider references and billing metadata only, unless a compliant payment scope is explicitly approved.

### Audit and support

- Search immutable audit events.
- Record staff support sessions and sensitive data access.
- Export audit evidence with authorization.
- Link tickets to customer, incident and deployment references.

## 3. Administrative control requirements

- Least privilege and separation of duties.
- MFA and step-up authentication for high-impact operations.
- Explicit reason capture for support access, tenant suspension, key revocation and emergency change.
- Dual approval for selected platform-wide actions (PROPOSED).
- Time-limited support impersonation with visible banner and full audit (PROPOSED; avoid impersonation if read-only support access can solve the issue).
- Break-glass access alerting and post-use review.
- No direct SQL edits as normal admin workflow.

## 4. Open decisions

Define staff roles, tenant support access policy, approval matrix, support ticket system, audit retention, customer notification rules and emergency authority. These are not fully specified in Architecture v1.0.
