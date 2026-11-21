# Production Readiness Review Checklist

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## Product and customer readiness

- [ ] Product scope, support boundaries and customer responsibilities are published.
- [ ] Onboarding, WAF installation, upgrade and uninstall have been tested on supported environments.
- [ ] Privacy notice and telemetry disclosure are approved.
- [ ] Customer terms, data processing terms and threat-feed licensing have been reviewed.
- [ ] Plan entitlements and billing lifecycle are implemented and tested.

## Security readiness

- [ ] Threat model is current and high risks have treatment/acceptance.
- [ ] Tenant isolation, RBAC and admin access tests pass.
- [ ] MFA is enforced for privileged operations.
- [ ] Secrets and signing keys are stored and rotated using approved processes.
- [ ] Rule signature, expiry, revocation and anti-replay checks work.
- [ ] AI-generated rules cannot bypass validation and approval policy.
- [ ] SAST, dependency, secret, container and penetration tests are reviewed.
- [ ] Audit logging is protected and searchable.

## Reliability and operations

- [ ] SLOs and error budgets are approved.
- [ ] Alerts and runbooks exist for critical services.
- [ ] Backup and restore tests pass.
- [ ] RPO/RTO are approved and recovery rehearsed.
- [ ] Queue backlog, provider outage and regional outage behaviors are tested.
- [ ] Capacity and cost estimates reflect realistic traffic.
- [ ] On-call and customer escalation owners are assigned.

## Release and deployment

- [ ] Artifacts are immutable, scanned, SBOM-generated and signed.
- [ ] CI/CD uses least-privilege production identity.
- [ ] Migrations are backward-compatible or have an approved plan.
- [ ] Staging smoke tests pass.
- [ ] Canary/rolling deployment and stop conditions are defined.
- [ ] Rollback is rehearsed for application, schema, WAF agent and rule bundle.
- [ ] Deployment evidence and approvals are retained.

## Go/no-go

A release owner, security owner and operations owner must record a go/no-go decision with residual risks and customer impact. An unchecked critical item requires explicit exception approval; it cannot be silently waived by the implementation agent.
