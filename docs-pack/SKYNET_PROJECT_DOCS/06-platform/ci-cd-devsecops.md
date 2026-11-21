# CI/CD, DevSecOps and Supply-Chain Security

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Pipeline goals

Automate repeatable verification while keeping production authority controlled. CI should establish that code and artifacts meet quality gates; it should not bypass human approval for high-impact rules or privileged production actions.

## 2. Pull request pipeline (PROPOSED)

1. Formatting and linting.
2. Type checking and static analysis.
3. Unit tests.
4. Dependency vulnerability and license checks.
5. Secret scanning.
6. SAST (Semgrep or equivalent).
7. API schema lint and compatibility checks.
8. Database migration tests.
9. Container build and image scan.
10. SBOM generation.
11. Integration tests with ephemeral PostgreSQL and Redis.
12. Frontend and Android build/test as relevant.
13. Contract and end-to-end smoke tests.

## 3. Release pipeline

- Build once and promote the same immutable artifact through environments.
- Pin dependencies and base images.
- Sign artifacts and record provenance.
- Require reviewed approvals for production deployments.
- Use least-privilege, short-lived deployment identity.
- Verify policy and environment protections before release.
- Deploy using canary/rolling strategy.
- Run health checks and automated smoke tests.
- Stop rollout on defined error/latency/health thresholds.
- Preserve rollback artifact and deployment metadata.

## 4. Rule pipeline versus software pipeline

Do not conflate application releases and WAF rule releases. They have different validation, approval, blast radius and rollback needs. Rule packages require engine compatibility tests, true/false-positive corpora, signature verification and per-node acknowledgement. Software releases require code tests, migration compatibility, artifact integrity and service health.

## 5. Branch and review model

Define branch protection, required reviewers, ownership by service, signed commits/tags if adopted, and emergency patch process. Changes to auth, tenancy, cryptography, rule generation, signing, deployment and privacy require security-owner review.

## 6. Secrets in CI

Never print secrets in logs. Prefer OIDC/workload identity and short-lived credentials. Restrict production deployment workflow triggers and protect environments. Do not allow pull-request code from untrusted forks to access privileged secrets.

## 7. Release evidence

Archive test reports, SAST/dependency results, SBOM, artifact digest, signatures, approvals, migration logs, smoke-test results and deployment status. Define retention and access control for CI evidence.
