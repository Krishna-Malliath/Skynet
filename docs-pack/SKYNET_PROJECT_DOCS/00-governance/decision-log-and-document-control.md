# Decision Log, Documentation Control and Change Governance

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Why this file exists

SKYNET spans many services and customer-facing surfaces. Architecture decisions must be recorded so that separate engineering agents or contributors do not create incompatible implementations.

## 2. Architecture Decision Record (ADR) format

Create one file per material decision under `docs/adr/` using `ADR-NNNN-short-title.md`.

```markdown
# ADR-NNNN: Decision title
- Status: Proposed | Accepted | Superseded | Rejected
- Date: YYYY-MM-DD
- Owners: Product / Architecture / Security

## Context
What problem or conflict requires a decision?

## Options considered
1. Option A
2. Option B

## Decision
What was selected and why?

## Consequences
Security, privacy, reliability, cost, developer experience and migration impact.

## Validation
Tests, prototype, benchmark or evidence required.
```

## 3. Decisions that need ADRs early

- The authoritative authentication/session architecture between FastAPI and Next.js/NextAuth.
- The actual integration boundary between NGINX, ModSecurity and the Python WAF agent.
- Whether internal Redis Streams and Celery are both used, and for which workloads.
- The final organization/user membership model and tenant isolation strategy.
- How sensor keys, organization API keys and refresh tokens are generated, stored, rotated and revoked.
- Which vector store or retrieval mechanism is used for the rule knowledge base.
- Which AI providers/models are supported and how prompts/models are versioned.
- What qualifies as low-risk auto-deployment and who can change those thresholds.
- How mobile VPN packet forwarding, IPv6, DNS and Android lifecycle behavior are implemented.
- Whether first production deployment uses Docker Compose, managed containers or Kubernetes.
- Data retention, residency, customer sharing and deletion policies.

## 4. Change control

A change to a shared contract must update all dependent artifacts in one pull request: architecture, API schema, database migration, service implementation, test, dashboard/mobile client and runbook as applicable.

## 5. Source-of-truth hierarchy

1. Accepted ADRs and approved requirements.
2. Current API/schema contracts.
3. Component specifications.
4. Implementation and tests.
5. Historical architecture draft.

If the implementation disagrees with an accepted ADR or contract, record the discrepancy and resolve it; do not silently treat code as the intended behavior.

## 6. Documentation review checklist

- Is this BASELINE, DERIVED, PROPOSED or OPEN?
- Are data owners and trust boundaries identified?
- Are failure states covered?
- Are authorization and tenant boundaries explicit?
- Are deployment and rollback effects described?
- Are logs, metrics and support diagnostics defined?
- Are linked tests and acceptance criteria included?
