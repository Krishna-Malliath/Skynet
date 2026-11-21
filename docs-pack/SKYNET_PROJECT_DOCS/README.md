# SKYNET Project Documentation Pack

> A modular engineering documentation set derived from `SKYNET_ARCHITECTURE(3).md` (Architecture Specification v1.0).

## How to use this pack

This is intended to be the working documentation layer for product, design, implementation, security review, testing, launch and real-world operations. The original architecture remains the product baseline. The documents below split it into distinct disciplines and expand the lifecycle beyond the original architecture where practical.

### Status vocabulary
- **BASELINE** — explicitly present in the source architecture.
- **DERIVED** — necessary to make a baseline capability coherent or testable.
- **PROPOSED** — recommended addition for a production-grade product; must be accepted.
- **OPEN** — decision or evidence still required; do not assume implementation.

## Documentation map

- [Claude Code Project Guide and Engineering Instructions](00-governance/claude-code-project-guide.md)
- [Decision Log, Documentation Control and Change Governance](00-governance/decision-log-and-document-control.md)
- [Project Charter and Product Definition](00-governance/project-charter.md)
- [Product Roadmap and Release Phases](00-governance/roadmap-and-release-phases.md)
- [Product Scope, Functional Requirements and Non-Functional Requirements](00-governance/scope-and-requirements.md)
- [REST API, WebSocket and External Integration Contracts](01-architecture/api-and-integration-contracts.md)
- [Database Design, Data Model and Data Lifecycle](01-architecture/data-model-and-database.md)
- [Service Boundaries, Event Flows and Integration Contracts](01-architecture/service-boundaries-and-data-flows.md)
- [System Architecture and Component Boundaries](01-architecture/system-architecture.md)
- [Accessibility, Content Design and Localization](02-experience/accessibility-content-and-localization.md)
- [Platform Administration, Back Office and Super-Admin Console](02-experience/platform-admin-console.md)
- [UI/UX Strategy, Design System and Interaction Standards](02-experience/ui-ux-design-system.md)
- [Web Dashboard and Frontend Engineering Specification](02-experience/web-dashboard-frontend.md)
- [Android Mobile Security Agent — Product and Engineering Specification](03-client-apps/android-mobile-agent.md)
- [SKYNET WAF Node, Python Agent and Customer-Side Installation](03-client-apps/waf-node-and-agent.md)
- [AI Rule Generation Engine — Detailed Design and Guardrails](04-intelligence/ai-rule-generation-engine.md)
- [Rule Validation, Approval, Signing, Rollout and Rollback](04-intelligence/rule-validation-approval-and-deployment.md)
- [Threat Correlation Engine and Distributed Collective Intelligence](04-intelligence/threat-correlation-engine.md)
- [Threat Intelligence Collection, Normalization and Enrichment](04-intelligence/threat-intelligence-pipeline.md)
- [Identity, Authentication, RBAC, Tenant Isolation and Admin Access](05-security/identity-access-rbac-and-tenancy.md)
- [Privacy, Data Governance, Retention and Cross-Customer Sharing](05-security/privacy-and-data-governance.md)
- [Security Architecture and Secure Engineering Baseline](05-security/security-architecture.md)
- [Threat Model, Abuse Cases and Trust Boundaries](05-security/threat-model-and-abuse-cases.md)
- [Cloud Brain Backend and Microservice Engineering](06-platform/backend-cloud-brain.md)
- [CI/CD, DevSecOps and Supply-Chain Security](06-platform/ci-cd-devsecops.md)
- [Infrastructure Architecture and Environment Strategy](06-platform/infrastructure-and-environments.md)
- [Observability, SRE, SLOs and Service Health](06-platform/observability-and-sre.md)
- [Production Deployment, Release Topology and Customer Rollout](06-platform/production-deployment-and-customer-installation.md)
- [Performance, Resilience, Capacity and Failure-Mode Engineering](07-quality/performance-resilience-and-failure-modes.md)
- [Quality Engineering, Test Strategy and Acceptance](07-quality/testing-and-qa-strategy.md)
- [Backup, Disaster Recovery and Business Continuity](08-operations/backup-disaster-recovery-and-business-continuity.md)
- [Incident Response, Security Events and Vulnerability Management](08-operations/incident-response-and-vulnerability-management.md)
- [Operations Runbooks and Daily Platform Procedures](08-operations/operational-runbooks.md)
- [Compliance, Governance and Security Assurance Readiness](09-commercial/compliance-and-assurance-readiness.md)
- [Customer Lifecycle, Onboarding, Billing and Entitlements](09-commercial/customer-onboarding-billing-and-entitlements.md)
- [Integrations, Third-Party Providers and Extension Ecosystem](09-commercial/integrations-and-ecosystem.md)
- [Acceptance Criteria, Verification Matrix and Definition of Done](10-delivery/acceptance-criteria-and-definition-of-done.md)
- [End-to-End Engineering Implementation Plan](10-delivery/implementation-plan.md)
- [Production Readiness Review Checklist](10-delivery/production-readiness-checklist.md)
- [Risk Register, Contradictions and Open Architecture Decisions](10-delivery/risks-and-open-questions.md)

- [Source traceability matrix](00-governance/source-traceability-matrix.md)
- [Original architecture source](reference/SKYNET_ARCHITECTURE_v1.0_SOURCE.md)

## Original source traceability

This pack is based on the uploaded `SKYNET_ARCHITECTURE(3).md`, Architecture Specification v1.0. Component details, database entities, APIs, security controls, Android architecture, deployment topology, scaling strategy and the four-phase roadmap are preserved as baseline where specified. Any additional production controls are labelled PROPOSED or OPEN.

## Important source gaps preserved rather than guessed

- The precise integration boundary between NGINX/ModSecurity and the Python WAF agent is not complete.
- JWT and NextAuth responsibilities are not reconciled.
- The database role names and security RBAC role names differ.
- The source database examples show key values even though the security section says to hash them.
- Numeric confidence, false-positive, detection and rollback thresholds are examples requiring empirical calibration.
- Android VPN forwarding pseudocode is conceptual and is not a production implementation.
- Retention, residency, availability SLOs, RPO/RTO, support policy and detailed billing/entitlements remain open.

## Recommended reading order

1. Project charter and requirements.
2. System architecture, service/data flows, database and API contracts.
3. UI/UX, web dashboard, admin console, WAF and Android specifications.
4. Threat intelligence, correlation, AI rule generation and rule lifecycle.
5. Security, identity, privacy and threat model.
6. Backend, infrastructure, production deployment, CI/CD and observability.
7. QA, incident response, backup/DR, customer lifecycle and production readiness.

## Repository integration

Copy this folder to the repository as `docs/` (or keep the folder name) and place `CLAUDE.md` at repository root. Update documents with ADRs as design decisions are accepted. Treat source architecture v1.0 as a baseline, not proof that every listed subsystem has been implemented.
