# Source Architecture Traceability Matrix

> Purpose: show where the major sections of the uploaded SKYNET Architecture Specification v1.0 are expanded in this documentation pack.

| Source section | Source topic | Expanded documentation |
|---|---|---|
| 1 | System overview, collective intelligence and principles | `project-charter.md`, `scope-and-requirements.md`, `system-architecture.md` |
| 2 | High-level architecture | `system-architecture.md`, `service-boundaries-and-data-flows.md` |
| 3.1 | Cloud Brain | `backend-cloud-brain.md`, `infrastructure-and-environments.md` |
| 3.2 | Website Firewall / WAF | `waf-node-and-agent.md`, `security-architecture.md`, `testing-and-qa-strategy.md` |
| 3.3 / 9 | Android mobile security agent | `android-mobile-agent.md`, `privacy-and-data-governance.md` |
| 3.4 / 7 | Threat intelligence | `threat-intelligence-pipeline.md`, `integrations-and-ecosystem.md` |
| 3.5 / 6 | AI rule generation | `ai-rule-generation-engine.md`, `rule-validation-approval-and-deployment.md` |
| 3.6 | Threat correlation | `threat-correlation-engine.md`, `privacy-and-data-governance.md` |
| 3.7 | Security operations dashboard | `ui-ux-design-system.md`, `web-dashboard-frontend.md`, `accessibility-content-and-localization.md` |
| 3.8 | Remote deployment | `rule-validation-approval-and-deployment.md`, `production-deployment-and-customer-installation.md` |
| 4 | Database schema | `data-model-and-database.md`, `privacy-and-data-governance.md` |
| 5 | REST API | `api-and-integration-contracts.md` |
| 8 | Security architecture | `security-architecture.md`, `threat-model-and-abuse-cases.md`, `identity-access-rbac-and-tenancy.md` |
| 10 | Deployment and infrastructure | `infrastructure-and-environments.md`, `production-deployment-and-customer-installation.md`, `ci-cd-devsecops.md` |
| 11 | Scalability | `performance-resilience-and-failure-modes.md`, `observability-and-sre.md` |
| 12 | Commercial roadmap | `roadmap-and-release-phases.md`, `customer-onboarding-billing-and-entitlements.md`, `compliance-and-assurance-readiness.md` |

## Interpretation notes

- The uploaded source is retained unchanged under `reference/` for traceability.
- Some documents split a source section across multiple engineering disciplines because production implementation spans design, security, testing and operations.
- Documents may include **DERIVED**, **PROPOSED** and **OPEN** material to make the architecture implementable and operable. These additions are not claims that the original source already specified or implemented them.
- Where the source leaves a material implementation gap or contradiction, the relevant document records it instead of silently resolving it.
