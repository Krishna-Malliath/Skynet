# UI/UX Strategy, Design System and Interaction Standards

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Experience goal

The dashboard is a security operations product, not a generic analytics landing page. Its primary job is to help a user answer: What is happening? What is affected? Why was it detected? What action is available? Who is allowed to take it? What will happen if I take it? How do I reverse it?

## 2. User groups and key tasks

| User | Main tasks | UX priorities |
|---|---|---|
| Super administrator | Platform status, tenant controls, global policies | High-impact action clarity, auditability |
| Organization administrator | Manage members, assets, settings, billing | Safe self-service and clear organization scope |
| Security operator | Triage alerts, manage rules, deploy/rollback | Fast investigation, evidence and action controls |
| Analyst | Investigate intelligence, correlate events, draft rules | Traceability, filtering and evidence context |
| Viewer / executive | Understand posture and reporting | Clear summaries and trustworthy metrics |
| Mobile user | Activate protection, understand warnings and status | Simple controls, clear privacy disclosure, battery/network awareness |

## 3. Information architecture

### Customer dashboard primary navigation

1. Overview / Command Center
2. Events / Attack activity (derived from live feed and attack-event model)
3. Threat Intelligence
4. Rules Management
5. Assets
6. Deployments
7. Reports
8. Notifications
9. Organization Settings

### Platform administration navigation (PROPOSED)

1. Platform Overview
2. Organizations / Tenants
3. Users and access reviews
4. Global threat feeds and connectors
5. Global rule catalogue and policy controls
6. Sensor fleet / node health
7. Deployment operations
8. Platform audit log
9. Billing / plans / entitlements
10. Support and incident tools

Separate platform administration from customer organization settings. Never expose platform-wide controls to a tenant administrator.

## 4. Core dashboard screen requirements

### Overview / Command Center

Source-defined content: live attack counter, 0–100 threat score, real-time attack map, top attacking IPs, top targeted endpoints, recent WebSocket attack feed and system health indicators.

Design requirements:
- Display selected organization and time window persistently.
- Include freshness timestamps; do not make stale data look live.
- Define what the threat score means and link to its contributing factors.
- Distinguish observed events, blocked events, alerts and inferred intelligence.
- Allow drill-down from aggregate count to filtered events.
- Provide empty, loading, partial-data and service-degraded states.

### Rules Management

Source-defined content: active rules with effectiveness stats, AI candidates awaiting approval, NGINX/ModSecurity rule editor, enable/disable, version history, rollback and deploy.

Design requirements:
- Show rule state, source, author/generator, target scope, validation evidence and last deployment.
- Highlight AI-generated rules distinctly from manually authored rules.
- Show false-positive and true-positive test results with sample size and test timestamp.
- Preview a diff before editing or deploying.
- Make destructive or high-impact actions explicit and confirm scope.
- Show rollback target and impact before confirmation.

### Threat Intelligence

Source-defined content: latest CVEs with AI summaries, active campaigns, IOC search and custom feed subscriptions.

Design requirements:
- Display source attribution, first/last seen, confidence, severity and freshness.
- Differentiate source facts from AI-generated summaries and recommendations.
- Let analysts inspect evidence behind an IOC or correlation.

### Assets

Source-defined content: protected websites/servers/mobile agents, per-asset threat timeline, per-asset rule configuration and deployment status.

Design requirements:
- Show online/offline/degraded status and last heartbeat.
- Show asset owner, organization, environment and sensor type.
- Make registration and revocation deliberate, auditable workflows.

### Deployments

Source-defined content: quick deploy, staging vs production, history and rollback.

Design requirements:
- Present a pre-flight summary: targets, rule count, validation, approval, expected risk and canary percentage.
- Show per-node status and failure reasons.
- Do not report deployment success until the target agent confirms application.
- Support cancel and rollback states with clear consequences.

## 5. Design system

**PROPOSED:** use a token-based system for color, type, spacing, radius, elevation, focus states and semantic status. Use accessible contrast and avoid color as the only indicator. Establish components for KPI cards, time-range filters, severity labels, status chips, data tables, empty states, evidence panels, diff viewers, approval dialogs, deployment timelines and event inspectors.

The architecture names shadcn/ui, Radix UI and Tailwind CSS. The chosen component primitives and tokens should be documented as a design-system package shared by all web surfaces.

## 6. Interaction standards

- Filters should be URL-addressable where appropriate so views can be shared within the same authorization boundary.
- Tables need sorting, filtering, column visibility and stable pagination.
- Every chart needs a text/table alternative and defined time zone.
- Live data should not cause disruptive layout jumps.
- Use progressive disclosure for advanced security details.
- Confirm actions that affect production, access, keys, billing or customer data.
- Show success, partial success, failure and retry states separately.
- Avoid ambiguous words such as “safe” when the system has only completed a limited test.

## 7. Accessibility and responsiveness

**OPEN:** select WCAG conformance target. **PROPOSED:** target WCAG 2.2 AA for the web dashboard. Ensure keyboard navigation, visible focus, screen-reader labels, reduced motion support, accessible charts, sufficient contrast and responsive layouts. The mobile experience must be usable with system font scaling and assistive technologies.

## 8. UX research and validation

Test with representative security operators and tenant administrators. Validate common workflows: triage alert, investigate IOC, review AI candidate, compare rule versions, deploy canary, handle failed node, rollback, register asset, invite user, rotate key and export report. Record task completion, errors, time-on-task and user confidence.
