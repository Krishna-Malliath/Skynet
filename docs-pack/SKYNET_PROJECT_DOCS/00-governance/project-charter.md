# Project Charter and Product Definition

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Purpose

SKYNET is an AI-powered distributed cybersecurity ecosystem. Its defining product idea is **distributed collective intelligence**: protected websites, APIs, servers and mobile agents act both as consumers and producers of security intelligence. A detection at one participating node can contribute intelligence that helps other participating nodes defend themselves.

This document defines the product intent, boundaries and product-level principles. It is not a substitute for detailed engineering specifications in the other documents.

## 2. Product outcomes

1. Protect customer web applications and APIs through a centrally managed WAF node.
2. Collect security telemetry from protected assets and Android mobile agents.
3. Ingest and normalize external threat intelligence, including CVEs, government advisories and IOC feeds.
4. Correlate observations across sensors and sources to identify campaigns and repeated attack patterns.
5. Use AI to propose defensive rules, while keeping validation, authorization and deployment controlled.
6. Distribute versioned, signed rule bundles to participating WAF nodes and report deployment results.
7. Give administrators, analysts and customers a web dashboard for security operations, assets, rules, intelligence, reports and deployments.

## 3. Product surfaces

| Surface | Primary users | Primary value |
|---|---|---|
| Cloud Brain / platform services | Internal platform operators and services | Central coordination, APIs, intelligence and orchestration |
| Customer web dashboard | Org admins, security operators, analysts, viewers | Security visibility and control |
| Platform administration console | SKYNET super-admin / operations staff | Tenant, service, policy and platform operations |
| WAF node and agent | Customer infrastructure | Web protection, telemetry and signed rule synchronization |
| Android mobile agent | Individual users / managed device users | DNS and connection metadata protection and reporting |
| External integration interfaces | Customer systems and partners | Exchange intelligence and operational events |

## 4. Product principles from the architecture

- **Zero-trust internally:** every microservice authenticates requests to other services.
- **Sensor-first:** protected nodes report telemetry continuously.
- **Rule-as-code:** firewall rules are versioned, auditable and rollback-capable.
- **AI in the loop, not in control:** AI generates candidate rules; approval is handled by people or explicitly defined confidence/risk policies.
- **Privacy by design:** the Android agent inspects network metadata and does not decrypt HTTPS payloads.

## 5. Scope boundaries

### Included in the target ecosystem

- Cloud Brain services and API gateway.
- Threat-intelligence ingestion, normalization and enrichment.
- Cross-sensor threat correlation.
- AI-assisted rule generation and rule knowledge base.
- Rule validation, approval, signing, distribution and rollback.
- NGINX + ModSecurity WAF node and Python sidecar/agent.
- Next.js security operations dashboard.
- Android VPN-based mobile agent.
- Multi-tenant organizations, users, assets, roles, reports, notifications and billing concepts.
- Production infrastructure, monitoring, support and operating procedures.

### Not yet fully specified

The source architecture does not fully define iOS internals, a public customer API lifecycle, enterprise SSO implementation, exact billing provider integration details beyond Stripe in the roadmap, support tooling, formal SLAs, data residency, or a full certification control set. These are tracked as design work rather than assumed completed capabilities.

## 6. Product success measures

Instrument and report at least:

- Protected assets registered and healthy.
- Telemetry ingestion success and freshness.
- Detection and classification volume by attack type.
- Rule validation pass/fail rates.
- Rule false-positive and true-positive measurements.
- Rule deployment success, failure and rollback rates.
- Time from intelligence ingestion to candidate rule and to approved deployment.
- Dashboard availability and API latency.
- Mobile agent protection status, sync freshness and crash rate.
- Customer activation, retention and plan/entitlement utilization.

Targets are **TBD** until baselines and service objectives are approved.

## 7. Documentation conventions

Every requirement or design statement should be marked as one of:

- **BASELINE:** explicitly specified in `SKYNET_ARCHITECTURE(3).md`.
- **DERIVED:** a necessary consequence of a baseline capability.
- **PROPOSED:** a recommended engineering or operational control that still needs acceptance.
- **OPEN:** a decision that must be resolved by the product or engineering owner.

Do not convert a PROPOSED or OPEN item into an implementation fact without a recorded decision.
