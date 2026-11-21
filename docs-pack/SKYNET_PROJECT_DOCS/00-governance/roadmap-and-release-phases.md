# Product Roadmap and Release Phases

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Source roadmap

The architecture specifies four broad phases. The month ranges and commercial targets below are reproduced as planning assumptions from the source, not as committed delivery dates or forecasts.

### Phase 1 — MVP (source: months 1–3)

**Goal:** establish a revenue-generating core WAF and dashboard product.

Deliverables specified:
- Cloud Brain backend using FastAPI, PostgreSQL and Redis.
- WAF agent using NGINX, ModSecurity and Python sidecar.
- Basic AI rule engine.
- Next.js security operations dashboard.
- Threat-intelligence ingestion for NVD, CISA and AbuseIPDB.
- One-line WAF installer.
- Email/password authentication and MFA.
- Daily/weekly reports.
- Billing integration (Stripe named in source).

### Phase 2 — Mobile and correlation (source: months 4–6)

Deliverables specified:
- Android VPN-based mobile agent.
- Threat correlation engine.
- Remote deployment from mobile.
- FCM push notifications.
- Opt-in community threat feed.
- Advanced attack maps and campaign tracking.
- WAF support for common platforms including WordPress, Shopify and cPanel.

### Phase 3 — ML and behavior (source: months 7–12)

Deliverables specified:
- Per-asset normal traffic baselines.
- Anomaly detection.
- Behavioral bot fingerprinting.
- UEBA.
- Threat-hunting queries.
- SIEM integration for Splunk, Elastic and Sumo Logic.
- Third-party API.
- iOS mobile agent.

### Phase 4 — Distributed network (source: months 13–24)

Deliverables specified:
- Anonymized opt-in cross-customer threat sharing.
- Public real-time threat map.
- SKYNET Threat Exchange.
- On-premises deployment option.
- SOC 2 / ISO 27001 certification work.
- Enterprise SSO using SAML/OIDC.
- Compliance dashboards for PCI-DSS and GDPR.
- Third-party rule-pack marketplace.

## 2. Recommended release gates

Every phase should be gated by operational readiness, not just feature completion:

1. Requirements and design accepted.
2. Threat model and privacy impact reviewed.
3. Unit, integration, contract and security tests passing.
4. Staging deployment completed and observed.
5. Rollback path tested.
6. Runbooks, alerts and support ownership available.
7. Customer-facing docs and release notes complete.
8. Data migration and recovery plan tested where relevant.

## 3. MVP scope recommendation

The source roadmap identifies Phase 1 as the first revenue product. A practical MVP should keep the core end-to-end path narrow: register organization and asset → install WAF node → receive telemetry → view dashboard → ingest threat intel → generate candidate rule → validate → approve → stage → deploy signed rule → confirm status → rollback if needed.

Do not claim the full distributed collective-intelligence vision is complete until mobile telemetry, cross-sensor correlation, safe sharing and regional distribution operate end-to-end.

## 4. Commercial plan notes

The source lists Free, Pro, Business and Enterprise tiers with example prices and MRR targets. Those numbers should be treated as draft hypotheses. Validate infrastructure cost, support burden, API usage, threat-intelligence licensing, payment costs, taxes, regional pricing and customer willingness to pay before publishing pricing or revenue forecasts.
