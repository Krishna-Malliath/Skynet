# Privacy, Data Governance, Retention and Cross-Customer Sharing

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Privacy premise

The source explicitly states that the Android agent reads network metadata and not HTTPS payload content. It also calls for sanitized payload samples and masking/truncation of PII in logs. The platform still handles potentially sensitive domains, IP addresses, URLs, user agents, device identifiers, account data and security event details.

## 2. Data minimization

Collect only fields needed for detection, security operations, billing or support. Define whether full URLs, query strings, referers, user agents, DNS names, destination IPs and device identifiers are required. Use truncation, hashing, redaction or aggregation where possible.

## 3. Data inventory

For each data category record: source, purpose, personal/sensitive classification, tenant owner, lawful basis/consent where applicable, processing location, retention period, recipients, sharing state, deletion method and backup expiry behavior.

## 4. Retention schedule (OPEN)

Architecture v1.0 does not define retention periods. Create a retention schedule for attack events, raw provider data, normalized IOCs, CVEs, audit logs, telemetry queues, reports, device events, model prompts, validation corpora and backups. Retention must reflect operational need, legal obligations, provider terms and customer contract. Support deletion/erasure workflows where applicable.

## 5. Cross-customer intelligence sharing

Phase 2 mentions an opt-in community threat feed. Phase 4 specifies anonymized, opt-in cross-customer sharing. Until an approved sharing policy exists:
- do not expose tenant-specific telemetry to other tenants;
- do not share raw payloads or customer identifiers;
- separate internal platform correlation from customer-facing shared intelligence;
- record consent scope, timestamp, version and revocation;
- define anonymization/pseudonymization and re-identification risk;
- provide a way to opt out and stop future contribution.

## 6. AI data governance

Define which data may be sent to external model providers, whether prompts are retained, where processing occurs, how provider training/data-use terms are handled and whether customer-specific models or private deployment are available. Remove secrets and direct identifiers from model context. Keep provenance for generated rules and summaries. Do not use raw customer telemetry for training without documented permission and review.

## 7. Reports and exports

Reports can include attack geography, IOCs, customer asset names and rule effectiveness. Apply user authorization, export audit, short-lived links, watermarking where useful, expiration and deletion lifecycle.

## 8. Governance readiness

The roadmap mentions GDPR and PCI-DSS dashboards and later SOC 2 / ISO 27001 certification. A dashboard is not compliance certification. Build an evidence-backed control program with owners, policies, access reviews, vendor assessments, incident procedures, data processing terms and independent validation before making compliance claims.
