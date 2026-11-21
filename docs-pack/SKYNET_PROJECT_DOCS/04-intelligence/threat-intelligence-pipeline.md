# Threat Intelligence Collection, Normalization and Enrichment

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Purpose

The Threat Intelligence Engine continuously collects external and internal security data, normalizes it to a shared model, enriches indicators and makes evidence available to correlation, AI rule generation and dashboard workflows.

## 2. Source categories from Architecture v1.0

| Category | Named sources | Example cadence in source |
|---|---|---|
| CVE feeds | NVD API, MITRE CVE | 15 minutes |
| Government alerts | CISA KEV, NCSC | 1 hour |
| Malware IOCs | AbuseIPDB, VirusTotal | 30 minutes |
| Domain blocklists | URLhaus, OpenPhish, PhishTank | 1 hour |
| IP reputation | Shodan, GreyNoise, AbuseIPDB | 6 hours |
| OSINT | Security accounts on X/Twitter | 30 minutes |
| Internal sensors | WAF nodes and mobile agents | Continuous |
| Research | arXiv and security blogs | Daily |

These are proposed polling cadences in the source, not provider guarantees. Actual polling must respect provider rate limits, licenses, API availability and customer plan entitlements.

## 3. Pipeline stages

1. **Acquire:** fetch API, TAXII, RSS, webhook or internal events.
2. **Validate:** check schema, source identity, timestamps and required fields.
3. **Normalize:** map provider-specific records into common `NormalizedThreat` and `IOC` structures.
4. **Deduplicate:** identify repeated records without destroying multi-source provenance.
5. **Enrich:** GeoIP, ASN, WHOIS, historical sightings, Shodan/VirusTotal and internal history where authorized.
6. **Classify:** assign attack type, severity, affected technology and source reliability.
7. **Score:** compute confidence using source reliability, corroboration, recency and internal sensor confirmation.
8. **Persist:** store canonical record and raw source reference/data under retention policy.
9. **Publish:** emit events to correlation, rule-generation triggers and dashboard read models.

## 4. Normalized threat model

The source defines a `NormalizedThreat` containing threat ID/type, title, description, severity, confidence, affected technologies, IOCs, attack patterns, source, source URL, publication time and raw data. Add schema version, retrieved time, source record ID, license/terms reference and TLP/handling label where appropriate (PROPOSED).

## 5. Confidence calculation

The source example starts with source weights (CISA KEV, NVD, internal detections, VirusTotal, AbuseIPDB, community), adds corroboration and recent-sighting bonuses, applies an age penalty and adds internal sensor confirmation. Treat its numeric weights as initial heuristics, not statistically calibrated probabilities.

Required controls:
- Keep a score explanation and factor breakdown.
- Distinguish source reliability from indicator confidence.
- Avoid double-counting syndicated feeds that share the same upstream data.
- Add decay/expiry policy appropriate to indicator type.
- Track false-positive reports and source quality over time.
- Do not let an untrusted feed directly trigger a production block.

## 6. Feed operations

For each source define: owner, API credentials reference, terms/license, rate limit, fetch interval, pagination, incremental watermark, dedup key, schema version, backfill policy, provider outage behavior, last success, last error, data freshness and disable switch.

## 7. Security controls

- Treat all provider content as untrusted.
- Sanitize strings before rendering or including them in prompts.
- Never execute scripts, samples or links supplied by a feed.
- Store raw response data separately from normalized fields, with access and retention controls.
- Protect credentials with Vault references.
- Redact keys and sensitive customer data from logs.
- Apply SSRF controls to any user-configurable feed URL: allowlist schemes, block private/link-local/metadata ranges, constrain redirects and DNS resolution, and use egress policy.

## 8. Dashboard provenance

Every displayed indicator should show source(s), source timestamp, ingestion timestamp, first/last observed, confidence, severity, expiry and whether an internal sensor corroborated it. AI summaries must be labelled and must not replace the original source record.
