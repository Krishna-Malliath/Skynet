# Threat Correlation Engine and Distributed Collective Intelligence

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Purpose

The correlation engine turns events from independent WAF nodes and Android agents into cross-sensor intelligence. Its job is to create explainable clusters, identify repeated indicators or behaviors and prioritize downstream investigation or candidate rule generation.

## 2. Correlation inputs

- Attack events from WAF nodes.
- DNS and suspicious-connection events from Android agents.
- Threat indicators from external providers.
- CVE and advisory records.
- Existing campaign and correlation history.

## 3. Source-defined correlation factors

The architecture describes finding related events over a 24-hour window and calculating confidence from:

- Number of unique sensors reporting an indicator.
- Geographic diversity.
- Time distribution (rapid spread can increase confidence).
- Sensor type diversity (for example, WAF plus mobile).
- Indicator type and context (for example, C2 domain versus suspicious IP).

The exact formula is not complete in the source and must be designed, tested and calibrated.

## 4. Correlation scenarios in source

1. A domain appears in mobile DNS telemetry and a WAF referer; the engine links the observations.
2. One IP scans multiple customer WAF nodes with different attack types.
3. A CVE/advisory is published and a WAF sensor observes a matching probe.

These scenarios illustrate candidate logic; they do not prove that an IP/domain is malicious or authorize a global block by themselves.

## 5. Cluster model

A cluster should include:
- Stable cluster ID and cluster type.
- Indicator type/value in protected form.
- First/last observed timestamps.
- Unique sensor count and sensor types.
- Tenant/asset scope and sharing eligibility.
- Linked event IDs and source intelligence references.
- Geography at approved granularity.
- Confidence and confidence explanation.
- Status: active, resolved, false positive or another approved lifecycle.
- Candidate rule link, if any.
- Analyst actions and audit history.

## 6. Privacy and tenant boundaries

Cross-customer correlation is a core product idea, but customer data must not become visible to another tenant by default. Separate internal platform correlation from customer-visible sharing. Phase 4 explicitly describes anonymized, opt-in cross-customer sharing. Until sharing consent and anonymization are implemented and reviewed, expose only tenant-authorized results to customer dashboards.

## 7. Trigger policy

The source shows confidence thresholds for alerting and candidate rule generation. Threshold values are not globally calibrated. A cluster can trigger a **candidate generation workflow**, but the rule lifecycle must still pass validation and the approved risk/approval policy.

## 8. False-positive handling

Analysts need to mark a cluster as false positive, explain why and link supporting evidence. Use this feedback to improve scoring, but do not let one unverified dismissal suppress an indicator globally. Keep tenant-specific and global reputation distinct.

## 9. Scale and reliability

The source proposes partitioning correlation by sensor ID. Evaluate whether the chosen partition key supports cross-sensor joins; global indicators may require a separate index or aggregation path. Define event-time windows, late-arriving event behavior, deduplication, replay/reprocessing, cluster expiry, hot-key protection and backfill procedures.

## 10. Required validation

Build a synthetic multi-sensor dataset covering corroboration, duplicate feeds, clock skew, stale indicators, shared NAT, VPN/Tor egress, false-positive reports, tenant isolation and maliciously crafted event content. Measure precision, recall, cluster latency and downstream alert quality.
