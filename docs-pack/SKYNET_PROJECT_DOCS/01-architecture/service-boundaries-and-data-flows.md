# Service Boundaries, Event Flows and Integration Contracts

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Service inventory

The source proposes these Cloud Brain services: gateway, threat-intel, ai-rule-engine, correlation-engine, rule-validator, deployment-service, reporting-service, notification-service and dashboard-api. Their deployment boundaries can evolve, but each capability must have a named owner and contract.

## 2. Responsibilities and boundaries

| Capability | Owns | Must not own |
|---|---|---|
| Gateway | External API auth, routing, rate limits, request validation | Core threat scoring or rule generation logic |
| Threat Intel | Provider adapters, normalization, enrichment, source health | Direct firewall deployment |
| Correlation | Clusters, evidence links, confidence calculation | Secret management or tenant billing |
| AI Rule Engine | Context construction, prompts, candidate generation | Bypassing validation or approval |
| Rule Validator | Isolated evaluation and validation evidence | Publishing rules to production |
| Deployment Service | Approval checks, signing, rollout, status, rollback | Creating rule logic or modifying source telemetry |
| WAF Agent | Local evaluation, rule sync, telemetry submission | Cross-tenant data access |
| Dashboard API | Read models and user-scoped operations | Direct unvalidated database writes from frontend |

## 3. Redis Streams event names in source

- `skynet:intel:new`
- `skynet:rule:generated`
- `skynet:rule:validated`
- `skynet:rule:deployed`
- `skynet:attack:detected`
- `skynet:correlation:hit`

For each stream, define a versioned event schema, producer, consumer group, partitioning key, idempotency key, retry policy, dead-letter handling, retention and PII classification. These details are OPEN in the source.

## 4. Event envelope (PROPOSED)

```json
{
  "event_id": "uuid",
  "event_type": "skynet.attack.detected",
  "schema_version": "1.0",
  "occurred_at": "RFC3339 timestamp",
  "produced_at": "RFC3339 timestamp",
  "tenant_id": "uuid-or-platform-scope",
  "source_id": "sensor-or-service-id",
  "correlation_id": "uuid",
  "idempotency_key": "stable-key",
  "data_classification": "security-telemetry",
  "payload": {}
}
```

Do not use this envelope as a final API contract until accepted. It is a starting point for ADR and schema design.

## 5. Reliability rules

- Consumers must be idempotent because at-least-once delivery is safer than assuming exactly-once delivery.
- Retry transient errors with bounded exponential backoff and jitter.
- Send poison messages to a dead-letter stream with safe redaction and operator visibility.
- Apply schema compatibility rules before producers publish a changed event.
- Keep deployment events and audit events durable enough for forensic review.
- Prevent one tenant's traffic from starving other tenants through quotas and fair scheduling.

## 6. Sequence diagrams to keep current

Maintain diagrams for sensor registration, event ingestion, threat enrichment, correlation cluster creation, AI rule generation, validator execution, human approval, signed deployment, rollback, Android onboarding and customer offboarding.
