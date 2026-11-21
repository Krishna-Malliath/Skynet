# Cloud Brain Backend and Microservice Engineering

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Role

The Cloud Brain is SKYNET's central control and intelligence plane. It provides external APIs, internal event routing, persistent data, caches, asynchronous processing and coordination between threat intelligence, correlation, AI rule generation, validation, deployment, reporting and notifications.

## 2. Source stack

| Layer | Technology | Responsibility |
|---|---|---|
| API gateway | FastAPI + Uvicorn | Async REST, authentication and rate limits |
| Task queue | Celery + Redis | Background processing |
| Message bus | Redis Streams | Internal event routing |
| Primary database | PostgreSQL 16 | Durable state |
| Cache | Redis 7 | Lookups, sessions and short-lived state |
| Search | PostgreSQL + pg_trgm | Threat search |
| Object storage | MinIO or S3 | Rule artifacts and reports |
| Secrets | HashiCorp Vault | API keys and credentials |
| Container | Docker + Compose | Development/service orchestration |

## 3. Suggested service structure from source

```text
cloud-brain/
  gateway/
  threat-intel/
  ai-rule-engine/
  correlation-engine/
  rule-validator/
  deployment-service/
  reporting-service/
  notification-service/
  dashboard-api/
```

## 4. Backend engineering standards (PROPOSED)

- Use Pydantic request/response models and explicit validation.
- Keep API routers thin; place domain logic in application services.
- Use repository boundaries for database access and transaction scope.
- Use dependency injection for provider clients, repositories, clocks and model adapters.
- Use structured JSON logs with correlation IDs and tenant context.
- Make background tasks idempotent and retry-safe.
- Use transactional outbox or equivalent reliable event publication for state changes that must emit events.
- Apply timeouts to all external network/model calls.
- Set bounded concurrency and queue limits.
- Use graceful shutdown and readiness/liveness checks.
- Separate health endpoints from sensitive diagnostic endpoints.

## 5. Service responsibilities

### Gateway

Authenticate, authorize, validate, rate-limit and route. It should not contain threat correlation algorithms or LLM prompts.

### Threat-intel service

Own source adapters, incremental polling, normalization, deduplication, enrichment and feed health.

### Correlation service

Consume sensor and intelligence events, maintain clusters and publish correlation results with evidence references.

### AI rule service

Build tenant-safe context, call model providers, validate structured output and store rule candidates. It must not sign or deploy directly.

### Rule validator

Execute rule tests in a constrained sandbox and store reproducible validation evidence.

### Deployment service

Check policy and approval, sign bundles, orchestrate rollout and rollback, collect agent acknowledgements.

### Reporting / notifications

Generate tenant-authorized reports and deliver security notifications through configured channels.

### Dashboard API

Serve aggregated read models and authorized dashboard actions. It may be a logical service even if initially packaged with the gateway.

## 6. Resilience behavior

- Provider failure should not stop sensor ingestion.
- AI provider outage should queue or defer candidate generation, not disable baseline WAF protection.
- Redis unavailability behavior must be defined separately for cache, queue and event-stream use cases.
- PostgreSQL outage should stop unsafe writes and surface degraded status.
- WAF nodes must retain last-known-good signed rules while disconnected.
- Deployment failure must not silently mark a rule active.

## 7. Configuration

Use typed settings per environment. Separate non-secret config from secrets. Validate mandatory settings at startup. Do not bake environment-specific URLs, credentials or signing keys into images.

## 8. API and database discipline

Follow the API and data model documents. Use migrations, contract tests, bounded pagination and explicit transaction ownership. All tenant-owned queries must carry authorized tenant scope.
