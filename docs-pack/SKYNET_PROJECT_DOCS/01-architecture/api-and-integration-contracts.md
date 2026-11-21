# REST API, WebSocket and External Integration Contracts

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. API baseline

The source defines a base API URL of `https://api.skynet.security/v1` and three authentication headers/concepts: bearer JWT for dashboard users, `X-SKYNET-API-Key` for sensor nodes and `X-SKYNET-Sensor-Key` for WAF agents. Confirm the exact deployment domain and authentication model before production.

## 2. Endpoint groups specified

| Group | Source endpoints / capabilities |
|---|---|
| Authentication | login, logout, refresh, MFA setup/verify, password reset/confirm |
| Dashboard | overview, live feed websocket, attack map, top attackers, top targets, threat score |
| Intelligence | list/get/search indicators, CVEs, campaigns, feeds, IOC check |
| Rules | list/get/create/update/delete/archive, enable/disable, approve/reject, versions, rollback, pending approval, generate, stats |
| Assets | list/register/get/update/delete, events, rules, status, timeline, sensor registration |
| Deployment | list/create/get/cancel/rollback/history |
| Sensor | event batch, heartbeat, latest rules, IP/domain blocklists, register |
| Reports | list, generate, details, download |

## 3. API design rules (PROPOSED)

- Publish OpenAPI for every HTTP API and generate typed clients where useful.
- Use explicit request/response models; reject unexpected fields for security-sensitive operations.
- Use pagination and bounded filters for list endpoints.
- Define consistent error codes and correlation IDs.
- Use idempotency keys for event ingestion, registration and deployment creation.
- Add optimistic concurrency/version preconditions for rule updates and deployment transitions.
- Do not expose internal database models directly.
- Keep sensor and human APIs separately authorized.
- Apply per-tenant and per-sensor quotas/rate limits.
- Use websocket authorization and tenant scoping on connection and every subscription.

## 4. Sensitive operation contracts

Rule approval, rejection, enable/disable, deploy, cancel, rollback, key creation/deletion, user invitation/removal, feed configuration and tenant settings changes require permission checks and audit events. Production deployments should require step-up authentication for high-impact actions (PROPOSED).

## 5. Sensor API requirements

- Authenticate sensor identity and bind it to an asset and organization.
- Validate timestamp range, event count, payload size and supported event types.
- Apply schema versioning and replay/idempotency controls.
- Reject or quarantine malformed events without leaking internal diagnostics.
- A sensor identity may submit only for its own registered asset and must not read customer data.

## 6. WebSocket requirements

The dashboard live feed is described as WebSocket-based. Define authentication handshake, allowed topics, tenant filtering, heartbeat, reconnect/backoff, backpressure, event ordering expectations and behavior when clients fall behind. Do not assume every attack event should be broadcast to every tenant.

## 7. External providers

Each threat source adapter must define API authentication, rate limit, pagination, polling watermark, provider error handling, retry/backoff, source attribution, licensing/terms, data freshness and provider outage behavior. Provider credentials must be referenced through secret management.

## 8. Contract artifacts

Maintain:

- `openapi/skynet-public-api.yaml`
- `openapi/skynet-sensor-api.yaml`
- `asyncapi/skynet-events.yaml` (PROPOSED for Redis Streams/event schemas)
- JSON schema for rule bundles and sensor event batches.
- Versioned example fixtures containing synthetic data only.
