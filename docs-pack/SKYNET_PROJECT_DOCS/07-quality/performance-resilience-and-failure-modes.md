# Performance, Resilience, Capacity and Failure-Mode Engineering

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Performance-critical paths

- WAF request inspection and local decisions.
- IP/domain reputation lookup.
- Sensor event ingestion and batch processing.
- Threat feed ingestion and enrichment.
- Cross-sensor correlation.
- LLM candidate generation.
- Rule validation sandbox.
- Rule bundle download, verification and activation.
- Dashboard aggregation and WebSocket delivery.
- Android DNS decision and local packet handling.

## 2. Baseline scalability strategies in source

- Monthly time-based partitioning for attack events.
- Redis cache with TTL for IOC lookups.
- PostgreSQL backing for durable intelligence.
- `pg_trgm` or OpenSearch for search.
- Read replicas for dashboard analytics.
- CDN edge caching for blocklists.
- Horizontal gateway scaling based on CPU/RPS.
- AI engine scaling based on queue depth.
- Correlation partitioning by sensor ID.
- Threat-intel scaling by source count.
- Deployment fan-out through the message queue.
- Regional EU/US rule caches for large deployments.
- PgBouncer transaction pooling.

## 3. Failure-mode matrix

| Failure | Required behavior |
|---|---|
| Cloud Brain unavailable | WAF continues with last-known-good local rules; telemetry queues within bounded capacity |
| Redis cache unavailable | Define local fallback; avoid unsafe fail-open assumptions for protected decisions |
| Redis Streams backlog | Backpressure, alert, retry and operator-visible lag |
| PostgreSQL unavailable | Stop unsafe state transitions; preserve agent's last-known-good state |
| Threat provider unavailable | Preserve last good intelligence with freshness indicator and expiry policy |
| LLM provider unavailable | Queue/retry candidate generation; do not alter active rules |
| Validator unavailable | Candidate remains non-deployable |
| Signing service unavailable | No new signed production bundle; existing rules remain active |
| Agent offline | Mark deployment pending/unknown; do not count as success |
| Invalid signature | Reject bundle, alert and preserve last-known-good version |
| Dashboard WebSocket lost | Show stale/disconnected state and reconcile through REST |
| Android offline | Use local threat cache and defined offline policy; queue telemetry within limits |

## 4. Load test design

Create representative workloads for normal and burst HTTP requests, sensor event batches, feed polling, IOC lookup, correlation windows, candidate generation and rollout fan-out. Test single-tenant and noisy-neighbor patterns. Test regional latency and recovery after backlog accumulation.

## 5. Performance objectives (OPEN)

Do not invent production latency targets. Define p50/p95/p99 thresholds, event freshness, maximum payload size, supported events per second per node, dashboard refresh/freshness, mobile DNS decision latency and rollout completion time after measuring a representative environment.

## 6. Capacity controls

Use bounded queues, per-tenant quotas, connection pools, cache TTLs, retention/partition maintenance and autoscaling. Ensure autoscaling does not create uncontrolled LLM/provider costs. Define maximum telemetry buffer sizes on WAF nodes and Android devices.
