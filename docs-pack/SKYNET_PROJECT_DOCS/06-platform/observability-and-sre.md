# Observability, SRE, SLOs and Service Health

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Observability stack in source

The architecture proposes Prometheus, Grafana, Loki and Alertmanager in the monitoring namespace. Use metrics, logs and traces together; do not rely only on dashboards or application logs.

## 2. Service health domains

- API gateway: availability, latency, error rate, auth failures, rate limiting.
- PostgreSQL: connections, query latency, replication lag, locks, storage and backups.
- Redis: memory, evictions, latency, stream lag, consumer groups and availability.
- Celery: queue depth, task age, retries, dead letters and worker health.
- Threat intelligence: source freshness, fetch success, provider rate limits and normalization errors.
- Correlation: events processed, lag, cluster creation latency and duplicate rate.
- AI engine: queue latency, provider latency/error, tokens/cost, malformed output and candidate rates.
- Validator: test duration, sandbox failure, FP/TP outcomes and resource usage.
- Deployment: pending nodes, success/failure, signature rejects, rollout duration and rollback count.
- WAF nodes: heartbeat, rule version, request latency, error rate and telemetry backlog.
- Android: app crash rate, VPN uptime, sync freshness and local queue size.
- Dashboard: page/API latency, websocket connection health and client errors.

## 3. SLO framework (OPEN)

The source does not define numeric SLOs. Define service-level indicators and objectives for API availability, p95/p99 latency, event ingestion freshness, rule distribution delay, deployment success, dashboard websocket freshness, report generation and recovery time. SLOs must distinguish platform service health from protection effectiveness.

## 4. Alerting principles

- Alert on customer impact and actionable conditions, not every transient error.
- Page for sustained critical availability, data integrity, signing failures, unauthorized activity and deployment safety issues.
- Use warning alerts for capacity, queue backlog, provider freshness and degraded but functioning sensors.
- Include runbook links, owner, environment, severity and relevant dashboards.
- Deduplicate related alerts and preserve incident context.

## 5. Logging

Use structured logs with timestamp, service, version, environment, severity, trace/correlation ID, tenant context where appropriate, operation and outcome. Redact secrets, authorization headers and unnecessary payload/PII. Avoid high-cardinality metric labels such as raw IP/domain/tenant IDs; use logs or approved trace attributes for detailed investigation.

## 6. Distributed tracing

**PROPOSED:** propagate trace context across gateway, queue events, workers, model calls, validator and deployment. Record external dependency spans without including secret data or full sensitive prompts.

## 7. Operations dashboards

Maintain separate dashboards for executive posture, platform service health, threat-intelligence feed health, AI/validation pipeline, deployment fleet, WAF node health, mobile fleet and database/queue capacity.

## 8. Capacity management

Track sustained trends, growth rate, headroom and cost. Load-test event ingestion and rule fan-out. Define queue saturation behavior, admission control and per-tenant quotas.
