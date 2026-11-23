# ADR-008: Redis Streams is the only async transport; Celery is not adopted

Status: Accepted (owner sign-off pending). Addresses R-08. "Decided" is not "verified".

## Context
The architecture lists both "Celery + Redis" (async intel processing) and "Redis Streams" (internal message bus) without saying which does what. Two queue systems mean duplicate work, two failure modes and more operations.

## Decision
- Redis Streams with consumer groups is the only async work transport, used for event ingestion/enrichment WHEN asynchronous work is needed. Celery is not adopted.
- Scheduled jobs use the existing scheduler (`python -m gateway.intel serve`) with DB `job_leases` (one run at a time across processes).
- Redis is not authoritative for anything. It runs with `noeviction`; the state of record is Postgres. Losing Redis must lose only rate-limit counters, caches and in-flight stream entries that can be re-derived.
- Today ingestion is synchronous into the DB (`POST /sensor/events` inserts with `ON CONFLICT DO NOTHING`); no stream or worker exists. A stream is introduced only when measured load or an enrichment step requires it, with idempotent consumers (the `(asset_id, event_id)` key already makes writes idempotent).

Workload boundaries:

| Workload | Mechanism | Authoritative state |
|---|---|---|
| Rate limiting | Redis counters (fail closed, 503 on outage) | none (disposable) |
| Caches (readiness, dashboard) | in-process / Redis, short TTL | Postgres |
| Event ingestion queue | today: synchronous DB insert. Future: Redis Streams + consumer group, idempotent consumers | Postgres `attack_events` |
| Scheduled feeds (NVD, indicators) | existing scheduler + `job_leases` | Postgres |
| Rule deployment | DB state machine with compare-and-swap; no queue | Postgres `rule_deployments` |
| AI rule runs | inline in the request, bounded by a semaphore and quotas | Postgres `ai_rule_runs` |

## Alternatives
1. Celery for everything: second broker semantics, retries/ack model differs from Streams, more ops. Rejected.
2. Both, split by team: duplicated concerns. Rejected.
3. Postgres queue (SKIP LOCKED): viable if Redis is dropped; not chosen because Redis is already a dependency.

## Consequences
One queue technology to operate and monitor (stream length, pending entries, consumer lag). Redis outage degrades rate limiting (fail closed) but never loses authoritative data.

## What changed in code/tests
Nothing (decision and boundaries only).

## What stays open
No stream or consumer is built. Redis persistence/HA settings, stream trimming policy, dead-letter handling and consumer-lag alerting are undesigned. Owner sign-off.
