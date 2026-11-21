# Operations Runbooks and Daily Platform Procedures

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Runbook structure

Every runbook should contain: purpose, trigger, severity, owner, permissions required, pre-checks, diagnostic steps, action steps, verification, rollback, communications, escalation and evidence to retain.

## 2. Daily checks

- API/service health and SLO burn.
- PostgreSQL storage, replication and backup status.
- Redis memory, stream lag and consumer health.
- Celery queue depth and failed tasks.
- Threat feed freshness and provider errors.
- WAF sensor last-seen and rule-version distribution.
- Pending AI rule candidates and validation failures.
- Deployments stuck in pending/in-progress/failed state.
- Signing verification failures and key expiry/rotation alerts.
- Dashboard websocket and report job health.
- Android fleet heartbeat and sync freshness where available.
- Security alerts, privileged access and audit anomalies.

## 3. Standard operational procedures

### Feed source degraded

Inspect source health, rate-limit status and last successful watermark. Retry within provider limits. Do not discard prior valid data. Mark freshness clearly and disable a source only with recorded reason.

### Sensor offline

Verify last heartbeat, customer network connectivity, agent version, certificate and credential validity. Do not assume the node is unprotected or protected based only on heartbeat. Surface state as unknown/degraded until evidence exists.

### Queue backlog

Identify producer/consumer, age distribution, retry storm and hot keys. Apply backpressure or controlled worker scaling. Avoid dropping events silently. Record any intentional replay or purge.

### Rule deployment stuck

Inspect approval, bundle signature, target compatibility, agent reachability, rollout state and error logs. Do not manually mark success. Retry only after determining idempotency and current node version.

### False-positive report

Link customer example to rule version and deployment cohort. Assess severity and impact, disable/rollback when needed, sanitize sample, add regression fixture and revalidate candidate.

### Key rotation

Follow approved key lifecycle procedure; verify overlap window, dual-key support, agent adoption, revoked key rejection, rollback/recovery and audit record.

## 4. Change management

Use a change record for production config, infrastructure, schema, rule-policy and credential changes. Include impact scope, maintenance window, test evidence, approver, rollback and customer communication. Emergency changes require retrospective review.

## 5. On-call ownership (OPEN)

Define primary/secondary owners for platform, WAF, mobile, data, security and customer support. Set escalation contacts and handoff format before production launch.
