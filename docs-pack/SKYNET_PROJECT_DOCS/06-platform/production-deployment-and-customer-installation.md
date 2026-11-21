# Production Deployment, Release Topology and Customer Rollout

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Deployment targets

SKYNET has two deployment contexts:

1. **Central SKYNET platform:** Cloud Brain, database, Redis, intelligence services, dashboard, monitoring and control plane.
2. **Customer edge:** WAF node, NGINX, ModSecurity, Python agent and local cache.

The Android application is a separate client distribution and update lifecycle.

## 2. Development Compose versus production

The source Compose example is explicitly labelled development. Before production, add hardened networking, secret retrieval, TLS, health/readiness, restart policy, backup/restore, resource limits, image pinning, monitoring, log management, migration jobs and access controls. Avoid publishing PostgreSQL, Redis or Vault to the public Internet.

## 3. Central platform rollout

Recommended sequence:
1. Provision network, identity, database, Redis, object storage, secrets and monitoring.
2. Apply reviewed database migrations.
3. Deploy backward-compatible service versions.
4. Verify internal authentication and message delivery.
5. Run smoke tests against health and critical API flows.
6. Enable ingestion and background consumers gradually.
7. Deploy dashboard and verify authentication/tenant isolation.
8. Confirm alerting, backups and restore access.
9. Enable customer traffic or onboarding after release gate approval.

## 4. WAF customer rollout

The source describes a one-line installer which installs NGINX + ModSecurity, downloads the agent, configures the reverse proxy, registers with Cloud Brain, obtains initial rules and starts telemetry. Production installer requirements:

- Publish signed, versioned install artifacts and checksums.
- Verify OS compatibility before modification.
- Detect existing web-server configuration and make backups.
- Provide dry-run, staged install and uninstall.
- Do not trust arbitrary `curl | bash` execution without signature verification and clear source verification.
- Register asset using a short-lived enrollment token and exchange it for a rotatable sensor credential.
- Test NGINX/ModSecurity configuration before reload.
- Report installation outcome and preserve a local recovery route.

## 5. Production rule rollout

Use staging, canary and rolling strategies. A rollout is complete only when expected nodes acknowledge the exact signed bundle version. Offline nodes remain pending/unknown, not success. Support pause, cancel and rollback.

## 6. Rollback layers

- Application release rollback.
- Database forward-fix or compatible rollback strategy.
- Rule bundle rollback.
- WAF agent rollback.
- Configuration rollback.
- Mobile app staged rollout/previous-version mitigation.

Database schema changes may not be safely reversible; plan migrations accordingly.

## 7. Release record

For every production rollout, record artifact version/digest, source commit, SBOM, migrations, configuration changes, approvers, target environment, canary results, smoke tests, monitoring window, rollback plan and final result.
