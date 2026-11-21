# Infrastructure Architecture and Environment Strategy

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Environment separation

Maintain at least:

- **Local development:** synthetic data, local containers, fake provider adapters and non-production keys.
- **Shared integration:** deployed services and integration dependencies for team/agent verification.
- **Staging:** production-like topology and sanitized test datasets for release validation.
- **Production:** customer workloads and data, restricted access and change control.

Do not reuse credentials, signing keys, databases, storage buckets or message namespaces across environments.

## 2. Source development topology

Architecture v1.0 provides a Docker Compose example with PostgreSQL, Redis, Vault, gateway, threat-intel, AI rule engine, correlation engine, deployment service and dashboard. Treat it as a local/development topology, not a production security baseline.

## 3. Production topology in source

The source proposes Kubernetes namespaces:

- `skynet-core`: gateway, threat-intel, AI rule engine, correlation engine, deployment service and dashboard API.
- `skynet-data`: PostgreSQL primary/replicas and Redis Sentinel.
- `skynet-monitoring`: Prometheus, Grafana, Loki and Alertmanager.

The source marks Kubernetes as Phase 2+ production layout. Confirm operational capability, database management, backup, upgrade and on-call readiness before adopting it.

## 4. Network zones (PROPOSED)

- Public ingress: WAF/API ingress only.
- Application services: private network, no direct public exposure.
- Data services: private subnets/network policies, access only from approved service identities.
- Admin plane: restricted access path with MFA and strong audit.
- Build/release: isolated CI identities, controlled artifact registry and signing service.
- Monitoring: authenticated, private access; never expose metric/log backends publicly.

## 5. Infrastructure as code

Use reviewed Terraform or another approved IaC tool for networks, compute, databases, storage, DNS, certificates, IAM and monitoring. Keep environment differences parameterized and secret references external. Require plan review and drift detection. Production changes must be attributable to a change request or approved release.

## 6. Container standards

- Pin image versions/digests for production.
- Use minimal base images and non-root users where feasible.
- Run vulnerability and license scans.
- Set CPU/memory limits and health checks.
- Avoid privileged containers except for an explicitly reviewed requirement.
- Mount only required secrets and files.
- Keep stdout/stderr structured and do not log secrets.

## 7. Configuration and secrets

Vault is named as the source secret manager. Define authentication from workloads to Vault, secret path structure, rotation, audit, availability and recovery. Do not pass long-lived production secrets through CI variables unless the credential is narrowly scoped and short-lived.

## 8. Capacity and cost

Estimate baseline and peak event rates, storage growth, AI calls, queue backlog, egress, retention and regional distribution. Use measured workload profiles rather than assuming example replica counts are sufficient.
