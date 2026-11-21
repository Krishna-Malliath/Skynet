# Security Architecture and Secure Engineering Baseline

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Security objectives

Protect customer applications, tenant data, security telemetry, credentials, AI-generated rules, signing keys, deployment agents and platform control-plane functions. Availability and integrity are especially critical because a bad rule can block legitimate traffic or weaken protection.

## 2. Controls specified in the source

- Zero-trust authentication for internal microservice requests.
- JWT access tokens (15 minutes) and refresh tokens (7 days) for dashboard users in the example.
- Rotatable sensor keys for WAF agents.
- Device JWT plus organization API key for mobile agents.
- mTLS for service-to-service communication in Kubernetes.
- TOTP MFA for administrative operations.
- bcrypt cost 12 for passwords.
- SHA-256 hashes for API keys; prefix shown.
- AES-256 encryption for MFA secrets.
- Sanitized attack payload samples and masked/truncated PII in logs.
- Database encryption at rest through TDE or volume encryption.
- TLS 1.3 minimum in transit.
- Ed25519 signatures on rule bundles and agent verification.
- Audit events for login, rules, deployments, assets, keys, intel sources, settings and user changes.

These are source design intentions and still require implementation verification, key lifecycle design and testing.

## 3. Secure development controls (PROPOSED)

- Threat model each exposed service and privileged workflow.
- SAST, dependency scanning, secret scanning, container scanning and IaC scanning in CI.
- Signed build artifacts and provenance for production releases.
- Least-privilege service accounts and short-lived credentials.
- Separate development, staging and production environments.
- Restrict CI runners and production deployment identities.
- Harden container images and run non-root where possible.
- Apply network policies and outbound egress restrictions.
- Review dependencies and licenses.
- Security review for every change to authentication, tenancy, rule generation, signing or deployment.

## 4. Secrets and cryptographic key management

Use Vault or an approved KMS/HSM-backed service for API keys, source credentials, JWT signing keys, database credentials and rule signing private keys. Define key ownership, storage boundary, use permissions, rotation frequency, compromise response, backup and revocation. Never store private signing keys in the ordinary application database or developer `.env` files used for production.

## 5. Secure rule deployment

A rule is not trusted because an LLM generated it or a validator passed. Trust requires provenance, deterministic validation evidence, explicit approval policy, signed immutable artifacts, agent verification, staged rollout, monitoring and rollback.

## 6. Logging and audit

Record actor, action, target, organization/tenant, timestamp, source IP/device where appropriate, correlation ID, result and before/after version references for sensitive operations. Do not log passwords, tokens, raw secrets or unnecessary request payloads. Protect audit logs from tampering and restrict delete privileges.

## 7. Security testing

Test auth/session abuse, IDOR and tenant escape, privilege escalation, sensor impersonation, replay, malformed event ingestion, SSRF through feed configuration, prompt injection through threat data, rule injection, signature forgery, stale bundle replay, unsafe rollback, websocket data leakage, secret exposure, dependency compromise and denial-of-service paths.

## 8. Security ownership

Every component has an engineering owner and a security reviewer for high-risk changes. Define vulnerability intake, severity classification, remediation SLAs and customer notification policy before public launch; these are OPEN in the source architecture.
