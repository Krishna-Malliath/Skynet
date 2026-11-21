# Threat Model, Abuse Cases and Trust Boundaries

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Method

Use STRIDE or an equivalent structured threat-modeling method for each trust boundary. Revisit the model whenever a new agent, MCP/tool integration, feed source, admin workflow, deployment operation or sharing feature is introduced.

## 2. Assets to protect

- Customer web traffic and application availability.
- Organization and user identities.
- Sensor credentials and device tokens.
- Tenant configuration, assets and security telemetry.
- Threat intelligence source credentials and provider data.
- AI prompts, retrieved context, rule candidates and validation corpora.
- Rule signing private keys and signed bundles.
- Deployment commands, node state and rollback artifacts.
- Billing and entitlement records.
- Audit logs and incident evidence.

## 3. Adversaries and failure sources

- External web attackers targeting customer applications.
- Malicious or compromised customer administrators.
- Compromised WAF node or mobile device.
- Malicious sensor impersonator or replay attacker.
- Poisoned or compromised threat feed.
- Prompt-injection content embedded in IOCs, reports or attack samples.
- Compromised dependency, build agent or deployment credential.
- Insider misuse of super-admin/support access.
- Bugs, misconfiguration, provider outage and clock skew.

## 4. High-priority abuse cases

| ID | Abuse case | Primary defenses |
|---|---|---|
| TM-01 | Tenant A reads Tenant B's event or report | Server-side tenant scoping, DB policy, object authorization tests |
| TM-02 | Stolen sensor key submits forged telemetry | Rotatable credentials, per-asset binding, replay detection, rate limits |
| TM-03 | Malicious feed injects instructions into an LLM prompt | Treat feed content as untrusted data, prompt isolation, structured outputs |
| TM-04 | Model emits broad or destructive WAF rule | Rule scope constraints, test corpus, human approval, canary and rollback |
| TM-05 | Attacker replays an old signed rule bundle | Sequence, expiry, revocation and agent anti-replay state |
| TM-06 | Compromised signing key pushes malicious rules | Key isolation, restricted signing service, revocation and emergency stop |
| TM-07 | Admin deploys to wrong customer/asset | Explicit target preview, RBAC, step-up auth, typed target IDs, audit |
| TM-08 | Feed URL causes SSRF to cloud metadata/internal service | URL allowlist, DNS/IP validation, egress controls and redirect restrictions |
| TM-09 | WebSocket leaks cross-tenant events | Authenticated handshake, server-side topic authorization, isolation tests |
| TM-10 | Android agent over-collects user activity | Data minimization, privacy disclosure, consent, retention and telemetry allowlist |
| TM-11 | Support operator accesses tenant content without cause | Time-bound access, reason capture, approval, visible audit and review |
| TM-12 | Malformed event exhausts ingestion resources | Schema limits, payload caps, quotas, backpressure and isolation |

## 5. Critical trust boundaries

- Internet → public API gateway.
- Customer server → Cloud Brain sensor endpoints.
- Android device → Cloud Brain mobile endpoints.
- Public services → internal Redis Streams/PostgreSQL/Vault.
- AI generation → validator sandbox.
- Validator/approval → signing service.
- SKYNET control plane → customer WAF agent.
- Tenant user → tenant data and action endpoints.
- Platform staff → global control plane.
- CI/CD → artifact registry and production deployment.

## 6. Required artifacts

Maintain a current data-flow diagram, abuse-case register, attack-tree sketches for rule deployment and tenant escape, security test suite and residual-risk sign-off. Every HIGH/CRITICAL risk needs an owner, treatment, target date and release decision.
