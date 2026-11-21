# System Architecture and Component Boundaries

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Architectural concept

SKYNET is a distributed cybersecurity platform built around the Cloud Brain and a fleet of protected nodes/sensors. The core loop is: observe → ingest → normalize/enrich → correlate → generate candidate rule → validate → approve or policy-authorize → sign → distribute → verify → measure effectiveness → learn.

## 2. High-level components

| Component | Responsibility | Source-defined technologies |
|---|---|---|
| Cloud Brain | Central API, orchestration and shared state | FastAPI, Uvicorn, PostgreSQL 16, Redis 7, Celery, Redis Streams |
| Threat Intelligence | Collect, normalize, deduplicate and enrich external/internal intelligence | NVD, CISA KEV, AbuseIPDB, URLhaus, OpenPhish, PhishTank, Shodan, VirusTotal and others named in source |
| Threat Correlation | Link indicators and attack events across sensors | Service using event data and confidence logic |
| AI Rule Engine | Build context and generate candidate firewall rules | LLM + RAG / vector store |
| Rule Validator | Syntax, FP, TP, performance and conflict checks | Isolated validation environment is required; exact technology OPEN |
| Deployment Service | Sign and distribute approved rule bundles | Redis Streams, Ed25519 signatures |
| WAF Node | Protect customer web applications and report telemetry | NGINX, ModSecurity v3, OWASP CRS, Python agent/sidecar |
| Android Agent | Inspect selected network metadata and protect DNS requests | Kotlin, Android VPNService, Jetpack Compose, Room, Retrofit, WorkManager |
| Security Dashboard | Web operations UI | Next.js 14, shadcn/ui, Radix, Tailwind, Recharts/D3, Leaflet, Zustand |
| Platform Administration | Operate tenants, platform services, support and policies | UI/API design to be completed; some roles and audit events specified |

## 3. Trust zones

Treat the following as separate trust zones:

1. Public Internet and external intelligence providers.
2. Customer applications and customer WAF nodes.
3. SKYNET public API edge.
4. SKYNET internal services and message infrastructure.
5. SKYNET data stores and secret management.
6. Human administration surfaces.
7. Android device and local VPN process.
8. Build, CI/CD and release-signing infrastructure.

Every boundary needs an explicit authentication, authorization, validation, logging and failure policy.

## 4. Main event path

1. A WAF or mobile sensor observes an event.
2. The sensor validates and batches permitted metadata.
3. The Cloud Brain authenticates the sensor and validates the event schema.
4. The event is persisted and published to internal event streams.
5. Threat intelligence enriches external or internal indicators.
6. The correlation engine links related observations.
7. The AI rule engine builds evidence-backed context and creates a candidate.
8. The validator runs isolated tests and emits a structured result.
9. Approval policy determines whether human approval is required.
10. The deployment service signs a bundle and schedules rollout.
11. WAF agents verify signature, version and policy before applying.
12. Agents report result and health; the dashboard and feedback systems update.

## 5. Service boundary guidance

Keep business capabilities modular even if early MVP deploys several capabilities in one process/container. A microservice split should be justified by scaling, isolation, security boundary, team ownership or release independence—not by folder naming alone.

## 6. Architecture views to maintain

- Context diagram: actors, customers, providers and systems.
- Container diagram: deployable apps/services/stores.
- Component diagram: internal service responsibilities.
- Deployment diagram: cloud, tenant edge and device topologies.
- Data-flow diagrams: telemetry, threat intel, rule generation and deployment.
- Trust-boundary diagram: secrets, privileged operations, customer separation.

## 7. Explicitly unresolved architecture points

- Whether Celery and Redis Streams overlap or are assigned separate work classes.
- Exact WAF request-inspection integration: ModSecurity performs request inspection, while the Python sidecar is described as handling reputation, rate limiting, bot detection, lookup and telemetry. The hook/interface is not fully specified.
- API Gateway versus dashboard API responsibilities.
- Whether the dashboard auth is FastAPI JWT only, NextAuth as a BFF, or another approved pattern.
- Which vector store, object store and production secret-management topology are selected.
- Whether first production launch uses Compose or Kubernetes.
