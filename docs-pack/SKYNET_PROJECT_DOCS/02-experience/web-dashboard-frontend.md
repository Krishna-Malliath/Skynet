# Web Dashboard and Frontend Engineering Specification

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Source technology baseline

- Next.js 14 App Router.
- shadcn/ui and Radix UI.
- Tailwind CSS.
- Recharts and/or D3.js for charts.
- WebSockets to FastAPI for real-time updates.
- Leaflet.js for attack geography maps.
- Zustand for client state.
- JWT + NextAuth.js are both named in the source; the integration pattern is OPEN and must be decided before implementing auth.

Do not silently upgrade framework versions or combine auth libraries without an ADR. Verify the selected versions against the actual project lockfile.

## 2. Suggested frontend domains

```text
dashboard/
  app/
    (auth)/login/
    (workspace)/overview/
    (workspace)/events/
    (workspace)/intel/
    (workspace)/rules/
    (workspace)/assets/
    (workspace)/deployments/
    (workspace)/reports/
    (workspace)/settings/
    admin/                      # platform-only, separate authorization
  components/
    charts/
    tables/
    security/
    deployments/
    forms/
    feedback/
  features/
    auth/
    overview/
    events/
    intelligence/
    rules/
    assets/
    deployments/
    reports/
    organization/
    administration/
  lib/
    api/
    auth/
    websocket/
    validation/
    permissions/
  hooks/
  styles/
  tests/
```

This is a recommended structure, not a source-defined folder layout.

## 3. Frontend architectural rules

- Keep server-side data access and client-side interaction boundaries explicit.
- Use typed API clients generated from or checked against OpenAPI.
- Do not store long-lived sensitive credentials in browser local storage.
- Centralize auth/session handling, tenant context and permission checks.
- Enforce authorization on the server; hiding a button is not access control.
- Use server components for appropriate read-heavy pages and client components for interactions/live state.
- Keep WebSocket events normalized into a typed event store.
- Use stable query keys and cache invalidation after mutations.
- Keep secrets and provider API keys on the server.

## 4. Page behavior

### Overview

Fetch aggregate KPIs and time-series data, then subscribe to authorized live events. Provide a degraded state when the socket is disconnected and reconcile with a REST snapshot after reconnect. Never increment counters indefinitely without deduplication/event IDs.

### Event explorer

Support filters for time, asset, source IP, country, attack type, severity, action, triggered rule and correlation cluster. Show sanitized evidence only. Do not expose raw payloads to users who lack permission or where retention policy forbids it.

### Rule workspace

Show candidate queue, rule editor, syntax highlighting, validation evidence, rule diff, approval state, deployment target and audit history. Use explicit save/draft/submit/approve/deploy actions; do not conflate them.

### Asset detail

Show asset metadata, sensor health, last heartbeat, threat timeline, applied rules, deployment state and configuration history.

### Report center

List reports, status, period, generation time and permitted download. Use short-lived signed download URLs and record exports in audit logs (PROPOSED).

## 5. State management

Use Zustand only for client state that benefits from shared transient state (selected filters, open panels, live event buffers). Use a query/cache layer for server state. Avoid duplicating server truth in Zustand.

## 6. Real-time behavior

- Authenticate WebSocket connections securely.
- Revalidate tenant and permission scope server-side.
- Handle reconnect with exponential backoff and jitter.
- Track last-seen event cursor and deduplicate event IDs.
- Provide connection and data freshness indicators.
- Throttle visual updates to avoid rendering every packet/event.
- Fall back to periodic REST refresh where live transport is unavailable.

## 7. Quality requirements

- Component tests for filters, dialogs, data tables and state transitions.
- Contract tests for API clients.
- Playwright end-to-end tests for high-risk workflows.
- Visual regression for core screens where useful.
- Accessibility checks in CI.
- Test tenant switching, expired sessions, revoked permissions and stale WebSocket subscriptions.
