# Identity, Authentication, RBAC, Tenant Isolation and Admin Access

> SKYNET Project Documentation | Architecture baseline: SKYNET Architecture Specification v1.0

## 1. Identity categories

- Human dashboard users.
- Platform super-administrators and support operators.
- WAF sensor agents.
- Android mobile agents/devices.
- Internal service identities.
- CI/CD and release-signing identities.

These identities must not share credentials or authorization scopes.

## 2. Authentication baseline

The source describes JWT plus refresh token for dashboard users, rotatable sensor keys for WAF agents, device JWT plus organization API key for mobile agents, mTLS service authentication and TOTP MFA for admin operations. Exact issuer, audience, token rotation, refresh reuse detection, session revocation and device lifecycle are OPEN.

## 3. Role matrix from source

| Role | Source capability |
|---|---|
| `super_admin` | Full platform access and global settings |
| `org_admin` | Full organization access, user management and billing |
| `security_operator` | Manage rules, view data and deploy rules |
| `analyst` | View data and create rules; cannot deploy |
| `viewer` | Read-only organization access |
| `sensor` | Report events only; no read access |

The database example's role comment uses different labels (`admin`, `operator`, `viewer`). Reconcile the role enum and permission matrix before migrations.

## 4. Permission design

Prefer explicit permissions over role-name conditionals. Examples include `assets.read`, `assets.manage`, `events.read`, `intel.read`, `rules.create`, `rules.approve`, `rules.deploy`, `deployments.rollback`, `members.manage`, `billing.manage`, `api_keys.manage`, `platform.tenants.manage` and `platform.rules.publish`.

Authorize on the server for every request and resource. A role check without tenant/resource ownership verification is insufficient.

## 5. Tenant isolation

- Derive tenant context from authenticated membership/service identity.
- Verify every asset, rule, report, event and deployment belongs to that tenant or is explicitly global.
- Scope websocket subscriptions and background jobs.
- Scope object-store paths and signed URLs.
- Include tenant context in audit events.
- Test direct-object-reference attacks across every API group.
- Define global rule access and shared intelligence separately from tenant-owned data.

## 6. API keys and sensor credentials

Generate high-entropy secrets, show raw value only once, store a verifier/hash and prefix, support rotation and revocation, attach allowed asset/scope, record last-used time and alert on anomalies. Do not store a recoverable API key in the organizations table as shown in the initial SQL draft.

## 7. Sessions and privileged operations

Use secure, HTTP-only, SameSite cookies if the approved web auth architecture uses cookies. Protect against CSRF where required. Define session timeout, refresh rotation, logout/revocation and device/session listing. Require step-up MFA for production deployment, global policy changes, key rotation and destructive tenant actions (PROPOSED).

## 8. Joiner/mover/leaver lifecycle

Invite → accept → MFA setup → assign least-privilege role → periodic access review → role change → suspend/revoke → audit evidence. Define behavior when the last organization admin leaves and for emergency recovery.
