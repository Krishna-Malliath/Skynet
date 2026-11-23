# ADR-003: Permission model and role names

Status: Accepted (owner sign-off pending). Addresses R-03. "Decided" is not "verified".

## Context
The DB uses `admin`, `operator`, `viewer` (CHECK `ck_users_role`). The architecture RBAC matrix uses `super_admin`, `org_admin`, `security_operator`, `analyst`, `viewer`, `sensor`.

## Decision
Keep the three org-scoped roles as the only API roles, mapped to the document's names:

| DB / API role | Document name | Meaning |
|---|---|---|
| `admin` | `org_admin` | Everything inside the org: sensor keys, approve rules, deploy, kill switch |
| `operator` | `analyst` | Create/edit/submit rules, edit assets; cannot approve, deploy or mint keys |
| `viewer` | `viewer` | Read-only org data |
| sensor key (not a user role) | `sensor` | Report events, pull and ack bundles only; separate credential |

- `security_operator` (manage and deploy rules) is NOT a separate role. Deploying is admin-only on purpose: deployment has four-eyes rules (author != approver != deployer).
- `super_admin` is NOT an API role. Platform tasks (create org, first admin, MFA reset) use the admin CLI (`python -m gateway.admin`), which is not reachable from the network. A role outside admin/operator/viewer cannot even be stored (DB CHECK).
- The matrix is explicit in `cloud-brain/tests/test_permission_matrix.py`; a new route missing from it fails the test.

## Alternatives
1. Implement the five-role model: migration of existing rows, more four-eyes combinations, no current need. Deferred.
2. A platform super-admin HTTP API: a network-reachable all-tenant credential. Rejected for v1.
3. Fine-grained permissions (`rules.approve`, ...) as the identity doc prefers: possible later behind the same matrix.

## Consequences
Small, testable role set. No platform console over HTTP in v1. No migration needed.

## What changed in code/tests
- `tests/test_permission_matrix.py`: lists every route from the OpenAPI schema, asserts each is in the matrix (and none is stale), then calls each protected route as viewer, operator and admin: 403 below the minimum, anything other than 401/403 at or above it (404/422 count as "authorized"). Also: unauthenticated gets 401, sensor routes reject user tokens and bad keys, a `super_admin` user cannot be stored.
- What the test enforces: every route in the OpenAPI schema is in the matrix and no entry is stale; each role-protected route is called with viewer, operator and admin tokens (403 below the minimum; below 500 and not 401/403 at or above it); unauthenticated calls get 401; sensor routes reject user tokens and bad keys and a valid sensor key reaches them; a `super_admin` user cannot be stored. It does not prove the semantics behind the status (for example that an authorized call does the right thing).
- Real inconsistencies found in the code: none; the only inconsistency was naming (docs vs DB), resolved by the mapping above.
- Observations for the owner (unchanged): deployment reads (`GET /deployments*`), `GET /intel/feeds` and `/orgs/me/ai-settings` are admin-only, so operators and viewers cannot see rollout status; `POST /assets` and `rotate-key` are admin-only because sensor keys steer rollouts; rule `disable`/`archive`/`approve`/`reject` are admin-only.

## What stays open
Owner sign-off; whether operators/viewers may read deployment status; multi-org identity (R-16); permission-name granularity.
