# Security

SKYNET is pre-release and not deployed. Treat all of it as unaudited.

## Reporting a vulnerability

TODO owner to set a security contact (email or private reporting channel). Until then, do not
open public issues with exploit details.

## Supported versions

None are supported for production yet. Only the `main` branch is maintained.

## Disclosure policy

TODO owner: response time, fix time and credit policy are not decided.

## Threat model summary

- **Cloud API (`cloud-brain`)**: multi-tenant, every row org-scoped. Roles are admin / operator / viewer (ADR-003). One login authority, a SKYNET-issued 15-minute JWT (ADR-002). Keys stored as hashes (ADR-004). Rate limits fail closed when Redis is down.
- **Rule delivery**: Ed25519-signed bundles. The agent checks them against locally pinned keys, blocks replay and rollback, and re-validates every rule. Rollouts are staged; automation may only roll back (ADR-005); a killswitch exists. A deployment's creator cannot have authored or approved its rules (four-eyes).
- **Traffic inspection**: only ModSecurity inside NGINX inspects traffic; no Python in the path (ADR-001).
- **Untrusted input**: rule text, AI output and threat-feed data are treated as untrusted and escaped in the UI.

## Known gaps

- R-01: the regex cost bound (ReDoS) is UNPROVEN.
- R-02: no refresh tokens. R-04: no rotation for the JWT secret or MFA encryption key. R-13: no signing-key recovery.
- R-05: rollout thresholds are uncalibrated.
- R-06, R-07: Android VPN deferred; encrypted-hostname (SNI/ECH) coverage defined but unmeasured (ADR-006, ADR-007).
- No external penetration test. Dependabot only for dependency scanning. Base images not pinned by digest.
- Owner sign-off on R-01..R-08 is pending; they stay release blockers.

Sources: `docs/adr/`, `docs/PROJECT_OVERVIEW.md` section 6.1, and
`docs-pack/SKYNET_PROJECT_DOCS/10-delivery/risks-and-open-questions.md`.

## License

Not chosen. TODO owner decides; no LICENSE file is added on purpose.
