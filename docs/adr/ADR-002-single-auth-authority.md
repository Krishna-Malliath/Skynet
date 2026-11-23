# ADR-002: One auth authority (SKYNET-issued JWT); NextAuth is not an authority

Status: Accepted (owner sign-off pending). Addresses R-02. "Decided" is not "verified".

## Context
The architecture lists "JWT + NextAuth.js" without saying which component issues, stores and refreshes tokens, and also "JWT (15 min) + Refresh (7 days)" for dashboard users. Two issuers would mean two session lifetimes, two revocation paths and two sources of role/org truth.

## Decision
- cloud-brain is the only token issuer and verifier: access JWT (15 min, `SKYNET_JWT_TTL_MINUTES`, default 15) and refresh token (7 days) minted by `/auth/*`. Role and org are re-read from the DB on every request (already true in `get_principal`), never trusted from the token.
- The dashboard frontend is a plain client of the API. A NextAuth-style library may be used only as a client-side session helper (keep the token, call refresh); it never issues, signs or validates tokens and holds no user table.
- MFA (TOTP) stays inside cloud-brain (`/auth/login/mfa`).
- Refresh token design (not built): opaque random value stored only as a hash, rotated on every use (reuse of an old one revokes the family), 7-day lifetime, kept in an httpOnly secure cookie or in memory by the client.

## Alternatives
1. NextAuth as session authority with the API trusting its tokens: a second trust root, role/org drift, the API cannot revoke. Rejected.
2. Both, bridged: more moving parts and no clear owner of logout/revocation. Rejected.
3. Third-party OIDC IdP: reasonable later (see R-16, multi-org identity); out of scope for v1.

## Consequences
- One place to enforce MFA, lockout, rate limits, deactivation and audit.
- The frontend must handle expiry/refresh itself.
- No SSO in v1.

## What changed in code/tests
Nothing new. Existing behaviour that already matches: HS256 with a pinned algorithm, `typ=mfa` tokens unusable as access tokens, DB re-check of user/org/role on every request (`tests/test_auth.py`, `tests/test_mfa.py`).

## What stays open
- Refresh tokens are NOT implemented: `gateway/auth.py` issues only the access token (`TokenOut` has no refresh field). Until built, users log in again every 15 minutes (or the TTL is raised, max 60). Needs a table of hashed refresh tokens, `/auth/refresh`, `/auth/logout`, reuse detection and tests; security sensitive, so not built here.
- No access-token revocation list (a deactivated user is still refused at once by the per-request DB check).
- Owner sign-off.
