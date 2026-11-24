# ADR-002: One auth authority (SKYNET-issued JWT); NextAuth is not an authority

Status: Accepted (owner sign-off pending). Addresses R-02. "Decided" is not "verified".

## Context
The architecture lists "JWT + NextAuth.js" without saying which component issues, stores and refreshes tokens, and also "JWT (15 min) + Refresh (7 days)" for dashboard users. Two issuers would mean two session lifetimes, two revocation paths and two sources of role/org truth.

## Decision
- cloud-brain is the only token issuer and verifier: access JWT (15 min, `SKYNET_JWT_TTL_MINUTES`, default 15) and refresh token (7 days) minted by `/auth/*`. Role and org are re-read from the DB on every request (already true in `get_principal`), never trusted from the token.
- The dashboard frontend is a plain client of the API. A NextAuth-style library may be used only as a client-side session helper (keep the token, call refresh); it never issues, signs or validates tokens and holds no user table.
- MFA (TOTP) stays inside cloud-brain (`/auth/login/mfa`).
- Refresh tokens (built, migration 0013): opaque random value stored only as a sha256 hash, rotated on every use (reuse of an old one revokes the family), 7-day absolute and 24 h idle lifetime. The access JWT carries `sid` (session = family id); `get_principal` checks the session is not revoked (one PK lookup per request), so logout takes effect at once.

## Alternatives
1. NextAuth as session authority with the API trusting its tokens: a second trust root, role/org drift, the API cannot revoke. Rejected.
2. Both, bridged: more moving parts and no clear owner of logout/revocation. Rejected.
3. Third-party OIDC IdP: reasonable later (see R-16, multi-org identity); out of scope for v1.

## Consequences
- One place to enforce MFA, lockout, rate limits, deactivation and audit.
- The frontend must handle expiry/refresh itself.
- No SSO in v1.

## What changed in code/tests
Added `auth_sessions` + `refresh_tokens` tables, `POST /auth/refresh`, `/auth/logout`, `/auth/logout-all`, `sid` claim, per-IP and per-session rate limits, expired-row purge in the intel scheduler tick, `tests/test_auth_refresh.py`. Access tokens without `sid` are refused by default (`SKYNET_ALLOW_SIDLESS_ACCESS_TOKENS`, enable for one token lifetime only when upgrading a live deployment). Rotation is strict: a used token replayed outside the grace window (`SKYNET_REFRESH_GRACE_SECONDS`, 10 s, only while its child is unused) or the loser of a concurrent double refresh revokes the family; inside the grace window the replay gets a plain 401 (a stolen just-used token gets no new token either). Live sessions per user are capped (20, oldest revoked). Existing behaviour that already matches: HS256 with a pinned algorithm, `typ=mfa` tokens unusable as access tokens, DB re-check of user/org/role on every request (`tests/test_auth.py`, `tests/test_mfa.py`).

## What stays open
- Frontend side: no BFF / httpOnly-cookie flow yet (the dev demo keeps the access token in sessionStorage and does not use the refresh token); no device/session management UI; no admin endpoint yet calls `revoke_user_sessions` (password change, role change, deactivation do not exist as endpoints).
- Purged used rows lose reuse detection: once a token passes its idle expiry (24 h) and is purged, replaying it is an unknown token (generic 401, no family revoke); it was refused anyway because expired.
- Done: MFA enrolment revokes other sessions; admin `reset-mfa` revokes all; an MFA-state mismatch is refused on access and refresh.
- Later: session list / device management; step-up auth for sensitive actions; a BFF httpOnly-cookie flow needs CSRF protection; revoke other sessions on password change (no such endpoint yet).
- Revocation is per session (`sid`), not per access-token `jti`; sid-less pre-0013 tokens cannot be revoked individually (max 15 min).
- Owner sign-off.
