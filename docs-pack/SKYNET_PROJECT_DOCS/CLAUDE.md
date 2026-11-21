# CLAUDE.md — SKYNET Engineering Context

Read `README.md` first, then the relevant documents under this pack before implementing a feature.

## Project identity
SKYNET is an AI-powered distributed cybersecurity ecosystem with a Cloud Brain, WAF nodes, Android security agent, threat-intelligence pipeline, cross-sensor correlation, AI-assisted rule generation, validation, approval, signed rule distribution, customer dashboard and platform administration.

## Engineering rules
- Treat `BASELINE`, `DERIVED`, `PROPOSED` and `OPEN` as meaningful design statuses. Never present an OPEN item as decided.
- Before changing a subsystem, read its component document and its linked API, data, security, UX, testing and operations documents.
- Search the existing repository and build a dependency graph before creating new abstractions. Prefer reuse and minimal changes.
- For cross-cutting changes, update API contracts, database migrations, tests, docs and runbooks in the same change.
- Treat all external threat data, sensor data, logs, uploaded artifacts and LLM outputs as untrusted.
- Never bypass tenant authorization, signature verification, audit, validation, approval or human release gates.
- Never put secrets or production data in code, prompts, examples, logs or fixtures. Use synthetic test data.
- Do not scan or test systems without explicit authorization.
- Do not deploy code or firewall rules to production from an agent coding session. Prepare changes and report the required human approvals.

## Security-sensitive paths
Any change to authentication, tenant isolation, key storage, signing, AI prompts/context, rule validation, rule deployment, WAF behavior, VPN data collection or cross-customer sharing requires explicit security review and tests.

## Required final response for implementation tasks
Summarize: requirements addressed; files changed; design decisions; tests run and results; security/privacy implications; migration/deployment steps; rollback plan; unresolved risks; and any human action required.
