# SKYNET: Project Overview in Plain English

Written 2026-11-23 for the founder. Every fact below was checked against the repo on that date, unless marked **unverified**. Nothing here is a sales pitch. Where something is unproven, it says so.

---

## 1. What SKYNET is, in 5 lines

1. SKYNET is a security product that protects websites and servers from attacks.
2. A small program on the customer's server (the **guard post**) stands next to the website's firewall and obeys signed orders from the cloud.
3. The cloud (the **cloud brain**) collects attack reports, reads public threat lists, and uses an AI to **draft** new firewall rules.
4. A human must approve every rule. Rules go out slowly, to a few servers first, and can be pulled back.
5. Today it is a well-tested set of code. It has never protected a real customer. Nothing is deployed anywhere.

---

## 2. The big picture

Think of a building. The **website** is the office inside. The **firewall (WAF)** is the guard at the front door who checks every visitor. The **guard-post agent** is the guard's radio: it receives new "watch for this person" lists from head office and checks they are genuine before the guard uses them. **Head office** is the cloud brain.

```
   INTERNET VISITORS (good and bad)
              |
              v
 +------------------------------------------+
 |  CUSTOMER'S SERVER                       |
 |                                          |
 |   NGINX + ModSecurity  (the WAF)         |   <- the ONLY thing that
 |     checks every request, blocks bad     |      looks at visitors
 |     ones, then passes good ones on       |
 |              |                           |
 |              v                           |
 |        customer's website                |
 |                                          |
 |   guard-post agent  (small helper)       |
 |     - pulls signed rule bundles          |
 |     - checks the signature               |
 |     - tests, swaps, reloads the WAF      |
 |     - reports "applied" or "failed"      |
 +------------------|-----------------------+
                    |  (HTTPS, agent always calls out;
                    |   nobody calls in)
                    v
 +---------------------------------------------------------+
 |  SKYNET CLOUD BRAIN                                     |
 |                                                         |
 |  API gateway (FastAPI)  <---- login, MFA, roles         |
 |     |                                                   |
 |     +-- Database (PostgreSQL): orgs, users, servers,    |
 |     |     attack events, rules, deployments, audit log  |
 |     +-- Redis: speed limits ("max 10 logins a minute")  |
 |     +-- Rules engine: check, approve, sign, roll out    |
 |     +-- Threat intel: public feeds -> scored list       |
 |     +-- AI rule writer: drafts rules (opt-in)           |
 |     +-- Dashboard API: numbers for a future screen      |
 +-------------------|-------------------------------------+
                     |
          +----------+-----------+
          v                      v
   ADMINS (people)         OUTSIDE SERVICES
   approve rules,          CISA, NVD, URLhaus, AbuseIPDB
   watch dashboard,        (threat lists); Anthropic (AI)
   press killswitch
```

Two rules shape everything:
- **Only the WAF looks at visitors.** The agent never sees a request. The cloud never sits in the path of traffic. If the cloud dies, the website keeps running with the last rules.
- **The AI proposes. People decide.** The AI cannot approve, send, or switch off anything.

---

## 3. Each part, in plain words, with honest status

Status words used throughout:
- **Built and tested**: code exists and automated tests pass.
- **Built, not proven in the real world**: code exists, but it has never run against real servers, real traffic, or the real outside service.
- **Decided on paper only**: written down as a plan or decision. No code.
- **Not started**: nothing yet.

### 3.1 Parts, one by one

| Part | What it does (plain words) | Status |
|---|---|---|
| **Cloud API gateway** | The front door of head office. Every request comes through here. Has health checks for monitoring. | Built and tested |
| **Login, MFA, roles** | Email and password login, plus a 6-digit phone code (TOTP). Three roles: admin, operator, viewer. Limits on wrong guesses. No public sign-up. Admins are created from the command line. | Built and tested (tests use a stand-in database, SQLite; a real Postgres run exists in CI) |
| **Tenant separation** | Each customer ("org") sees only its own data. Every database lookup is filtered by org. | Built and tested; real-Postgres check is in CI only |
| **Audit log** | A diary of who did what. Stores facts, never passwords or rule text. | Built and tested. Not append-only storage (an admin of the database could edit it) |
| **Servers ("assets") and sensor keys** | Each protected server gets a secret key (shown once; only a fingerprint is stored). Keys can be rotated. | Built and tested |
| **Event intake** | Servers report attacks. Duplicates ignored, sizes capped, text cleaned, daily quota per server. | Built and tested. The part that sends events from the WAF does not exist (see section 7) |
| **Threat intelligence** | Reads public threat lists (CISA KEV, NVD, URLhaus, AbuseIPDB), cleans them, scores each entry. A scheduler refreshes them. | Built and tested with fake feeds. Real feeds never fetched in tests. Scoring weights are guesses |
| **Rule model and approval** | A rule is checked by a strict allowlist validator, then draft, submitted, approved by a *different* admin. Every edit makes a new version. | Built and tested |
| **Rule signing and rollout** | Approved rules are packed into a bundle, signed (Ed25519), staged, sent to a small group, then more, then all. Rollback and killswitch exist. | Built and tested. Never run on real servers |
| **Guard-post agent** | Pulls bundles, verifies the signature against a key it was given in advance, tests the new rules, swaps them in, reloads the WAF, reports back. Keeps the old rules if anything fails. | Built and tested (154 tests). Never run with a real WAF in production |
| **WAF (NGINX + ModSecurity)** | The guard at the door. A **prototype** in Docker proves NGINX with ModSecurity blocks attacks, keeps working after a bad reload, and accepts agent-written rules. | Built, not proven in the real world. The prototype runs in CI only; the regex-time limit is unproven (section 5) |
| **AI rule writer** | Reads a customer's attack events and the threat lists, asks an AI to draft rules, then throws away anything unsafe. Off by default. Admin only. Draft only. | Built and tested with a fake AI. The real AI was **never called** |
| **Dashboard API** | Read-only numbers: attacks, top attackers, trend line, a 0-100 threat score. | Built and tested. No screen on top of it |
| **Dashboard screen (frontend)** | What a person actually looks at. | Not started |
| **Operations hardening** | Docker images, startup safety checks (refuses to boot with weak secrets), locked dependency lists. | Built and tested as files and checks. Docker images only built in CI, never run (section 5) |
| **Android app** | Phone protection via a VPN-style engine. | Decided on paper only; deliberately postponed (ADR-006) |
| **Correlation engine** | Spots one attack seen by many servers. | Decided on paper only (in the architecture spec; no code) |
| **ML / behaviour analysis** | Learns "normal" and flags odd. | Decided on paper only (spec Phase 3) |

### 3.2 Cloud endpoints, as listed in the cloud-brain README

These are the "doors" the cloud exposes. Grouped by who knocks.

| Who | Doors |
|---|---|
| Anyone | `/healthz`, `/readyz` |
| A person (login) | `/auth/login`, `/auth/login/mfa`, `/auth/me`, `/auth/mfa/setup`, `/auth/mfa/verify` |
| Any logged-in role (read) | `/events`, `/intel/*`, `/dashboard/*`, rule lists, deployment state |
| Admin or operator | `/rules` (create, edit, submit), `/assets` (list, edit) |
| Admin only | rule approve / reject / disable / archive, `/deployments` (create, promote, rollback, killswitch), key rotation, AI settings, start an AI run |
| A protected server (sensor key) | `/sensor/heartbeat`, `/sensor/events`, `/sensor/deploy/current`, `/sensor/deploy/ack` |

---

## 4. How a rule travels

This is the heart of the product. Each step is a gate. A rule can be stopped at any of them.

1. **A draft is written.** Either a person writes it, or the AI does. The AI is given the customer's own attack events plus public threat info, with secrets masked. It answers in a fixed format. Anything that does not fit is thrown away whole.
2. **Automatic safety checks.** The strict validator allows only a short list of safe rule shapes. The AI's rule must also quote text that really appears in the cited attack, must not touch protected sites (like Google or GitHub), and must not duplicate an existing rule. Failures are counted and dropped, never "fixed".
3. **It is saved as a `draft`.** AI drafts are tagged `ai:rule-writer`. There is no AI login. The AI cannot submit, approve, or deploy. Ever.
4. **A human submits it** (admin or operator).
5. **A different admin approves it.** The person who wrote, edited, or asked the AI for the rule cannot approve it. This is "four-eyes". Approval is tied to the exact text (a fingerprint), so a changed rule needs new approval.
6. **A third person signs it into a bundle.** An admin who did *not* write or approve any of the included rules creates the deployment. The cloud signs the whole rule set with a secret key. It first re-checks every rule and checks its own signature.
7. **Staged (0%).** Nothing is served yet.
8. **Small test group (canary, default 5% of servers, at least one).** The group is picked by a fixed formula, frozen when staging starts. Only older servers that have sent a heartbeat count as "trusted" voters.
9. **Wait and watch.** Before moving on: enough trusted servers must report "applied", none may report "failed", and a minimum wait (default 5 minutes) must pass. A human clicks promote. There is no auto-promote.
10. **Wider group (default 25%), then everyone (100%).** Same gates at each stage.
11. **On each server, the agent double-checks.** It verifies the signature with a key it already holds (never fetched from the cloud), rejects old or expired bundles, tests the new rules in the WAF first, swaps them atomically, reloads, and reports applied or failed. If anything fails, the old rules stay.
12. **If it goes bad:** failed reports from enough trusted servers trigger an automatic **rollback** (a new bundle with the last good rules). If that is impossible, the rollout is stopped and a human decides. An admin can also roll back by hand, or press the **killswitch** (a signed empty bundle that removes all SKYNET rules).

What the automation can do: go backwards (rollback, abort). What it cannot do: go forwards or switch a rule on by itself.

---

## 5. Proven by tests vs never run in the real world

### 5.1 What automated tests prove

- **1,194 cloud tests pass**, 1 skipped (full run verified on 2026-11-23). **154 agent tests pass**, 2 skipped (verified by running them).
- Login limits, tenant separation, role checks, rule validation, signing, replay protection, rollout gates, rollback, the AI safety filters, and the dashboard maths behave as the code intends, **in the test setup**.
- The agent's signature check and rule check are a copy of the cloud's. A test compares them so they cannot drift apart.
- The WAF prototype job in CI (latest run succeeded) shows NGINX with ModSecurity blocks attacks, serves normal traffic, and survives a broken reload.

### 5.2 What has never run in the real world

Be blunt: **nothing is deployed anywhere**. No customer, no pilot, no live server.

| Never happened | Why it matters |
|---|---|
| Nothing deployed | No evidence yet that it works outside tests |
| The real AI provider was never called | No key, no network in tests. The request format follows documentation only. Quality of the AI's rules is **unmeasured**: no test set, no false-positive data, no comparison with human rules |
| Docker images only built in CI | Never started. The compose file (`docker compose up`) was never run. Container security settings are untested |
| **The regex time limit is unproven** | A bad regex can freeze a firewall. The plan is that ModSecurity's own limits stop it. In CI a 100 KB hostile input returned fast with no log line saying the limit fired. It is unknown if the limit worked or the regex was simply not slow. The ADR says plainly: do not claim ReDoS is bounded |
| Rollout thresholds are uncalibrated | 5%, 25%, 50% acks, 5-minute wait, "2 failed nodes": all are starting guesses. A simulation exists, but it is made-up data. For fleets of 1-2 servers, staging barely protects |
| Real threat feeds never fetched | Tested with fake data only |
| Real Apache/NGINX with the agent in production | Agent was developed on Windows. File-permission checks were only tested as pure logic there, and are skipped on Windows. Linux CI runs them |
| Real Postgres at scale | CI runs the suite on Postgres once, but some new database rules were tested on SQLite first |
| Performance and load | Never measured. Latency numbers from the prototype are from a shared CI machine and only indicative |
| No outside security test | Nobody outside the team has attacked it |

---

## 6. Security decisions and biggest known weaknesses

### 6.1 The risk register (R-01 to R-08)

The docs pack has a list of 16 open risks. Eight are the "blockers" for putting rules on real servers. Each now has a written decision (an ADR: a short "we decided X because Y" note in `docs/adr/`).

**What "Accepted (owner sign-off pending)" means:** the team wrote the decision down and built toward it. You, the owner, have not formally agreed to it yet. And "decided" is not "proven". The repo says this itself: R-01 to R-08 stay **release blockers** until you sign off and each is proven.

| ID | Risk | Decision | Status |
|---|---|---|---|
| R-01 | Who inspects traffic: NGINX/ModSecurity or a Python helper? | ADR-001: ModSecurity inside NGINX is the only inspector. No Python in the traffic path. | Decided, sign-off pending. Prototype passes in CI, but the regex-limit part is unproven |
| R-02 | Two login systems (JWT and NextAuth)? | ADR-002: one authority, SKYNET's own JWT. | Decided, sign-off pending. Refresh tokens not built (15-minute login tokens only) |
| R-03 | Role names clash | ADR-003: admin / operator / viewer. A route-by-role test enforces it. | Decided, sign-off pending |
| R-04 | Raw keys stored in database | ADR-004: store only fingerprints (hashes). Sensor key rotation exists. | Decided, partly built. No rotation for JWT, MFA, or signing keys |
| R-05 | Auto-deploy thresholds were made up | ADR-005: no auto-deploy, ever. Auto only to roll back. | Decided, sign-off pending. Numbers uncalibrated |
| R-06 | Android VPN engine is only pseudocode | ADR-006: cut from v1. No Android protection claims allowed. | Deferred by decision, sign-off required |
| R-07 | Encrypted hostnames hide what we can see | ADR-007: define coverage, disclose limits, no claims beyond what is measured. | Definition only. Nothing measured |
| R-08 | Redis Streams vs Celery overlap | ADR-008: Redis Streams only. | Decided, sign-off pending. Nothing built (intake is direct to the database) |

Other open risks in the register that have no ADR yet (R-09 to R-16) include: vector store choice, data retention, uptime promises, billing and support processes, signing-key recovery (R-13), threat-feed licence terms (R-14), a safe installer (R-15), and multi-org users (R-16).

### 6.2 Controls that already exist

- Passwords, MFA, login-guess limits, role checks, org separation.
- Rules are signed. The agent trusts only a key it was given in advance.
- No auto-deploy. Four-eyes on approval, on deployment, and on promotion.
- Killswitch and rollback.
- The AI is opt-in, admin-only, cost-capped, sees only masked data from its own org, has no tools, and only makes drafts.
- App refuses to start in production with weak or missing secrets.

### 6.3 Biggest known weaknesses (honest list)

1. **Regex cost is unproven** (R-01). One bad rule could slow or evade a firewall node.
2. **The signing key is one plain secret in an environment variable.** No key vault, no rotation, no recovery plan (R-13). If it leaks, an attacker can send rules to every agent. If it is lost, you cannot sign.
3. **Thresholds are guesses** (R-05). Small customers (1-3 servers) get little staging protection. An admin could register fake servers to game the "trusted" vote.
4. **The AI is untested against reality.** Its prompt-injection defence is a mitigation, not a guarantee. The real defences are the validator and a human reviewer.
5. **No backups, no monitoring, no alerts.** If the database dies, there is no tested restore.
6. **The agent cannot enforce domain-blocking rules.** They are skipped (counted, not applied).
7. **No outside security test.** All review so far is internal.
8. **Costs of failure are asymmetric.** A rule that is too broad blocks a customer's real users. Staging and rollback reduce that; they do not remove it.

---

## 7. What is NOT built yet

| Missing | Notes |
|---|---|
| **Frontend dashboard** | Only the API behind it exists |
| **Event shipper (WAF to cloud)** | Built (guard-post `telemetry.py`): tails the ModSecurity JSON audit log, spools durably, ships idempotent batches and a heartbeat. Proven ONLY in the Docker CI prototype with a mock cloud (payloads validated against the real cloud models), not on a real server and not against a live cloud. Needs real traffic before the AI has real data to learn from |
| **Android agent** | Postponed by decision (ADR-006) |
| **Billing, plans, onboarding** | Not started |
| **Key management service (KMS/Vault) and key rotation** | Keys are plain environment values |
| **Backups and restore** | No runbook, no tested restore |
| **Monitoring, alerting, log shipping** | None |
| **TLS front door / reverse proxy** | The gateway speaks plain HTTP on the local machine only |
| **Installer and WAF node image** | No safe installer, no service files (R-15); the agent's Docker image cannot control a real WAF |
| **Outside security test (pen test)** | Not done |
| **EDR-style endpoint agent** | EDR means software on laptops and servers that watches programs, files and processes. SKYNET has none. It only watches web traffic |
| **Network firewall** | SKYNET protects web apps (layer 7). It does not filter general network traffic |
| **Correlation engine, ML, learning loop** | On paper only |
| **Account and data retention rules, SLAs, compliance** | Not started |
| **Re-issue scheduler** | Signed bundles expire after 7 days by default. An admin must re-issue by hand until a scheduler exists |

---

## 8. A realistic comparison to Palo Alto, Fortinet, CrowdStrike

### 8.1 What they have that SKYNET does not

| They have | SKYNET today |
|---|---|
| **Years**: 15 to 25 of operation, with every bug already hit in the field | 32 commits across a few weeks of code. Zero customers |
| **Thousands of engineers** | One founder, directing AI-assisted coding |
| **Threat research teams** that find new attacks themselves and publish them | Reads free public feeds, same as everyone |
| **Real-world data**: telemetry from millions of machines | None. A "collective intelligence" claim needs many customers first |
| **Certifications and audits** (SOC 2, ISO 27001, FedRAMP, Common Criteria) that large buyers require | None. Compliance docs are plans |
| **Global infrastructure**: data centres on every continent, 24/7 operations, incident teams | Docker files and no hosting |
| **Wide products**: network firewalls, endpoint agents, cloud posture, email security, one login across all | One narrow slice, partly built |
| **Sales, partners, and support**: enterprise reps, resellers, 24/7 support | None |
| **Trust**: a name a CISO is not afraid to buy | Unknown name |

CrowdStrike also shows the **risk** of the model SKYNET wants: in July 2024, one bad update from a security vendor crashed millions of Windows machines. SKYNET's staged rollout and rollback exist for this reason. They are untested at scale. (This is public history, not from the repo.)

### 8.2 Where a small new product can realistically win

Not by matching them. By picking one narrow wedge. The wedge you chose: **"AI that writes defences"**, delivered as a cloud service plus a small agent.

What that wedge could offer, if it works:
- **Speed for small teams.** A small company cannot write firewall rules by hand. A draft rule from real attack data, reviewed by a person, is useful to them.
- **Trust by design.** AI proposes, human approves, signed, staged, reversible. The big vendors mostly keep their AI inside their own product and do not show their working. A transparent, audited design is a selling point for careful buyers.
- **Focus.** Mid-size and small web teams are often ignored by the giants, who chase large enterprises.
- **Price and simplicity.** One small agent, one dashboard.

What must be true first (none of it is proven today):
1. The AI's rules must actually be good. Measure with real attacks: how many it blocks, how many real users it wrongly blocks. Today this is **unmeasured**.
2. It must run safely on real servers for a pilot customer.
3. The product needs a screen and a way to get attack data in.
4. There must be a few real customers who will say it saved them time.

No promises. A one-person startup against these companies can fail for dull reasons: no customers, one bad rule that blocks a client, a leaked signing key. The design reduces those risks. It does not remove them.

---

## 9. Glossary (25 terms)

| Term | Plain English |
|---|---|
| **WAF** (web application firewall) | The guard at the website's front door. Checks each request and blocks the nasty ones |
| **NGINX** | Popular free web server software. Here it hosts the WAF |
| **ModSecurity** | The rule-checking engine plugged into NGINX. It reads rules and judges requests |
| **Rule** | One instruction for the guard: "if the request contains X, block it" |
| **SecRule** | The ModSecurity format for one rule |
| **Regex** | A pattern language for matching text. Powerful, but a bad pattern can run for ages |
| **ReDoS** | Making a regex run so long that the server stalls. Like handing the guard a puzzle that never ends |
| **PCRE limit** | A built-in cap on how hard a regex may work. The safety net against ReDoS |
| **Guard-post agent** | The small program beside the WAF. Fetches, verifies, applies rules |
| **Cloud brain** | Head office: database, API, rules, AI, threat lists |
| **Bundle** | A sealed package of rules, signed so it cannot be faked |
| **Signature / Ed25519** | A digital wax seal. Only the holder of the secret key can make it. Anyone with the public key can check it |
| **Pinned key** | A public key stored on the agent in advance. It trusts only that, so a hacked cloud server cannot swap it |
| **Canary** | A small test group that gets a change first, like the canary in a coal mine |
| **Rollout** | Sending a change out to servers in stages |
| **Rollback** | Going back to the last good rules |
| **Killswitch** | Emergency button: sends an empty signed bundle that removes all SKYNET rules |
| **Four-eyes** | Two different people must agree. The writer cannot approve their own work |
| **Tenant / org** | One customer. Separation means they cannot see each other's data |
| **JWT** | A temporary digital pass proving you logged in. Here it lasts 15 minutes |
| **MFA / TOTP** | Second proof of identity: the 6-digit code from a phone app |
| **RBAC** | Role-based access: your role (admin, operator, viewer) decides what you may do |
| **Threat intelligence** | Public lists of known bad IPs, bad sites, and software holes (CVEs) |
| **CVE** | A numbered, publicly known security hole in some software |
| **Prompt injection** | Tricking an AI by hiding orders inside the data it reads. Attack text could try to tell the AI what to do |
| **ADR** | Architecture Decision Record: a short note saying what was decided and why |
| **EDR** | Software on laptops and servers watching programs and files for attacks. SKYNET is not one |
| **CI** | The robot that runs all the tests and builds on every code change (GitHub Actions here) |

---

## 10. Where things live

| Folder or file | What is in it |
|---|---|
| `SKYNET_ARCHITECTURE.md` | The original 2,000-line master plan. A vision. Much of it is not built |
| `docs/PROJECT_OVERVIEW.md` | This file |
| `docs/adr/` | The eight decision notes (ADR-001 to ADR-008) for R-01 to R-08 |
| `docs-pack/SKYNET_PROJECT_DOCS/` | The full documentation pack, split into 11 numbered folders (governance, architecture, apps, intelligence, security, platform, quality, operations, commercial, delivery). Start with `README.md`; the risk list is in `10-delivery/risks-and-open-questions.md`. `SKYNET_PROJECT_DOCUMENTATION_PACK.zip` is the same pack zipped |
| `cloud-brain/` | Head office code. Has its own `README.md` with every endpoint and setting |
| `cloud-brain/gateway/` | The code: `auth.py`, `assets.py`, `sensor.py`, `events.py`, `dashboard.py`, `settings.py`, `preflight.py`, and sub-folders `intel/` (threat feeds), `rules/` (validate, sign, deploy), `ai/` (AI rule writer) |
| `cloud-brain/alembic/versions/` | The 12 database migrations (database changes, step by step) |
| `cloud-brain/tests/` | 26 test files (plus a newer dev-server test file), 1,195 tests |
| `guard-post/` | The agent. `guard_post/` holds code (`agent.py`, `verify.py`, `apply.py`, `rules_check.py`); `tests/` holds 9 test files, 156 tests |
| `waf-prototype/` | The Docker experiment proving NGINX + ModSecurity + agent work together (`run_prototype.py`, `nginx.conf`, `modsec/`). Run by CI only |
| `docker-compose.yml`, `.env.example` | Local setup: database, Redis, gateway, intel scheduler. The example env leaves all secrets blank on purpose |
| `.github/workflows/ci.yml` | The robot: lint, type checks, tests, Postgres run, Docker builds, WAF prototype |
| `graphify-out/` | A generated map of the code (a tool aid, not part of the product) |

---

### Facts that were checked and how

- Test counts: `pytest --collect-only` and full runs: cloud 1,194 passed, 1 skipped; guard-post 154 passed, 2 skipped.
- CI state: latest GitHub run on `main` (WAF prototype commit) succeeded. Two runs just before it failed. The ReDoS check is deliberately non-fatal.
- Commit count (32), migrations (12), ADRs (8), endpoints, and statuses: read from the repo.
- Competitor facts in section 8 are general public knowledge, not from the repo.
- Real-world behaviour of anything marked "never run": **unverified by definition**.
