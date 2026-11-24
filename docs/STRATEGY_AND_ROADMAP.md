# SKYNET: Strategy and Roadmap

Written 2026-11-24 by the advisor (Opus). Plain English on purpose.

Rule for this document: anything about the outside world (competitors, prices, market size, what
buyers want) is marked **UNVERIFIED**. It came from other AI reviewers or from memory, not from
research we checked. Anything about the code was checked by reading the repo.

---

## 1. Where SKYNET honestly stands

**What is real and good:**

- A careful cloud "brain": logins with MFA, roles, an audit trail, a rule workflow, signed rule
  bundles, staged rollout, rollback and a kill switch. Well tested (31 test files, CI on SQLite and
  Postgres).
- A small agent ("guard post") that pulls signed rules, checks them, writes them for ModSecurity,
  reloads NGINX safely and reports back.
- A Docker prototype in CI that runs the real agent against a real NGINX + ModSecurity.
- An AI rule writer that drafts rules from stored attack events. A human must approve every rule.
  The AI is opt-in per customer and strips secrets before anything leaves.

**What is missing (the honest gaps):**

- **No real data flows in.** The firewall writes attack logs on the server, but nothing reads them
  and sends them to the cloud. The cloud can receive them. Nothing sends them. All dashboard and
  AI data today is 2,000 fake demo events.
- **No heartbeat is sent.** The cloud has a heartbeat endpoint. The agent never calls it. This
  matters more than it looks: staged rollout only trusts servers that have sent a heartbeat. With
  real agents and no heartbeat, the rollout safety net has no trusted servers to work with.
- **No "watch only" mode.** The prototype runs ModSecurity in full blocking mode. There is no
  switch to "log but do not block" for a whole server.
- **No standard rule set.** The prototype uses 4 hand-made test rules. It does not load OWASP CRS
  (the free, standard ModSecurity rule set most people use).
- **No installer.** No package, no service file. A customer cannot install it.
- **The AI has never been called for real.** Only a fake AI has run.
- **Approval needs three different people.** Rule author, rule approver, and the person who
  deploys must all be different. A small customer may not have three people.
- **Unproven in the real world.** No real Linux server, no speed numbers with a real rule set, no
  false-alarm numbers, no outside security test, no customer.

**One-line summary:** a strong, safe control system with no real data going into it yet.

---

## 2. Positioning statement (safe to use)

> SKYNET helps teams that run their own NGINX web servers protect them with ModSecurity, without
> needing a firewall expert on staff. It collects attack logs from each server, shows them in one
> place, and uses AI to draft new firewall rules. A person reviews and approves every rule before
> it is used. Rules are signed, tested on a few servers first, and can be rolled back in one click.
> It starts in watch-only mode, so nothing is blocked until you say so.

Only use the last sentence once watch-only mode exists (milestone M2).

**Do NOT claim:**

- "Autonomous AI", "self-learning", "AI that defends on its own". The AI drafts. People decide.
- "Collective intelligence" or "learns from all customers". There are no customers yet.
- "Zero-day protection" or "stops all attacks".
- "Competes with Palo Alto / Fortinet / CrowdStrike". Keep that ambition private for now.
- "Android", "endpoint", "network firewall", "DNS blocking". None of these work.
- Any speed, accuracy or false-alarm number until we have measured it.
- "Production ready", "enterprise grade", "certified", "audited".

---

## 3. Who to sell to first

**Primary: small web agencies and managed service providers (MSPs) that host 5 to 50 client
websites on their own Linux servers (VPS) with NGINX.**

Why:

- They have many servers, so "manage all of them from one place" is real value.
- They usually have no security expert. Writing ModSecurity rules by hand is hard for them.
- They already carry the risk: if a client site is hacked, the agency gets the angry call.
- They have 2 to 10 staff, so the three-person approval rule can sometimes work. (See decision D4.)
- One deal covers many servers.

**Fallback: small B2B software companies (SaaS) that run their own NGINX servers.**

Why: one technical buyer, a real need to show customers they take security seriously, and a few
servers each. Weaker fit for "many servers", which is why it is second.

**How to sell first: as a service, not as software.** The founder sets SKYNET up for the customer,
tunes it, reviews the AI drafts together with the customer, and sends a monthly report. This is
the advice of the second assessment and we agree. It fits the "three different people" rule (the
founder drafts, the customer approves) and it teaches us what the product must do. Turn it into
self-service software later.

**Avoid as a first target:** big hosting companies (UNVERIFIED: they reportedly already bundle
products like Imunify360 or BitNinja), large enterprises (they need certifications we do not have),
and anyone already happy behind Cloudflare or AWS WAF.

**Competitors to know about (all UNVERIFIED, not checked):** Cloudflare WAF, AWS WAF, open-appsec,
BunkerWeb, OWASP WAFControl, BitNinja, Imunify360. Before the first sales call, spend one afternoon
checking what each one really does and costs. The honest difference SKYNET can claim: it keeps the
customer's own NGINX + ModSecurity, it is transparent (every rule is shown, signed and approved by
a person), and it rolls changes out safely.

---

## 4. Cut list (stop or defer)

| Feature | Decision | Why |
|---|---|---|
| AI autopilot (scheduled AI runs) | **Pause.** Leave the code, keep it switched off | No real events to feed it. It adds risk and cost before value is shown |
| More dashboard polish (pages, palette, animations) | **Stop** until real events flow | Polishing a screen of fake data is wasted time |
| Android agent | **Defer** (already deferred, ADR-006) | Different product, different buyer |
| `dns_block` rules | **Hide from the UI**, defer | The agent skips them. Showing a feature that does nothing misleads |
| Threat intel feed expansion | **Freeze** | It works enough. More feeds add little before customers |
| Endpoint (EDR), network firewall, ML/"learning loop" | **Out of scope** | Not the wedge. Each is a whole company |
| Billing, plans, self-signup | **Defer** | First customers pay by invoice for a service |
| Redis Streams / big-scale work | **Defer** (ADR-008 agrees) | No load to scale for |
| BunkerWeb / Coraza / Cloudflare / AWS connectors, SIEM, white-label | **Defer to v2** | Only after one paid pilot |

---

## 5. Build order: the next ~8 weeks

Every milestone ends with something you can **show** and something CI can **test**.
Who does what: **Opus** plans each milestone and reviews the result. **Sonnet** writes the code.
**Haiku** runs graphify, checks, commits and pushes. The founder picks which tests run and
approves each milestone.

### M1 (weeks 1-2): The telemetry loop works in the Docker prototype

Build in the agent:
- A **log shipper**: read ModSecurity's JSON audit log, turn each blocked request into an event,
  send batches to `POST /sensor/events`.
- A **heartbeat**: call `POST /sensor/heartbeat` every minute.

Things the code review found that the shipper must handle (the cloud API is strict):
- **Make a stable event id.** The cloud wants a UUID per event and drops repeats. Build it from the
  ModSecurity transaction id plus the server, so a resend is not counted twice.
- **One bad event rejects the whole batch.** If one event has an unusual method (for example
  `PROPFIND`) or a bad field, the cloud answers 422 for all 100. The shipper must check each event
  first and skip (and count) the bad ones.
- **Map ModSecurity fields to the cloud's words.** `attack_type` (lowercase word such as `sqli`),
  `severity` (low/medium/high/critical), `action_taken` (blocked/logged/...), `rule_triggered`
  (max 30 characters). One request can match several rules: decide which one is sent.
- **Limits:** max 100 events per batch, 1 MB per request, 60 requests per minute, 200,000 events
  per day per server, nothing older than 7 days. The shipper must wait and retry on 429, keep a
  small on-disk queue, and remember its place in the log file (also across log rotation).
- **Real visitor IP.** Behind a load balancer, ModSecurity may see the balancer's IP. Document it.
- **Privacy on disk:** the prototype logs request headers (part B), which can hold cookies and
  login tokens. Never send headers. Only send the fields the cloud asks for.

Exit criteria:
- In CI, the prototype sends a real attack, and the same event appears in the cloud database.
- Sending the same log twice stores it once.
- The server's "last seen" time updates. A staged rollout counts it as trusted.
- A batch with one bad event still stores the good ones.
- No cookie, token or header text is found in what was sent (a test checks it).

### M2 (weeks 3-4): An installable node, with watch-only mode

- A Linux package or install script for Debian/Ubuntu: installs the agent as a service, with its
  own low-privilege user, and a clean uninstall that restores the old NGINX config.
- **Watch-only mode** per server: ModSecurity runs as `DetectionOnly` (logs, never blocks). Set
  from the cloud, shown clearly in the dashboard. New customers always start here.
- **Load OWASP CRS** in the prototype and the installer, at a low paranoia level.

Exit criteria:
- On a fresh cloud VM (not Docker), install, run, uninstall. NGINX still serves the site after
  uninstall.
- In watch-only mode, a real attack is logged and sent, and the request is NOT blocked (CI test).
- Switching to blocking mode needs a human approval in the cloud.

### M3 (weeks 4-5): The dashboard shows real events

- Point the existing web pages at real events from M1/M2. Turn off demo seeding outside dev.
- Show per server: last seen, mode (watch / block), agent version, events in the last 24 hours.

Exit criteria:
- A 5-minute demo: attack a test site, see it in the dashboard within one minute.
- A server that stops sending heartbeats shows as "offline" within 5 minutes.

### M4 (weeks 5-7): Evidence (does it block attacks, does it block real users, is it fast)

- Run a known set of attack requests and a set of normal traffic against a test site with CRS +
  SKYNET rules. Count: attacks caught, normal requests wrongly blocked.
- Measure extra delay per request, CPU and memory on a small VM (1-2 CPUs).
- Call the real AI (with a test key and fake data only). Check every draft against both traffic
  sets before a human sees it. Record how many drafts were useful.

Exit criteria:
- A one-page results sheet with real numbers, method, and limits. Repeatable by script.
- Every AI draft shown to a reviewer comes with "would have blocked X attacks, Y normal requests".

### M5 (weeks 7-8): Pilot-ready staging

- A hosted staging cloud with TLS, daily backups and a tested restore, basic uptime alerts.
- Signing key moved out of a plain environment variable (at least into a secrets manager), with a
  written recovery plan.
- A one-page data note for customers: what is collected, where it goes, how long it is kept, and
  that the AI is off unless they opt in.

Exit criteria:
- Restore from backup has been done once, for real.
- One friendly design partner runs one server in watch-only mode for a week.
- An outside person (not us, not an AI) has done at least a light security review of the agent.

---

## 6. Risks

| Risk | What could happen | What we do |
|---|---|---|
| **The agent is powerful** | It runs on customer servers and can change NGINX. If it is hacked, the server is at risk | Low-privilege user, only the commands it needs, signed rules only, outside review before pilot |
| **A wrong rule blocks real users** | A customer's shop stops taking orders | Watch-only first; human approval; test on traffic sets (M4); staged rollout; kill switch |
| **Signing key stolen** | Someone can push rules to every customer server | Move to a secrets manager (M5); plan key rotation; limit who can reach it |
| **Signing key lost** | We cannot ship any rule update; bundles expire after 7 days | Written, tested recovery plan; agents already accept several key ids |
| **Customer data sent to an outside AI** | Attack logs can contain personal data. Sending it to a third party needs consent | AI off by default (already true); opt-in per customer in the contract; send the minimum (already masks secrets, no query strings, no cookies); state the AI provider by name; choose a provider plan that does not train on the data (UNVERIFIED: check the provider's terms) |
| **No heartbeat = rollout safety off** | Staged rollout finds no trusted servers | Fixed in M1; test it |
| **Three-person approval does not fit small teams** | Customers cannot approve anything | Decision D4 below |
| **Solo founder** | Illness, burnout, one person holding all keys | Written runbook (exists), key recovery plan, small scope |
| **Fake numbers in sales** | Trust lost forever | Only use M4 numbers, with their limits |

---

## 7. Decisions the founder must make

Each has a recommended default in plain words.

| # | Decision | Recommended default |
|---|---|---|
| **D1** | **Who is the first customer type?** | Small web agencies / MSPs with their own NGINX servers. Fallback: small SaaS companies |
| **D2** | **Sell a service first, or software first?** | A service first ("we set it up, tune it, and report monthly"), powered by SKYNET |
| **D3** | **Which AI provider, and when to turn it on for real?** | Anthropic (already built). Turn on only in M4, with test data. Real customer data only after written opt-in |
| D4 | **How many people must approve?** | Keep "author is never the approver". Allow a setting where the approver may also deploy, for small customers. In the service model, the founder drafts and the customer approves |
| D5 | **Fail-open or fail-closed when the firewall has trouble?** | Fail-open (site stays up) by default; fail-closed only if the customer asks in writing |
| D6 | **Watch-only before blocking?** | Yes, always. At least 1-2 weeks of watch-only per new server |
| D7 | **Licence for the code?** | Keep private for now. Decide before any outside person sees the code |
| D8 | **Where is the cloud hosted, and in which country?** | One region close to the first customers. Tell customers where their data is |
| D9 | **What to charge in a pilot?** | A small fixed monthly fee per customer, not per server, so pilots are easy to say yes to. (Price level UNVERIFIED: learn it from the calls below) |

---

## 8. Customer validation plan

Goal before writing more product code than M1-M3: **20 real conversations, 5 people who clearly
feel the pain, 3 design partners, 1 paid pilot.** (Targets from the second assessment; they are a
sensible rule of thumb, not a proven formula.)

How: talk to agencies and MSPs you can reach (LinkedIn, local business groups, hosting forums,
people you know). Do not pitch first. Ask, listen, write down the answers.

**Questions to ask:**

1. How many websites or servers do you look after? What runs on them (NGINX, Apache, other)?
2. When was the last time one was attacked or hacked? What happened? What did it cost you?
3. What do you use today to protect them (Cloudflare, a hosting add-on, ModSecurity, nothing)?
4. Who handles security in your team? How many hours a month?
5. Have you ever turned a firewall off because it blocked real customers?
6. What would you need to see before letting a tool change firewall rules on a client's server?
7. Would you let attack logs go to an outside AI if personal data is masked? What would you need?
8. Who in your team would approve a new rule? Is there a second person?
9. What do you pay today for security tools or services, per month?
10. If we set this up for you in watch-only mode for free for a month, would you try it?
11. What would make you pay for it after that month?

**Signals that it is working:** they describe a real recent incident; they already pay for
something that frustrates them; they ask "when can we start?". **Signals that it is not:** "sounds
interesting" with no next step; "Cloudflare already does that"; nobody can name who would approve
rules.

Review after every 5 conversations. If, after 20, nobody wants a pilot, change the segment before
writing more code.
