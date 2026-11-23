# ADR-005: Rollout risk model for rule deployment

Status: Accepted (owner sign-off pending). Addresses R-05 as a decision; thresholds are NOT calibrated. "Decided" is not "verified".

## Context
The source doc shows auto-deploy thresholds as illustrations. A bad rule bundle can block legitimate traffic on every node of a customer.

## Decision
1. No auto-deploy of new rules, ever. Automation is allowed only to go back: auto-rollback on failed acks, and auto-abort when rollback is impossible. Every forward move (`promote`) is a human call.
2. Approval matrix (enforced today by four-eyes code): the rule author != the approver; the deployment creator and the promoter are admins who are neither an author nor an approver of any version of the included rules (AI-started runs count as authored by the starter); promoting out of a stage S needs at least max(`SKYNET_ROLLOUT_MIN_APPLIED`, ceil(`SKYNET_ROLLOUT_MIN_ACK_FRACTION` x |cohort of S|)) trusted applied acks from nodes of cohort S that pulled THIS deployment (capped at the cohort size), zero failed trusted acks, and the soak time.
3. Stage percentages and failure thresholds are configuration, not constants. Documented defaults (PROPOSED, uncalibrated): canary 5%, second stage 25%, then 100%; auto-rollback when failed nodes >= 2, sample >= 3 and failed ratio > 0.2; min applied 1; min ack fraction 0.5; soak 300 s (0 only in tests).
4. Calibration procedure (to do before production): (a) run the rollout simulation with the real fleet-size distribution; (b) stage known-good and known-bad bundles on a staging fleet and record time-to-detect and time-to-rollback; (c) set canary so the canary cohort is at least N nodes (see simulation), soak >= the longest ack interval plus margin; (d) record the numbers in this ADR; (e) re-run after any threshold change.
5. Blast radius: a deployment belongs to exactly one org. Nodes only see their own org's deployment (queries pin `org_id`), so a bad bundle can never reach another customer. Within one org the exposure is bounded by the stage cohort (table below). Cohorts are rank based: the org's active assets that existed before the deployment was staged are ordered by hash(deployment id, asset id) and a stage takes the first max(1, ceil(pct x N)) of them, so the canary is never empty on a non-empty fleet and cohorts are nested (canary within rolling within all). Sensors registered after staging are in no cohort.
6. SLO-style guardrails (targets to measure, not yet measured): time from first failed ack to rollback bundle available <= 5 min; a bad bundle that fails on >= 20% of nodes reaches no more than the canary cohort in >= 99% of cases for fleets >= 1000 nodes (the table shows this does NOT hold today for fleets of 100 or lower failure fractions); kill switch to all nodes <= 15 min; zero deployments promoted without the approval matrix (audit query).

## Alternatives
1. Auto-promote on a green canary: rejected, a green canary of a few nodes is weak evidence.
2. Fixed global constants: rejected, fleets range from 1 to thousands of nodes.
3. Global (cross-org) staged rollout of vendor rules: rejected for v1 (would break the single-org blast radius).

## Consequences
Slower rollouts, deliberate. Small fleets need a different policy (below).

## What changed in code/tests
- `gateway/rules/deploy.py`: decisions are pure functions used by the endpoints: `failure_exceeded(applied, failed, settings)` and `promotion_blocker(applied_in_stage, failed, cohort_size, settings, newest_ack_age)`.
- Cohorts are rank based (`cohort_order`, `cohort_prefix`, `rank_cohort`) over a fleet SNAPSHOT frozen at staging (`rule_deployments.fleet`, ordered ids, migration 0012, cap 20,000 ids, otherwise staging answers 409 "Fleet too large to stage"). Later registrations, activations and deactivations cannot move a cohort. Parsed snapshots live in a bounded LRU (128) with single-flight builds and are evicted when the deployment leaves canary/rolling; membership is O(1).
- Trust is one predicate, evaluated at staging (`_trusted_fleet`): an active asset, at least `SKYNET_ROLLOUT_MIN_NODE_AGE_SECONDS` old (default 3600) and with a real heartbeat (`last_seen_at`). At ack time (`_trusted_acks`) an ack counts only if the node is in the snapshot, still active, and its key was not rotated since staging (`assets.key_rotated_at`). Used by the promotion gate and by auto-rollback.
- Promotion (stage-specific): needs max(`min_applied`, ceil(`min_ack_fraction` x |cohort of the stage left|)) trusted applied acks from that cohort, capped at the cohort size; zero trusted failed acks; soak (`SKYNET_ROLLOUT_SOAK_SECONDS`, default 300; prod preflight refuses < 60, label `rollout_soak_too_low`); and the newest counted ack must be at least min(60 s, soak) old.
- Promote race: `rule_deployments.fail_version` is bumped by every failed ack; `promote` reads it with the counts and its compare-and-swap requires it unchanged, so a failed ack landing in between makes the promote a 409 (retry).
- `deploy.create` audit meta records the fleet size and the number of assets created in the org in the last 24 h (recorded only, no refusal).
- Tests: `tests/test_rollout_simulation.py` (below) and, at endpoint level in `tests/test_rules_deploy.py`: young or heartbeat-less nodes never enter the fleet, acks and failed acks of a rotated key do not count, a frozen cohort survives later deactivation/registration, the fleet cap, the promote-vs-failed-ack race (interleaved), the newest-ack age rule, cache single-flight/LRU/eviction. Existing deploy tests set soak 0, ack fraction 0.01, node age 0 to keep the old behaviour.
- `tests/test_rollout_simulation.py`: deterministic seeded simulation of staged rollouts for fleets 1, 2, 5, 20, 100, 1000 using the real `rank_cohort`, `failure_exceeded`, `promotion_blocker`. Asserted: the canary is never empty and nested; good bundles complete on every fleet size in both operator modes; a bad bundle that hits the canary is held at exactly the canary cohort (patient operator); total failure never exceeds the canary; fleets of 1-3 nodes never auto-rollback on one failure; the gate is stage specific and capped at the cohort size. NOT covered by the simulation: node age/heartbeat/key-rotation trust, the snapshot, the fail_version race, ack timing and the soak clock (it assumes every node of the fleet is trusted and acks in random order). Those are covered only by the endpoint tests above, on a handful of nodes.

### Exposure table (synthetic simulation, not production evidence; 100 seeds per row, rank-based cohorts, defaults below)
"reached 100%" = fraction of runs where the bad bundle ended at every node. "immediate" = the operator promotes the moment the gate allows (the nodes of the stage that have not acked yet are not waited for); "patient" waits for every cohort node (what the soak time is for). "max exposed" = largest share of the fleet served the bad bundle in runs that did not reach 100%. Regenerate with `exposure_table()` in `tests/test_rollout_simulation.py`.

| fleet | bad fraction | operator | reached 100% | auto-rollback | mean exposed | max exposed if stopped |
|---|---|---|---|---|---|---|
| 1 | any | any | 0.00 | 0.00 | 1.000 | 1.000 |
| 2 | 0.05-0.5 | any | 0.63 | 0.00 | 0.815 | 0.500 |
| 2 | 1.0 | any | 0.00 | 0.00 | 0.500 | 0.500 |
| 5 | 0.05 / 0.2 | patient | 0.56 | 0.00 | 0.700 | 0.400 |
| 5 | 0.05 / 0.2 | immediate | 0.82 | 0.00 | 0.856 | 0.200 |
| 5 | 0.5 | patient | 0.04 | 0.00 | 0.302 | 0.400 |
| 5 | 0.5 | immediate | 0.39 | 0.00 | 0.512 | 0.200 |
| 5 | 1.0 | any | 0.00 | 0.00 | 0.200 | 0.200 |
| 20 | 0.05 | patient | 0.71 | 0.00 | 0.766 | 0.250 |
| 20 | 0.05 | immediate | 0.81 | 0.00 | 0.841 | 0.250 |
| 20 | 0.2 | patient | 0.29 | 0.14 | 0.421 | 0.250 |
| 20 | 0.2 | immediate | 0.51 | 0.14 | 0.587 | 0.250 |
| 20 | 0.5 | patient | 0.00 | 0.46 | 0.154 | 0.250 |
| 20 | 0.5 | immediate | 0.11 | 0.37 | 0.237 | 0.250 |
| 20 | 1.0 | any | 0.00 | 0.00 | 0.050 | 0.050 |
| 100 | 0.05 | patient | 0.26 | 0.01 | 0.403 | 0.250 |
| 100 | 0.05 | immediate | 0.49 | 0.02 | 0.588 | 0.250 |
| 100 | 0.2 | patient | 0.01 | 0.43 | 0.132 | 0.250 |
| 100 | 0.2 | immediate | 0.03 | 0.53 | 0.171 | 0.250 |
| 100 | 0.5 | patient | 0.00 | 0.74 | 0.056 | 0.250 |
| 100 | 0.5 | immediate | 0.00 | 0.85 | 0.088 | 0.250 |
| 100 | 1.0 | any | 0.00 | 1.00 | 0.050 | 0.050 |
| 1000 | 0.05 | patient | 0.00 | 0.11 | 0.068 | 0.250 |
| 1000 | 0.05 | immediate | 0.00 | 0.11 | 0.100 | 0.250 |
| 1000 | 0.2-1.0 | any | 0.00 | 0.81-1.00 | 0.050 | 0.050 |

Reading it: a bundle failing on 20% or more of a 1000-node fleet never leaves the canary (5% exposed). A bundle failing on only 5% of a 100-node fleet still reaches everyone in 26-49% of runs: ~5 canary nodes rarely include one of the 5 failing nodes, and no gate on a small canary can see that. Fleets of 1-2 nodes cannot be protected by staging at all (the canary IS the fleet, or half of it). Good bundles complete on every fleet size (1, 2, 5, 20, 100, 1000) in all runs, in both operator modes (asserted by tests).

## What stays open
- FIXED (was finding 1): the canary cohort could be empty on small fleets, so even a good bundle completed only 3% (1 node) to 65% (20 nodes) of runs. Now rank based and never empty.
- FIXED (was finding 2): acks were cumulative per deployment and soak was 0. Now acks must come from the cohort of the stage being left, with a default 300 s soak. Cohorts are NESTED, so on tiny fleets the canary and rolling cohorts coincide (1-2 nodes) and staging then gives little or no extra protection (see the table); rolling -> active needs acks from the larger cohort, but those include the canary nodes.
- Accepted (finding 3): fleets of 1-3 nodes never auto-rollback on a single failure (`min_failed_nodes` 2, `min_sample` 3); there a failed ack only blocks promotion and a human decides.
- Accepted: one trusted failed ack blocks promotion until a human aborts or rolls back. There is no "superseding" ack (failed -> applied), because letting a node revise its verdict would also let a flapping or compromised node unblock a rollout. Safe direction; the cost is a manual step.
- Residual risk (by design): an admin can register fake nodes weeks in advance, send heartbeats with their keys and so enter the trusted fleet. Admins are trusted; four-eyes covers rules and deployments, not asset creation. Mitigations are audit review (`deploy.create` records the fleet size and recent asset creations) and the admin-only `POST /assets`, not a code control.
- Inherent limit: staging cannot protect fleets of 1-2 nodes, and a low failure fraction (5%) on mid-size fleets (20-100) slips past a small canary (table). Mitigations are operational (more soak, manual review).
- Cohort nodes that never ack (offline, deactivated) stall promotion until an admin aborts or rolls back (safe direction). Deployments staged before migration 0012 have no snapshot (empty cohort); stage a new one.
- Thresholds are still uncalibrated (steps 4a-4e not done). Guardrails in item 6 are targets, not measurements. Owner sign-off.
