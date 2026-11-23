"""ADR-005: deterministic (seeded) simulation of staged rollouts.

SYNTHETIC SIMULATION, NOT PRODUCTION EVIDENCE: it exercises the real decision functions
(`rank_cohort`, `failure_exceeded`, `promotion_blocker`) against made-up fleets and failure sets.

Model: a bad bundle fails on a fixed fraction of nodes (a good one on none). Nodes of the stage
cohort ack (applied/failed) in random order. A `patient` operator waits for every cohort node to
ack (the soak time is assumed to cover that); an `immediate` one promotes the moment the gate
(`promotion_blocker`) allows, so cohort nodes that have not acked yet are not waited for.

NOT covered here (endpoint tests in test_rules_deploy.py cover them on a few nodes): node age and
heartbeat trust, key rotation, the frozen snapshot, the fail_version race, ack age and the soak
clock. The simulation assumes every fleet node is trusted and that acks reach the gate in order.
"""

import math
import random
import uuid
from dataclasses import dataclass

import pytest

from gateway.rules.deploy import failure_exceeded, promotion_blocker, rank_cohort
from gateway.settings import Settings

from conftest import TEST_MFA_KEY, TEST_REDIS_URL, TEST_SECRET

FLEETS = (1, 2, 5, 20, 100, 1000)
FRACTIONS = (0.05, 0.2, 0.5, 1.0)
SEEDS = 100


def _settings(**over: object) -> Settings:
    return Settings.model_validate(
        {
            "jwt_secret": TEST_SECRET, "mfa_encryption_key": TEST_MFA_KEY, "env": "dev",
            "database_url": "sqlite:///unused.db", "redis_url": TEST_REDIS_URL, **over,
        }
    )  # fmt: skip


@dataclass(frozen=True)
class Outcome:
    status: str  # active | blocked | rolled_back
    exposed: int  # nodes that were served the bad bundle
    canary_hit: bool  # a failing node was inside the canary cohort
    canary_size: int


def simulate(n: int, fraction: float, seed: int, s: Settings, patient: bool) -> Outcome:
    rng = random.Random(seed)  # noqa: S311 - seeded simulation, not security
    dep = uuid.UUID(int=rng.getrandbits(128))
    nodes = [uuid.UUID(int=rng.getrandbits(128)) for _ in range(n)]
    bad = set(rng.sample(nodes, min(n, max(1, math.ceil(fraction * n))))) if fraction else set()
    canary = rank_cohort(dep, nodes, s.rollout_canary_percent)
    hit = bool(bad & set(canary))
    ok: set[uuid.UUID] = set()  # applied acks
    ko: set[uuid.UUID] = set()  # failed acks
    exposed = 0
    for pct in (s.rollout_canary_percent, s.rollout_second_percent):
        cohort = rank_cohort(dep, nodes, pct)
        exposed = len(cohort)
        pending = [x for x in cohort if x not in ok and x not in ko]
        rng.shuffle(pending)

        def blocker(cohort: list[uuid.UUID] = cohort) -> str | None:
            return promotion_blocker(len(ok & set(cohort)), len(ko), len(cohort), s)

        while pending and (patient or blocker()):
            x = pending.pop()
            (ko if x in bad else ok).add(x)
            if x in bad and failure_exceeded(len(ok), len(ko), s):
                return Outcome("rolled_back", exposed, hit, len(canary))
        if blocker():
            return Outcome("blocked", exposed, hit, len(canary))
    return Outcome("active", n, hit, len(canary))  # promoted to 100%


def exposure_table(s: Settings | None = None) -> list[dict[str, float | int | str]]:
    s = s or _settings()
    rows: list[dict[str, float | int | str]] = []
    for n in FLEETS:
        for frac in FRACTIONS:
            for patient in (True, False):
                outs = [simulate(n, frac, seed, s, patient) for seed in range(SEEDS)]
                rows.append(
                    {
                        "fleet": n, "bad_fraction": frac,
                        "operator": "patient" if patient else "immediate",
                        "reached_100pct": sum(o.status == "active" for o in outs) / SEEDS,
                        "auto_rolled_back": sum(o.status == "rolled_back" for o in outs) / SEEDS,
                        "mean_exposed": round(sum(o.exposed for o in outs) / SEEDS / n, 3),
                        "max_exposed_if_stopped": max(
                            (o.exposed for o in outs if o.status != "active"), default=0
                        ) / n,
                    }
                )  # fmt: skip
    return rows


def test_simulation_is_deterministic() -> None:
    assert exposure_table() == exposure_table()


@pytest.mark.parametrize("n", FLEETS)
def test_canary_is_never_empty_and_nested(n: int) -> None:
    s = _settings()
    dep, nodes = uuid.uuid4(), [uuid.uuid4() for _ in range(n)]
    canary = rank_cohort(dep, nodes, s.rollout_canary_percent)
    rolling = rank_cohort(dep, nodes, s.rollout_second_percent)
    assert len(canary) == max(1, math.ceil(n * s.rollout_canary_percent / 100))
    assert canary == rolling[: len(canary)] and set(rolling) <= set(nodes)


@pytest.mark.parametrize("n", FLEETS)
@pytest.mark.parametrize("patient", [True, False])
def test_good_bundles_complete_on_every_fleet_size(n: int, patient: bool) -> None:
    s = _settings()
    for seed in range(SEEDS):
        assert simulate(n, 0.0, seed, s, patient).status == "active"


@pytest.mark.parametrize("n", FLEETS)
def test_bad_bundle_hitting_the_canary_never_goes_beyond_it(n: int) -> None:
    s = _settings()
    for frac in FRACTIONS:
        for seed in range(SEEDS):
            o = simulate(n, frac, seed, s, True)
            if o.canary_hit:
                assert o.status in ("blocked", "rolled_back")
                assert o.exposed == o.canary_size  # exactly the canary cohort, nothing more


@pytest.mark.parametrize("n", FLEETS)
@pytest.mark.parametrize("patient", [True, False])
def test_total_failure_never_exceeds_the_canary(n: int, patient: bool) -> None:
    s = _settings()
    for seed in range(SEEDS):
        o = simulate(n, 1.0, seed, s, patient)
        assert o.status != "active" and o.exposed == o.canary_size


@pytest.mark.parametrize("n", [1, 2, 3])
def test_small_fleets_do_not_auto_rollback_on_one_failure(n: int) -> None:
    s = _settings()
    for applied in range(0, 5):
        assert not failure_exceeded(applied, 1, s)  # min_failed_nodes=2 floor
    for seed in range(SEEDS):
        for frac in FRACTIONS:
            for patient in (True, False):
                assert simulate(n, frac, seed, s, patient).status != "rolled_back"


def test_promotion_gate_is_stage_specific() -> None:
    s = _settings(rollout_min_applied=1, rollout_min_ack_fraction=0.5)
    assert promotion_blocker(4, 0, 10, s)  # needs ceil(0.5 * 10) = 5 of THIS cohort
    assert promotion_blocker(5, 0, 10, s) is None
    assert promotion_blocker(5, 1, 10, s)  # any trusted failure blocks
    assert promotion_blocker(0, 0, 0, s)  # empty cohort never promotes
    assert promotion_blocker(0, 0, 1, s) and promotion_blocker(1, 0, 1, s) is None
    big = _settings(rollout_min_applied=3)
    assert promotion_blocker(2, 0, 5, big) and promotion_blocker(3, 0, 5, big) is None
    assert promotion_blocker(1, 0, 1, big) is None  # need is capped at the cohort size


def test_failure_thresholds_follow_configuration() -> None:
    s = _settings(rollout_min_failed_nodes=1, rollout_min_sample=1, rollout_failure_ratio=0.5)
    assert failure_exceeded(0, 1, s) and not failure_exceeded(2, 1, s)
