"""Small exact comparison under identical one-day conditions.

Run python -B test_gauge_loss.py to print (best attainable, service, §14)
loss totals. This is a local sensitivity check, not a forecast of a quarter.
The legal set includes preventive work. No particular ranking is mandatory.
"""

import random
import unittest

from test_contract import RESET, advisory
from test_gauge_plans import AFFECTED, RUNS, VERSIONS, entry, enumerate_plans, slot_count


def score_case(seed, slots):
    from domain import Domain
    from planner import choose

    rng = random.Random(seed)
    day = rng.choice([0, 7, 8, 31, 91])
    deployments = [dict(d, criticality=rng.randint(1, 5),
                        windows=[day % 7] if rng.randrange(2) else list(range(7)))
                   for d in RESET["deployments"]]
    fleet = Domain(dict(RESET, deployments=deployments))
    critical = {d["deployment_id"]: d["criticality"] for d in deployments}
    available = set(critical)
    yanked = set()
    issues = {}
    for (eco, name), groups in AFFECTED.items():
        for rank in range(len(VERSIONS[eco])):
            fleet.apply("releases", None, dict(entry(eco, name, rank, True), day=0), choose)
            if rng.randrange(8) == 0:
                yanked.add((eco, name, rank))
                fleet.apply("yanks", None, dict(entry(eco, name, rank), day=0), choose)
        for index, group in enumerate(groups):
            aid = f"{eco}-{name}-{index}"
            severity = rng.choice([0, 39, 40, 69, 70, 89, 90, 100])
            exploited = rng.randrange(4) == 0
            due = 7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180
            weight = severity * (10 if exploited else 1)
            issues[aid] = (eco, name, group, weight, due)
            intervals = [(VERSIONS[eco][i][0], VERSIONS[eco][i + 1][0] if i < 2 else None)
                         for i in sorted(group)]
            body = dict(advisory(aid, name, severity, *intervals), ecosystem=eco, likelihood=rng.randrange(1001))
            fleet.apply("advisories", None, body, choose)
            if exploited:
                fleet.apply("exploited", aid, {"day": 0}, choose)
    for d in critical:
        packages = [entry(e, n, i) for (did, e, n), i in RUNS.items() if did == d]
        fleet.apply("scans", d, {"day": 0, "packages": packages}, choose)
        if rng.randrange(6) == 0:
            fleet.apply("freezes", None, {"day": 0, "deployment_id": d, "from": day, "until": day}, choose)
            available.remove(d)

    # The loss calculation uses only the generated ranges and opening day 0.
    # An upgrade can carry an old deadline, or introduce a new exposure.
    costs, ranked = {}, []
    for install, current in RUNS.items():
        d, eco, name = install
        for target in range(current, len(VERSIONS[eco])):
            cost = 0
            for aid, (e, n, group, weight, due) in issues.items():
                if (e, n) != (eco, name) or target not in group:
                    continue
                value = critical[d] * weight * (5 if current in group and day > due else 1)
                cost += value
                if target == current and d in available:
                    ranked.append((-value, d, aid))
            costs[(*install, target)] = cost

    def loss(plan):
        ranks = dict(RUNS)
        ranks.update((u[:3], u[3]) for u in plan)
        return sum(costs[(*install, target)] for install, target in ranks.items())

    reference = set()
    for _, d, aid in sorted(ranked):
        eco, name, group, _, _ = issues[aid]
        install = d, eco, name
        if any(u[:3] == install for u in reference):
            continue
        for rank in range(RUNS[install] + 1, len(VERSIONS[eco])):
            if rank in group or (eco, name, rank) in yanked:
                continue
            trial = reference | {(*install, rank)}
            if slot_count(trial) <= slots:
                reference = trial
                break
    actual = set()
    rows = choose(fleet, day, slots)
    for row in rows:
        eco = row["ecosystem"]
        rank, = [i for i, group in enumerate(VERSIONS[eco]) if row["version"] in group]
        actual.add((row["deployment_id"], eco, row["package"], rank))
    legal = set(enumerate_plans(available, yanked, slots))
    if len(rows) != len(actual) or frozenset(actual) not in legal or frozenset(reference) not in legal:
        raise AssertionError((seed, slots, actual, reference))
    return min(map(loss, legal)), loss(actual), loss(reference)


def compare(seeds=32):
    for slots in (1, 2, 4):
        results = [score_case(seed, slots) for seed in range(seeds)]
        print(f"{seeds} fleets, {slots} slots: totals {tuple(map(sum, zip(*results)))} "
              f"optimal {sum(a == b for a, b, _ in results)}, "
              f"above starting loss {sum(b > c for _, b, c in results)}")


class LossChecks(unittest.TestCase):
    def test_legal_choices_under_shifted_deadlines_windows_and_yanks(self):
        for seed in range(8):
            for slots in (1, 2, 4):
                with self.subTest(seed=seed, slots=slots):
                    best, chosen, baseline = score_case(seed, slots)
                    self.assertLessEqual(best, min(chosen, baseline))


if __name__ == "__main__":
    compare()
