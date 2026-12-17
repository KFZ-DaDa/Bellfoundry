"""Exact small-fleet checks using ordinal versions and exhaustive products.

The oracle never consults the solver's domains, compatibility rows or cost
estimates. It checks the final installation one requirement at a time.
"""

from itertools import product
import random
from types import SimpleNamespace
import unittest

from solver import Feasibility, Network
from versions import version_key


def version(p, i, alias=False):
    if alias and p[0] == "heron":
        return f"0!1.{i}"
    if alias and p[0] == "wren":
        return f"1.{i}.0+scan"
    if alias and p[0] == "crane":
        return f"0:1.{i:03}.0-00"
    return f"1.{i}.0"


def key(p, i):
    return version_key(version(p, i), p[0])


def price(changes, paid):
    return sum(p[0] == "plain" or (p, j) not in paid for p, j in changes.items())


class Case:
    """A small generated catalog, also available as the planner's input."""

    def __init__(self, seed, *, n=4, m=4, count=2, eco=None):
        rng = random.Random(seed)
        self.eco = eco or ("plain", "heron", "wren", "crane")[seed % 4]
        self.names = [(self.eco, f"p{i}") for i in range(n)]
        self.m = m
        self.here = {f"d{i}": {p: rng.randrange(min(2, m)) for p in self.names
                                if i == 0 or rng.random() < .8}
                     for i in range(count)}
        self.yanks = {(p, i) for p in self.names for i in range(m) if rng.random() < .1}
        self.rules = {}
        self.issues = {}
        density = rng.uniform(.05, .6)
        for p in self.names:
            for i in range(m):
                for q in self.names + [(self.eco, "absent")]:
                    if p != q and rng.random() < (density if q in self.names else .04):
                        low, high = sorted(rng.sample(range(m + 1), 2))
                        self.rules.setdefault((p, i), []).append((q, low, high))
            for _ in range(rng.randint(0, 3)):
                affected = {i for i in range(m) if rng.random() < .6}
                if affected:
                    self.issues[str(len(self.issues))] = p, affected, rng.randrange(101)

    def state(self):
        state = SimpleNamespace(deployments={}, exposures={}, requirements={}, advisories={},
                                yanked={}, releases={}, frozen=lambda did, day: False)
        for p in self.names:
            state.releases[p] = {key(p, i): version(p, i) for i in reversed(range(self.m))}
        for p, i in self.yanks:
            state.yanked.setdefault(p, set()).add(key(p, i))
        for (p, i), rules in self.rules.items():
            state.requirements.setdefault(p, {})[key(p, i)] = tuple(
                (q, key(q, a) if a else None, key(q, b) if b < self.m else None)
                for q, a, b in rules)
        for aid, (p, affected, severity) in self.issues.items():
            state.advisories[aid] = {
                "advisory_id": aid, "ecosystem": p[0], "package": p[1],
                "ranges": [{"introduced": version(p, i, True),
                            "fixed": version(p, i + 1, True) if i + 1 < self.m else None}
                           for i in sorted(affected)],
                "severity": severity, "likelihood": 0, "published_day": 0, "exploited_day": None}
        for i, (did, here) in enumerate(self.here.items()):
            state.deployments[did] = {"packages": {p: version(p, j, True) for p, j in here.items()},
                                      "windows": list(range(7)), "criticality": i % 5 + 1}
            state.exposures[did] = {aid: 0 for aid, (p, affected, _) in self.issues.items()
                                    if here.get(p) in affected}
        return state

    def legal(self, did, moved):
        here = self.here[did]
        if any(p not in here or not here[p] < j < self.m or (p, j) in self.yanks
               for p, j in moved.items()):
            return False
        after = here | moved
        for p, j in after.items():
            for q, low, high in self.rules.get((p, j), ()):
                if (p in moved or q in moved) and (q not in after or not low <= after[q] < high):
                    return False
        return True

    def options(self, did):
        here = self.here[did]
        for row in product(*(range(i, self.m) for i in here.values())):
            moved = {p: j for p, j in zip(here, row) if j != here[p]}
            if self.legal(did, moved):
                yield moved

    def closes(self, did, additional):
        return any(p in additional and self.here[did][p] in affected and additional[p] not in affected
                   for p, affected, _ in self.issues.values())


class SolverTests(unittest.TestCase):
    def test_exhaustive_extensions_with_mixed_paid_and_fixed_targets(self):
        checks = possible = 0
        for seed in range(100):
            case = Case(seed)
            state = case.state()
            rng = random.Random(seed + 1000)
            paid = {(p, i) for p in case.names for i in range(1, case.m)
                    if (p, i) not in case.yanks and rng.random() < .33}
            check = Feasibility(state, {(p, key(p, i)) for p, i in paid})
            for did in case.here:
                options = list(case.options(did))
                fixed_rows = [{}] + rng.sample(options[1:], min(len(options) - 1, 4))
                for fixed in fixed_rows:
                    selected = {p: key(p, i) for p, i in fixed.items()}
                    extensions = [{p: j for p, j in row.items() if p not in fixed}
                                  for row in options if fixed.items() <= row.items()]
                    for spare in (0, 1, 2, 4):
                        expected = any(price(ext, paid) <= spare and case.closes(did, ext)
                                       for ext in extensions)
                        self.assertEqual(check.can_add(did, selected, spare), expected,
                                         (seed, did, fixed, spare))
                        checks += 1
                        possible += expected
        self.assertGreater(checks, 2000)
        self.assertGreater(possible, 100)

    def test_specific_target_and_minimum_number_of_changes(self):
        for seed in range(70):
            case = Case(seed + 1200, n=5, m=3, count=1)
            state = case.state()
            site = Network(state).site(state.deployments["d0"]["packages"])
            legal = list(case.options("d0"))
            for p in case.names:
                for j in range(1, case.m):
                    expected = min((len(row) for row in legal if row.get(p) == j), default=None)
                    got = None
                    for bound in range(1, len(case.names) + 1):
                        result = site.find(site.domains, p, 1 << j, {}, 5, max_changes=bound)
                        if result:
                            self.assertIn(result, legal)
                            self.assertEqual(result[p], j)
                            got = len(result)
                            self.assertEqual(got, bound)
                            break
                    self.assertEqual(got, expected, (seed, p, j))

    def test_long_joint_cycle_and_zero_extra_cost(self):
        case = Case(15, n=30, m=2, count=1)
        case.yanks = set()
        case.here = {"d0": dict.fromkeys(case.names, 0)}
        case.rules = {(p, 1): [(case.names[(i + 1) % len(case.names)], 1, 2)]
                      for i, p in enumerate(case.names)}
        first = case.names[0]
        case.issues = {"issue": (first, {0}, 0)}
        state = case.state()
        self.assertFalse(Feasibility(state, set()).can_add("d0", {}, 29))
        self.assertTrue(Feasibility(state, set()).can_add("d0", {}, 30))
        paid = {(p, key(p, 1)) for p in case.names}
        self.assertTrue(Feasibility(state, paid).can_add("d0", {}, 0))
        case.yanks.add((case.names[-1], 1))
        self.assertFalse(Feasibility(case.state(), set()).can_add("d0", {}, 1000))


if __name__ == "__main__":
    unittest.main()
