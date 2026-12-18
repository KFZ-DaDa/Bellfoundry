"""Exact small-fleet checks using ordinal versions and exhaustive products.

The oracle never consults the solver's domains, compatibility rows or cost
estimates. It checks the final installation one requirement at a time.
"""

from itertools import product
import random
from types import SimpleNamespace
import unittest

from comparison import starting_policy
from planner import choose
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
        self.accepted = set()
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
        state.acceptances = self.accepted
        state.accepted_until = lambda did, aid, day: 0 if (did, aid) in self.accepted and day == 0 else None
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
        return any((did, aid) not in self.accepted and p in additional and
                   self.here[did][p] in affected and additional[p] not in affected
                   for aid, (p, affected, _) in self.issues.items())

    def complete(self, chosen, slots, options):
        paid = {(p, did if p[0] == "plain" else j)
                for did, row in chosen.items() for p, j in row.items()}
        if len(paid) >= slots:
            return len(paid) == slots
        for did, fixed in chosen.items():
            for row in options[did]:
                if fixed.items() <= row.items():
                    extra = {p: j for p, j in row.items() if p not in fixed}
                    if price(extra, paid) <= slots - len(paid) and self.closes(did, extra):
                        return False
        return True

    def loss(self, state, chosen):
        total = 0
        for did, row in chosen.items():
            after = self.here[did] | row
            total += state.deployments[did]["criticality"] * sum(
                w for aid, (p, affected, w) in self.issues.items()
                if (did, aid) not in self.accepted and after.get(p) in affected)
        return total

    def evaluate(self, state, policy, slots, options):
        chosen = {did: {} for did in self.here}
        for item in policy(state, 0, slots):
            did = item["deployment_id"]
            p = item["ecosystem"], item["package"]
            j = int(item["version"].split(".")[1])
            if p in chosen[did] or item["version"] != version(p, j):
                raise AssertionError(item)
            chosen[did][p] = j
        if any(row not in options[did] for did, row in chosen.items()):
            raise AssertionError(("illegal assignment", slots, chosen))
        if not self.complete(chosen, slots, options):
            raise AssertionError(("slot rule", slots, chosen))
        return self.loss(state, chosen)


def exact_comparison(start=500, seeds=240):
    """Return count, optimal choices, and exact / service / starting daily loss.

    Every deployment has a daily window. All advisories are new, have
    likelihood zero and are unexploited, so forecast and day-zero risk agree.
    Only generated catalogs containing actual dependencies are included.
    """
    count = optimal = 0
    totals = [0, 0, 0]
    for seed in range(start, start + seeds):
        case = Case(seed, n=3, m=3)
        if not case.rules:
            continue
        state = case.state()
        options = {d: list(case.options(d)) for d in case.here}
        plans = [dict(zip(options, rows)) for rows in product(*options.values())]
        plans.sort(key=lambda chosen: case.loss(state, chosen))
        for slots in (1, 2, 3, 5, 10):
            best = next(row for row in plans if case.complete(row, slots, options))
            losses = (case.loss(state, best), case.evaluate(state, choose, slots, options),
                      case.evaluate(state, starting_policy, slots, options))
            totals = [x + y for x, y in zip(totals, losses)]
            count += 1
            optimal += losses[0] == losses[1]
    return count, optimal, tuple(totals)


class SolverTests(unittest.TestCase):
    def test_small_plans_minimize_daily_loss_including_adverse_fills(self):
        count, optimal, (best, service, baseline) = exact_comparison(seeds=35)
        self.assertGreater(count, 100)
        self.assertEqual(count, optimal)
        self.assertEqual(best, service)
        self.assertLessEqual(service, baseline)

    def test_small_independent_plans_minimize_loss_even_when_filling_is_costly(self):
        rng = random.Random(1027)
        for accepted in (False, True):
            for seed in range(3200, 3300):
                case = Case(seed, n=3, m=3)
                case.rules = {}
                if accepted:
                    case.accepted = {(d, a) for d in case.here for a in case.issues if rng.random() < .4}
                state = case.state()
                options = {did: list(case.options(did)) for did in case.here}
                plans = [dict(zip(options, rows)) for rows in product(*options.values())]
                plans.sort(key=lambda chosen: case.loss(state, chosen))
                for slots in (1, 2, 4, 8):
                    best = next(row for row in plans if case.complete(row, slots, options))
                    self.assertEqual(case.evaluate(state, choose, slots, options),
                                     case.loss(state, best), (accepted, seed, slots))

    def test_larger_plans_against_every_legal_extension(self):
        for seed in range(50):
            case = Case(seed + 2000, n=5, m=3, count=3)
            state = case.state()
            options = {d: list(case.options(d)) for d in case.here}
            for slots in (0, 1, 2, 4, 9, 100):
                with self.subTest(seed=seed, slots=slots):
                    case.evaluate(state, choose, slots, options)

    def test_accepted_risk_uses_local_closures_and_never_removes_support_packages(self):
        rng = random.Random(712)
        cases = 0
        for seed in range(120):
            size = 3 if seed < 60 else 5
            case = Case(seed + 2500, n=size, m=3, count=2 if size == 3 else 3)
            if not case.rules:
                continue
            case.accepted = {(did, aid) for did in case.here for aid in case.issues if rng.random() < .5}
            state = case.state()
            options = {d: list(case.options(d)) for d in case.here}
            if size == 3:
                plans = [dict(zip(options, rows)) for rows in product(*options.values())]
            for slots in (1, 2, 4, 9):
                loss = case.evaluate(state, choose, slots, options)
                if size == 3:
                    expected = min(case.loss(state, plan) for plan in plans
                                   if case.complete(plan, slots, options))
                    self.assertEqual(loss, expected, (seed, slots))
                cases += 1
        self.assertGreater(cases, 350)

    def test_oldest_compatible_target_shared_by_two_three_package_bundles(self):
        case = Case(1, n=3, m=3, count=2)
        lib, api, worker = case.names
        case.here = {did: dict.fromkeys(case.names, 0) for did in ("a", "b")}
        case.issues = {"vulnerability": (lib, {0}, 93)}
        case.yanks = {(api, 2), (worker, 2), (lib, 0)}
        case.rules = {(api, 0): [(lib, 0, 1)], (worker, 0): [(lib, 0, 1)],
                      (api, 1): [(lib, 1, 3)], (worker, 1): [(lib, 1, 2)]}
        state = case.state()
        self.assertEqual(choose(state, 0, 2), [])
        for policy in (choose, starting_policy):
            full = policy(state, 0, 3)
            self.assertEqual(len(full), 6)
            self.assertTrue(all(item["version"] == version(lib, 1) for item in full))
        state.yanked[lib].add(key(lib, 1))
        self.assertEqual(choose(state, 0, 100), [])

    def test_fixed_neighbor_is_not_charged_twice(self):
        case = Case(0, n=3, m=2, count=1)
        lib, fixed, helper = case.names
        case.here = {"d0": dict.fromkeys(case.names, 0)}
        case.rules = {(lib, 1): [(fixed, 1, 2), (helper, 1, 2)]}
        case.issues = {"active": (lib, {0}, 50)}
        case.yanks = set()
        check = Feasibility(case.state(), set())
        selected = {fixed: key(fixed, 1)}
        self.assertFalse(check.can_add("d0", selected, 1))
        self.assertTrue(check.can_add("d0", selected, 2))

    def test_replay_cache_tracks_the_feed_but_reads_each_installation(self):
        case = Case(12, n=2, m=2, count=1)
        p, q = case.names
        case.here = {"d0": {p: 0, q: 0}}
        case.yanks, case.issues = set(), {}
        case.rules = {(p, 1): [(q, 1, 2)]}
        state = case.state()

        def feasible():
            return Feasibility(state, set()).can_add("d0", {}, 2)

        self.assertFalse(feasible())
        case.issues = {"new": (p, {0}, 99)}
        state.advisories = case.state().advisories
        self.assertTrue(feasible())
        state.yanked[q] = {key(q, 1)}
        self.assertFalse(feasible())
        state.deployments["d0"]["packages"][q] = version(q, 1)
        self.assertTrue(feasible())
        del state.deployments["d0"]["packages"][q]
        self.assertFalse(feasible())
        state.releases[p][key(p, 2)] = version(p, 2)
        self.assertTrue(feasible())

    def test_union_of_scan_domains_never_excludes_a_real_solution(self):
        # The same set of installed packages with every possible 0/1 rank
        # combination. A target may be current elsewhere in its group.
        for seed in range(12):
            case = Case(50 + seed, n=4, m=3)
            case.here = {str(i): dict(zip(case.names, ranks))
                         for i, ranks in enumerate(product(range(2), repeat=4))}
            state = case.state()
            options = {d: [r for r in case.options(d) if case.closes(d, r)] for d in case.here}
            paid = {(p, 2) for p in case.names[:2] if (p, 2) not in case.yanks}
            for spare in (3, 2, 1, 0):
                check = Feasibility(state, {(p, key(p, j)) for p, j in paid})
                for did, rows in options.items():
                    expected = any(price(row, paid) <= spare for row in rows)
                    self.assertEqual(check.can_add(did, {}, spare), expected, (seed, did, spare))

    def test_staggered_cycle_propagates_the_fix_across_distinct_initial_ranks(self):
        case = Case(15, n=30, m=2, count=1)
        case.m = 100
        case.yanks = set()
        case.here = {"d0": {p: (5 * i + 11) % 33 for i, p in enumerate(case.names)}}
        case.rules = {(p, j): [(case.names[(i + 1) % len(case.names)], j, j + 1)]
                      for i, p in enumerate(case.names) for j in range(case.m)}
        case.issues = {str(i): (p, set(range(33)), 100) for i, p in enumerate(case.names)}
        state = case.state()
        for a in state.advisories.values():
            a["ranges"] = [{"introduced": None, "fixed": version(case.names[0], 33)}]
        self.assertFalse(Feasibility(state, set()).can_add("d0", {}, 29))
        self.assertEqual(choose(state, 0, 29), [])
        self.assertEqual(len(choose(state, 0, 30)), 30)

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
        self.assertEqual(choose(state, 0, 29), [])
        self.assertEqual(len(choose(state, 0, 30)), 30)
        paid = {(p, key(p, 1)) for p in case.names}
        self.assertTrue(Feasibility(state, paid).can_add("d0", {}, 0))
        case.yanks.add((case.names[-1], 1))
        self.assertFalse(Feasibility(case.state(), set()).can_add("d0", {}, 1000))

    def test_bulk_selection_counts_each_plain_change_and_keeps_components_whole(self):
        case = Case(0, n=16, m=2)
        case.here = {str(i): dict.fromkeys(case.names, 0) for i in range(100)}
        case.rules = {(p, 1): [(case.names[i ^ 1], 1, 2)] for i, p in enumerate(case.names)}
        case.issues = {str(i): (p, {0}, i + 1) for i, p in enumerate(case.names)}
        case.yanks = set()
        state = case.state()
        plan = choose(state, 0, 31)
        self.assertEqual(len(plan), 30)
        by_site = {}
        for u in plan:
            by_site.setdefault(u["deployment_id"], {})[u["ecosystem"], u["package"]] = 1
        self.assertTrue(all(case.legal(d, row) for d, row in by_site.items()))

    def test_bulk_values_a_fix_needing_otherwise_unexposed_packages(self):
        case = Case(0, n=16, m=2)
        case.here = {str(i): dict.fromkeys(case.names, 0) for i in range(100)}
        case.rules = {(p, 1): [(case.names[(i + 1) % 16], 1, 2)] for i, p in enumerate(case.names)}
        case.issues = {"root": (case.names[0], {0}, 100)}
        case.yanks = set()
        state = case.state()
        plan = choose(state, 0, 16)
        self.assertEqual(len(plan), 16)
        did, = {item["deployment_id"] for item in plan}
        self.assertEqual(state.deployments[did]["criticality"], 5)
        self.assertTrue(case.legal(did, {(u["ecosystem"], u["package"]): 1 for u in plan}))


if __name__ == "__main__":
    unittest.main()
