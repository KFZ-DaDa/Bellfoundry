"""Independent finite plan oracle for stage 3 (§§1, 10, 11 and 14).

Enumerate the complete final installation for each small deployment, including
preventive choices. Check only edges touching an upgrade, then ask whether an
extension that preserves *every* selected destination fits in the global slot
budget. No planner search, order or range code is shared with the oracle.

Run `python -B test_gauge_bundles.py` for one-day loss comparisons on matched
small cases. Unittest checks legality without prescribing an optimization policy.
"""

import base64
from dataclasses import dataclass, field
from functools import cached_property
from itertools import product
import json
from random import Random
from struct import iter_unpack, pack
import unittest
import zlib

from test_contract import ApiCase, RESET, advisory
from test_gauge_history import requirement
from test_gauge_migration import canonical, legacy_archive
from test_gauge_plans import VERSIONS, entry


CRITICALITY = {d["deployment_id"]: d["criticality"] for d in RESET["deployments"]}
ALL_DAYS = dict(RESET, deployments=[dict(d, windows=list(range(7))) for d in RESET["deployments"]])


@dataclass
class Fleet:
    """Version ranks 0, 1 and 2 refer to the ordered spellings in VERSIONS.

    One ecosystem per miniature. Cross-ecosystem costs are separately exercised
    by test_gauge_plans. For each deployment, changes are (id, name, rank) triples.
    """
    eco: str
    runs: dict                          # deployment -> {package: current rank}
    needs: dict                         # (source, rank) -> [(destination, lower, upper)]
    issues: dict                        # advisory ID -> (package, affected ranks, severity)
    yanked: set = field(default_factory=set)
    frozen: set = field(default_factory=set)

    def choices(self, did):
        old = self.runs[did]
        possibilities = [[rank] + [r for r in range(rank + 1, 3) if (p, r) not in self.yanked]
                         for p, rank in old.items()]
        if did in self.frozen:
            return {frozenset()}
        allowed = set()
        for versions in product(*possibilities):
            final = dict(zip(old, versions))
            changed = {p for p in old if old[p] != final[p]}
            if all(target in final and (low is None or low <= final[target])
                   and (high is None or final[target] < high)
                   for p in final for target, low, high in self.needs.get((p, final[p]), ())
                   if p in changed or target in changed):
                allowed.add(frozenset((did, p, final[p]) for p in changed))
        return allowed

    @cached_property
    def legal_local(self):
        return {did: self.choices(did) for did in self.runs}

    def slots(self, plan):
        if self.eco == "plain":
            return len(plan)
        return len({(p, version) for _, p, version in plan})

    def closes(self, changes, specific=None):
        return any(name == p and self.runs[did][p] in affected and version not in affected
                   and (specific is None or specific == (did, aid))
                   for did, p, version in changes for aid, (name, affected, _) in self.issues.items())

    def extensions(self, plan, budget, specific=None):
        for did, options in self.legal_local.items():
            fixed = frozenset(u for u in plan if u[0] == did)
            for candidate in options:
                if fixed < candidate and self.slots(plan | candidate) <= budget:
                    extra = candidate - fixed
                    if self.closes(extra, specific):
                        yield extra

    def violation(self, plan, budget):
        if self.slots(plan) > budget:
            return "slot overflow"
        if any(d not in self.runs for d, _, _ in plan):
            return "unknown deployment"
        for did, options in self.legal_local.items():
            if frozenset(u for u in plan if u[0] == did) not in options:
                return "rule 3 on " + did
        if self.slots(plan) < budget:
            witness = next(self.extensions(plan, budget), None)
            if witness is not None:
                return "rule 4, could also add " + repr(sorted(witness))
        return None

    def decode(self, rows, budget):
        plan = set()
        for row in rows:
            if set(row) != {"ecosystem", "package", "deployment_id", "version"} or row["ecosystem"] != self.eco:
                raise AssertionError(row)
            rank, = [i for i, aliases in enumerate(VERSIONS[self.eco]) if row["version"] in aliases]
            plan.add((row["deployment_id"], row["package"], rank))
        problem = self.violation(plan, budget)
        if len(plan) != len(rows) or problem:
            raise AssertionError((problem or "repeated upgrade", budget, rows, self))
        return frozenset(plan)

    def loss(self, plan):
        # The scenarios start before any deadlines and have no exploited flags.
        final = {d: installed.copy() for d, installed in self.runs.items()}
        for d, p, v in plan:
            final[d][p] = v
        return sum(CRITICALITY[d] * severity for d, installed in final.items()
                   for p, affected, severity in self.issues.values() if installed.get(p) in affected)

    def optimum(self, budget):
        all_plans = (frozenset().union(*local) for local in product(*self.legal_local.values()))
        return min(self.loss(plan) for plan in all_plans if not self.violation(plan, budget))

    def starting_policy(self, budget):
        # Use the published ranking, re-walk after single additions, then take
        # the smallest joint fix of the first fixable exposure. Resolve a tie
        # between equally small bundles by lexicographic order of their triples.
        order = sorted((-CRITICALITY[d] * severity, d, aid)
                       for d, installed in self.runs.items()
                       for aid, (p, affected, severity) in self.issues.items()
                       if installed.get(p) in affected)
        plan = frozenset()
        while True:
            previous = plan
            for _, d, aid in order:
                singles = [u for u in self.extensions(plan, budget, (d, aid)) if len(u) == 1]
                if singles:
                    plan |= min(singles, key=sorted)
            if plan != previous:
                continue
            for _, d, aid in order:
                bundles = list(self.extensions(plan, budget, (d, aid)))
                if bundles:
                    plan |= min(bundles, key=lambda b: (len(b), sorted(b)))
                    break
            else:
                return plan

    def commands(self):
        def bound(rank):
            return None if rank is None else VERSIONS[self.eco][rank][-1]

        for name in sorted(set().union(*(set(deps) for deps in self.runs.values()))):
            for rank in (2, 0, 1):
                deps = [requirement(p, bound(low), bound(high))
                        for p, low, high in self.needs.get((name, rank), ())]
                yield "releases", None, dict(entry(self.eco, name, rank, True), requires=deps, day=0)
        for p, rank in sorted(self.yanked):
            yield "yanks", None, dict(entry(self.eco, p, rank), day=0)
        for aid, (p, affected, severity) in self.issues.items():
            intervals = [(bound(i), bound(i + 1) if i < 2 else None) for i in sorted(affected)]
            yield "advisories", None, dict(advisory(aid, p, severity, *intervals), ecosystem=self.eco)
        for did, installed in self.runs.items():
            packages = [entry(self.eco, name, rank) for name, rank in installed.items()]
            yield "scans", did, {"day": 0, "packages": packages}
        for did in sorted(self.frozen):
            yield "freezes", None, {"day": 0, "deployment_id": did, "from": 0, "until": 7}


def paired_clients(eco):
    # One common library plus two different clients. No member of either
    # two-package fix can move alone. A's unrelated broken edge stays broken.
    needs = {("lib", 2): [("missing", None, None)], ("stale", 2): [("absent", None, None)]}
    for p in ("api", "job"):
        needs[p, 0] = [("lib", None, 1)]
        needs[p, 1] = [("lib", 1, 2)]
        needs[p, 2] = [("lib", 2, None)]
    return Fleet(eco, {"A": {"api": 0, "lib": 0, "stale": 2}, "A.": {"job": 0, "lib": 0},
                       "A-": {"api": 0, "lib": 0}}, needs, {"risk": ("lib", {0, 2}, 95)},
                 frozen={"A-"})


class OracleTests(unittest.TestCase):
    def test_generated_plans_extensions_and_exact_one_day_lower_bound(self):
        for seed in range(16):
            with self.subTest(seed=seed):
                self.assertEqual(len(list(score(generated(seed), (0, 1, 2, 3, 5)))), 5)

    def test_reject_partial_joint_work_and_count_only_unpaid_destinations(self):
        fleet = paired_clients("wren")
        left = frozenset({("A", "api", 1), ("A", "lib", 1)})
        right = frozenset({("A.", "job", 1), ("A.", "lib", 1)})
        self.assertEqual(fleet.legal_local["A"], {frozenset(), left})
        self.assertEqual(fleet.legal_local["A."], {frozenset(), right})
        self.assertEqual(fleet.legal_local["A-"], {frozenset()})
        self.assertIsNone(fleet.violation(set(), 1))
        self.assertIn("rule 4", fleet.violation(set(), 2))
        self.assertIn("rule 3", fleet.violation({("A", "lib", 1)}, 2))
        self.assertIn("rule 3", fleet.violation({("A", "api", 1)}, 2))
        self.assertIn("rule 3", fleet.violation({("A", "lib", 2), ("A", "api", 2)}, 2))
        self.assertIsNone(fleet.violation(left, 2))
        self.assertIn("rule 4", fleet.violation(left, 3))
        self.assertEqual(list(fleet.extensions(left, 3)), [right])
        self.assertIsNone(fleet.violation(left | right, 3))
        plain = paired_clients("plain")
        self.assertIsNone(plain.violation(left, 3))
        self.assertEqual(plain.violation(left | right, 3), "slot overflow")
        self.assertEqual(fleet.starting_policy(2), left)
        self.assertEqual(fleet.starting_policy(3), left | right)

    def test_saturation_preserves_fixed_choices_and_stops_at_full_cost(self):
        # Changing the already chosen client would open a path to a fix.
        # Rule 4 permits adding upgrades only. This is not an extension.
        fleet = Fleet("heron", {"A": {"x": 0, "y": 0}, "A.": {"x": 0}},
                      {("y", 1): [("x", None, 1)]}, {"issue": ("x", {0}, 0)})
        chosen = frozenset({("A", "y", 1), ("A.", "x", 1)})
        self.assertIsNone(fleet.violation(chosen, 3))
        self.assertIsNone(fleet.violation({("A", "x", 1)}, 1))
        self.assertIn("rule 4", fleet.violation({("A", "x", 1)}, 2))
        self.assertIn("rule 3", fleet.violation(chosen | {("A", "x", 1)}, 3))


def generated(seed):
    rng = Random(seed)
    eco = ("wren", "crane", "heron", "plain")[seed % 4]
    names = ("x", "y", "z")
    runs = {d: {p: int(rng.random() < .25) for p in names} for d in ("A", "A.")}
    needs, yanked, issues = {}, set(), {}
    for p in names:
        for rank in range(3):
            deps = []
            for q in names:
                if q != p and rng.random() < .28:
                    bounds = rng.choice([(None, 1), (None, 2), (1, 2), (1, None), (2, None)])
                    deps.append((q, *bounds))
            if rng.random() < .05:
                deps.append(("absent", None, None))
            if rng.random() < .09:
                yanked.add((p, rank))
            needs[p, rank] = deps
        for suffix in ("a", "b"):
            group = rng.choice([{0}, {1}, {2}, {0, 2}, {0, 1}, {1, 2}])
            issues[p + suffix] = p, group, rng.choice([0, 20, 69, 70, 90, 100])
    return Fleet(eco, runs, needs, issues, yanked, {"A."} if seed % 13 == 0 else set())


def score(fleet, budgets):
    """Drive the public policy entry point. Reference calculations use only Fleet."""
    from domain import Domain
    from planner import choose
    state = Domain(ALL_DAYS)
    for op, ident, body in fleet.commands():
        state.apply(op, ident, body, choose)
    for budget in budgets:
        chosen = fleet.decode(choose(state, 0, budget), budget)
        baseline = fleet.starting_policy(budget)
        if problem := fleet.violation(baseline, budget):
            raise AssertionError((problem, baseline))
        best = fleet.optimum(budget)
        actual, starting = fleet.loss(chosen), fleet.loss(baseline)
        if best > min(actual, starting):
            raise AssertionError((budget, chosen, baseline, best, actual, starting))
        yield best, actual, starting


def compare(seeds=48):
    budgets = (1, 2, 3, 5)
    samples = [list(score(generated(i), budgets)) for i in range(seeds)]
    print("slots  cases  best  service  starting  optimal  better  worse")
    for i, budget in enumerate(budgets):
        triples = [sample[i] for sample in samples]
        print(budget, len(triples), *map(sum, zip(*triples)),
              sum(x == y for x, y, _ in triples), sum(y < z for _, y, z in triples),
              sum(y > z for _, y, z in triples))


class BundleTests(ApiCase):
    def load(self, fleet):
        self.call("/_test/reset", None, ALL_DAYS, status=204)
        for op, ident, body in fleet.commands():
            if op == "scans":
                self.report(ident, body)
            else:
                self.call("/" + op, "ops" if op == "freezes" else "feed", body,
                          status=200 if op == "yanks" else 201)

    def test_shared_library_costs_yanks_and_old_plan_validation(self):
        for eco in VERSIONS:
            with self.subTest(ecosystem=eco):
                fleet = paired_clients(eco)
                self.load(fleet)
                original = [self.call("/deployments/" + did) for did in fleet.runs]
                receipts = []
                for day, slots in enumerate((0, 1, 2, 3, 4, 1000)):
                    body, key = {"day": day, "slots": slots}, f"bundle-{day}"
                    answer = self.call("/plans", "ops", body, key=key, status=201)
                    rows = answer["plan"]["upgrades"]
                    self.same(answer, {"plan": dict(body, upgrades=rows)})
                    plan = fleet.decode(rows, slots)
                    # At a tight budget either complete client pair is legal.
                    full = 4 if eco == "plain" else 3
                    self.assertEqual(len(plan), 0 if slots < 2 else 2 if slots < full else 4)
                    receipts.append((body, key, answer))
                self.same([self.call("/deployments/" + did) for did in fleet.runs], original)
                # The previous plans must remain valid as of their own request,
                # even after removing their only usable library destination.
                self.call("/yanks", "feed", dict(entry(eco, "lib", 1), day=5))
                self.call("/plans", "ops", {"day": 6, "slots": 1000}, status=201,
                          expected={"plan": {"day": 6, "slots": 1000, "upgrades": []}})
                self.call("/_test/import", None, self.call("/_test/export", None), status=204)
                for body, key, answer in receipts:
                    self.call("/plans", "ops", body, key=key, expected=answer, status=201)

    def test_import_rejects_a_lost_joint_fix_that_reuses_a_paid_slot(self):
        fleet = paired_clients("heron")
        self.load(fleet)
        body = {"day": 0, "slots": 3}
        answer = self.call("/plans", "ops", body, key="joint", status=201)
        self.assertEqual(len(fleet.decode(answer["plan"]["upgrades"], 3)), 4)
        original = self.call("/_test/export", None)
        raw = b"".join(zlib.decompress(base64.b64decode(b)) for b in original["blocks"])
        records = raw.rstrip(b"\n").split(b"\n")
        result = json.loads(records.pop())
        self.assertEqual(result[:4], ["plan", None, "joint", body])
        pairs = list(iter_unpack(">HH", bytes.fromhex(result[4])))
        # Remove either client's entire pair. The other client already paid
        # for lib, so the removed pair still fits in the one remaining slot.
        # Also try a partial pair that violates rule 3 despite filling slots.
        for changed in ([p for p in pairs if p[0] == 0], [p for p in pairs if p[0] == 2], pairs[1:]):
            result[4] = b"".join(pack(">HH", *p) for p in changed).hex()
            forged = legacy_archive([*records, canonical(result)], original["format"])
            self.call("/_test/import", None, forged, status="validation_failed")
            self.same(self.call("/_test/export", None), original)
        self.server.restart()
        self.call("/plans", "ops", body, key="joint", status=201, expected=answer)

    def test_a_whole_cycle_must_move_or_stay_together(self):
        # Any single move forces its successor. The only nonempty solution
        # therefore contains all 30 upgrades, even at zero exposure weight.
        names = [f"node{i:02}" for i in range(30)]
        packages = []
        for i, name in enumerate(names):
            before = entry("heron", name, 0, True)
            after = entry("heron", name, 1, True)
            self.call("/releases", "feed", dict(before, day=0), status=201)
            need = requirement(names[(i + 1) % len(names)], "0!1.1.0rc1")
            self.call("/releases", "feed", dict(after, requires=[need], day=0), status=201)
            packages.append(entry("heron", name, 0))
        self.publish(dict(advisory("cycle", names[0], 0, (None, "1.1rc1")), ecosystem="heron"))
        self.report("A", {"day": 0, "packages": packages})
        for day, capacity in ((0, 29), (2, 30), (7, 31)):
            result = self.call("/plans", "ops", {"day": day, "slots": capacity}, status=201)
            rows = result["plan"]["upgrades"]
            expected = [dict(entry("heron", name, 1, True), deployment_id="A") for name in names]
            self.same(sorted(rows, key=lambda u: u["package"]), expected if capacity >= 30 else [])
        self.server.restart()
        self.same(self.call("/deployments/A")["deployment"]["packages"], packages)

    def test_only_an_installed_peer_in_the_same_ecosystem_can_satisfy_a_requirement(self):
        # The dependency is yanked but already installed on exactly one site.
        # Another ecosystem's identically named package cannot supply it.
        app = {"ecosystem": "wren", "package": "app", "version": "1.0.0"}
        lib = dict(app, package="lib")
        plain = dict(lib, ecosystem="plain")
        target = dict(app, version="1.0.1")
        for pkg in (app, lib, plain, dict(target, requires=[requirement("lib", "1.0.0+min")])):
            self.call("/releases", "feed", dict(pkg, day=0), status=201)
        self.call("/yanks", "feed", dict(lib, day=0))
        self.publish(dict(advisory("app", "app", 90, (None, "1.0.1")), ecosystem="wren"))
        for day, eligible in ((0, "A."), (7, "A")):
            for did in ("A", "A."):
                packages = [app, plain]
                if did == eligible:
                    packages.append(dict(lib, version="1.0.0+scanned"))
                self.report(did, {"day": day, "packages": packages})
            self.call("/plans", "ops", {"day": day, "slots": 5}, status=201, expected={
                "plan": {"day": day, "slots": 5, "upgrades": [dict(target, deployment_id=eligible)]}})
        self.call("/_test/import", None, self.call("/_test/export", None), status=204)


if __name__ == "__main__":
    compare()
