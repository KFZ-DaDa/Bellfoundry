"""Independent exhaustive plan oracle and HTTP checks for yanks and freezes."""

from concurrent.futures import ThreadPoolExecutor
from itertools import product
from threading import Barrier
import unittest

from test_contract import ApiCase, RESET, advisory
from test_gauge_ecosystems import item


# Ordinals in each row are the only version comparisons this oracle needs.
# The first spelling is released. The last appears in scans and bounds.
VERSIONS = {
    "heron": [("1.0", "1"), ("1.1rc1", "0!1.1.0rc1"), ("1.1", "0!1.1.0")],
    "wren": [("1.0.0-x", "1.0.0-x+s"), ("1.0.0-2+f", "1.0.0-2"), ("1.0.0", "1.0.0+b")],
    "crane": [("01~rc", "1~rc0"), ("1-0", "01"), ("1-2", "0:01-002")],
    "plain": [("1.9.0",), ("1.10.0",), ("2.0.0",)],
}
RUNS = {
    ("A", "heron", "p"): 0, ("A.", "heron", "p"): 1,
    ("A", "crane", "p"): 0, ("A-", "crane", "p"): 1,
    ("A", "plain", "p"): 1, ("A.", "plain", "p"): 1,
    ("A", "wren", "p"): 0, ("A.", "wren", "p"): 0, ("A", "wren", "q"): 0,
}
# Each set names the affected ordinals of one advisory. In particular the
# newest wren p is affected again, and only the intermediate version fixes it.
AFFECTED = {
    ("heron", "p"): [{0}, {1}],
    ("crane", "p"): [{0, 1}],
    ("wren", "p"): [{0, 2}],
    ("wren", "q"): [{0, 1}],
    ("plain", "p"): [{0, 1}],
}


def slot_count(plan):
    return len({(d if e == "plain" else None, e, name, target) for d, e, name, target in plan})


def enumerate_plans(available, yanked, slots, runs=RUNS):
    """Enumerate legal choices even when an allowed upgrade would raise risk."""
    choices, closable = [], set()
    for installation, current in runs.items():
        d, eco, name = installation
        if d not in available:
            continue
        options = [None]
        for target in range(current + 1, len(VERSIONS[eco])):
            if (eco, name, target) in yanked:
                continue
            options.append((*installation, target))
            if any(current in group and target not in group for group in AFFECTED[eco, name]):
                closable.add(installation)
        choices.append(options)
    for selected in product(*choices):
        plan = frozenset(u for u in selected if u)
        cost = slot_count(plan)
        if cost == slots or (cost < slots and closable <= {u[:3] for u in plan}):
            yield plan


def entry(eco, name, rank, release=False):
    return item(eco, VERSIONS[eco][rank][0 if release else -1], name)


class SharedSlotOracleTests(unittest.TestCase):
    def test_wrong_costs_and_unused_slots_have_counterexamples(self):
        first, second = ("A", "heron", "p", 2), ("A.", "heron", "p", 2)
        legal = set(enumerate_plans({"A", "A."}, set(), 1))
        self.assertIn(frozenset([first, second]), legal)
        self.assertNotIn(frozenset([(*first[:3], 1), second]), legal)
        self.assertNotIn(frozenset([first, ("A", "crane", "p", 2)]), legal)
        self.assertNotIn(frozenset([("A", "wren", "p", 2), ("A", "wren", "q", 2)]), legal)
        self.assertNotIn(frozenset([("A", "plain", "p", 2), ("A.", "plain", "p", 2)]), legal)
        self.assertNotIn(frozenset(), legal)
        # With two slots available the shared target costs only one. A third
        # installation with a fix must also be covered if another slot is free.
        runs = {u: RUNS[u] for u in [first[:3], second[:3], ("A", "plain", "p")]}
        two = set(enumerate_plans({"A", "A."}, set(), 2, runs))
        self.assertNotIn(frozenset([first, second]), two)
        self.assertIn(frozenset([first, second, ("A", "plain", "p", 2)]), two)
        self.assertEqual(list(enumerate_plans({"A."}, {("heron", "p", 2)}, 2, runs)), [frozenset()])


class PlanTests(ApiCase):
    def test_every_plan_is_a_legal_member_before_and_after_recovery(self):
        windows = {"A": list(range(7)), "A.": list(range(7)), "A-": [1]}
        for dep, days in windows.items():
            self.call(f"/deployments/{dep}/changes", "ops", {"day": 0, "windows": days})
        for (eco, name), groups in AFFECTED.items():
            for rank in (2, 0, 1):
                self.call("/releases", "feed", dict(entry(eco, name, rank, True), day=0), status=201)
            for index, group in enumerate(groups):
                intervals = [(VERSIONS[eco][i][-1], VERSIONS[eco][i + 1][-1] if i < 2 else None)
                             for i in sorted(group)]
                self.publish(dict(advisory(f"{eco}-{name}-{index}", name, 90, *intervals), ecosystem=eco))
        for dep in windows:
            packages = [entry(e, n, i) for (d, e, n), i in RUNS.items() if d == dep]
            self.report(dep, {"packages": packages, "day": 0})
        freezes = [("A.", 2, 4), ("A.", 4, 5), ("A", 6, 6)]
        for dep, first, last in freezes:
            body = {"deployment_id": dep, "day": 0, "from": first, "until": last}
            self.call("/freezes", "east", body, status=201, expected={"freeze": body})
        yanked, results = set(), []
        for day, slots in enumerate([0, 1, 2, 12, 1, 3, 1000, 18, 2, 6, 1000]):
            if day in (2, 7, 9):
                target = {2: ("heron", "p", 2), 7: ("wren", "p", 1), 9: ("crane", "p", 1)}[day]
                yanked.add(target)
                self.call("/yanks", "feed", dict(entry(*target), day=day),
                          expected={"yank": dict(entry(*target, release=True), day=day)})
            if day == 7:
                windows["A-"] = [1, 2, 3]
                self.call("/deployments/A-/changes", "ops", {"day": day, "windows": windows["A-"]})
            if day in (3, 8):
                archive = self.call("/_test/export", None)
                self.call("/_test/reset", None, RESET, status=204)
                self.call("/_test/import", None, archive, status=204)
                self.server.restart()
            available = {d for d in windows if day % 7 in windows[d]}
            available -= {d for d, begin, end in freezes if begin <= day <= end}
            body = {"day": day, "slots": slots}
            key = "plan-" + str(day)
            before = [self.call("/deployments/" + d) for d in windows]
            got = self.call("/plans", "ops", body, key=key, status=201)
            rows = got["plan"]["upgrades"]
            self.same(got, {"plan": dict(body, upgrades=rows)})
            self.assertIsInstance(rows, list)
            selected = set()
            for u in rows:
                self.assertEqual(set(u), {"deployment_id", "ecosystem", "package", "version"})
                eco = u["ecosystem"]
                rank, = [i for i, row in enumerate(VERSIONS[eco]) if u["version"] in row]
                selected.add((u["deployment_id"], eco, u["package"], rank))
            self.assertEqual(len(selected), len(rows))
            self.assertTrue(frozenset(selected) in enumerate_plans(available, yanked, slots), (day, selected))
            self.same([self.call("/deployments/" + d) for d in windows], before)
            results.append((body, key, got))
        self.server.restart()
        for body, key, got in results:
            self.call("/plans", "ops", body, key=key, status=201, expected=got)

    def test_new_writes_precedence_aliases_rotation_and_team_scope(self):
        freeze = {"deployment_id": "A", "day": 1, "from": 1, "until": 2}
        target = dict(item("heron", "1.0.0"), day=1)
        for endpoint, token, forbidden, body in [
                ("/freezes", "east", "feed", freeze), ("/yanks", "feed", "ops", target)]:
            for caller, status in [(None, "unauthenticated"), ("scanner", "forbidden"),
                                   (forbidden, "forbidden"), (token, "validation_failed")]:
                self.call(endpoint, caller, b"{", key=None, status=status)
            for invalid in (None, "", "x" * 201):
                self.call(endpoint, token, body, key=invalid, status="validation_failed")
            for field in body:
                if field == "ecosystem":
                    continue
                self.call(endpoint, token, {k: v for k, v in body.items() if k != field}, status="validation_failed")
            self.call(endpoint, token, dict(body, extra=None), status="validation_failed")
        for change in ({"from": 0}, {"from": True}, {"from": 3}, {"until": 0}, {"until": 2.0},
                       {"day": -1}, {"deployment_id": "!"}):
            self.call("/freezes", "east", dict(freeze, **change), status="validation_failed")
        self.call("/freezes", "ops", dict(freeze, deployment_id="none"), status="not_found")
        missing = self.call("/yanks", "feed", target, key="missing", status="unknown_release")
        foreign = self.call("/freezes", "west", freeze, key="same", status="not_found")
        self.assertEqual(self.call("/summary")["day"], 0)
        for caller in ("ops", "east"):
            self.call("/freezes", caller, freeze, key="same", status=201, expected={"freeze": freeze})
        self.call("/freezes", "east", dict(freeze, until=0), key="same", status="validation_failed")
        self.call("/freezes", "east", dict(freeze, until=3), key="same", status="idempotency_key_reuse")
        self.call("/plans", "ops", {"day": 1, "slots": 2}, key="same", status="idempotency_key_reuse")
        published = dict(target, version="1")
        self.call("/releases", "feed", published, status=201)
        self.call("/yanks", "feed", target, key="same", expected={"yank": published})
        self.call("/yanks", "feed", published, status="already_yanked")
        self.call("/yanks", "feed", published, key="same", status="idempotency_key_reuse")
        self.call("/releases", "feed", target, status="already_released")
        report = {"day": 3, "packages": [item("heron", "0!1.0")]}
        self.same(self.report("A", report)["deployment"]["packages"], report["packages"])
        self.call("/freezes", "west", freeze, status="stale_time")
        for who, spec in [("east", {"team_id": "E"}), ("feed", {"role": "feed"})]:
            self.call("/tokens", "ops", dict(spec, token=who + "-new", day=4))
        archive = self.call("/_test/export", None)
        self.call("/_test/import", None, archive, status=204)
        self.server.restart()
        self.call("/freezes", "east", freeze, key="same", status="unauthenticated")
        self.call("/freezes", "east-new", freeze, key="same", status=201, expected={"freeze": freeze})
        self.call("/freezes", "west", freeze, key="same", status="not_found", expected=foreign)
        self.call("/yanks", "feed-new", target, key="same", expected={"yank": published})
        self.call("/yanks", "feed-new", target, key="missing", status="unknown_release", expected=missing)
        self.assertEqual(self.call("/summary")["day"], 4)

    def test_concurrent_yank_and_freeze_retries_are_durable(self):
        self.call("/releases", "feed", dict(item("crane", "01-00"), day=0), status=201)
        yanks = [("/yanks", "feed", dict(item("crane", "1"), day=0), "y" + str(i)) for i in range(5)]
        freezes = [("/freezes", owner, {"day": 0, "from": 0, "until": 1, "deployment_id": dep}, "k")
                   for owner, dep in [("east", "A"), ("west", "A-"), ("ops", "A."), ("east", "A-"),
                                      ("ops", "A-")]]
        requests = (yanks + freezes) * 5
        start = Barrier(len(requests), timeout=15)

        def submit(args):
            start.wait()
            return self.server.request(*args)

        with ThreadPoolExecutor(max_workers=len(requests)) as pool:
            responses = list(pool.map(submit, requests))
        self.assertEqual(responses, responses[:10] * 5)
        winners = [value for code, value in responses[:5] if code == 200]
        self.same(winners, [{"yank": dict(item("crane", "01-00"), day=0)}])
        self.assertEqual([(c, r["error"]["code"]) for c, r in responses[:5] if c != 200],
                         [(409, "already_yanked")] * 4)
        self.assertEqual(responses[6][0], 201)
        for first, second in [(5, 8), (7, 9)]:
            pair = [responses[first], responses[second]]
            winner, = [i for i in (first, second) if responses[i][0] != 409]
            self.assertEqual([r["error"]["code"] for c, r in pair if c == 409], ["idempotency_key_reuse"])
            if winner == 8:  # East cannot freeze the other team's deployment.
                self.assertEqual((responses[winner][0], responses[winner][1]["error"]["code"]), (404, "not_found"))
            else:
                self.same(responses[winner], (201, {"freeze": requests[winner][2]}))
        self.server.restart()
        self.assertEqual([self.server.request(*args) for args in requests[:10]], responses[:10])


if __name__ == "__main__":
    unittest.main()
