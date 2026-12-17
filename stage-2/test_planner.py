"""Cross-check numeric, eligibility and destination decisions by enumeration."""

import random
from types import SimpleNamespace
import unittest

from planner import _Catalog, _candidates, choose


def _v(i):
    return f"0.{i}.0"


def _advisory(i, spans, severity, likelihood=0, exploited=False):
    return {"advisory_id": str(i), "package": "p", "severity": severity,
            "published_day": 0, "exploited_day": 0 if exploited else None,
            "likelihood": likelihood,
            "ranges": [{"introduced": None if a is None else _v(a),
                        "fixed": None if b is None else _v(b)} for a, b in spans]}


class PlannerTests(unittest.TestCase):
    def test_shared_destination_scores_keep_distinct_deadlines_and_windows(self):
        # 0 and 1 have both advisories. 2..4 retain only A, 5..7 only B.
        # Equivalent versions must tie in favor of the last one in each set.
        a = _advisory("A", [(None, 5)], 90)
        b = _advisory("B", [(None, 2), (5, None)], 95)
        catalog = _Catalog([_v(i) for i in range(8)], [a, b], 12, 1)
        cases = [
            ({"A": 0, "B": 12}, 1, 7, 450),
            ({"A": 12, "B": 0}, 1, 4, 475),
            ({"A": 6, "B": 12}, 1, 4, 95),
            # A becomes late on day 14. Five of the seven days count 5x.
            ({"A": 6, "B": 12}, 7, 7, 90 * (7 + 4 * 5)),
        ]
        for opened, gap, target, gain in cases + cases[::-1]:
            self.assertEqual(catalog.best(_v(0), dict(opened), gap), (_v(target), 1000 * gain))
        # Only A can be overdue when B was just published.
        recent = _Catalog([_v(i) for i in range(8)], [a, dict(b, published_day=10)], 12, 1)
        self.assertEqual(recent.best(_v(1), {"A": 0, "B": 10}, 1), (_v(7), 450000))
        self.assertEqual(recent.best(_v(1), {"A": 8, "B": 12}, 1), (_v(4), 95000))

    def test_repeated_advisory_set_can_have_different_newer_choices(self):
        # Both 0 and 2 carry A and B, but only 0 can use the release at 1.
        a = _advisory("A", [(None, 1), (2, None)], 97)
        b = _advisory("B", [(None, 3)], 50)
        catalog = _Catalog([_v(i) for i in range(5)], [a, b], 10, 1)
        for _ in range(2):
            opened = {"A": 0, "B": 0}
            self.assertEqual(catalog.best(_v(0), opened, 1), (_v(1), 485000))
            self.assertEqual(catalog.best(_v(2), opened, 1), (_v(4), 50000))

    def test_enumerated_destination_costs(self):
        rng = random.Random(125)
        for _ in range(90):
            day = rng.randrange(230)
            numbers = sorted(rng.sample(range(18), rng.randint(2, 18)))
            ads = []
            memberships = {v: set() for v in numbers}
            for i in range(rng.randint(1, 20)):
                spans = []
                for _ in range(rng.randint(1, 6)):
                    a, b = sorted(rng.sample(range(-1, 20), 2))
                    spans.append((a if a >= 0 else None, b if b < 19 else None))
                    for v in numbers:
                        if a <= v < b:
                            memberships[v].add(i)
                ads.append(_advisory(i, spans, rng.randint(0, 100),
                                     rng.randint(0, 1000), rng.random() < .2))
            table = _Catalog([_v(v) for v in reversed(numbers)], ads, day, 1)
            for current in numbers:
                initial = memberships[current]
                for gap in (1, 3, 7):
                    opened = {str(i): rng.randint(0, day) for i in initial}

                    def cost(v):
                        total = 0
                        for i in memberships[v]:
                            a = ads[i]
                            s = a["severity"]
                            lifetime = 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180
                            due = opened.get(str(i), day) + lifetime
                            rate = 10000 if a["exploited_day"] is not None else 1000 + a["likelihood"]
                            total += s * rate * sum(5 if d > due else 1 for d in range(day, day + gap))
                        return total

                    options = [(cost(v), len(memberships[v]), -v) for v in numbers
                               if v > current and initial - memberships[v]]
                    actual = table.best(_v(current), opened, gap)
                    if not options:
                        self.assertIsNone(actual)
                    else:
                        loss, _, neg_v = min(options)
                        self.assertEqual(actual, (_v(-neg_v), cost(current) - loss))

    def test_many_closures_and_reintroductions(self):
        # The newest version reopens another vulnerability. 0.10.0 is
        # numerically newer than 0.9.0 and leaves both original issues fixed.
        ads = [_advisory("a", [(None, 9)], 52),
               _advisory("b", [(None, 10)], 65),
               _advisory("c", [(11, None)], 95, exploited=True)]
        state = SimpleNamespace(
            releases={"p": {_v(n) for n in (1, 9, 10, 11)}},
            advisories={a["advisory_id"]: a for a in ads},
            exposures={"d": {"a": 2, "b": 2}, "other": {"a": 2, "b": 2}},
            deployments={
                "d": {"packages": {"p": _v(1)}, "windows": [0], "criticality": 1},
                "other": {"packages": {"p": _v(1)}, "windows": [1], "criticality": 5}})
        self.assertEqual(choose(state, 7, 10), [{"deployment_id": "d", "package": "p",
                                                "version": _v(10)}])
        self.assertEqual(choose(state, 7, 0), [])
        self.assertEqual(choose(state, 9, 1000), [])

    def test_zero_severity_is_still_mandatory(self):
        ads = [_advisory(0, [(0, 1), (2, None)], 0)]
        state = SimpleNamespace(
            releases={"p": {_v(0), _v(1), _v(2)}},
            advisories={"0": ads[0]},
            exposures={"x": {"0": 0}},
            deployments={"x": {"packages": {"p": _v(0)}, "windows": [1], "criticality": 1}})
        self.assertEqual(choose(state, 1, 2), [{"deployment_id": "x", "package": "p",
                                               "version": _v(1)}])

    def test_narrow_fix_among_conflicting_releases_is_not_lost(self):
        # The sole fix opens a different risk. Every regional risk minimum
        # could omit this one release, but the pair still requires a slot.
        ads = [_advisory("old", [(None, 153), (154, None)], 70),
               _advisory("new", [(153, 154)], 100, exploited=True)]
        # More than 65,536 distinct set/advisory combinations force the
        # bounded search even after repeated coverage has been compressed.
        for i in range(300):
            ads.append(_advisory(i, [(300 + i, 301 + i)], 50))
        table = _Catalog([_v(i) for i in range(3000)], ads, 90, 1)
        self.assertEqual(table.best(_v(0), {"old": 1}, 7),
                         (_v(153), 7 * (350000 - 1000000)))
        self.assertIsNone(table.best(_v(154), {"old": 1}, 7))

    def test_wide_choice_prices_retained_deadlines(self):
        ads = [_advisory("a", [(None, 100)], 96), _advisory("b", [(None, 5), (100, None)], 82)]
        table = _Catalog([_v(i) for i in range(260)], ads, 100, 1)
        self.assertEqual(table.best(_v(0), {"a": 1, "b": 100}, 7), (_v(259), 480000 * 7))
        self.assertEqual(table.best(_v(0), {"a": 100, "b": 1}, 7), (_v(99), 410000 * 7))

    def test_priority_bound_keeps_every_winner_and_tie_break(self):
        rng = random.Random(310)
        ads = {}
        names = ("a", "b", "c")
        for p in names:
            for i in range(10):
                ident = p + str(i)
                spans = [(None, 3 + 6 * i), (6 + 6 * i, None)]
                ads[ident] = dict(_advisory(ident, spans, rng.randint(35, 100),
                                            rng.randint(0, 1000), i % 4 == 0), package=p)
        state = SimpleNamespace(advisories=ads, exposures={}, deployments={},
                                releases={p: {_v(i) for i in range(100)} for p in names})
        for i in reversed(range(48)):
            did = f"d{i}"
            state.deployments[did] = {"packages": {p: _v(0) for p in names},
                                      "windows": [0] if i % 2 else [0, 2],
                                      "criticality": i % 5 + 1}
            age = rng.choice((0, 7, 28, 35, 90, 100))
            state.exposures[did] = {aid: 112 - age for aid in ads}
        jobs = list(_candidates(state, 112))
        self.assertEqual(len(jobs), 144)
        for slots in (1, 2, 15, 59, 101, 144, 1000):
            def priority(job):
                did, name, _, gain, gap = job
                factor = slots * gap + max(0, len(jobs) - slots)
                return -gain * factor * (420 // gap), did, name
            expected = [{"deployment_id": d, "package": p, "version": v}
                        for d, p, v, _, _ in sorted(jobs, key=priority)[:slots]]
            self.assertEqual(choose(state, 112, slots), expected)

    def test_prevention_is_eligible_and_does_not_hide_required_closures(self):
        ads = [_advisory(1, [(None, 1)], 20), _advisory(2, [(1, None)], 99, exploited=True)]
        state = SimpleNamespace(
            releases={"p": {_v(0), _v(1)}, "q": {_v(0), _v(1)}},
            advisories={a["advisory_id"]: a for a in ads},
            exposures={"d": {"1": 0}, "off": {}},
            deployments={"d": {"packages": {"p": _v(0), "q": _v(0)},
                               "criticality": 1, "windows": [1]},
                         "off": {"packages": {"q": _v(0)}, "criticality": 5, "windows": [0]}})
        self.assertEqual(choose(state, 1, 1), [{"deployment_id": "d", "package": "q",
                                               "version": _v(1)}])
        self.assertEqual({(row["deployment_id"], row["package"]) for row in choose(state, 1, 10)},
                         {("d", "q"), ("d", "p")})


if __name__ == "__main__":
    unittest.main()
