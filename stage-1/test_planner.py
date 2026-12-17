"""Cross-check numeric, eligibility and destination decisions by enumeration."""

import random
from types import SimpleNamespace
import unittest

from planner import _Catalog, choose


def _v(i):
    return f"0.{i}.0"


def _advisory(i, spans, severity, likelihood=0, exploited=False):
    return {"advisory_id": str(i), "package": "p", "severity": severity,
            "published_day": 0, "exploited_day": 0 if exploited else None,
            "likelihood": likelihood,
            "ranges": [{"introduced": None if a is None else _v(a),
                        "fixed": None if b is None else _v(b)} for a, b in spans]}


class PlannerTests(unittest.TestCase):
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


if __name__ == "__main__":
    unittest.main()
