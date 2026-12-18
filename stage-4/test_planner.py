"""Check the planner against independently enumerated costs and legal upgrades."""

import random
from types import SimpleNamespace
import unittest

from domain import Domain, version_key
from planner import (_Bids, _Catalog, _Openings, _Waivers, _eligible, _factor, _forecast, _intervals,
                     _pack, _profits, _total, _unpack, choose)
from solver import accepted_pairs, exempt_masks


def _v(i):
    return f"0.{i}.0"


def _advisory(aid, spans, severity, likelihood=0, exploited=False, name=("plain", "p")):
    return {"advisory_id": str(aid), "ecosystem": name[0], "package": name[1],
            "severity": severity, "published_day": 0, "exploited_day": 0 if exploited else None,
            "likelihood": likelihood,
            "ranges": [{"introduced": None if a is None else _v(a),
                        "fixed": None if b is None else _v(b)} for a, b in spans]}


def _releases(values, eco="plain"):
    return {version_key(_v(i), eco): _v(i) for i in values}


def _catalog(ads, count, eco="plain", yanked=()):
    return _Catalog((eco, "p"), _releases(range(count), eco),
                    set(_releases(yanked, eco)), ads, 1)


def _state(ads, releases, installed, exposures):
    return SimpleNamespace(
        releases=releases, advisories={a["advisory_id"]: a for a in ads}, exposures=exposures,
        deployments={did: {"packages": items, "criticality": 1, "windows": list(range(7))}
                     for did, items in installed.items()}, yanked={}, frozen=lambda d, day: False)


class PlannerTests(unittest.TestCase):
    def test_pooled_gain_sum_across_partial_and_complete_words(self):
        rng = random.Random(606)
        for n in (1, 2, 19, 20, 21, 40, 80, 160, 161, 299, 300):
            values = [rng.randrange(1 << 55) for _ in range(n)]
            self.assertEqual(_total(_pack(values)), sum(values))

    def test_shared_ranges_accept_equivalent_boundaries(self):
        versions = [version_key(s, "heron") for s in ("1", "2.0", "3", "4.0")]
        bounds = [{"introduced": "0!2.0.0", "fixed": "3.0"},
                  {"introduced": "3", "fixed": "4"},
                  {"introduced": "2", "fixed": "3.5"}]
        self.assertEqual(_intervals(versions, bounds, "heron"), [(1, 3)])

    def test_shared_destination_preserves_per_deployment_deadlines_and_windows(self):
        # Versions 0 and 1 have both issues, 2..4 retain A and 5..7 retain B.
        ads = [_advisory("A", [(None, 5)], 90), _advisory("B", [(None, 2), (5, None)], 95)]
        cat = _catalog(ads, 8, "wren")
        cases = [({"A": 0, "B": 12}, 1, 7, 450), ({"A": 12, "B": 0}, 1, 4, 475),
                 ({"A": 6, "B": 12}, 1, 4, 95), ({"A": 6, "B": 12}, 7, 7, 90 * (7 + 4 * 5))]
        jobs = [(0, str(i), gap, 1) for i, (_, gap, _, _) in enumerate(cases)]
        opened = {str(i): row for i, (row, *_) in enumerate(cases)}
        bids = _Bids(cat, list(reversed(jobs)), opened, 12, 32)
        self.assertEqual(bids.winners, [c[2] for c in cases])
        self.assertEqual(bids.savings, [((c[3] * 1000 * 512) << 10) + 1 for c in cases])

    def test_enumerated_target_scores_and_eligibility(self):
        # The scalar oracle visits each day, each matching advisory and
        # each eligible destination independently. No packed operations.
        rng = random.Random(1421)
        for _ in range(85):
            day, urgency = rng.randrange(230), rng.randint(0, 32)
            eco = rng.choice(("plain", "heron", "wren", "crane"))
            n = rng.randint(3, 25)
            yanked = {v for v in range(n) if rng.random() < .2}
            ads, memberships = [], [set() for _ in range(n)]
            for i in range(rng.randint(1, 25)):
                spans = []
                for _ in range(rng.randint(1, 5)):
                    a, b = sorted(rng.sample(range(-1, n + 1), 2))
                    spans.append((a if a >= 0 else None, b if b < n else None))
                    for v in range(max(a, 0), b):
                        memberships[v].add(i)
                ads.append(_advisory(i, spans, rng.randint(0, 100), rng.randint(0, 1000),
                                     rng.random() < .2, (eco, "p")))
            cat = _catalog(ads, n, eco, yanked)
            opened, jobs = {}, []
            for i in range(n):
                options = [v for v in range(i + 1, n) if v not in yanked]
                fixable = {a for a in memberships[i] if any(a not in memberships[v] for v in options)}
                self.assertEqual(cat.can_close[i], sum(1 << a for a in fixable))
                neutral = [v for v in options if memberships[v] <= memberships[i]]
                self.assertEqual(cat.neutral(i), max(neutral, default=None))
                if not fixable:
                    continue
                for copy in range(3):
                    did = f"{i}-{copy}"
                    jobs.append((i, did, rng.randint(1, 7), rng.randint(1, 5)))
                    opened[did] = {str(a): rng.randint(0, day) for a in memberships[i]}
            if not jobs:
                continue
            bids = _Bids(cat, jobs, opened, day, urgency)
            offers = {j: _unpack(vector, len(jobs)) for j, vector in bids.offers()}
            # Last scans may be later than a retained opening, never earlier
            # here since these advisories were all published on day zero.
            scans = {d: rng.randint(max(row.values()), day) for d, row in opened.items()}
            optimized = _Bids(cat, jobs, opened, day, urgency, scans)
            self.assertEqual((optimized.winners, optimized.savings), (bids.winners, bids.savings))
            self.assertEqual(list(optimized.offers()), list(bids.offers()))
            for k, (i, did, gap, criticality) in enumerate(bids.jobs):
                def cost(v):
                    total = 0
                    for a in memberships[v]:
                        adv = ads[a]
                        s = adv["severity"]
                        lifetime = 7 if s >= 90 else 30 if s >= 70 else 90 if s >= 40 else 180
                        due = opened[did].get(str(a), day) + lifetime
                        rate = 10000 if adv["exploited_day"] is not None else 1000 + adv["likelihood"]
                        total += s * rate * sum(5 if d > due else 1 for d in range(day, day + gap))
                    weighted = total * criticality * ((16 * (urgency * gap + 32 - urgency) + gap // 2) // gap)
                    return (weighted << 10) + len(memberships[v])

                scores = {v: cost(i) - cost(v) for v in range(i + 1, n) if v not in yanked}
                sparse = _profits(cat, i, sum(1 << v for v in scores), opened[did], day, gap,
                                  _factor(criticality, urgency, gap))
                self.assertEqual(sparse, scores)
                best = max(scores, key=lambda v: (scores[v], v))
                self.assertEqual((bids.winners[k], bids.savings[k]), (best, scores[best]))
                if eco != "plain":
                    for v, vector in offers.items():
                        self.assertEqual(vector[k], max(0, scores.get(v, 0)))
                    if scores[best] > 0:
                        self.assertIn(best, offers)

    def test_accepted_days_and_amended_deadlines_against_daily_enumeration(self):
        rng = random.Random(246813)
        day = 91
        for trial in range(40):
            ads, n = [], 16
            members = [set() for _ in range(n)]
            for a in range(23):
                starts = sorted(rng.sample(range(n + 1), 4))
                spans = list(zip(starts[::2], starts[1::2]))
                for l, r in spans:
                    for v in range(l, r):
                        members[v].add(a)
                ads.append(dict(_advisory(a, spans, rng.choice((0, 40, 70, 90, 100)),
                                          rng.randrange(1001), rng.random() < .5),
                                amended_day=day))
            cat = _catalog(ads, n, "wren")
            jobs, covered, opened = [], {}, {}
            for k in range(24):
                i = rng.choice([v for v in range(n) if cat.can_close[v]])
                did = str(k)
                opened[did] = {str(a): rng.randint(0, day) for a in members[i]}
                # Some closed pairs are covered too. A destination could
                # reopen them during the acceptance interval.
                covered[did] = {str(a): rng.randint(day, day + 8) for a in range(len(ads))
                                if rng.random() < .4}
                jobs.append((i, did, rng.randint(1, 7), rng.randint(1, 5)))
            bids = _Bids(cat, jobs, opened, day, 19, dict.fromkeys(opened, 0), covered)
            for k, (i, did, gap, criticality) in enumerate(bids.jobs):
                factor = _factor(criticality, 19, gap)

                def price(v):
                    loss = 0
                    count = 0
                    for a in members[v]:
                        adv = ads[a]
                        severity = adv["severity"]
                        due = opened[did].get(str(a), day) + (
                            7 if severity >= 90 else 30 if severity >= 70 else 90 if severity else 180)
                        rate = 10000 if adv["exploited_day"] is not None else 1000 + adv["likelihood"]
                        until = covered[did].get(str(a), -1)
                        count += until < day
                        for d in range(day, day + gap):
                            if d > until:
                                loss += severity * rate * (5 if d > due else 1)
                    return (loss * factor << 10) + count

                before = price(i)
                gains = {j: before - price(j) for j in range(i + 1, n)}
                best = max(gains, key=lambda j: (gains[j], j))
                self.assertEqual((bids.winners[k], bids.savings[k]), (best, gains[best]), trial)
                self.assertEqual(_profits(cat, i, cat.live & (-2 << i), opened[did], day, gap,
                                          factor, covered[did]), gains)

    def test_pooled_slot_beats_best_single_deployment(self):
        plain, pooled = ("plain", "lib"), ("wren", "lib")
        ads = [_advisory("p", [(None, 1)], 91, name=plain),
               _advisory("w", [(None, 1)], 48, name=pooled)]
        state = _state(ads, {plain: _releases([0, 1]), pooled: _releases([0, 1], "wren")},
                       {"a": {plain: _v(0), pooled: _v(0) + "+tag"}, "b": {pooled: _v(0)}},
                       {"a": {"p": 0, "w": 0}, "b": {"w": 0}})
        result = choose(state, 0, 1)
        self.assertEqual(result, [{"deployment_id": d, "ecosystem": "wren", "package": "lib",
                                   "version": _v(1)} for d in ("a", "b")])
        self.assertEqual(len(choose(state, 0, 2)), 3)
        state.frozen = lambda did, day: did == "a"
        self.assertEqual(choose(state, 0, 1), [result[1]])
        state.yanked[pooled] = {version_key(_v(1), "wren")}
        self.assertEqual(choose(state, 0, 10), [])

    def test_second_slot_prices_only_incremental_savings(self):
        # The same two deployments can take either target. The second target
        # can improve one assignment, but not by as much as an unrelated fix.
        a, b = ("heron", "x"), ("plain", "x")
        ads = [_advisory("A", [(None, 1), (2, None)], 92, name=a),
               _advisory("B", [(None, 2)], 92, name=a),
               _advisory("C", [(None, 1)], 50, name=b)]
        state = _state(ads, {a: _releases([0, 1, 2], "heron"), b: _releases([0, 1])},
                       {"a": {a: _v(0)}, "b": {a: _v(0)}, "c": {b: _v(0)}},
                       {"a": {"A": 0, "B": 12}, "b": {"A": 12, "B": 0}, "c": {"C": 12}})
        state.deployments["a"]["criticality"] = 3
        ads[2]["exploited_day"] = 12
        result = choose(state, 12, 2)
        self.assertEqual({u["deployment_id"] for u in result}, {"a", "b", "c"})
        self.assertEqual([u["version"] for u in result if u["ecosystem"] == "heron"], [_v(1)] * 2)
        full = choose(state, 12, 3)
        self.assertEqual({u["deployment_id"]: u["version"] for u in full},
                         {"a": _v(1), "b": _v(2), "c": _v(1)})

    def test_reassignment_to_common_target_can_beat_individual_choices(self):
        # Opposite deadlines favor different targets. A compromise that
        # retains one moderate issue is best for the combined slot.
        name = ("crane", "p")
        ads = [_advisory("A", [(None, 1), (2, 3)], 94, name=name),
               _advisory("B", [(None, 2)], 94, name=name),
               _advisory("C", [(3, None)], 98, name=name)]
        state = _state(ads, {name: _releases([0, 1, 2, 3], "crane")},
                       {"a": {name: _v(0)}, "b": {name: _v(0)}},
                       {"a": {"A": 0, "B": 12}, "b": {"A": 12, "B": 0}})
        self.assertEqual([u["version"] for u in choose(state, 12, 1)], [_v(3)] * 2)

    def test_wide_catalog_and_one_narrow_fix(self):
        ads = [_advisory("old", [(None, 153), (154, None)], 70)]
        for i in range(599):
            ads.append(_advisory(i, [(300 + i, 301 + i)], 50))
        cat = _catalog(ads, 3000, "heron", (2999,))
        jobs = [(0, str(i), 7, 5) for i in range(300)]
        opened = {str(i): {"old": 1} for i in range(300)}
        bids = _Bids(cat, jobs, opened, 90, 32)
        self.assertEqual(bids.winners, [153] * 300)
        self.assertEqual(cat.can_close[154], 0)

    def test_future_freeze_increases_priority_without_blocking_today(self):
        p = ("plain", "p")
        state = _state([_advisory(1, [(None, 1)], 80)], {p: _releases([0, 1])},
                       {d: {p: _v(0)} for d in "ab"}, {d: {"1": 0} for d in "ab"})
        self.assertEqual(choose(state, 1, 1)[0]["deployment_id"], "a")
        state.frozen = lambda did, day: did == "b" and 2 <= day <= 5
        self.assertEqual(choose(state, 1, 1)[0]["deployment_id"], "b")
        self.assertEqual(choose(state, 2, 1)[0]["deployment_id"], "a")

    def test_mature_target_keeps_shared_slot_and_cache_tracks_feed(self):
        p = ("heron", "p")
        ads = [_advisory(i, [(1, 3)], 73, name=p) for i in range(2)]
        state = _state(ads, {p: _releases(range(6), "heron")},
                       {"a": {p: _v(1)}, "b": {p: _v(2)}},
                       {d: {"0": 1, "1": 1} for d in "ab"})
        self.assertEqual([u["version"] for u in choose(state, 1, 1)], [_v(3)] * 2)
        state.yanked[p] = {version_key(_v(3), "heron")}
        self.assertEqual([u["version"] for u in choose(state, 2, 1)], [_v(4)] * 2)
        state.advisories["x"] = _advisory("x", [(4, 5)], 100, name=p)
        self.assertEqual([u["version"] for u in choose(state, 3, 1)], [_v(5)] * 2)
        state.releases[p].update(_releases([6], "heron"))
        state.yanked[p].add(version_key(_v(5), "heron"))
        self.assertEqual([u["version"] for u in choose(state, 3, 1)], [_v(6)] * 2)

    def test_full_fleet_lane_bound_and_zero_severity(self):
        for severity in (100, 0):
            ads = [_advisory(i, [(None, 1)], severity, exploited=True) for i in range(600)]
            cat = _catalog(ads, 3, "heron")
            jobs = [(0, str(i), 7, 5) for i in range(300)]
            opened = {str(i): dict.fromkeys((str(k) for k in range(600)), 0) for i in range(300)}
            bids = _Bids(cat, jobs, opened, 181, 32)
            expected = 600 * severity * 10000 * 5 * 5 * 7 * 512
            self.assertEqual(bids.savings, [(expected << 10) + 600] * 300)
            self.assertEqual(sum(bids.savings), _total(next(bids.offers())[1]))

    def test_shared_waiver_prices_match_each_individual_deadline(self):
        # Interleave advisories from three packages in publication order.
        # Each package uses its own compact numbering in the planner.
        sites = [{"team_id": "t", "deployment_id": str(i), "criticality": 1 + i % 5,
                  "windows": [0] if i % 2 else [0, 3]} for i in range(15)]
        state = Domain({"deployments": sites, "teams": [{"team_id": "t", "token": "team"}],
                        "ops_token": "o", "feed_token": "f", "scanner_token": "s"})
        items = []
        for name in ("app", "service", "lib"):
            item = {"package": name, "ecosystem": "heron", "version": "1"}
            items.append(item)
            for version in ("1", "2", "3"):
                state.apply("releases", None, dict(item, day=0, version=version), None)
        for i in range(63):
            a = dict(items[i % 3], day=0, severity=(0, 55, 75, 98)[i % 4],
                     advisory_id=str(i), likelihood=i * 13,
                     ranges=[{"introduced": None, "fixed": str(2 + i % 2)}])
            del a["version"]
            state.apply("advisories", None, a, None)
            if i % 9 == 0:
                state.apply("exploited", str(i), {"day": 0}, None)
        for did in state.deployments:
            state.apply("scans", did, {"day": 0, "packages": items}, None)
        for did in state.deployments:
            for i in range(63):
                expiry = (int(did) + i) % 11
                if expiry:
                    state.apply("acceptances", "t", {"day": 14, "deployment_id": did,
                                "advisory_id": str(i), "until": 13 + expiry}, None)
        for day in (14, 17, 21, 28):
            catalogs, jobs, _ = _eligible(state, day)
            grouped = _Waivers(state, day, catalogs)
            simple = accepted_pairs(state, day)
            for did in state.deployments:
                if day % 7 not in state.deployments[did]["windows"]:
                    continue
                pairs = simple.get(did, {})
                self.assertEqual(grouped.get(did, {}), {k: min(v, day + 6) for k, v in pairs.items()})
                self.assertEqual(grouped.exempt.get(did, {}), exempt_masks(state, catalogs, pairs))
            for name, rows in jobs.items():
                cat = catalogs[name]
                bids = _Bids(cat, rows, state.exposures, day, 11, dict.fromkeys(state.deployments, 0), grouped)
                for k, (i, did, gap, criticality) in enumerate(bids.jobs):
                    gain = _profits(cat, i, 1 << 2, state.exposures[did], day, gap,
                                    _factor(criticality, 11, gap), simple.get(did))
                    self.assertEqual(bids.savings[k], gain[2])

    def test_grouped_opening_prices_match_exact_dates_after_revisions(self):
        deployments = [{"deployment_id": str(i), "team_id": "t", "criticality": i % 5 + 1,
                        "windows": [0, 4] if i % 4 else [0]} for i in range(48)]
        state = Domain({"deployments": deployments, "teams": [{"team_id": "t", "token": "team"}],
                        "ops_token": "o", "feed_token": "f", "scanner_token": "s"})
        name = ("wren", "p")
        for j in range(5):
            state.apply("releases", None, {"ecosystem": name[0], "package": "p",
                                           "version": _v(j), "day": 0}, None)
        for i, (lo, hi) in enumerate(((0, 3), (0, 1), (2, 5))):
            issue = _advisory(i, [(lo, hi)], 94 - i * 5, name=name)
            state.apply("advisories", None, dict(issue, day=0), None)

        def scan(did, day, rank):
            item = {"package": "p", "ecosystem": name[0], "version": _v(rank)}
            state.apply("scans", did, {"day": day, "packages": [item]}, None)

        for i in range(48):
            scan(str(i), 3, i % 3)
        state.apply("amendments", "1", {"day": 6, "ranges": [
            {"introduced": None, "fixed": _v(2)}]}, None)
        for i in range(0, 48, 5):
            scan(str(i), 1, 0)
        scans = {did: d["last_scan_day"] for did, d in state.deployments.items()}
        for day in (7, 14, 35):
            catalogs, jobs, _ = _eligible(state, day)
            opening = _Openings(state.history)
            self.assertIn("3", opening.uniform)
            self.assertNotIn("1", opening.uniform)
            grouped = _Bids(catalogs[name], jobs[name], opening, day, 11, scans)
            exact = _Bids(catalogs[name], jobs[name], state.exposures, day, 11, scans)
            self.assertEqual((grouped.winners, grouped.savings, list(grouped.offers())),
                             (exact.winners, exact.savings, list(exact.offers())))

    def test_reporting_delay_affects_prediction_only(self):
        p, q = ("plain", "left"), ("plain", "right")
        ads = [_advisory("steady", [(0, 1)], 60, name=p),
               _advisory("likely", [(0, 1)], 25, likelihood=1000, name=q)]
        state = _state(ads, {p: _releases([0, 1]), q: _releases([0, 1])},
                       {"a": {p: _v(0), q: _v(0)}}, {"a": {"steady": 0, "likely": 0}})
        state.history = SimpleNamespace(_flags={"other": (10, 10)})
        self.assertEqual(_forecast(state), 1)
        self.assertEqual(choose(state, 10, 1)[0]["package"], "left")
        state.history._flags["late"] = (10, 6)
        self.assertEqual(_forecast(state), 2)
        self.assertEqual(choose(state, 10, 1)[0]["package"], "right")
        state.history._flags.update({i: (10, 0) for i in range(15)})
        self.assertEqual(_forecast(state), 3)
        ads[0]["exploited_day"] = 10
        self.assertEqual(choose(state, 10, 1)[0]["package"], "left")

    def test_expiring_acceptance_cannot_displace_a_required_fix(self):
        p, q = ("plain", "left"), ("plain", "right")
        ads = [_advisory("waived", [(0, 1)], 100, exploited=True, name=p),
               _advisory("open", [(0, 1)], 1, name=q)]
        state = _state(ads, {x: _releases(range(2)) for x in (p, q)},
                       {"a": {p: _v(0), q: _v(0)}}, {"a": {"waived": 0, "open": 0}})
        state.deployments["a"]["windows"] = [0]
        state.acceptances = {("a", "waived"): 3}
        state.accepted_until = lambda did, aid, day: state.acceptances[did, aid]

        def packages(slots):
            return {j["package"] for j in choose(state, 0, slots)}

        self.assertEqual(packages(1), {"right"})
        self.assertEqual(packages(2), {"left", "right"})
        state.acceptances["a", "waived"] = 6
        self.assertEqual(packages(2), {"right"})
        state.acceptances["a", "waived"] = 0
        # The current version of right and its upgrade both require the
        # accepted package below the destination. Leave that package alone.
        low, high = version_key(_v(0)), version_key(_v(1))
        state.requirements = {q: {v: ((p, low, high),) for v in state.releases[q]}}
        self.assertEqual(packages(2), {"right"})

    def test_prevention_is_eligible_and_does_not_hide_required_closures(self):
        p, q = ("plain", "p"), ("plain", "q")
        ads = [_advisory(1, [(0, 1)], 20), _advisory(2, [(1, None)], 99, exploited=True)]
        state = _state(ads, {p: _releases([0, 1]), q: _releases([0, 1])},
                       {"d": {p: _v(0), q: _v(0)}, "other": {q: _v(0)}},
                       {"d": {"1": 0}, "other": {}})
        state.deployments["other"]["windows"] = [0]
        self.assertEqual(choose(state, 1, 1), [{"deployment_id": "d", "ecosystem": "plain",
                                                "package": "q", "version": _v(1)}])
        self.assertEqual({(u["deployment_id"], u["package"]) for u in choose(state, 1, 10)},
                         {("d", "q"), ("d", "p")})
        self.assertEqual(choose(state, 1, 0), [])


if __name__ == "__main__":
    unittest.main()
