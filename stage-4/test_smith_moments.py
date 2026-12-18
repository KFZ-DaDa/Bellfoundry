"""Stage 4 regression cases and an independent, chronological reference model."""

from itertools import takewhile
import random
import unittest
from unittest.mock import patch

from domain import Domain, validate
from test_domain import Checks, OPS, RESET, advisory, packages


def ranges(*patches):
    return [{"introduced": f"0.0.{p}", "fixed": f"0.0.{p + 1}"} for p in patches]


class Moments(Checks):
    def setUp(self):
        self.state = Domain(RESET)
        for patch in range(4):
            self.post("releases", 0, package="p", version=f"0.0.{patch}")

    def post(self, op, day, ident=None, **values):
        body = dict(values, day=day)
        validate(op, body)
        return self.state.apply(op, ident, body, None)[1]

    def scan(self, day, patch):
        installed = [] if patch is None else packages(p=f"0.0.{patch}")
        return self.post("scans", day, "a", packages=installed)["deployment"]

    def read(self, op, **params):
        return self.state.read(op, None, OPS, {k: [str(v)] for k, v in params.items()})

    def row(self, **params):
        row, = self.read("exposures", **params)["exposures"]
        return row

    def test_revision_records_validation_and_conflicts(self):
        publication = self.post("advisories", 2, **advisory())["advisory"]
        self.assertIsNone(publication["amended_day"])
        self.assertIsNone(publication["withdrawn_day"])
        for op in ("amendments", "withdrawal", "exploited"):
            with self.refused(404, "not_found"):
                self.state.check_path(op, "unknown", OPS)
        with self.refused(409, "before_publication"):
            self.post("exploited", 8, "A", since=1)
        self.assertEqual(self.state.day, 2)
        flag = self.post("exploited", 3, "A", since=2)["advisory"]
        self.assertEqual(flag["exploited_day"], 2)
        amended = self.post("amendments", 4, "A", severity=0, ranges=ranges(1))["advisory"]
        self.assertEqual(amended, dict(flag, severity=0, ranges=ranges(1), amended_day=4))
        self.post("amendments", 5, "A", severity=100)
        final = self.post("withdrawal", 6, "A")["advisory"]
        self.assertEqual(final, dict(amended, severity=100, amended_day=5, withdrawn_day=6))
        self.assertEqual(self.state.read("advisory", "A", OPS, {})["advisory"], final)
        self.assertIsNone(publication["exploited_day"])
        self.assertEqual(publication["ranges"], advisory()["ranges"])
        for op, values in [("amendments", dict(severity=33)), ("withdrawal", {}), ("exploited", {})]:
            with self.refused(409, "withdrawn"):
                self.post(op, 12, "A", **values)
            with self.refused(409, "stale_time"):
                self.post(op, 5, "A", **values)
        self.assertEqual(self.state.day, 6)

    def test_known_limits_and_scan_floor_are_independent_of_as_of_floor(self):
        self.post("changes", 15, "a", criticality=5)
        self.scan(1, 1)
        self.assertEqual(self.state.day, 15)
        with self.refused(409, "stale_time"):
            self.scan(0, None)
        self.state.known_floor = 6
        self.state.history.floor = 2
        with self.refused(409, "stale_time"):
            self.scan(5, None)
        self.scan(6, 3)
        self.assertEqual(self.read("summary", as_of=2, known="000006")["day"], 2)
        self.assertEqual(self.read("summary", as_of=2)["day"], 2)
        for op in ("summary", "exposures"):
            for query in ({"known": ["8"]}, {"as_of": ["5"], "known": ["6", "7"]},
                          {"as_of": ["1"], "known": ["6"]},
                          *({"as_of": ["7"], "known": [k]}
                            for k in ("", "6", "16", "-1", "7.0", " 7", "９", "9" * 6000))):
                with self.subTest(op=op, query=query), self.refused():
                    self.state.read(op, None, OPS, query)
        with self.refused():
            self.state.read("deployment", "a", OPS, {"as_of": ["7"], "known": ["9"]})

    def test_late_installation_reaches_next_scan_through_amendments(self):
        self.post("advisories", 0, **dict(advisory(severity=90), ranges=ranges(1, 2)))
        self.scan(0, 1)
        # On day 7 the feed stops covering v1 before the first scan.
        self.post("amendments", 7, "A", ranges=ranges(2))
        self.scan(7, 2)
        self.post("changes", 9, "a", criticality=5)
        self.assertEqual(self.row()["opened_day"], 7)
        self.assertEqual(self.read("summary")["risk"], 450)
        result = self.scan(3, 2)
        self.assertEqual((result["last_scan_day"], result["criticality"]), (7, 5))
        self.assertEqual(self.row()["opened_day"], 0)
        self.assertEqual(self.read("summary")["risk"], 2250)
        self.assertEqual(self.row(as_of=8, known=8)["opened_day"], 7)
        self.assertEqual(self.row(as_of=8, known=9)["opened_day"], 0)
        self.assertEqual(self.row(as_of=6, known=8)["version"], "0.0.1")
        self.assertEqual(self.row(as_of=6, known=9)["version"], "0.0.2")
        self.post("changes", 10, "a", criticality=3)
        self.scan(3, None)
        self.scan(3, 2)
        self.assertEqual(self.row()["opened_day"], 3)
        self.assertEqual(self.row(as_of=8, known=9)["opened_day"], 0)
        self.assertEqual(self.row(as_of=8, known=10)["opened_day"], 3)
        self.assertEqual(self.state.exposures["a"], {"A": 3})

    def test_same_day_gap_after_first_scan_survives_a_correction(self):
        self.post("advisories", 0, **advisory())
        self.scan(1, 1)
        self.scan(4, 2)
        self.post("amendments", 4, "A", ranges=ranges(1))
        self.post("amendments", 4, "A", ranges=ranges(1, 2))
        self.scan(4, 1)
        self.post("changes", 6, "a", criticality=1)
        self.scan(2, 2)
        self.assertEqual(self.row()["opened_day"], 4)
        self.scan(4, 0)
        self.scan(4, 1)
        self.scan(3, 1)
        self.assertEqual(self.row()["opened_day"], 4)

    def test_forward_late_scan_keeps_its_feed_position_on_an_earlier_correction(self):
        self.post("advisories", 0, **dict(advisory(), ranges=ranges(1, 2)))
        self.scan(0, 1)
        # The feed interrupts v2 only. Neither deployment has a local
        # event on day 6 when its late day-4 scan arrives.
        self.post("amendments", 6, "A", ranges=ranges(1))
        self.post("amendments", 6, "A", ranges=ranges(1, 2))
        self.post("changes", 8, "a", criticality=3)
        first = ((("plain", "p"), "0.0.1"),)
        for did in ("a", "b"):
            self.state.replay_scan(did, 4, first)
        self.assertEqual([self.state.exposures[d]["A"] for d in ("a", "b")], [0, 4])
        self.assertEqual(self.read("summary", as_of=7, known=7)["open_exposures"], 1)

        # A later correction puts v2 on both sites, but only until day 4.
        # Applying the day-6 interruption to it would reopen both too late.
        self.post("changes", 9, "a", criticality=2)
        second = ((("plain", "p"), "0.0.2"),)
        for did in ("a", "b"):
            self.state.replay_scan(did, 2, second)
        self.assertEqual([self.state.exposures[d]["A"] for d in ("a", "b")], [0, 2])
        self.assertEqual(self.row(deployment_id="b", as_of=7, known=8)["opened_day"], 4)
        self.assertEqual(self.row(deployment_id="b", as_of=7, known=9)["opened_day"], 2)
        self.assertEqual(self.row(deployment_id="b", as_of=3)["version"], "0.0.2")
        self.assertEqual(self.row(deployment_id="b", as_of=4)["version"], "0.0.1")

    def test_late_dates_fourteen_days_apart_use_different_feed_positions(self):
        self.post("advisories", 0, **dict(advisory(), ranges=ranges(1)))
        self.post("changes", 2, "b", criticality=2)
        first = ((("plain", "p"), "0.0.1"),)
        self.state.replay_scan("a", 0, first)
        self.post("amendments", 4, "A", ranges=ranges(2))
        self.post("amendments", 8, "A", ranges=ranges(1))
        self.post("changes", 28, "b", criticality=3)
        self.state.replay_scan("b", 14, first)
        self.assertEqual(self.read("summary", as_of=13)["open_exposures"], 1)
        self.assertEqual(self.read("summary", as_of=14, known=27)["open_exposures"], 1)
        self.assertEqual(self.row(deployment_id="b", as_of=14, known=28)["opened_day"], 14)
        self.assertEqual([self.state.exposures[d]["A"] for d in ("a", "b")], [8, 14])

    def test_replay_reuses_decoded_keys_and_expands_openings_on_first_access(self):
        self.post("advisories", 0, **dict(advisory(severity=90), ranges=ranges(1)))
        package = ("plain", "p")
        first = ((package, "0.0.1"),)
        second = ((package, "0.0.2"),)
        keys = {package: (0, 0, 1)}
        history = self.state.history
        with patch.object(history, "opened", wraps=history.opened) as expand:
            with patch("history.version_key", side_effect=AssertionError("already decoded")):
                self.state.replay_scan("a", 0, first, keys)
                self.post("acceptances", 1, "north", deployment_id="a", advisory_id="A", until=9)
                self.state.replay_scan("a", 3, first, keys)
                self.post("changes", 5, "a", criticality=4)
                keys[package] = (0, 0, 2)
                self.state.replay_scan("a", 2, iter(second), keys)
            self.assertEqual(self.read("summary")["risk"], 0)
            expand.assert_not_called()
            self.assertEqual(self.state.exposures["a"], {"A": 3})
            self.assertEqual(expand.call_count, 1)
            self.assertEqual(self.state.exposures["a"], {"A": 3})
            self.assertEqual(expand.call_count, 1)
        self.assertEqual(self.state.deployments["a"]["last_scan_day"], 3)
        self.assertEqual(self.row(as_of=4, known=4)["opened_day"], 0)
        self.assertEqual(self.row(as_of=4, known=5)["opened_day"], 3)
        self.assertEqual(self.row()["accepted_until"], 9)
        # The decoder reused its dictionary. It must not have changed the
        # installation that still determines current advisory membership.
        self.post("amendments", 6, "A", ranges=ranges(2))
        self.assertEqual(self.state.exposures["a"], {})
        self.scan(7, 2)
        self.assertEqual(self.row()["opened_day"], 7)
        self.assertEqual(self.row()["accepted_until"], 9)

    def test_repeated_backfills_reuse_coverage_but_stop_at_each_sites_next_scan(self):
        self.post("advisories", 0, **dict(advisory(), ranges=ranges(1, 2)))
        for did in ("a", "b"):
            self.post("scans", 0, did, packages=packages(p="0.0.1"))
        self.scan(3, 1)
        self.post("amendments", 4, "A", ranges=ranges(1))
        self.post("amendments", 4, "A", ranges=ranges(1, 2))
        self.post("scans", 5, "b", packages=packages(p="0.0.1"))
        self.post("changes", 8, "a", criticality=2)

        # Same late inventory, but only b still ran it at the day-4 gap.
        pairs = ((("plain", "p"), "0.0.2"),)
        for did in ("a", "b"):
            self.state.replay_scan(did, 1, pairs)
        self.assertEqual([self.state.exposures[d]["A"] for d in ("a", "b")], [0, 4])
        self.assertEqual(self.row(as_of=6, known=7, deployment_id="b")["opened_day"], 0)
        self.assertEqual(self.row(as_of=6, known=8, deployment_id="b")["opened_day"], 4)

        # Move both ends of the correction window, then revisit an earlier
        # date. A new same-day amendment must not erase the previous gap.
        self.post("amendments", 9, "A", ranges=ranges(1))
        self.post("amendments", 9, "A", ranges=ranges(1, 2))
        self.state.replay_scan("a", 5, pairs)
        self.state.replay_scan("b", 5, pairs)
        self.assertEqual([self.state.exposures[d]["A"] for d in ("a", "b")], [9, 9])
        self.assertEqual(self.row(as_of=8, deployment_id="b")["opened_day"], 4)
        self.state.replay_scan("a", 0, pairs)
        self.assertEqual(self.row(as_of=0, deployment_id="a")["version"], "0.0.2")
        self.assertEqual(self.row(as_of=0, known=8, deployment_id="a")["version"], "0.0.1")
        self.assertEqual(self.row(as_of=8, deployment_id="a")["opened_day"], 0)

    def test_many_same_day_range_changes_still_break_continuity(self):
        self.post("advisories", 0, **advisory())
        self.scan(0, 1)
        for _ in range(50):
            self.post("amendments", 4, "A", ranges=ranges(1))
            self.post("amendments", 4, "A", ranges=ranges(1, 2))
        self.post("changes", 5, "a", windows=[3])
        self.scan(1, 2)
        self.scan(2, 2)
        self.assertEqual(self.row(as_of=4, known=4)["opened_day"], 0)
        self.assertEqual(self.row(as_of=4, known=5)["opened_day"], 4)

    def test_shared_inventory_refreshes_revised_matches_before_plan_or_acceptance(self):
        for name in ("q", "r"):
            self.post("releases", 0, package=name, version="0.0.1")
        bundle = packages(p="0.0.1", q="0.0.1", r="0.0.1")
        self.post("advisories", 0, **dict(advisory(), ranges=ranges(2)))
        self.post("advisories", 0, **advisory("B", "q"))
        self.post("scans", 1, "a", packages=bundle)
        self.post("amendments", 2, "A", ranges=ranges(1))
        self.post("scans", 3, "b", packages=bundle)
        self.post("acceptances", 3, "north", deployment_id="b", advisory_id="A", until=5)
        self.post("scans", 4, "a", packages=bundle)
        self.assertEqual(self.state.exposures["a"], {"A": 2, "B": 1})
        self.assertEqual(self.state.exposures["b"], {"A": 3, "B": 3})
        self.post("withdrawal", 4, "A")
        self.post("scans", 4, "b", packages=bundle)
        with self.refused(409, "not_exposed"):
            self.post("acceptances", 4, "north", deployment_id="b", advisory_id="A", until=8)
        self.assertEqual(self.state.exposures["b"], {"B": 3})

    def test_overlapping_acceptances_follow_the_pair_across_reopening(self):
        self.post("advisories", 0, **advisory(severity=90))
        pair = dict(deployment_id="a", advisory_id="A")
        with self.refused(404, "not_found"):
            self.post("acceptances", 0, "south", **pair, until=6)
        with self.refused(409, "not_exposed"):
            self.post("acceptances", 0, "north", **pair, until=6)
        self.scan(0, 1)
        with self.refused(409, "not_exposed"):
            self.post("acceptances", 0, "north", deployment_id="a", advisory_id="unknown", until=6)
        for i, (start, until) in enumerate([(0, 0), (1, 9), (2, 6), (6, 10), (6, 11), (16, 16)]):
            response = self.post("acceptances", start, "north" if i % 2 else None,
                                 **pair, until=until)
            self.assertEqual(response, {"acceptance": {**pair, "from": start, "until": until}})
            if start == 2:
                self.scan(2, None)
                self.scan(3, 3)
        self.post("exploited", 18, "A", since=1)
        self.assertEqual(set(self.state.acceptances), {("a", "A")})
        for day, expected in [(0, 0), (1, 9), (3, 9), (5, 9), (6, 11),
                              (11, 11), (12, None), (16, 16), (17, None)]:
            row = self.row(as_of=day)
            self.assertEqual(row["accepted_until"], expected)
            self.assertEqual(row["overdue"], day > 10 and expected is None)
            self.assertEqual(self.read("summary", as_of=day), dict(
                day=day, open_exposures=1, overdue=int(row["overdue"]),
                exploited_open=int(day > 0), risk=9000 if expected is None else 0))
        self.assertEqual(self.read("summary", as_of=12, known=17)["risk"], 900)
        self.assertFalse(self.row(as_of=11, known=11)["exploited"])
        self.assertTrue(self.row(as_of=11, known=18)["exploited"])
        self.assertEqual(self.read("exposures", as_of=2)["exposures"], [])


def reference(events, day, known):
    """Evaluate the accepted prefix literally, without sharing implementation indexes."""
    prefix = list(takewhile(lambda event: event[0] <= known, events))
    flagged = {aid for when, op, aid, body in prefix
               if op == "exploited" and body.get("since", when) <= day}
    installed, notices, opened, spans = {}, {}, {}, {}
    criticality = {dep["deployment_id"]: dep["criticality"] for dep in RESET["deployments"]}
    for when, op, ident, body in sorted(prefix, key=lambda e: e[0]):
        if when > day:
            break
        if op == "scans":
            installed[ident] = {p["package"]: p["version"] for p in body["packages"]}
        elif op == "advisories":
            notices[body["advisory_id"]] = body.copy()
        elif op == "amendments":
            notices[ident].update(body)
        elif op == "withdrawal":
            del notices[ident]
        elif op == "changes":
            criticality[ident] = body["criticality"]
            continue
        elif op == "acceptances":
            if body["until"] >= day:
                key = body["deployment_id"], body["advisory_id"]
                spans[key] = max(spans.get(key, -1), body["until"])
            continue
        else:
            continue
        # Generated patches are single digits with the same major and minor.
        held = {}
        for did, inventory in installed.items():
            for aid, notice in notices.items():
                version = inventory.get(notice["package"])
                if version and any(r["introduced"] <= version < r["fixed"] for r in notice["ranges"]):
                    held[did, aid] = opened.get((did, aid), when)
        opened = held

    rows = []
    late = exploits = risk = 0
    for (did, aid), start in sorted(opened.items()):
        severity = notices[aid]["severity"]
        package = notices[aid]["package"]
        due = start + (7 if severity >= 90 else 30 if severity >= 70 else 90 if severity >= 40 else 180)
        expiry = spans.get((did, aid))
        overdue = expiry is None and day > due
        rows.append(dict(deployment_id=did, advisory_id=aid, ecosystem="plain",
                         package=package, version=installed[did][package], via=[package],
                         opened_day=start, fix_by=due, exploited=aid in flagged,
                         accepted_until=expiry, overdue=overdue))
        late += overdue
        exploits += aid in flagged
        if expiry is None:
            risk += criticality[did] * severity * (10 if aid in flagged else 1) * (5 if overdue else 1)
    return rows, dict(day=day, open_exposures=len(rows), overdue=late, exploited_open=exploits, risk=risk)


class Differential(unittest.TestCase):
    def test_accepted_prefix_then_stable_day_order(self):
        for seed in (57, 211, 863, 1913):
            with self.subTest(seed=seed):
                self.exercise(seed)

    def exercise(self, seed):
        randomizer = random.Random(seed)
        choose = randomizer.choice
        randint = randomizer.randint
        sites = [d["deployment_id"] for d in RESET["deployments"]]
        severities = [0, 39, 40, 69, 70, 89, 90, 100]
        state, recovery = Domain(RESET), Domain(RESET)
        events = []

        def write(op, day, ident=None, **body):
            validate(op, dict(body, day=day))
            state.apply(op, ident, dict(body, day=day), None)
            events.append((day, op, ident, body))
            if op == "scans":
                pairs = ((("plain", row["package"]), row["version"]) for row in body["packages"])
                recovery.replay_scan(ident, day, pairs)
            else:
                recovery.apply(op, ident, dict(body, day=day), None)
            self.assertEqual(recovery.day, state.day)
            self.assertEqual(recovery.exposures, state.exposures)

        def check(day, known):
            rows, summary = reference(events, day, known)
            query = {"as_of": [str(day)], "known": [str(known)]}
            for domain in (state, recovery):
                context = seed, len(events), day, known
                self.assertEqual(domain.read("summary", None, OPS, query), summary, context)
                page = domain.read("exposures", None, OPS, query)
                self.assertEqual(page, {"exposures": rows, "has_more": False}, context)
                if day == domain.day:
                    openings = {d: {} for d in sites}
                    for row in rows:
                        openings[row["deployment_id"]][row["advisory_id"]] = row["opened_day"]
                    self.assertEqual(domain.exposures, openings, context)

        def random_ranges():
            return ranges(*randomizer.sample(range(4), randint(1, 4)))

        for name in ("p", "q"):
            for version in range(4):
                write("releases", 0, package=name, version=f"0.0.{version}")
        available, unflagged = {}, {}
        for day in range(42):
            write("changes", day, choose(sites), criticality=randint(1, 5))
            for _ in range(6):
                event = randint(0, 14)
                if (event < 2 and len(available) < 9) or not available:
                    aid = f"a{len(events)}"
                    write("advisories", day, advisory_id=aid, severity=choose(severities),
                          package=choose(["p", "q"]), ranges=random_ranges(), likelihood=0)
                    available[aid] = unflagged[aid] = day
                elif event == 2:
                    aid = choose(list(available))
                    write("withdrawal", day, aid)
                    del available[aid]
                    unflagged.pop(aid, None)
                elif event == 3 and unflagged:
                    aid = choose(list(unflagged))
                    write("exploited", day, aid, since=randint(unflagged.pop(aid), day))
                elif event in (4, 5, 6):
                    data = {}
                    if event != 4:
                        data["severity"] = choose(severities)
                    if event != 5:
                        data["ranges"] = random_ranges()
                    write("amendments", day, choose(list(available)), **data)
                elif event == 7 and any(state.exposures.values()):
                    did = choose([d for d in sites if state.exposures[d]])
                    write("acceptances", day, deployment_id=did,
                          advisory_id=choose(list(state.exposures[did])), until=day + randint(0, 15))
                else:
                    versions = {name: f"0.0.{randint(0, 3)}" for name in ("p", "q") if randint(0, 4)}
                    scan_day = randint(max(0, day - 14), day) if event < 13 else day
                    write("scans", scan_day, choose(sites), packages=packages(**versions))
            check(day, day)
            past = randint(max(0, day - 14), day)
            check(past, randint(past, day))
        for day in range(42):
            for known in {day, randint(day, 41), 41}:
                check(day, known)


if __name__ == "__main__":
    unittest.main()
