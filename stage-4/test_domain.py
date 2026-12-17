"""Local checks for validation, state changes and derived views."""

import random
import unittest
from contextlib import contextmanager
from copy import deepcopy

from domain import Domain, Problem, affected, fix_by, validate, validate_reset, version_key


OPS = ("ops", None)
TEAM = ("team", "north")
RESET = {
    "teams": [{"team_id": "north", "token": "n"}, {"team_id": "south", "token": "s"}],
    "deployments": [
        {"deployment_id": "b", "team_id": "north", "criticality": 1, "windows": [5]},
        {"deployment_id": "a0", "team_id": "south", "criticality": 5, "windows": [6, 0]},
        {"deployment_id": "a", "team_id": "north", "criticality": 2, "windows": [0, 4]},
    ],
    "feed_token": "f", "scanner_token": "c", "ops_token": "o",
}


def advisory(aid="A", package="p", severity=85, ranges=((None, None),)):
    return {"advisory_id": aid, "package": package, "severity": severity, "likelihood": 0,
            "ranges": [{"introduced": low, "fixed": high} for low, high in ranges]}


def packages(**versions):
    return [{"package": name, "version": version} for name, version in versions.items()]


def plain(**versions):
    return [dict(item, ecosystem="plain") for item in packages(**versions)]


class Checks(unittest.TestCase):
    @contextmanager
    def refused(self, status=422, code="validation_failed"):
        with self.assertRaises(Problem) as caught:
            yield
        error = caught.exception
        self.assertEqual((error.status, error.code), (status, code))
        self.assertIsInstance(error.message, str)
        self.assertTrue(error.message)


class Validation(Checks):
    def test_reset(self):
        validate_reset(RESET)
        validate_reset(dict(RESET, teams=[], deployments=[]))
        (team, other), dep = RESET["teams"], RESET["deployments"][0]
        for bad in [
            None, [], {}, dict(RESET, new=1), dict(RESET, teams={}),
            dict(RESET, ops_token=""), dict(RESET, scanner_token="o"),
            dict(RESET, teams=[dict(team, token="o"), other]),
            dict(RESET, teams=[dict(team, new=1), other]),
            dict(RESET, teams=[team, other, dict(team, token="other")]),
            dict(RESET, teams=[team, dict(other, token="n")]),
            dict(RESET, deployments=[dep, dep]),
            dict(RESET, deployments=[dict(dep, deployment_id="north")]),
            dict(RESET, deployments=[dict(dep, deployment_id="bad/part")]),
            dict(RESET, deployments=[dict(dep, team_id="unknown")]),
            dict(RESET, deployments=[dict(dep, team_id=[])]),
            dict(RESET, deployments=[dict(dep, criticality=True)]),
            dict(RESET, deployments=[dict(dep, windows=[1, 1])]),
            dict(RESET, deployments=[dict(dep, packages=[])]),
        ]:
            with self.subTest(bad=bad), self.refused():
                validate_reset(bad)

    def test_all_bodies(self):
        for op, payload in [
            ("releases", {"package": "a" * 64, "version": "999999999.0.1"}),
            ("yanks", {"ecosystem": "heron", "package": "a", "version": "1.post0"}),
            ("freezes", {"deployment_id": "d", "from": 10**50, "until": 10**51}),
            ("advisories", dict(advisory(":" * 64, "0-", 100), likelihood=1000)),
            ("amendments", {"severity": 0}), ("amendments", {"ranges": advisory()["ranges"]}),
            ("exploited", {"since": 0}), ("withdrawal", {}),
            ("acceptances", {"deployment_id": "d", "advisory_id": "a", "until": 10**50}),
            ("exploited", {}), ("changes", {"windows": list(range(7))}),
            ("changes", {"criticality": 5}), ("changes", {"windows": [1], "criticality": 1}),
            ("scans", {"packages": []}), ("tokens", {"role": "scanner", "token": "a"}),
            ("tokens", {"team_id": "_.:-", "token": "a"}), ("plans", {"slots": 1000}),
        ]:
            body = dict(payload, day=10**50)
            validate(op, body)
            for bad in (None, [], payload, dict(body, extra=None), dict(body, day=-1),
                        dict(body, day=False), dict(body, day=0.0), dict(body, day="0")):
                with self.subTest(op=op, bad=bad), self.refused():
                    validate(op, bad)

    def test_bad_fields(self):
        for op, payloads in {
            "amendments": [{}, {"likelihood": 0}, {"severity": -1}, {"severity": True},
                           {"severity": 101}, {"severity": 1.0}, {"ranges": []},
                           {"severity": 1, "ecosystem": "plain"},
                           {"ranges": advisory()["ranges"] * 11},
                           {"ranges": [{"introduced": None, "fixed": None, "other": 1}]},
                           {"ranges": [{"introduced": "0.0.1", "fixed": "0.0.1"}]}],
            "exploited": [{"since": v} for v in (False, -1, 1, "0", 0.0, [], None)],
            "withdrawal": [{"severity": 0}, {"since": 0}],
            "acceptances": [{"deployment_id": d, "advisory_id": a, "until": u}
                            for d, a, u in [("d", "a", -1), ("d", "a", False), ("d", "a", "0"),
                                            ("d", "a", 1.0), ("d", "", 0), ("bad/d", "a", 0),
                                            ([], "a", 0), ("d", "a/b", 0)]],
            "freezes": [{"deployment_id": did, "from": start, "until": stop}
                        for did, start, stop in [("bad/id", 0, 1), (1, 0, 1), ("d", 2, 1),
                                                ("d", -1, 1), ("d", 0, False), ("d", True, 1)]],
            "changes": [{}, {"criticality": 0}, {"criticality": 6}, {"criticality": 1.0},
                        *({"windows": v} for v in ([], [0, 0], [False], [[]], [7], [-1], "1"))],
            "tokens": [{"role": "ops", "token": "x"}, {"team_id": "t", "role": "feed", "token": "x"},
                       {"team_id": "", "token": "x"}, {"role": [], "token": "x"},
                       {"role": "scanner", "token": ""}, {"token": "x"}],
            "advisories": [dict(advisory(), ranges=v) for v in
                           (None, [], [{}], [{"fixed": None}], [advisory()["ranges"][0]] * 11,
                            [{"introduced": None, "fixed": None, "new": None}])]
                          + [advisory("a" * 65), advisory("bad\n"), advisory(severity=101),
                             advisory(severity=False), dict(advisory(), likelihood=1001),
                             dict(advisory(), likelihood=-1), advisory(ranges=[("1.10.0", "1.9.0")]),
                             advisory(ranges=[("0.0.0", "0.0.0")])],
            "scans": [{"packages": v} for v in
                      (None, {}, [None], [{"package": "p"}], packages(p="0.0.0") * 2,
                       [{"package": "p", "version": "0.0.0", "criticality": 3}])],
            "plans": [{"slots": v} for v in (-1, 1001, True, 1.0, "0", None)],
            "releases": [{"version": "0.0.0", "package": p}
                         for p in ("", "A", "a\n", "-p", "a_b", "p" * 65, [])],
        }.items():
            for payload in payloads:
                with self.subTest(op=op, payload=payload), self.refused():
                    validate(op, dict(payload, day=0))

    def test_versions_in_every_position(self):
        for version in ("", "0", "1.2", "1.2.3.0", "01.2.3", "1.00.3", "1.2.03", "1.2.3\n",
                        "1.2.３", "1.2.3-beta", "1.2.-1", "1.2.1000000000", 1, False, []):
            for op, payload in [
                ("releases", {"package": "p", "version": version}),
                ("scans", {"packages": packages(p=version)}),
                ("advisories", advisory(ranges=[(version, None)])),
                ("advisories", advisory(ranges=[(None, version)])),
            ]:
                with self.subTest(op=op, version=version), self.refused():
                    validate(op, dict(payload, day=0))
        self.assertLess(version_key("1.9.999999999"), version_key("1.10.0"))
        adv = advisory(ranges=[(None, "1.9.0"), ("1.10.0", None)])
        self.assertEqual([affected(v, adv) for v in ("0.0.0", "1.9.0", "1.9.1", "1.10.0")],
                         [True, False, False, True])

    def test_order_and_aliases(self):
        for eco, ordered in {
            "wren": ["1.0.0--", "1.0.0-A", "1.0.0-a", "1.0.0-a.b", "1.0.0-a.0",
                     "1.0.0-b", "1.0.0-0", "1.0.0-2", "1.0.0-10", "1.0.0", "1.0.1-a"],
            "heron": ["0.dev0", "0a0", "0b0", "0rc0", "0rc1", "0.0", "0.post0",
                      "0.0.0.0.1", "0.0.1", "1.2", "1.10", "1!0.dev0", "10!0"],
            "crane": ["0", "1~~", "1~", "1~A", "1", "1-1", "1-2", "1-10", "1-a",
                      "1A", "1a~", "1a", "1a0b", "1a2", "1a10", "1aa", "1z", "1.",
                      "1.2", "1.10", "1+", "2", "1:0"],
        }.items():
            keys = [version_key(v, eco) for v in ordered]
            self.assertEqual(sorted(set(keys)), keys, eco)
        for eco, texts in [
            ("wren", ["1.2.3-rc.1", "1.2.3-rc.1+000123456789", "1.2.3-rc.1+x.yy"]),
            ("heron", ["1.2a0", "0!1.2.0a0", "1.2.0.0.0a0"]),
            ("crane", ["1a", "01a0-00", "0:00001a00-0"]),
            ("crane", ["1.02-~a", "001.2-~a0", "1.2-~a000"]),
        ]:
            self.assertEqual(len({version_key(v, eco) for v in texts}), 1)
            with self.refused():
                validate("advisories", dict(advisory(ranges=[texts[:2]]), day=0, ecosystem=eco))

    def test_ecosystem_and_version_grammar(self):
        for eco, invalid in {
            "wren": ["1.0", "01.0.0", "1.0.0-01", "1.0.0-0123456789", "1.0.0-1000000000",
                     "1.0.0+", "1.0.0-.x", "1.0.0-rc..x", "1.0.0+ü", "1.0.0+" + "a" * 59],
            "heron": ["0!", "01!2", "1.0.0.0.0.0", "1.01", "1c1", "1rc", "1.rc0", "1dev0",
                      "1.post1.dev0", "1a00", "1.2.3.4.1000000000", "1.2.3.dev1\n"],
            "crane": ["a", "1:", "1:~", "00:1", "1-", "1-1-2", "1-2:0", "1a_3",
                      "0000000000", "1a0000000000", "1-b0000000000", "1" + "a" * 64],
        }.items():
            for text in invalid + [None, [], {}, "１", True, 2]:
                item = {"ecosystem": eco, "package": "p", "version": text}
                for op, fields in [("releases", item), ("yanks", item), ("scans", {"packages": [item]}),
                                   ("advisories", dict(advisory(ranges=[(text, None)]), ecosystem=eco))]:
                    if text is None and op == "advisories":
                        continue
                    with self.subTest(eco=eco, version=text, op=op), self.refused():
                        validate(op, dict(fields, day=0))
        for eco in (None, [], 0, True, "Wren", "", "p"):
            item = dict(packages(p="1.0.0")[0], ecosystem=eco)
            for op, fields in [("releases", item), ("yanks", item), ("scans", {"packages": [item]}),
                               ("advisories", dict(advisory(), ecosystem=eco))]:
                with self.refused():
                    validate(op, dict(fields, day=0))
        validate("releases", dict(day=0, package="p", ecosystem="wren", version="1.0.0+" + "a" * 58))
        validate("releases", dict(day=0, package="p", ecosystem="crane", version="1" + "a" * 63))
        with self.refused():
            validate("scans", {"day": 0, "packages": packages(p="0.0.0") + plain(p="1.0.0")})
        with self.refused():
            validate("freezes", {"day": 1, "deployment_id": "d", "from": 0, "until": 1})


class State(Checks):
    def setUp(self):
        self.state = Domain(deepcopy(RESET))

    def post(self, op, day, ident=None, choose=None, **payload):
        body = dict(payload, day=day)
        validate(op, body)
        if ident is not None and op != "freezes":
            self.state.check_path(op, ident, OPS)
        status, response = self.state.apply(op, ident, body, choose)
        self.assertEqual(status, 201 if op in ("releases", "advisories", "plans", "freezes") else 200)
        self.assertEqual(self.state.day, day)
        return response

    def page(self, caller=OPS, **params):
        return self.state.read("exposures", None, caller, {k: [v] for k, v in params.items()})

    def summary(self):
        return self.state.read("summary", None, OPS, {})

    def test_rotation_access_and_retired_tokens(self):
        self.assertIsNone(self.state.caller("unknown"))
        self.assertEqual(self.state.caller("o"), OPS)
        self.assertEqual(self.state.caller("n"), TEAM)
        self.state.check_path("deployment", "a", TEAM)
        for op, ident in [("deployment", "a0"), ("deployment", "missing"),
                          ("advisory", "a"), ("exploited", "a"), ("scans", "north")]:
            with self.refused(404, "not_found"):
                self.state.check_path(op, ident, TEAM)
        for old, target in [("n", {"team_id": "north"}), ("f", {"role": "feed"}),
                            ("c", {"role": "scanner"})]:
            who = self.state.caller(old)
            reply = self.post("tokens", 3, **target, token=old + "2")
            self.assertEqual(reply, {"token": dict(target, day=3)})
            self.assertIsNone(self.state.caller(old))
            self.assertEqual(self.state.caller(old + "2"), who)
        for token in ("n", "n2", "s", "c", "f", "o"):
            with self.refused(409, "token_taken"):
                self.post("tokens", 9, role="scanner", token=token)
        with self.refused(404, "not_found"):
            self.post("tokens", 9, team_id="missing", token="unclaimed")
        self.assertEqual(self.state.day, 3)
        self.post("tokens", 3, role="feed", token="unclaimed")

    def test_scans_are_atomic_and_replace_the_entire_list(self):
        initial = self.state.read("deployment", "a", OPS, {})["deployment"]
        self.assertEqual(initial, dict(RESET["deployments"][2], packages=[], last_scan_day=None))
        for name in ("z", "p"):
            self.post("releases", 0, package=name, version="0.0.1")
        scan = self.post("scans", 1, "a", packages=packages(z="0.0.1", p="0.0.1"))
        self.assertEqual(scan["deployment"]["packages"], plain(p="0.0.1", z="0.0.1"))
        self.post("advisories", 2, **advisory())
        expected = self.page()
        self.assertEqual(expected["exposures"][0]["opened_day"], 2)
        for op, fields, failure in [
            ("releases", {"package": "p", "version": "0.0.1"}, "already_released"),
            ("advisories", advisory(package="z"), "already_exists"),
            ("scans", {"ident": "a", "packages": packages(z="0.0.1", x="0.0.1")}, "unknown_release"),
            ("scans", {"ident": "a", "packages": packages(p="0.0.2")}, "unknown_release"),
        ]:
            with self.refused(409, failure):
                self.post(op, 99, **fields)
            self.assertEqual(self.page(), expected)
            self.assertEqual(self.state.read("deployment", "a", OPS, {}), scan)
            self.assertEqual(self.state.day, 2)
        self.post("scans", 3, "a", packages=[])
        self.assertEqual(self.page(), {"exposures": [], "has_more": False})
        self.assertEqual(scan["deployment"]["last_scan_day"], 1)
        self.assertEqual(initial["packages"], [])

    def test_same_name_independent_ecosystems_and_rescans(self):
        items, aliases = [], []
        for eco, released, alias, fixed in [
            ("wren", "1.0.0+build", "1.0.0+scan", "1.0.1-a"),
            ("heron", "1", "0!1.0.0", "1.post1"),
            ("plain", "1.0.0", "1.0.0", "2.0.0"),
            ("crane", "1", "0:001-00", "1-a"),
        ]:
            item = dict(ecosystem=eco, package="p", version=released)
            items.append(item)
            aliases.append(dict(item, version=alias))
            self.post("releases", 0, **item)
            with self.refused(409, "already_released"):
                self.post("releases", 0, **aliases[-1])
            self.post("advisories", 0, ecosystem=eco, **advisory(eco, ranges=[(alias, fixed)]))
            self.assertEqual(self.post("yanks", 0, **aliases[-1])["yank"], dict(item, day=0))
            with self.refused(409, "already_yanked"):
                self.post("yanks", 0, **item)
        self.post("scans", 2, "a", packages=items)
        self.post("scans", 3, "a0", packages=items)
        scan = self.post("scans", 4, "a", packages=aliases)
        self.assertEqual(scan["deployment"]["packages"], sorted(aliases, key=lambda p: p["ecosystem"]))
        for item in aliases:
            eco = item["ecosystem"]
            row, = self.page(TEAM, ecosystem=eco)["exposures"]
            self.assertEqual((row["version"], row["opened_day"], row["ecosystem"]),
                             (item["version"], 2, eco))
            page = self.page(ecosystem=eco, limit="1")
            self.assertTrue(page["has_more"])
            self.assertEqual(page["exposures"], [row])
            page = self.page(ecosystem=eco, after="a/" + eco, limit="1")
            self.assertFalse(page["has_more"])
            self.assertEqual(page["exposures"][0]["deployment_id"], "a0")
        self.post("scans", 5, "a", packages=[items[0]])
        self.assertEqual(self.page(TEAM, ecosystem="crane")["exposures"], [])
        self.post("exploited", 6, "heron")
        self.assertEqual(self.summary()["exploited_open"], 1)
        for invalid in ("", "HERON", "bogus"):
            with self.refused():
                self.page(ecosystem=invalid)

    def test_freezes_including_adjacent_nested_and_overlapping_ranges(self):
        with self.refused(404, "not_found"):
            self.post("freezes", 0, "north", **{"deployment_id": "a0", "from": 1, "until": 2})
        self.assertFalse(self.state.frozen("a0", 1))
        rng = random.Random(72)
        days = set()
        for _ in range(150):
            start = rng.randrange(300)
            end = start + rng.randrange(8)
            body = {"deployment_id": "a", "from": start, "until": end}
            self.assertEqual(self.post("freezes", 0, "north", **body)["freeze"], dict(body, day=0))
            days.update(range(start, end + 1))
            self.assertEqual({d for d in range(310) if self.state.frozen("a", d)}, days)
        self.post("freezes", 8, **{"deployment_id": "a", "from": 10, "until": 10**50})
        self.assertTrue(self.state.frozen("a", 10**50))
        self.assertFalse(self.state.frozen("a", 10**50 + 1))

    def test_disjoint_ranges_and_same_day_reopening(self):
        published = self.post("advisories", 0, **advisory(
            ranges=[(None, "1.2.0"), ("1.10.0", "2.0.0"), ("1.10.0", None)]))
        self.post("exploited", 0, "A")
        self.assertIsNone(published["advisory"]["exploited_day"])
        self.assertEqual(self.state.read("advisory", "A", OPS, {})["advisory"]["exploited_day"], 0)
        with self.refused(409, "already_exploited"):
            self.post("exploited", 7, "A")
        for version in ("1.1.9", "1.2.0", "1.10.0"):
            self.post("releases", 0, package="p", version=version)
        self.post("scans", 0, "a", packages=packages(p="1.1.9"))
        self.post("scans", 30, "a", packages=packages(p="1.10.0"))
        self.assertEqual(self.page()["exposures"], [{
            "deployment_id": "a", "advisory_id": "A", "package": "p", "version": "1.10.0",
            "ecosystem": "plain", "via": ["p"],
            "opened_day": 0, "fix_by": 30, "exploited": True, "overdue": False,
            "accepted_until": None,
        }])
        self.assertEqual(self.summary()["risk"], 1700)
        self.post("changes", 31, "a", windows=[3, 1], criticality=5)
        self.assertEqual(self.summary(), {"day": 31, "open_exposures": 1, "overdue": 1,
                                         "exploited_open": 1, "risk": 21250})
        self.post("scans", 32, "a", packages=packages(p="1.2.0"))
        self.assertEqual(self.summary()["risk"], 0)
        self.post("scans", 32, "a", packages=packages(p="1.1.9"))
        self.assertEqual(self.page()["exposures"][0]["fix_by"], 62)
        self.assertEqual(self.summary()["risk"], 4250)

    def test_restore_scan_preserves_original_deadline_and_future_transitions(self):
        for version in ("1.0.0", "1.0.1"):
            self.post("releases", 0, package="p", version=version)
        self.post("advisories", 0, **advisory(severity=90, ranges=[(None, "1.0.1")]))
        self.post("changes", 8, "a", criticality=5)
        self.state.restore_scan("a", {("plain", "p"): "1.0.0"}, 2, {"A": 0})
        dep = self.state.read("deployment", "a", OPS, {})["deployment"]
        self.assertEqual((dep["last_scan_day"], dep["packages"]), (2, plain(p="1.0.0")))
        row, = self.page()["exposures"]
        self.assertEqual((row["opened_day"], row["fix_by"], row["overdue"]), (0, 7, True))
        self.assertEqual(self.summary(), {"day": 8, "open_exposures": 1, "overdue": 1,
                                         "exploited_open": 0, "risk": 2250})
        self.post("exploited", 9, "A")
        self.assertEqual(self.summary()["risk"], 22500)
        self.post("scans", 10, "a", packages=packages(p="1.0.1"))
        self.assertEqual(self.page()["exposures"], [])
        self.assertEqual(self.summary(), {"day": 10, "open_exposures": 0, "overdue": 0,
                                         "exploited_open": 0, "risk": 0})

    def test_restore_scan_shares_version_matches_but_keeps_distinct_dates(self):
        self.post("releases", 0, package="p", version="1.0.0")
        self.post("releases", 0, package="q", version="2.0.0")
        self.post("advisories", 0, **advisory(severity=90))
        self.post("exploited", 8, "A")
        self.state.restore_scan("a", {("plain", "p"): "1.0.0", ("plain", "q"): "2.0.0"}, 7, {"A": 0})
        self.state.restore_scan("b", {("plain", "p"): "1.0.0"}, 7, {"A": 7})
        self.assertEqual(self.summary(), {"day": 8, "open_exposures": 2, "overdue": 1,
                                         "exploited_open": 2, "risk": 9900})
        self.post("advisories", 8, **advisory("B", "q", 40))
        self.assertEqual(self.state.exposures["a"], {"A": 0, "B": 8})
        self.post("changes", 9, "b", criticality=4)
        self.post("scans", 9, "a", packages=[])
        self.assertEqual(self.summary(), {"day": 9, "open_exposures": 1, "overdue": 0,
                                         "exploited_open": 1, "risk": 3600})

    def test_deadlines_and_day_only_changes(self):
        self.post("releases", 0, package="p", version="0.0.0")
        self.post("scans", 0, "b", packages=packages(p="0.0.0"))
        delays = {0: 180, 39: 180, 40: 90, 69: 90, 70: 30, 89: 30, 90: 7, 100: 7}
        for severity, delay in delays.items():
            self.assertEqual(fix_by(123, severity), 123 + delay)
            self.post("advisories", 0, **advisory(str(severity), severity=severity))
        self.assertEqual(self.summary()["risk"], sum(delays))
        for i, day in enumerate((7, 8, 30, 31, 90, 91, 180, 181, 10**60)):
            self.post("releases", day, package="q", version=f"0.0.{i}")
            late = [s for s, due in delays.items() if day > due]
            self.assertEqual(self.summary(), {"day": day, "open_exposures": 8, "overdue": len(late),
                                              "exploited_open": 0, "risk": sum(delays) + 4 * sum(late)})
        self.post("exploited", self.state.day, "0")
        self.assertEqual(self.summary()["exploited_open"], 1)
        self.post("exploited", self.state.day, "100")
        self.assertEqual(self.summary()["risk"], sum(delays) * 5 + 4500)
        with self.refused(409, "stale_time"):
            self.post("exploited", 181, "100")

    def test_dense_fleet_risk_exceeds_unsigned_32_bits(self):
        deployments = [dict(RESET["deployments"][1], deployment_id=f"d{i:03d}")
                       for i in range(300)]
        reset = dict(RESET, deployments=deployments)
        validate_reset(reset)
        self.state = Domain(reset)
        self.post("releases", 0, package="p", version="0.0.0")
        for dep in deployments:
            self.post("scans", 0, dep["deployment_id"], packages=packages(p="0.0.0"))
        for i in range(600):
            self.post("advisories", 0, **advisory(f"a{i:03d}", severity=100))
        for i in range(600):
            self.post("exploited", 8, f"a{i:03d}")
            self.assertEqual(self.summary()["exploited_open"], (i + 1) * 300)
        self.assertEqual(self.summary(), {"day": 8, "open_exposures": 180000, "overdue": 180000,
                                         "exploited_open": 180000, "risk": 4500000000})
        self.assertFalse(self.page(limit="500", after="d299/a099")["has_more"])
        self.assertTrue(self.page(limit="500", after="d299/a098")["has_more"])
        self.post("scans", 8, "d299", packages=[])
        self.assertEqual(self.summary()["risk"], 4485000000)

    def test_planning_reads_latest_changes_and_never_scans(self):
        for version in ("0.0.0", "0.0.1"):
            self.post("releases", 0, package="p", version=version)
        self.post("advisories", 0, **advisory(ranges=[(None, "0.0.1")]))
        self.post("scans", 1, "a", packages=packages(p="0.0.0"))
        latest = self.post("changes", 2, "a", windows=[2], criticality=3)
        upgrade = {"deployment_id": "a", "ecosystem": "plain", "package": "p", "version": "0.0.1"}

        def choose(state, day, slots):
            self.assertEqual((day, slots), (2, 1))
            self.assertEqual(state.deployments["a"]["windows"], [2])
            self.assertEqual(state.deployments["a"]["criticality"], 3)
            self.assertEqual(state.exposures["a"], {"A": 1})
            return [upgrade]

        self.assertEqual(self.post("plans", 2, slots=1, choose=choose),
                         {"plan": {"day": 2, "slots": 1, "upgrades": [upgrade]}})
        with self.refused(409, "already_planned"):
            self.post("plans", 2, slots=0, choose=None)
        self.assertEqual(self.state.read("deployment", "a", TEAM, {}), latest)
        self.assertEqual(self.page()["exposures"][0]["version"], "0.0.0")
        self.post("plans", 3, slots=0, choose=lambda *_: [])

    def test_paging_and_visibility(self):
        self.post("releases", 0, package="p", version="1.0.0")
        for did in ("a0", "b", "a"):
            self.post("scans", 0, did, packages=packages(p="1.0.0"))
        for aid in ("x", "A", "A-", "0", "A:"):
            self.post("advisories", 0, **advisory(aid))
        for caller, ids in [(OPS, ["a", "a0", "b"]), (TEAM, ["a", "b"])]:
            expected = [(d, a) for d in ids for a in ("0", "A", "A-", "A:", "x")]
            rows = []
            while len(rows) < len(expected):
                params = {"after": "/".join(rows[-1])} if rows else {}
                page = self.page(caller, limit="5", **params)
                self.assertEqual(len(page["exposures"]), 5)
                rows += [(r["deployment_id"], r["advisory_id"]) for r in page["exposures"]]
                self.assertEqual(page["has_more"], len(rows) < len(expected))
            self.assertEqual(rows, expected)
        result = self.page(TEAM, deployment_id="b", after="b/A.", limit="500")
        self.assertEqual([r["advisory_id"] for r in result["exposures"]], ["A:", "x"])
        self.assertEqual(self.page(TEAM, after="b/x"), {"exposures": [], "has_more": False})
        for unknown in ("a0", "c", ""):
            with self.refused(404, "not_found"):
                self.page(TEAM, deployment_id=unknown)
        for field, values in [
            ("after", ("", "a", "a/", "/x", "a/b/c", "a/a ", "a/" + "x" * 65)),
            ("limit", ("", "0", "-1", "501", " 1", "1.0", "９", "9" * 5000)),
        ]:
            for bad in values:
                with self.refused():
                    self.page(**{field: bad})
        with self.refused():
            self.state.read("exposures", None, TEAM, {"after": ["a/A", "b/x"]})
        for i in range(40):
            self.post("advisories", 0, **advisory(str(i + 1)))
        self.assertEqual(len(self.page()["exposures"]), 100)
        self.assertTrue(self.page()["has_more"])

    def test_indexed_updates_match_full_recomputation(self):
        """Use integer patch numbers as an independent model for mixed events."""
        rng = random.Random(456)
        names = ("p", "q", "r")
        for package in names:
            for patch in (0, 1, 2, 3, 4):
                self.post("releases", 0, package=package, version=f"0.0.{patch}")

        crit = {d["deployment_id"]: d["criticality"] for d in RESET["deployments"]}
        installed = {d: {} for d in crit}
        known, opened, flagged = {}, {}, set()
        for step in range(350):
            day = step // 2
            did = rng.choice(list(crit))
            action = rng.randrange(10)
            if action < 2:
                aid = str(step)
                name = rng.choice(names)
                lo, hi = sorted(rng.sample(range(6), 2))
                severity, delay = rng.choice([(20, 180), (40, 90), (72, 30), (91, 7)])
                known[aid] = name, lo, hi, severity, delay
                self.post("advisories", day, **advisory(
                    aid, name, severity, [(f"0.0.{lo}", f"0.0.{hi}")]))
            elif action == 2 and len(flagged) < len(known):
                aid = rng.choice(sorted(known.keys() - flagged))
                flagged.add(aid)
                self.post("exploited", day, aid)
            elif action == 3:
                crit[did] = rng.randint(1, 5)
                self.post("changes", day, did, criticality=crit[did])
            else:
                scan = installed[did] = {p: rng.randrange(5) for p in names if rng.randrange(3)}
                versions = {p: f"0.0.{v}" for p, v in scan.items()}
                self.post("scans", day, did, packages=packages(**versions))

            opened = {(d, a): opened.get((d, a), day)
                      for d, scan in installed.items()
                      for a, (p, lo, hi, _, _) in known.items()
                      if p in scan and lo <= scan[p] < hi}
            expected = []
            risk = 0
            for (d, a), start in sorted(opened.items()):
                p, _, _, severity, delay = known[a]
                late = day > start + delay
                risk += crit[d] * severity * (10 if a in flagged else 1) * (5 if late else 1)
                expected.append({
                    "deployment_id": d, "advisory_id": a, "package": p, "ecosystem": "plain",
                    "version": f"0.0.{installed[d][p]}", "via": [p], "opened_day": start,
                    "fix_by": start + delay, "exploited": a in flagged, "overdue": late,
                    "accepted_until": None,
                })
            self.assertEqual(self.page(limit="500"), {"exposures": expected, "has_more": False})
            self.assertEqual(self.summary(), {
                "day": day, "risk": risk, "open_exposures": len(opened),
                "overdue": sum(row["overdue"] for row in expected),
                "exploited_open": sum(row["exploited"] for row in expected),
            })


if __name__ == "__main__":
    unittest.main()
