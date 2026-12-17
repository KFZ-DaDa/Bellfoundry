"""Black-box checks for requirements, graph reachability and end-of-day reads.

Evidence map
  Requirements / §§3, 4, 12    nested validation, range order, atomicity, wire replies
  Top-level packages / §9      diamonds, cycles with and without roots, aliases,
                               unsatisfied edges and same names in different ecosystems
  Reading the past / §§5–11    explicit exposure lifetimes, same-day changes and scans,
                               historical weights, scoped cursors and current credentials
  §§2, 12, 13                  concurrent readers, restart and state transfer

Expected lifetimes are written down independently of the service. No production
version, graph, storage, history or risk routines are used.
"""

from concurrent.futures import ThreadPoolExecutor
import unittest

from test_contract import ApiCase, RESET, advisory
from test_gauge_ecosystems import item


def requirement(name, lower=None, upper=None):
    return {"package": name, "range": {"introduced": lower, "fixed": upper}}


class RequirementTests(ApiCase):
    def test_requires_is_optional_bounded_and_uses_the_releasing_ecosystem(self):
        base = dict(item("heron", "1.0", "app"), day=0)
        valid = requirement("other", "1.2.dev0", "1.2rc1")
        ten = [requirement("pkg-" + str(i)) for i in reversed(range(10))]
        for invalid in (
                None, 0, False, {}, "other", [None], [[]], ["other"], [{}],
                [requirement("app")], [valid, requirement("other")],
                ten + [valid], [dict(valid, ecosystem="heron")],
                [{"package": "other"}], [{"range": valid["range"]}],
                [dict(valid, range={})], [dict(valid, range=None)],
                [dict(valid, range={"introduced": "1.0"})],
                [dict(valid, range={"fixed": "2"})],
                [dict(valid, range=dict(valid["range"], extra=1))],
                *([requirement(name)] for name in ("", "a" * 65, "-p", "P", "p\n", [], 1)),
                *([requirement("p", low, high)] for low, high in (
                    ("1", "1.0.0"), ("1.post1", "1"), ("1!0", "999"), ("1.0.0+x", None),
                    ("1:0", None), (None, "1rc01"), (False, "2"), (None, {})))):
            with self.subTest(invalid=invalid):
                self.call("/releases", "feed", dict(base, day=80, requires=invalid),
                          key="shared", status="validation_failed")
        self.assertEqual(self.call("/summary")["day"], 0)
        # Targets need not exist. The order and spelling belong to this release.
        release = dict(base, requires=[valid, *ten[:9]])
        self.call("/releases", "feed", release, key="shared", status=201,
                  expected={"release": release})
        self.call("/releases", "feed", dict(release, requires=ten), key="shared",
                  status="idempotency_key_reuse")
        self.call("/releases", "feed", dict(release, requires=[valid, valid]), key="shared",
                  status="validation_failed")
        self.call("/releases", "feed", dict(base, version="0!1", requires=[]), status="already_released")
        self.call("/yanks", "feed", release, status="validation_failed")
        self.report("A", {"day": 0, "packages": [dict(item("heron", "1", "app"), requires=[])]},
                    status="validation_failed")
        for eco, ver, low, high, equal in [
                ("plain", "1.0.0", "1.9.0", "1.10.0", "1.9.0"),
                ("wren", "1.0.0", "1.0.0-x", "1.0.0-1", "1.0.0-x+b"),
                ("crane", "1", "01~rc", "1", "0:1~rc00-00")]:
            row = dict(item(eco, ver, "app"), day=0)
            for bad in (requirement("p", high, low), requirement("p", low, equal)):
                self.call("/releases", "feed", dict(row, requires=[bad]), status="validation_failed")
            good = dict(row, requires=[requirement("p", low, high)])
            self.call("/releases", "feed", good, status=201, expected={"release": good})
        for name, extra in [("implicit", {}), ("explicit", {"requires": []})]:
            body = {"package": name, "version": "1.0.0", "day": 0, **extra}
            self.call("/releases", "feed", body, status=201,
                      expected={"release": dict(body, ecosystem="plain", requires=[])})
        self.server.restart()
        self.call("/releases", "feed", release, key="shared", status=201,
                  expected={"release": release})

    def test_via_follows_even_unsatisfied_edges_and_never_leaks_between_ecosystems(self):
        edges = {"top-2": ["b", "missing"], "top": ["b", "c"], "b": ["c", "d"], "c": ["d"],
                 "d": ["b"], "loop": ["orphan", "leaf"], "orphan": ["loop"], "leaf": [],
                 "solo": ["absent"]}
        installed = []
        for name, children in edges.items():
            # Every edge to b is out of range. It still removes b from the roots.
            needs = [requirement(child, "2" if child == "b" else None) for child in children]
            release = dict(item("heron", "1.0", name), day=0, requires=needs)
            self.call("/releases", "feed", release, status=201)
            self.publish(dict(advisory(name, name, 90, (None, None)), ecosystem="heron"))
            installed.append(item("heron", "0!1", name))
        self.call("/releases", "feed", dict(item("plain", "1.0.0", "d"), day=0), status=201)
        self.publish(advisory("plain", "d", 90, (None, None)))
        installed.append(item("plain", "1.0.0", "d"))
        self.report("A", {"day": 1, "packages": installed})
        roots = {"top-2": ["top-2"], "top": ["top"], "solo": ["solo"], "plain": ["d"],
                 "loop": [], "orphan": [], "leaf": [],
                 **{n: ["top", "top-2"] for n in ("b", "c", "d")}}

        def check(path, expected):
            rows = self.call(path)["exposures"]
            self.assertEqual([r["advisory_id"] for r in rows], sorted(expected))
            self.same({r["advisory_id"]: r["via"] for r in rows}, expected)

        check("/exposures", roots)
        self.call("/releases", "feed", dict(item("heron", "2", "top"), day=2,
                                              requires=[requirement("loop")]), status=201)
        second = [item("heron", "2.0", "top"), *installed[2:]]
        self.report("A", {"day": 2, "packages": second})
        changed = {**roots, **{n: ["top"] for n in ("loop", "orphan", "leaf")},
                   **{n: [] for n in ("b", "c", "d")}}
        del changed["top-2"]
        check("/exposures", changed)
        self.server.restart()
        check("/exposures?as_of=1", roots)
        check("/exposures?as_of=2", changed)

    def test_many_paths_to_one_target_yield_just_two_names(self):
        names = [f"p{i:02}" for i in range(30)]
        packages = [item("plain", "1.0.0", name) for name in names]
        for index, pkg in enumerate(packages):
            start = max(2, index + 1)
            deps = [requirement(n) for n in names[start:start + 10]]
            self.call("/releases", "feed", dict(pkg, day=0, requires=deps), status=201)
        self.report("A", {"day": 0, "packages": packages[::-1]})
        self.publish(advisory("many", names[-1], 1, (None, None)))
        self.same(self.call("/exposures")["exposures"][0]["via"], names[:2])


# Explicit scan and settings timelines. When two writes share a day the last
# one wins the read, but the intermediate scan can close an existing exposure.
ALPHA, STABLE, HIGH = "1.0.0-x+seen", "1.0.0", "2.0.0"
APP = item("wren", "1.0.0+seen", "app")
OTHER_APP = item("wren", "2.0.0", "app")
PLAIN = item("plain", "1.0.0", "lib")


def lib(version):
    return item("wren", version, "lib")


SCANS = {
    "A": [(1, [PLAIN, lib(ALPHA), APP]), (5, [lib(HIGH), PLAIN, OTHER_APP]),
          (6, [APP, PLAIN, lib(HIGH + "+alias")]), (12, [PLAIN, APP, lib(STABLE)]),
          (12, [APP, lib("1.0.0-2+reopened"), PLAIN]), (13, [PLAIN, lib("1.0.0-2+reopened")]),
          (15, []), (25, [PLAIN, lib(ALPHA), APP])],
    "A-": [(4, [lib(HIGH)]), (16, [])],
    "A.": [(3, [lib("1.0.0-2")])],
}
CHANGES = {
    "A": [(3, {"criticality": 1}), (3, {"windows": [6, 2], "criticality": 5}),
          (8, {"criticality": 1}), (8, {"windows": [5]})],
    "A.": [(21, {"criticality": 2})],
}
# Each tuple is [opening, closing). W crosses a gap between affected ranges on
# day 5. It closes and reopens on day 12, while the plain advisory stays open.
LIFETIMES = {
    ("A", "P"): [(2, 15), (25, None)],
    ("A", "W"): [(3, 12), (12, 15), (25, None)],
    ("A-", "W"): [(4, 16)],
    ("A.", "W"): [(3, None)],
}


def fleet_at(day):
    deployments = {}
    for initial in RESET["deployments"]:
        name = initial["deployment_id"]
        dep = dict(initial, last_scan_day=None, packages=[])
        for when, updates in CHANGES.get(name, ()):
            if when <= day:
                dep.update(updates)
        for when, packages in SCANS.get(name, ()):
            if when <= day:
                dep.update(last_scan_day=when,
                           packages=sorted(packages, key=lambda p: (p["ecosystem"], p["package"])))
        deployments[name] = dep
    rows, risk = [], 0
    for (name, aid), spans in sorted(LIFETIMES.items()):
        for opened, closed in spans:
            if day < opened or (closed is not None and day >= closed):
                continue
            dep = deployments[name]
            eco, severity, delay = ("plain", 70, 30) if aid == "P" else ("wren", 95, 7)
            package, = [p for p in dep["packages"] if p["ecosystem"] == eco and p["package"] == "lib"]
            roots = ["app"] if aid == "W" and APP in dep["packages"] else ["lib"]
            exploited = aid == "W" and day >= 7
            late = day > opened + delay
            risk += severity * dep["criticality"] * (10 if exploited else 1) * (5 if late else 1)
            rows.append(dict(package, deployment_id=name, advisory_id=aid, via=roots,
                             opened_day=opened, fix_by=opened + delay, exploited=exploited, overdue=late,
                             accepted_until=None))
    summary = {"day": day, "open_exposures": len(rows), "risk": risk,
               "exploited_open": sum(r["exploited"] for r in rows), "overdue": sum(r["overdue"] for r in rows)}
    return deployments, rows, summary


class HistoryTests(ApiCase):
    def populate(self):
        for pkg in [PLAIN, lib("1.0.0-x+ship"), lib("1.0.0-2"), lib(STABLE), lib(HIGH), OTHER_APP]:
            self.call("/releases", "feed", dict(pkg, day=0), status=201)
        # This requirement never holds on an affected version. It still counts for via.
        client = dict(APP, version="1.0.0", day=0, requires=[requirement("lib", STABLE, HIGH)])
        self.call("/releases", "feed", client, status=201)
        for day in range(26):
            for name, events in SCANS.items():
                for when, packages in events:
                    if when == day:
                        self.report(name, {"day": day, "packages": packages})
            for name, changes in CHANGES.items():
                for when, update in changes:
                    if when == day:
                        self.call(f"/deployments/{name}/changes", "ops", dict(update, day=day))
            if day == 2:
                self.publish(dict(advisory("P", "lib", 70, (None, None)), day=day))
            elif day == 3:
                self.publish(dict(advisory("W", "lib", 95, (None, STABLE), (HIGH, None)),
                                  ecosystem="wren", day=day))
            elif day == 7:
                self.call("/advisories/W/exploited", "feed", {"day": day})
            elif day == 11:
                self.call("/yanks", "feed", dict(lib(HIGH + "+pull"), day=day))
            elif day == 20:
                self.call("/tokens", "ops", {"team_id": "E", "token": "east-new", "day": day})
        self.call("/plans", "ops", {"day": 36, "slots": 0}, status=201)
        self.report("A", {"day": 99, "packages": [lib("9.0.0")]}, status="unknown_release")

    def check_day(self, day, current=False):
        suffix = "" if current else f"?as_of={day}"
        deployments, rows, summary = fleet_at(day)
        self.call("/summary" + suffix, expected=summary)
        self.call("/exposures" + suffix, expected={"exposures": rows, "has_more": False})
        for name in ("A", "A-", "A.", "z:2"):
            self.call("/deployments/" + name + suffix, expected={"deployment": deployments[name]})

    def test_days_including_holes_same_day_reopening_and_recovery(self):
        self.populate()
        archive = self.call("/_test/export", None)
        self.check_day(36, current=True)
        for day in reversed(range(37)):
            with self.subTest(day=day):
                self.check_day(day)
        self.same(self.call("/_test/export", None), archive)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/_test/import", None, archive, status=204)
        self.server.restart()
        for day in (0, 1, 3, 5, 6, 7, 8, 10, 11, 12, 13, 15, 17, 21, 24, 25, 36):
            with self.subTest(restored=day):
                self.check_day(day)
        self.check_day(36, current=True)
        self.same(self.call("/_test/export", None), archive)

    def test_historical_cursor_scopes_and_current_authorization(self):
        self.populate()
        self.call("/deployments/A?as_of=1", "east", status="unauthenticated")
        self.call("/deployments/A?as_of=1", "east-new", expected={"deployment": fleet_at(1)[0]["A"]})
        self.call("/deployments/A-?as_of=-1", "east-new", status="not_found")
        self.call("/deployments/missing?as_of=bad", "ops", status="not_found")
        self.call("/exposures?as_of=5&deployment_id=A-", "east-new", status="not_found")
        self.call("/summary?as_of=bad", "east-new", status="forbidden")
        self.call("/exposures?as_of=bad", None, status="unauthenticated")
        rows = fleet_at(5)[1]
        # The deployment pair sorts by its components, not by the joined cursor.
        self.assertEqual([(r["deployment_id"], r["advisory_id"]) for r in rows],
                         [("A", "P"), ("A", "W"), ("A-", "W"), ("A.", "W")])
        for token, query, indices, more in [
                ("ops", "limit=2", [0, 1], True),
                ("east-new", "limit=2", [0, 1], True),
                ("ops", "ecosystem=wren&limit=2", [1, 2], True),
                ("east-new", "limit=1&ecosystem=wren&after=A%2FW", [3], False),
                ("west", "limit=1&after=A%2FW", [2], False),
                ("ops", "ecosystem=wren&after=A%2FW", [2, 3], False),
                ("ops", "deployment_id=A-&limit=1&after=A%2FW", [2], False),
                ("east-new", "deployment_id=A&after=A%2FP&limit=1", [1], False),
                ("ops", "ecosystem=plain&after=A%2FP", [], False)]:
            with self.subTest(token=token, query=query):
                self.call("/exposures?as_of=5&" + query, token, expected={
                    "exposures": [rows[i] for i in indices], "has_more": more})

    def test_as_of_rejects_non_days_and_future_without_advancing_time(self):
        self.call("/deployments/A/changes", "ops", {"day": 9, "criticality": 3})
        self.call("/deployments/A/changes", "ops", {"day": 99, "criticality": 8},
                  status="validation_failed")
        original = self.call("/_test/export", None)
        for endpoint in ("/exposures", "/summary", "/deployments/A"):
            for raw in ("", "-1", "1.0", "1e0", "true", "null", "%201", "1%20", "0x1",
                        "%EF%BC%91", "1%00", "1%0A", "10", "9" * 5000, "0&as_of=1"):
                with self.subTest(endpoint=endpoint, raw=raw[:20]):
                    self.call(endpoint + "?as_of=" + raw, status="validation_failed")
            self.call(endpoint + "?as_of=0")
            self.same(self.call(endpoint + "?as_of=9"), self.call(endpoint))
        for raw in ("limit=501", "after=x", "ecosystem=no-such", "limit=0&after=/"):
            self.call("/exposures?" + raw + "&as_of=10", status="validation_failed")
        self.same(self.call("/_test/export", None), original)
        # Days do not have a nine-digit version component limit.
        far = 10**20 + 13
        self.call("/plans", "ops", {"day": far, "slots": 0}, status=201)
        self.call(f"/summary?as_of={far - 1}", expected=dict(fleet_at(0)[2], day=far - 1))
        self.call(f"/deployments/A?as_of={far + 1}", status="validation_failed")
        self.call("/summary?as_of=0", expected=fleet_at(0)[2])

    def test_past_readers_are_stable_during_concurrent_new_scans(self):
        self.populate()
        deployments, rows, summary = fleet_at(11)
        reads = [("/summary", summary), ("/exposures", {"exposures": rows, "has_more": False}),
                 ("/deployments/A", {"deployment": deployments["A"]})]

        def request(index):
            if index % 4 == 0:
                packages = [lib(STABLE)] if index % 8 else []
                self.report("A", {"day": 37, "packages": packages}, key="late-" + str(index))
            else:
                path, expected = reads[index % 3]
                self.call(path + "?as_of=11", expected=expected)

        with ThreadPoolExecutor(max_workers=16) as pool:
            list(pool.map(request, range(48)))
        self.server.restart()
        self.check_day(11)
        self.check_day(36)


if __name__ == "__main__":
    unittest.main()
