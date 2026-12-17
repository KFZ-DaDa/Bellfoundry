"""Compare point-in-time reads with live answers saved at each day's end."""

import json
from pathlib import Path
import random
from struct import pack
from tempfile import TemporaryDirectory
import unittest

from server import Service
from storage import Archive, BEGIN_STAGE_2, BEGIN_STAGE_3, BEGIN_STAGE_4, encode


def requirement(package, low=None, high=None):
    return {"package": package, "range": {"introduced": low, "fixed": high}}


def release(name, version, *dependencies, ecosystem="heron", day=0):
    return dict(ecosystem=ecosystem, package=name, version=version, day=day,
                requires=list(dependencies))


class HistoryCase(unittest.TestCase):
    def setUp(self):
        self.temp = TemporaryDirectory()
        self.addCleanup(self.temp.cleanup)
        self.path = str(Path(self.temp.name) / "history.sqlite3")
        self.api = Service(self.path)
        self.addCleanup(lambda: self.api.journal.close())
        self.seq = 0
        self.names = ["d", "d-", "d.", "east", "west"]
        self.seed = {
            "feed_token": "f", "ops_token": "o", "scanner_token": "s",
            "teams": [{"team_id": "x", "token": "a"}, {"team_id": "y", "token": "b"}],
            "deployments": [dict(deployment_id=did, team_id="xy"[i % 2],
                                 windows=[0, 1], criticality=i + 1)
                            for i, did in enumerate(self.names)]}
        self.post("/_test/reset", self.seed, status=204)

    def post(self, target, body, role="f", status=201, key=None):
        self.seq += 1
        raw = body if isinstance(body, bytes) else encode(body)
        code, result = self.api.handle("POST", target, "Bearer " + role, key or str(self.seq), raw)
        self.assertEqual(code, status, (target, result[:120]))
        return json.loads(result) if result else None

    def get_raw(self, target, role="o", expected=200):
        code, result = self.api.handle("GET", target, "Bearer " + role)
        self.assertEqual(code, expected, (target, result[:120]))
        return result

    def scan(self, did, day, versions):
        items = [dict(ecosystem="heron", package=p, version=v) for p, v in versions.items()]
        return self.post(f"/deployments/{did}/scans", dict(day=day, packages=items), "s", 200)

    def transfer(self):
        data = self.get_raw("/_test/export")
        self.post("/_test/import", data, status=204)
        self.assertEqual(self.get_raw("/_test/export"), data)
        self.api.journal.close()
        self.api = Service(self.path)
        self.assertEqual(self.get_raw("/_test/export"), data)

    def test_large_pages_are_byte_identical_to_canonical_json(self):
        roots = [f"client-{i:02}" + "x" * 47 for i in range(27)]
        for p in roots:
            self.post("/releases", release(p, "1", requirement("lib")))
        self.post("/releases", release("lib", "1"))
        self.post("/releases", release("cycle", "1", requirement("peer")))
        self.post("/releases", release("peer", "1", requirement("cycle")))
        for i in range(110):
            self.post("/advisories", dict(
                advisory_id=f"A_{i:03}.v:1", package="lib" if i % 3 else "cycle",
                ecosystem="heron", severity=95 if i % 4 else 12, likelihood=0,
                day=0, ranges=[dict(introduced=None, fixed=None)]))
            if i % 7 == 0:
                self.post(f"/advisories/A_{i:03}.v:1/exploited", {"day": 0}, status=200)
        day = 10 ** 28
        for i, did in enumerate(self.names):
            installed = dict.fromkeys(roots[i:] + ["lib", "cycle", "peer"], "1" + ".0" * i)
            self.scan(did, day + i, installed)
        self.post("/deployments/d/changes", {"criticality": 3, "day": day + 25}, "o", 200)

        def canonical():
            domain = self.api.session.domain
            return encode(domain.read("exposures", None, ("ops", None), {"limit": ["500"]}))

        target = "/exposures?limit=500"
        expected = canonical()
        self.assertEqual(self.get_raw(target), expected)
        page = json.loads(expected)
        self.assertTrue(page["has_more"])
        self.assertEqual(len(page["exposures"]), 500)
        self.assertEqual(page["exposures"][0]["via"], [])
        self.assertEqual(page["exposures"][1]["via"], roots)
        self.scan("d", day + 26, {})
        self.assertEqual(self.get_raw(target), canonical())
        past = target + f"&as_of={day + 25}"
        self.assertEqual(self.get_raw(past), expected)
        self.transfer()
        self.assertEqual(self.get_raw(past), expected)
        self.assertEqual(self.get_raw(target), canonical())

    def test_live_snapshots_match_all_past_days_across_transfers(self):
        rng = random.Random(9431157)
        for pkg, dep in [("worker", "codec"), ("api", "codec"), ("codec", "base"),
                         ("base", "codec"), ("other", "absent")]:
            for version in range(1, 5):
                deps = [requirement(dep, "2", "4")] if version != 3 else []
                self.post("/releases", release(pkg, str(version), *deps))
        paths = [("/summary", "o"), ("/exposures?limit=500", "o"),
                 ("/exposures?after=d/z&limit=7&ecosystem=heron", "a"),
                 ("/exposures?deployment_id=d-&limit=3", "b"),
                 ("/exposures?ecosystem=plain", "o")]
        paths.extend((f"/deployments/{d}", "o") for d in self.names)
        answers = {}
        unflagged = []
        for day in range(68):
            # Capture the latest scan before and after a publication. Match
            # the caller's original alias, including across a semantic no-op.
            for n in range(rng.randrange(1, 6)):
                did = rng.choice(self.names)
                if n == 0 and day % 2:
                    self.post(f"/deployments/{did}/changes",
                              dict(day=day, windows=rng.sample(range(7), rng.randrange(1, 8)),
                                   criticality=rng.randrange(1, 6)), "o", 200)
                if n == 0 and day < 43:
                    aid = f"a{day}"
                    self.post("/advisories", dict(
                        advisory_id=aid, package=rng.choice(["base", "codec", "worker", "api"]),
                        ecosystem="heron", severity=rng.choice([0, 40, 70, 89, 90, 100]),
                        likelihood=0, day=day, ranges=[dict(introduced=None, fixed="2"),
                                                      dict(introduced="3", fixed=None)]))
                    unflagged.append(aid)
                installed = {p: str(rng.randrange(1, 5)) + rng.choice(["", ".0", ".0.0"])
                             for p in ["base", "codec", "worker", "api", "other"] if rng.random() < .84}
                self.scan(did, day, installed)
                if n == 1:
                    self.scan(did, day, {})
                    self.scan(did, day, installed)
            if unflagged and day % 3 == 2:
                aid = unflagged.pop(rng.randrange(len(unflagged)))
                self.post(f"/advisories/{aid}/exploited", {"day": day}, status=200)
            answers[day] = [self.get_raw(path, who) for path, who in paths]
            if day in (21, 46):
                self.transfer()
        self.post("/releases", release("late", "1", day=10**50))
        for attempt in range(2):
            if attempt:
                self.transfer()
            days = list(answers)
            rng.shuffle(days)
            for day in days:
                for (path, who), expected in zip(paths, answers[day]):
                    url = path + ("&" if "?" in path else "?") + "as_of=" + str(day)
                    self.assertEqual(self.get_raw(url, who), expected, (url, who))
        self.assertEqual(json.loads(self.get_raw("/summary?as_of=" + str(10**50)))["day"], 10**50)

    def test_unbroken_overlap_and_strict_overdue_across_sparse_dates(self):
        for version in ("1", "2", "3"):
            self.post("/releases", release("lib", version))
        self.scan("d", 1, {"lib": "1.0"})
        for severity in (0, 39, 40, 69, 70, 89, 90, 100):
            self.post("/advisories", dict(
                advisory_id=str(severity), package="lib", ecosystem="heron",
                day=2, severity=severity, likelihood=0,
                ranges=[dict(introduced=None, fixed="2"), dict(introduced="3", fixed=None)]))
        self.scan("d", 3, {"lib": "3.0"})
        self.post("/advisories/90/exploited", {"day": 10}, status=200)
        self.post("/deployments/d/changes", {"day": 33, "criticality": 4}, "o", 200)
        self.scan("d", 190, {"lib": "2"})
        self.scan("d", 190, {"lib": "1"})
        self.post("/releases", release("next", "2", day=10000))
        for attempt in range(2):
            if attempt:
                self.transfer()
            for day in (0, 1, 2, 9, 10, 32, 33, 92, 93, 182, 183, 189, 190, 197, 198, 9999):
                late = weight = 0
                if day >= 2:
                    opened = 190 if day >= 190 else 2
                    for sev, delay in [(0, 180), (39, 180), (40, 90), (69, 90),
                                       (70, 30), (89, 30), (90, 7), (100, 7)]:
                        factor = 10 if day >= 10 and sev == 90 else 1
                        if day > opened + delay:
                            factor *= 5
                            late += 1
                        weight += sev * factor * (4 if day >= 33 else 1)
                self.assertEqual(json.loads(self.get_raw(f"/summary?as_of={day}")), {
                    "day": day, "open_exposures": 8 if day >= 2 else 0, "risk": weight,
                    "exploited_open": int(day >= 10), "overdue": late})

    def test_scan_at_change_survives_an_earlier_plan_and_later_scan(self):
        for item in [release("lib", "1"), release("lib", "2"),
                     release("app", "1", requirement("lib", None, "2"))]:
            self.post("/releases", item)
        self.post("/advisories", dict(advisory_id="a", package="lib", ecosystem="heron",
                                      day=0, severity=90, likelihood=0,
                                      ranges=[dict(introduced=None, fixed="2")]))
        self.scan("d", 0, {"lib": "1.0", "app": "1"})
        self.assertEqual(self.post("/plans", {"day": 0, "slots": 1}, "o")["plan"]["upgrades"], [])
        self.scan("d", 1, {"lib": "2.0.0"})
        path = "/deployments/d/changes"
        change = {"day": 2, "windows": [1, 2, 6]}
        expected = self.post(path, change, "o", 200, key="change-1")
        self.scan("d", 3, {})
        self.transfer()
        self.assertEqual(self.post(path, change, "o", 200, key="change-1"), expected)
        self.assertEqual(json.loads(self.get_raw("/deployments/d?as_of=2")), expected)
        self.assertEqual(json.loads(self.get_raw("/deployments/d"))["deployment"]["packages"], [])

    def test_backfill_alias_and_dependency_paths_across_transfer(self):
        for item in [release("lib", "1"), release("lib", "2"),
                     release("root", "1", requirement("lib"))]:
            self.post("/releases", item)
        self.post("/advisories", dict(advisory_id="a", package="lib", ecosystem="heron",
                                      day=1, severity=90, likelihood=5,
                                      ranges=[dict(introduced=None, fixed="3")]))
        self.scan("d", 2, {"lib": "1.0", "root": "1"})
        self.scan("d", 9, {"lib": "2", "root": "1"})
        self.post("/acceptances", dict(day=10, deployment_id="d", advisory_id="a", until=12), "a")
        self.post("/advisories/a/amendments", dict(day=12, severity=40,
                  ranges=[dict(introduced="1.dev0", fixed="3.0")]), status=200)
        first = self.get_raw("/exposures?as_of=7", "a")
        self.post("/advisories/a/exploited", dict(day=13, since=5), status=200)
        scan = dict(day=6, packages=[dict(ecosystem="heron", package="lib", version="2.0.0")])
        path = "/deployments/d/scans"
        receipt = self.post(path, scan, "s", 200, key="retro")
        self.assertEqual(receipt["deployment"]["last_scan_day"], 9)
        self.assertEqual(receipt, json.loads(self.get_raw("/deployments/d")))
        self.post("/advisories/a/withdrawal", dict(day=14), status=200)
        self.scan("d", 15, {})
        for attempt in range(2):
            if attempt:
                self.transfer()
            self.assertEqual(self.post(path, scan, "s", 200, key="retro"), receipt)
            self.assertEqual(self.get_raw("/exposures?as_of=7&known=12", "a"), first)
            current = json.loads(self.get_raw("/exposures?as_of=7&known=13&ecosystem=heron", "a"))
            row, = current["exposures"]
            earlier, = json.loads(first)["exposures"]
            self.assertEqual(earlier["via"], ["root"])
            self.assertEqual(row, dict(earlier, version="2.0.0", via=["lib"], exploited=True))
            self.assertEqual(json.loads(self.get_raw("/exposures?as_of=7", "a")), current)
            dep = json.loads(self.get_raw("/deployments/d?as_of=7"))["deployment"]
            self.assertEqual((dep["last_scan_day"], dep["packages"]), (6, scan["packages"]))
            for day, expected in [(9, 900), (10, 0), (12, 0), (13, 400), (14, 0)]:
                self.assertEqual(json.loads(self.get_raw(f"/summary?as_of={day}"))["risk"], expected)

    def test_repeated_rollout_rechecks_changed_clients_and_libraries(self):
        for body in [release("p", "1"), release("p", "2", requirement("lib", "2")),
                     release("lib", "1"), release("lib", "2"),
                     release("app", "1"), release("app", "2", requirement("p", None, "2"))]:
            self.post("/releases", body)
        self.scan("d", 0, {"p": "1", "lib": "2", "app": "1"})
        self.post("/advisories", dict(advisory_id="a", package="p", ecosystem="heron",
                                      day=0, severity=90, likelihood=0,
                                      ranges=[dict(introduced=None, fixed="2")]))
        plan = self.post("/plans", {"day": 0, "slots": 1}, "o")
        self.assertEqual(plan["plan"]["upgrades"], [
            dict(deployment_id="d", package="p", ecosystem="heron", version="2")])
        original = self.get_raw("/_test/export")
        records = list(Archive.unpack(json.loads(original)))
        retry = json.loads(records[-1])
        retry[2] = "next-plan"
        retry[3]["day"] = 1
        # Release references follow the order of publication above.
        for refs, status in [("000000020004", 422), ("000000030005", 422),
                             ("00000003", 204), ("000000030004", 204)]:
            candidate = Archive()
            for record in [*records, f"Sd 1 {refs} next-scan".encode(), encode(retry)]:
                candidate.append(record)
            self.post("/_test/import", candidate.export(), status=status)
            self.assertEqual(self.get_raw("/_test/export"),
                             original if status == 422 else candidate.export())

    def test_boundary_order_and_dependency_plan_revalidation(self):
        # Neither endpoint can move alone. The old client excludes the new
        # library and the new client requires it. An absent dependency on an
        # untouched package is harmless, while a new one is not.
        for body in [release("p", "1"), release("p", "2"),
                     release("c", "1", requirement("p", None, "2")),
                     release("c", "2", requirement("p", "2")),
                     release("z", "1", requirement("missing")),
                     release("z", "2", requirement("missing"))]:
            self.post("/releases", body)
        self.scan("d", 0, {"p": "1", "c": "1", "z": "1"})
        self.post("/advisories", dict(advisory_id="a", package="p", ecosystem="heron",
                                      day=0, severity=70, likelihood=0,
                                      ranges=[dict(introduced=None, fixed="2")]))
        original = self.get_raw("/_test/export")
        records = list(Archive.unpack(json.loads(original)))

        def import_records(sequence, status):
            arc = Archive()
            for record in sequence:
                arc.append(record)
            self.post("/_test/import", arc.export(), status=status)

        boundaries = [BEGIN_STAGE_2, BEGIN_STAGE_3, BEGIN_STAGE_4]
        for tail in ([BEGIN_STAGE_2, BEGIN_STAGE_4], [BEGIN_STAGE_3, BEGIN_STAGE_4],
                     boundaries[:2], boundaries[::-1], [], boundaries):
            import_records([records[0], *tail, *records[4:]], 204 if tail == boundaries else 422)
            self.assertEqual(self.get_raw("/_test/export"), original)

        def plan(slots, refs, day=0, key="p"):
            packed = b"".join(pack(">HH", 0, ref) for ref in refs)
            return encode(["plan", None, key, {"day": day, "slots": slots}, packed.hex()])

        for slots, refs in [(1, [1]), (1, [3]), (1, [5]), (2, []), (2, [1, 5])]:
            import_records([*records, plan(slots, refs)], 422)
            self.assertEqual(self.get_raw("/_test/export"), original)
        # The same empty plan can become illegal when the budget rises
        # or a fresh scan omits the client that used to block an upgrade.
        first = [*records, plan(1, [])]
        import_records([*first, plan(2, [], 1, "q")], 422)
        import_records([*first, b"Sd 1 00000004 next", plan(1, [], 1, "q")], 422)
        import_records([*first, plan(1, [], 1, "q")], 204)
        for slots, refs in [(1, []), (2, [1, 3]), (5, [3, 1])]:
            import_records([*records, plan(slots, refs)], 204)
            self.transfer()
            response = self.post("/plans", {"day": 0, "slots": slots}, "o", key="p")
            self.assertEqual(len(response["plan"]["upgrades"]), len(refs))


if __name__ == "__main__":
    unittest.main()
