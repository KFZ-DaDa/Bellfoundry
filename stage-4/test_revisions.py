"""Stage 4 receipt, recovery, migration and plan validation checks."""

import base64
import hashlib
import json
from pathlib import Path
import tempfile
import unittest
import zlib

from server import Service
from storage import Archive, encode
from test_server import RESET


def previous(records):
    """One independent, self-contained block of the stage 3 wire format."""
    blob = zlib.compress(b"\n".join(records) + b"\n", 3)
    block = base64.b64encode(blob)
    return {"format": "exposure/3", "blocks": [block.decode("ascii")],
            "sha256": hashlib.sha256(b"exposure/3\n" + block).hexdigest()}


class Revisions(unittest.TestCase):
    def setUp(self):
        directory = tempfile.TemporaryDirectory()
        self.addCleanup(directory.cleanup)
        self.path = Path(directory.name) / "state.db"
        self.api = Service(self.path)
        self.addCleanup(lambda: self.api.journal.close())
        self.receipts = []
        self.write("/_test/reset", RESET, status=204)

    def write(self, path, body, role="f", status=201, key=None):
        key = key or str(len(self.receipts))
        request = ("POST", path, "Bearer " + role, key, encode(body))
        response = self.api.handle(*request)
        self.assertEqual(response[0], status, (path, response))
        if status != 204:
            if not path.startswith("/_test/"):
                self.receipts.append((request, response))
            return json.loads(response[1])

    def read(self, path, status=200):
        code, raw = self.api.handle("GET", path, "Bearer o")
        self.assertEqual(code, status, path)
        return json.loads(raw)

    def transfer(self):
        snapshot = self.read("/_test/export")
        self.assertEqual(snapshot["format"], "exposure/4")
        self.write("/_test/import", snapshot, status=204)
        for cycle in range(2):
            if cycle:
                self.api.journal.close()
                self.api = Service(self.path)
            for request, expected in self.receipts:
                self.assertEqual(self.api.handle(*request), expected, request[1])
            self.assertEqual(self.read("/_test/export"), snapshot)

    def test_stage_three_upgrade_keeps_both_time_boundaries_and_old_replies(self):
        item = {"ecosystem": "wren", "package": "p", "version": "1.0.0+build"}
        scan = {"day": 3, "packages": [dict(item, version="1.0.0+observed")]}
        old = {"day": 2, "packages": []}
        advisory = {"ecosystem": "wren", "package": "p", "advisory_id": "a",
                    "ranges": [{"introduced": None, "fixed": "2.0.0"}],
                    "day": 4, "severity": 92, "likelihood": 1}
        plan = {"day": 7, "slots": 2}
        records = [encode(RESET), b"!2", encode(["releases", None, "r", dict(item, day=2)]),
                   b"!3", b"Sd 3 4000,1.0.0+observed original",
                   encode(["advisories", None, "publish", advisory]),
                   encode(["scans", "d", "old", old]),
                   encode(["exploited", "a", "flag", {"day": 5}]),
                   encode(["plan", None, "planned", plan, ""])]
        self.write("/_test/import", previous(records), status=204)
        wire = dict(advisory, published_day=4, exploited_day=None)
        del wire["day"]
        self.assertEqual(self.write("/advisories", advisory, key="publish"), {"advisory": wire})
        self.assertEqual(self.write("/advisories/a/exploited", {"day": 5}, status=200, key="flag"),
                         {"advisory": dict(wire, exploited_day=5)})
        self.assertEqual(self.write("/plans", plan, "o", key="planned"), {"plan": dict(plan, upgrades=[])})
        scans = "/deployments/d/scans"
        self.assertEqual(self.write(scans, scan, "s", 200, "original")["deployment"]["packages"],
                         scan["packages"])
        self.assertEqual(self.write(scans, old, "s", 409, "old")["error"]["code"], "stale_time")
        current = self.read("/advisories/a")
        self.assertEqual(current, {"advisory": dict(wire, exploited_day=5,
                                                     amended_day=None, withdrawn_day=None)})
        self.assertEqual(self.write(scans, dict(old, day=6), "s", 409)["error"]["code"], "stale_time")
        self.write(scans, dict(old, day=7), "s", 200)
        self.write("/advisories/a/amendments", {"day": 10, "severity": 3}, status=200)
        self.transfer()
        self.read("/deployments/d?as_of=1", 422)
        self.read("/deployments/d?as_of=2")
        for path in ("/summary", "/exposures"):
            self.read(path + "?as_of=4&known=6", 422)
            self.assertEqual(self.read(path + "?as_of=4&known=7"), self.read(path + "?as_of=4"))
        self.assertEqual(self.read("/summary?as_of=4")["risk"], 368)
        self.assertEqual(self.read("/summary?as_of=5")["risk"], 3680)
        self.assertEqual(self.write(scans, dict(old, day=5), "s", 409)["error"]["code"], "stale_time")
        self.assertEqual(self.read("/summary")["day"], 10)

    def test_backfill_freezes_reply_despite_later_changes_and_replacement(self):
        item = {"ecosystem": "heron", "package": "lib", "version": "1.0"}
        self.write("/releases", dict(item, day=0))
        path = "/deployments/d/scans"
        initial = self.write(path, {"day": 15, "packages": [dict(item, version="0!1")]}, "s", 200)
        self.write("/deployments/d/changes", {"criticality": 2, "day": 16}, "o", 200)
        earlier = self.write(path, {"day": 2, "packages": [item]}, "s", 200)
        self.assertEqual(earlier, {"deployment": dict(initial["deployment"], criticality=2)})
        self.assertEqual(self.read("/deployments/d?as_of=4")["deployment"]["packages"], [item])
        self.write(path, {"day": 15, "packages": []}, "s", 200)
        self.write("/deployments/d/changes", {"windows": [1, 2, 6], "day": 16}, "o", 200)
        self.write(path, {"day": 3, "packages": [dict(item, version="1")]}, "s", 200)
        self.write("/plans", {"day": 18, "slots": 0}, "o")
        self.assertEqual(self.write(path, {"day": 3, "packages": []}, "s", 409)["error"]["code"],
                         "stale_time")
        self.transfer()
        self.assertEqual(self.read("/deployments/d")["deployment"]["packages"], [])
        self.assertEqual(self.read("/deployments/d?as_of=4")["deployment"]["packages"][0]["version"], "1")
        self.assertEqual(self.read("/summary")["day"], 18)

    def test_compact_history_replays_corrections_settings_and_revisions(self):
        # Exercise both ordinary and compiled scan recovery. The same
        # spelling can refer to different packages in different ecosystems.
        path = "/deployments/d/scans"
        plain = {"package": "p", "version": "1.0.0"}
        first = dict(plain, ecosystem="heron")
        second = dict(first, version="2.0.0")
        for release in (plain, first, second):
            self.write("/releases", dict(release, day=0))
        self.write("/advisories", {"advisory_id": "a", "day": 0, "ecosystem": "heron",
                                   "package": "p", "ranges": [{"introduced": None, "fixed": "2"}],
                                   "likelihood": 300, "severity": 82})

        def scan(day, version):
            body = {"day": day, "packages": [dict(first, version=version), plain]}
            return self.write(path, body, "s", 200)

        for day in range(67):
            scan(day, "1" if day % 2 == 0 else "2.0.0")
        self.write("/deployments/d/changes", {"day": 67, "criticality": 3}, "o", 200)
        self.write("/acceptances", {"day": 68, "until": 71, "deployment_id": "d",
                                    "advisory_id": "a"}, "t")
        self.write("/plans", {"day": 68, "slots": 0}, "o")
        scan(69, "0!1")
        scan(69, "2.0")
        self.write("/advisories/a/amendments",
                   {"day": 69, "ranges": [{"introduced": "2", "fixed": None}]}, status=200)
        self.write("/plans", {"day": 70, "slots": 1}, "o")
        expected = scan(70, "2.0")
        self.assertEqual(scan(66, "2.0"), expected)
        self.assertEqual(self.read("/summary?as_of=66&known=69")["risk"], 328)
        self.assertEqual(self.read("/summary?as_of=66")["risk"], 0)
        scan(70, "1.0")
        scan(70, "2.0")
        self.write("/advisories/a/exploited", {"day": 72, "since": 65}, status=200)
        self.write("/plans", {"day": 73, "slots": 2}, "o")
        queries = [endpoint + f"?as_of={day}&known={knowledge}"
                   for endpoint in ("/summary", "/exposures")
                   for day in range(64, 74) for knowledge in range(day, 74)]
        before = [self.read(q) for q in queries]
        self.transfer()
        self.assertEqual([self.read(q) for q in queries], before)
        self.assertEqual(self.read("/deployments/d"), expected)

        # With compiled columns active, every group is still unique,
        # unknown aliases still fail, and a failed import remains atomic.
        snapshot = self.read("/_test/export")
        for refs in (b"00010002", b"80000000", b"0000ffff", b"40010000", b"0000C001"):
            corrupt = Archive()
            for record in Archive.unpack(snapshot):
                corrupt.append(record)
            corrupt.append(b"Sd 73 " + refs + b" bad")
            self.write("/_test/import", json.loads(corrupt.export()), status=422)
            self.assertEqual(self.read("/_test/export"), snapshot)
        self.write("/advisories/a/withdrawal", {"day": 73}, status=200)
        self.assertEqual(self.read("/summary")["open_exposures"], 0)
        self.transfer()

    def test_backfills_reuse_spellings_across_changes_but_never_stale_coverage(self):
        one = {"ecosystem": "heron", "package": "p", "version": "1"}
        two = dict(one, version="2")
        for item in (one, two):
            self.write("/releases", dict(item, day=0))
        first = [{"introduced": None, "fixed": "2"}]
        self.write("/advisories", {"advisory_id": "a", "ecosystem": "heron", "package": "p",
                                    "day": 0, "ranges": first, "severity": 90, "likelihood": 0})

        def scan(day, item):
            self.write("/deployments/d/scans", {"day": day, "packages": [item]}, "s", 200)

        scan(0, one)
        self.write("/plans", {"day": 0, "slots": 0}, "o")
        alias = dict(one, version="1.0")
        scan(0, alias)
        scan(0, alias)
        self.write("/advisories/a/amendments",
                   {"day": 14, "ranges": [{"introduced": "2", "fixed": None}]}, status=200)
        for i in range(80):
            scan(i // 6, two if i // 6 == 7 else alias)
        acceptance = {"deployment_id": "d", "advisory_id": "a", "day": 14, "until": 14}
        self.write("/acceptances", acceptance, "t", 409)
        self.write("/plans", {"day": 14, "slots": 1}, "o")
        scan(14, alias)
        self.write("/acceptances", acceptance, "t", 409)
        self.write("/advisories/a/amendments", {"day": 14, "ranges": first}, status=200)
        scan(14, alias)
        self.write("/acceptances", acceptance, "t")
        plan = self.write("/plans", {"day": 21, "slots": 1}, "o")
        self.assertEqual(plan["plan"]["upgrades"], [dict(two, deployment_id="d")])
        self.transfer()
        self.assertEqual(self.read("/summary?as_of=7&known=13")["open_exposures"], 1)
        self.assertEqual(self.read("/summary?as_of=7")["open_exposures"], 0)
        self.assertEqual(self.read("/summary?as_of=14")["risk"], 0)
        row, = self.read("/exposures")["exposures"]
        self.assertEqual((row["opened_day"], row["accepted_until"], row["version"]), (14, None, "1.0"))

    def test_recovery_rechecks_expiration_amendments_and_ignored_closures(self):
        for version in ("1.0.0", "2.0.0"):
            self.write("/releases", {"day": 0, "package": "lib", "version": version})
            bound = ({"introduced": None, "fixed": "2.0.0"} if version == "1.0.0"
                     else {"introduced": "2.0.0", "fixed": None})
            self.write("/releases", {"day": 0, "package": "app", "version": version,
                                     "requires": [{"package": "lib", "range": bound}]})
        self.write("/deployments/d/scans", {"day": 0, "packages": [
            {"package": p, "version": "1.0.0"} for p in ("lib", "app")]}, "s", 200)
        closed = [{"introduced": None, "fixed": "2.0.0"}]
        self.write("/advisories", {"day": 0, "advisory_id": "a", "severity": 90, "likelihood": 0,
                                   "package": "lib", "ranges": closed})
        self.write("/acceptances", {"day": 0, "until": 6, "deployment_id": "d", "advisory_id": "a"}, "t")

        def plan(day, count):
            response = self.write("/plans", {"day": day, "slots": 3}, "o")
            self.assertEqual(len(response["plan"]["upgrades"]), count)

        plan(0, 0)
        plan(7, 2)
        self.write("/advisories/a/amendments",
                   {"day": 14, "ranges": [{"introduced": None, "fixed": None}]}, status=200)
        plan(14, 0)
        self.write("/advisories/a/amendments", {"day": 14, "ranges": closed}, status=200)
        plan(21, 2)
        self.write("/advisories/a/withdrawal", {"day": 22}, status=200)
        plan(28, 0)
        self.transfer()
        snapshot = self.read("/_test/export")
        for day in (7, 21):
            corrupt = Archive()
            for record in Archive.unpack(snapshot):
                if record.startswith(b'["plan",'):
                    data = json.loads(record)
                    if data[3]["day"] == day:
                        record = encode(data[:4] + [""])
                corrupt.append(record)
            self.write("/_test/import", json.loads(corrupt.export()), status=422)
            self.assertEqual(self.read("/_test/export"), snapshot)

    def test_reject_inconsistent_stage_or_backfill_with_valid_checksum(self):
        old = [encode(RESET), b"!2", b"!3", b"Sd 15  first"]
        for tail in ([b"Sd 14  backwards"], [b"!4"], [b"!13"],
                     [encode(["acceptances", "t", "refused", {"day": 15, "until": 15,
                                                            "deployment_id": "d", "advisory_id": "x"}])]):
            self.write("/_test/import", previous(old + tail), status=422)
        self.write("/_test/import", previous(old), status=204)
        snapshot = self.read("/_test/export")
        for entry in (b"Sd 14  before-cutoff", b"Sd 015  bad-day", b"!4", b"!24"):
            candidate = Archive()
            for record in Archive.unpack(snapshot):
                candidate.append(record)
            candidate.append(entry)
            self.write("/_test/import", json.loads(candidate.export()), status=422)
            self.assertEqual(self.read("/_test/export"), snapshot)


if __name__ == "__main__":
    unittest.main()
