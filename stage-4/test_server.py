"""Persistence, validation and transport checks, including the stage 1 wire format."""

import base64
from contextlib import contextmanager
import hashlib
from http.client import HTTPConnection
import json
from pathlib import Path
import random
import sqlite3
from struct import pack
import threading
import unittest
from unittest.mock import patch
from urllib.parse import quote
import zlib

from server import Service, Server, Session
from storage import Archive, BEGIN_STAGE_2, encode


RESET = {
    "feed_token": "f", "scanner_token": "s", "ops_token": "o",
    "teams": [{"team_id": "t", "token": "t"}],
    "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 4, "windows": [0]}],
}
RELEASE = {"day": 0, "package": "p", "version": "1.0.0"}


def stage_one(records):
    """Independently form one short block using the original transfer protocol."""
    raw = b"".join(record + b"\n" for record in records)
    block = base64.b64encode(zlib.compress(raw, 3))
    return {"format": "exposure/1", "blocks": [block.decode()],
            "sha256": hashlib.sha256(b"exposure/1\n" + block).hexdigest()}


class ServiceTests(unittest.TestCase):
    def setUp(self):
        self.api = Service(":memory:")
        self.addCleanup(self.api.journal.close)
        self.assertEqual(self.post("/_test/reset", RESET), (204, b""))

    def post(self, path, doc, token="f", key=None):
        raw = doc if type(doc) is bytes else encode(doc)
        return self.api.handle("POST", path, "Bearer " + token, key, raw)

    def export(self):
        return self.api.handle("GET", "/_test/export")[1]

    def get(self, path):
        status, raw = self.api.handle("GET", path, "Bearer o")
        self.assertEqual(status, 200)
        return json.loads(raw)

    def recover(self):
        archive = self.export()
        self.assertEqual(self.post("/_test/import", archive), (204, b""))
        self.api.session = Session.restore(self.api.journal.records())
        self.assertEqual(self.export(), archive)

    def error(self, result, status, code):
        self.assertEqual(result[0], status)
        payload = json.loads(result[1])["error"]
        self.assertEqual(payload["code"], code)
        self.assertTrue(payload["message"])

    def test_wire_validation_before_keys_or_clock(self):
        self.assertEqual(self.post("/releases", RELEASE, key="k")[0], 201)
        before = self.export()
        for raw in (b"", b"true", b"-1", b"{}", b"\x80", b'\xff\xfe{\x00}\x00',
                    b'{"day":0,"day":0,"version":"1.0.0","package":"p"}',
                    b'{"day":0.0,"package":"p","version":"1.0.0"}',
                    b'{"day":NaN}', b'{"day":Infinity}', b'{"day":"\\ud800"}',
                    b"[" * 1200 + b"]" * 1200):
            self.error(self.post("/releases", raw, key="k"), 422, "validation_failed")
        for key in ("", None, " " * 3, "k" * 201):
            self.error(self.post("/releases", RELEASE, key=key), 422, "validation_failed")
        self.assertEqual(before, self.export())
        retry = b'{ "version":"1.0.0", "package":"p", "day":0 }'
        self.assertEqual(self.post("/releases", retry, key="k")[0], 201)
        self.assertEqual(before, self.export())

    def test_reads_enforce_authorization_and_path_before_body(self):
        for path, role, status, code in (
                ("/summary", "wrong", 401, "unauthenticated"),
                ("/summary", "s", 403, "forbidden"),
                ("/deployments/absent", "o", 404, "not_found"),
                ("/deployments/d", "o", 422, "validation_failed"),
                ("/exposures", "o", 422, "validation_failed"),
                ("/_test/export", "o", 422, "validation_failed")):
            self.error(self.api.handle("GET", path, "Bearer " + role, raw=b'{"x":1}'), status, code)

    def test_reconstruct_frozen_receipts_and_failures(self):
        data = {"day": 0, "packages": [{"package": "p", "version": "1.0.0"}]}
        path = "/deployments/d/scans"
        failed = self.post(path, data, "s", "k")
        self.error(failed, 409, "unknown_release")
        self.assertEqual(self.post("/releases", RELEASE, key="k")[0], 201)
        receipt = self.post(path, data, "s", "x")
        self.assertEqual(receipt[0], 200)
        self.assertEqual(self.post("/tokens", {"day": 2, "role": "scanner", "token": "s2"},
                                   "o", "k")[0], 200)
        self.assertEqual(self.post(path, {"day": 15, "packages": []}, "s2", "y")[0], 200)
        self.error(self.post(path, data, "s2", "st"), 409, "stale_time")
        before = self.export()
        self.post("/_test/reset", RESET)
        self.assertEqual(self.post("/_test/import", before)[0], 204)
        self.assertEqual(self.post(path, data, "s2", "k"), failed)
        self.assertEqual(self.post(path, data, "s2", "x"), receipt)
        self.error(self.post(path, {"day": 3, "packages": []}, "s2", "st"),
                   409, "idempotency_key_reuse")
        self.assertEqual(self.export(), before)

    def test_freeze_permissions_and_per_team_keys_survive_rotation(self):
        reset = dict(RESET, teams=RESET["teams"] + [{"team_id": "other", "token": "u"}],
                     deployments=RESET["deployments"] + [
                         dict(RESET["deployments"][0], deployment_id="e", team_id="other")])
        self.post("/_test/reset", reset)
        f = {"day": 0, "deployment_id": "d", "from": 7, "until": 14}
        self.error(self.post("/freezes", {}, "f"), 403, "forbidden")
        self.error(self.post("/yanks", {}, "t"), 403, "forbidden")
        self.error(self.post("/freezes", f, "o"), 422, "validation_failed")
        self.error(self.post("/freezes", dict(f, day=8), "t", "k"), 422, "validation_failed")
        denied = self.post("/freezes", f, "u", "k")
        self.error(denied, 404, "not_found")
        self.error(self.post("/freezes", dict(f, deployment_id="bad"), "o", "bad"), 404, "not_found")
        for token in ("t", "o"):
            self.assertEqual(self.post("/freezes", f, token, "k"), (201, encode({"freeze": f})))
        self.error(self.post("/plans", {"day": 0, "slots": 0}, "o", "k"), 409, "idempotency_key_reuse")
        self.assertEqual(self.post("/tokens", {"team_id": "t", "day": 20, "token": "t2"}, "o", "r")[0], 200)
        self.recover()
        self.error(self.post("/freezes", f, "t", "k"), 401, "unauthenticated")
        self.assertEqual(self.post("/freezes", f, "t2", "k"), (201, encode({"freeze": f})))
        self.assertEqual(self.post("/freezes", f, "u", "k"), denied)
        self.error(self.post("/freezes", dict(f, deployment_id="e"), "u", "k"),
                   409, "idempotency_key_reuse")
        self.error(self.post("/freezes", f, "u", "later"), 409, "stale_time")
        self.assertEqual(self.get("/summary")["day"], 20)

    def test_alias_and_explicit_plain_scan_receipts_are_exact(self):
        released, scanned = [], []
        for eco, version, alias in [("heron", "1", "0!1.0"), ("wren", "1.0.0+x", "1.0.0+y"),
                                    ("plain", "1.0.0", "1.0.0"), ("crane", "01-00", "0:1")]:
            item = dict(ecosystem=eco, package="p", version=version)
            self.assertEqual(self.post("/releases", dict(item, day=0), key=eco)[0], 201)
            released.append(item)
            scanned.append(dict(item, version=alias))
        path, key = "/deployments/d/scans", "scan key \xff"
        original = {"day": 0, "packages": scanned}
        receipt = self.post(path, original, "s", key)
        self.assertEqual(receipt[0], 200)
        self.assertEqual(json.loads(receipt[1])["deployment"]["packages"],
                         sorted(scanned, key=lambda p: p["ecosystem"]))
        change = {"day": 2, "criticality": 5}
        changed = self.post("/deployments/d/changes", change, "o", "c")
        self.assertEqual(json.loads(changed[1])["deployment"]["packages"],
                         json.loads(receipt[1])["deployment"]["packages"])
        self.recover()
        self.assertEqual(self.get("/deployments/d"), json.loads(changed[1]))
        self.assertEqual(self.post(path, {"day": 3, "packages": released}, "s", "s2")[0], 200)
        self.recover()
        self.assertEqual(self.post(path, original, "s", key), receipt)
        self.assertEqual(self.post("/deployments/d/changes", change, "o", "c"), changed)
        omitted = [p.copy() for p in scanned]
        del omitted[2]["ecosystem"]
        for altered in (released, omitted, scanned[::-1], [*scanned[1:]]):
            self.error(self.post(path, dict(original, packages=altered), "s", key),
                       409, "idempotency_key_reuse")

    def test_alias_definitions_and_references_are_checked_and_retried(self):
        self.post("/releases", dict(RELEASE, ecosystem="wren"), key="release")
        path = "/deployments/d/scans"
        item = {"ecosystem": "wren", "package": "p", "version": "1.0.0+first"}
        before = list(Archive.unpack(json.loads(self.export())))
        first = {"day": 0, "packages": [item]}
        again = dict(first, day=1)
        receipt = self.post(path, first, "s", "first")
        repeat = self.post(path, again, "s", "again")
        self.assertEqual(receipt[0], 200)
        self.assertEqual(repeat[0], 200)
        self.recover()
        self.assertEqual(self.post(path, first, "s", "first"), receipt)
        self.assertEqual(self.post(path, again, "s", "again"), repeat)
        updated = dict(first, packages=[dict(item, version="1.0.0+other")])
        self.error(self.post(path, updated, "s", "first"), 409, "idempotency_key_reuse")
        original = self.export()
        for extra in [
            [b"Sd 0 4000 missing"], [b"Sd 0 4000,1.0.0 unnecessary"],
            [b"Sd 0 4000,1.0.1 mismatch"], [b"Sd 0 4000,1.0.0+x,1.0.0+y extra"],
            [b"Sd 0 c000 premature"], [b"Sd 0 8000 wrong ecosystem"],
            [b"Sd 0 4000,1.0.0+x a", b"Sd 1 4000,1.0.0+x b"],
            [b"Sd 0 4000,1.0.0+x a", b"Sd 1 c001 b"],
            [b"Sd 0 4000,1.0.0+x a", b"Sd 1 0000c000 b"],
        ]:
            arc = Archive()
            for record in before + extra:
                arc.append(record)
            self.error(self.post("/_test/import", arc.export()), 422, "validation_failed")
            self.assertEqual(self.export(), original)

    def test_repeated_group_targets_recheck_day_and_installation(self):
        package = {"ecosystem": "heron", "package": "p"}
        for version in ("1", "2"):
            self.post("/releases", dict(package, version=version, day=0), key=version)
        self.post("/advisories", dict(package, day=0, advisory_id="a", severity=99, likelihood=1,
                  ranges=[{"introduced": None, "fixed": "2"}]), key="a")
        self.post("/deployments/d/scans", {"packages": [dict(package, version="1")], "day": 0}, "s", "s")
        self.post("/plans", {"slots": 1, "day": 0}, "o", "p")
        before = list(Archive.unpack(json.loads(self.export())))
        targets = json.loads(before[-1])[4]
        self.assertEqual(targets, "00000001")
        for changes, day, slots in [
            ([], 1, 1),  # outside the maintenance window
            ([], 7, 0),  # no capacity
            ([b"Sd 1 0001 newer"], 7, 1),
            ([b"Sd 1  gone"], 7, 1),
            ([encode(["freezes", "t", "f", {"day": 1, "deployment_id": "d", "from": 7, "until": 7}])], 7, 1),
            ([encode(["yanks", None, "y", dict(package, day=1, version="2.0")])], 7, 1),
        ]:
            arc = Archive()
            for record in before + changes:
                arc.append(record)
            arc.append(encode(["plan", None, "p2", {"day": day, "slots": slots}, targets]))
            self.error(self.post("/_test/import", arc.export()), 422, "validation_failed")
        self.recover()

    def test_two_upgrades_in_one_group_do_not_fill_two_slots(self):
        reset = dict(RESET, deployments=RESET["deployments"] + [
            dict(RESET["deployments"][0], deployment_id="e")])
        self.post("/_test/reset", reset)
        scan = []
        for eco in ("heron", "plain"):
            for v in ("1.0.0", "2.0.0"):
                item = {"ecosystem": eco, "package": "p", "version": v}
                self.post("/releases", dict(item, day=0), key=eco + v)
                if v == "1.0.0":
                    scan.append(item)
            self.post("/advisories", dict(day=0, ecosystem=eco, package="p", advisory_id=eco,
                      severity=90, likelihood=100, ranges=[{"introduced": None, "fixed": "2.0.0"}]), key=eco)
        for did in ("d", "e"):
            self.post(f"/deployments/{did}/scans", {"day": 0, "packages": scan}, "s", did)
        original = self.export()
        for slots, target in [(2, 1), (1, 3)]:
            # Only the non-plain target shares a slot. The other package
            # can still close an exposure on either deployment.
            arc = Archive()
            for record in Archive.unpack(json.loads(original)):
                arc.append(record)
            packed = pack(">HHHH", 0, target, 1, target)
            arc.append(encode(["plan", None, "x", {"day": 0, "slots": slots}, packed.hex()]))
            self.error(self.post("/_test/import", arc.export()), 422, "validation_failed")
        self.assertEqual(self.export(), original)

    def test_recovery_validates_plans_at_their_original_point_in_time(self):
        reset = dict(RESET, deployments=RESET["deployments"] + [
            dict(RESET["deployments"][0], deployment_id="e")])
        self.post("/_test/reset", reset)
        package = {"ecosystem": "heron", "package": "p"}
        yank = dict(package, version="2.0", day=0)
        failed = self.post("/yanks", yank, key="early")
        self.error(failed, 409, "unknown_release")
        for v in ("1", "2"):
            self.assertEqual(self.post("/releases", dict(package, version=v, day=0), key=v)[0], 201)
        self.post("/advisories", dict(package, day=0, advisory_id="a", severity=94, likelihood=100,
                  ranges=[{"introduced": None, "fixed": "2"}]), key="a")
        for did in ("d", "e"):
            self.post(f"/deployments/{did}/scans", {"day": 0, "packages": [
                dict(package, version="1.0")]}, "s", did)
        plans = {}

        def plan(day, slots, expected):
            body = {"day": day, "slots": slots}
            result = self.post("/plans", body, "o", str(day))
            self.assertEqual(result[0], 201)
            actual = json.loads(result[1])["plan"]["upgrades"]
            self.assertEqual(sorted((x["deployment_id"], x["version"]) for x in actual), expected)
            plans[day] = body, result

        plan(0, 2, [("d", "2"), ("e", "2")])
        self.assertEqual(self.post("/yanks", yank, key="y"), (200, encode({"yank": dict(yank, version="2")})))
        self.error(self.post("/yanks", dict(yank, version="2"), key="y2"), 409, "already_yanked")
        plan(7, 1, [])
        self.post("/releases", dict(package, version="3", day=7), key="3")
        self.post("/freezes", {"day": 7, "deployment_id": "e", "from": 14, "until": 14}, "t", "f")
        plan(14, 2, [("d", "3")])
        plan(21, 1, [("d", "3"), ("e", "3")])
        self.recover()
        self.assertEqual(self.post("/yanks", yank, key="early"), failed)
        for day, (body, result) in plans.items():
            self.assertEqual(self.post("/plans", body, "o", str(day)), result)
        original = self.export()
        for day, targets in [(7, [["d", 1]]), (14, [["e", 2]]), (14, []), (21, [["d", 2], ["d", 2]])]:
            arc = Archive()
            for record in Archive.unpack(json.loads(original)):
                if record.startswith(b'["plan",'):
                    entry = json.loads(record)
                    if entry[3]["day"] == day:
                        packed = b"".join(pack(">HH", "de".index(did), ref) for did, ref in targets)
                        record = encode([*entry[:-1], packed.hex()])
                arc.append(record)
            self.error(self.post("/_test/import", arc.export()), 422, "validation_failed")
            self.assertEqual(self.export(), original)

    def test_legacy_transfer_replays_old_bodies_and_serves_new_views(self):
        package = {"package": "p", "version": "1.0.0"}
        scan = {"packages": [package], "day": 0}
        advisory = {"day": 0, "advisory_id": "a", "package": "p", "severity": 90,
                    "likelihood": 10, "ranges": [{"introduced": None, "fixed": "2.0.0"}]}
        change = {"day": 1, "criticality": 3}
        plan = {"day": 7, "slots": 1}
        records = [encode(RESET), encode(["scans", "d", "missing", scan]),
                   encode(["releases", None, "r", RELEASE]),
                   encode(["releases", None, "r2", dict(RELEASE, version="2.0.0")]),
                   b"Sd 0 0000 initial", encode(["advisories", None, "a", advisory]),
                   encode(["changes", "d", "c", change]),
                   encode(["exploited", "a", "x", {"day": 2}]),
                   encode(["plan", None, "p", plan, [["d", 1]]])]
        self.assertEqual(self.post("/_test/import", stage_one(records)), (204, b""))
        deployment = dict(RESET["deployments"][0], packages=[package], last_scan_day=0)
        published = dict(advisory, published_day=0, exploited_day=None)
        del published["day"]
        path = "/deployments/d/scans"
        old = [
            (path, scan, "s", "initial", 200, {"deployment": deployment}),
            (path, scan, "s", "missing", 409,
             {"error": {"code": "unknown_release", "message": "unknown release"}}),
            ("/releases", RELEASE, "f", "r", 201, {"release": RELEASE}),
            ("/advisories", advisory, "f", "a", 201, {"advisory": published}),
            ("/advisories/a/exploited", {"day": 2}, "f", "x", 200,
             {"advisory": dict(published, exploited_day=2)}),
            ("/deployments/d/changes", change, "o", "c", 200,
             {"deployment": dict(deployment, criticality=3)}),
            ("/plans", plan, "o", "p", 201, {"plan": dict(plan, upgrades=[
                {"deployment_id": "d", "package": "p", "version": "2.0.0"}])}),
        ]
        for _ in range(3):
            self.recover()
            self.assertEqual(self.get("/advisories/a")["advisory"]["ecosystem"], "plain")
            self.assertEqual(self.get("/deployments/d")["deployment"]["packages"],
                             [dict(package, ecosystem="plain")])
            self.assertEqual(self.get("/exposures")["exposures"][0]["opened_day"], 0)
            for route, body, token, key, status, expected in old:
                self.assertEqual(self.post(route, body, token, key), (status, encode(expected)))
            fresh = self.post(path, dict(scan, day=8), "s", "new")
            self.assertEqual(json.loads(fresh[1])["deployment"]["packages"],
                             [dict(package, ecosystem="plain")])
            explicit = dict(scan, packages=[dict(package, ecosystem="plain")])
            self.error(self.post(path, explicit, "s", "initial"), 409, "idempotency_key_reuse")
            self.assertEqual(self.get("/summary")["risk"], 13500)
        self.error(self.post("/_test/import", stage_one(records + [BEGIN_STAGE_2])),
                   422, "validation_failed")
        self.assertEqual(self.get("/summary")["day"], 8)

    def test_archive_rejects_forged_or_incomplete_histories_atomically(self):
        self.post("/releases", RELEASE, key="one")
        before = self.export()
        payload = json.loads(before)
        bad = [None, {}, dict(payload, extra="x"), dict(payload, blocks=[]),
               dict(payload, blocks=[0]), dict(payload, sha256="0" * 64)]
        events = list(Archive.unpack(payload))
        for event in [events[1], events[2], b"[]", b"null", encode(["scans", "z", "b", {}]),
                      encode(["releases", None, "", RELEASE]),
                      encode(["plans", "id", "p", {"day": 0, "slots": 1}]),
                      encode(["releases", None, "z", dict(RELEASE, unknown=1)])]:
            arc = Archive()
            for r in events + [event]:
                arc.append(r)
            bad.append(arc.export())
        for body in bad:
            self.error(self.post("/_test/import", body), 422, "validation_failed")
            self.assertEqual(before, self.export())

    def test_recovered_timeline_matches_live_views_and_all_receipts(self):
        history = []

        def write(path, body, token="f"):
            key = str(len(history))
            result = self.post(path, body, token, key)
            self.assertIn(result[0], (200, 201), (path, result))
            history.append((path, body, token, key, result))

        def scan(day, *versions):
            packages = [{"package": pkg, "version": f"1.0.{v}"} for pkg, v in versions]
            write("/deployments/d/scans", {"day": day, "packages": packages}, "s")

        for name in ("p", "q"):
            for i in range(4):
                write("/releases", {"package": name, "version": f"1.0.{i}", "day": 0})
        scan(0, ("q", 1), ("p", 0))
        for name in ("p", "q"):
            write("/advisories", {"advisory_id": name, "package": name, "day": 2,
                  "severity": 96, "likelihood": 100,
                  "ranges": [{"introduced": None, "fixed": "1.0.2"}]})
        scan(4, ("p", 1), ("q", 2))
        scan(4, ("p", 1), ("q", 1))
        write("/deployments/d/changes", {"day": 5, "criticality": 2, "windows": [0, 6]}, "o")
        write("/advisories/p/exploited", {"day": 7})
        write("/plans", {"day": 7, "slots": 1}, "o")
        scan(10, ("p", 0), ("q", 0))
        write("/plans", {"day": 14, "slots": 10}, "o")
        write("/deployments/d/changes", {"day": 15, "criticality": 5}, "o")
        paths = ["/summary", "/exposures", "/deployments/d", "/advisories/q"]
        before = [self.api.handle("GET", path, "Bearer o") for path in paths]
        self.assertEqual(json.loads(before[0][1])["overdue"], 2)
        self.assertEqual([r["opened_day"] for r in json.loads(before[1][1])["exposures"]], [2, 4])
        archive = self.export()
        self.assertEqual(self.post("/_test/import", archive)[0], 204)
        for path, body, token, key, response in history:
            self.assertEqual(self.post(path, body, token, key), response)
        self.assertEqual([self.api.handle("GET", p, "Bearer o") for p in paths], before)
        self.assertEqual(self.export(), archive)
        scan(16)
        summary = json.loads(self.api.handle("GET", "/summary", "Bearer o")[1])
        self.assertEqual((summary["risk"], summary["open_exposures"]), (0, 0))

    def test_multiblock_transfer(self):
        # A record split over multiple blocks and a subsequent partial block.
        self.assertEqual(self.post("/_test/reset", dict(RESET, feed_token="f" * 600000))[0], 204)
        self.post("/plans", {"slots": 0, "day": 10**30}, "o", "plan")
        before = self.export()
        self.assertGreater(len(json.loads(before)["blocks"]), 2)
        self.assertEqual(self.post("/_test/import", before)[0], 204)
        self.assertEqual(self.export(), before)
        summary = self.api.handle("GET", "/summary", "Bearer o")
        self.assertEqual(json.loads(summary[1])["day"], 10**30)

    def test_rejects_invalid_compact_records_with_valid_checksums(self):
        self.post("/releases", RELEASE, key="r")
        self.post("/releases", dict(RELEASE, version="1.0.1"), key="r2")
        self.post("/advisories", {"day": 0, "advisory_id": "a", "package": "p",
                  "ranges": [{"introduced": None, "fixed": "1.0.1"}],
                  "severity": 90, "likelihood": 100}, key="a")
        self.post("/deployments/d/scans", {"day": 0, "packages": [
            {"package": "p", "version": "1.0.0"}]}, "s", "scan")
        original = self.export()
        records = list(Archive.unpack(json.loads(original)))
        def plan(targets, day=0):
            return encode(["plan", None, "p", {"slots": 2, "day": day}, targets])

        for record in (b"Sd 1 bad index", b"Sz 1  empty", b"Sd -1  time",
                       b"Sd 1 00010000 duplicate", b"Sd 1 0002 unknown",
                       records[-1], plan(""), plan("00000000"), plan("00000001", 1),
                       plan("0000000100000001"), plan([["d", True]]), plan("00010001"),
                       plan("00ff"), plan("bad"), plan("00000002")):
            archive = Archive()
            for event in records + [record]:
                archive.append(event)
            self.error(self.post("/_test/import", archive.export()), 422, "validation_failed")
            self.assertEqual(self.export(), original)

    def test_repeated_transfers_preserve_future_behavior(self):
        # Keep an uninterrupted service as a control for repeated restores.
        control = Service(":memory:")
        self.addCleanup(control.journal.close)
        rng = random.Random(19)
        seq = 0
        receipts = []

        def write(path, body, role):
            nonlocal seq
            seq += 1
            args = ("POST", path, "Bearer " + role, f"key {seq}", encode(body))
            reply = control.handle(*args)
            self.assertEqual(self.api.handle(*args), reply)
            self.assertIn(reply[0], (200, 201, 204))
            receipts.append((args, reply))

        write("/_test/reset", RESET, "o")
        for name in ("p", "q", "r"):
            for version in range(5):
                write("/releases", dict(RELEASE, package=name, version=f"1.0.{version}"), "f")
        for day in range(55):
            if day % 2 == 0:
                write("/advisories", {"day": day, "advisory_id": f"a{day}",
                      "package": rng.choice("pqr"), "severity": rng.randint(0, 100),
                      "likelihood": rng.randint(0, 1000),
                      "ranges": [{"introduced": None, "fixed": f"1.0.{rng.randint(1, 4)}"},
                                 {"introduced": "1.0.4", "fixed": None}]}, "f")
            if day % 6 == 1:
                write(f"/advisories/a{day - 1}/exploited", {"day": day}, "f")
            if day % 3 == 1:
                write("/deployments/d/changes", {"day": day, "criticality": rng.randint(1, 5),
                      "windows": rng.sample(range(7), 4)}, "o")
            for _ in range(rng.randint(0, 3)):
                write("/deployments/d/scans", {"day": day, "packages": [
                    {"package": p, "version": f"1.0.{rng.randrange(5)}"}
                    for p in rng.sample("pqr", rng.randrange(4))]}, "s")
            write("/plans", {"day": day, "slots": rng.randrange(5)}, "o")
            if day % 5 == 0:
                self.assertEqual(self.post("/_test/import", self.export()), (204, b""))
            for path in ("/summary", "/exposures", "/deployments/d"):
                self.assertEqual(self.api.handle("GET", path, "Bearer o"),
                                 control.handle("GET", path, "Bearer o"))
        for args, reply in receipts[1:]:
            self.assertEqual(self.api.handle(*args), reply)
        self.assertEqual(self.export(), control.handle("GET", "/_test/export")[1])

    def test_write_failure_cannot_leak_uncommitted_state(self):
        original = self.export()
        with patch.object(self.api.journal, "append", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                self.post("/releases", RELEASE, key="k")
        self.assertEqual(self.export(), original)
        self.assertEqual(self.post("/releases", RELEASE, key="z")[0], 201)

    @contextmanager
    def connection(self):
        with Server(("127.0.0.1", 0), self.api) as httpd:
            worker = threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            conn = HTTPConnection(*httpd.server_address, timeout=3)
            try:
                yield conn
            finally:
                conn.close()
                httpd.shutdown()
                worker.join()

    def test_chunked_upload_and_keep_alive(self):
        with self.connection() as conn:
            raw = encode(RELEASE)
            headers = {"Authorization": "Bearer f", "Idempotency-Key": "a" * 200}
            conn.request("POST", "/releases", iter([raw[:3], raw[3:]]),
                         headers=headers, encode_chunked=True)
            response = conn.getresponse()
            self.assertEqual(response.status, 201)
            self.assertEqual(json.loads(response.read())["release"], dict(RELEASE, ecosystem="plain", requires=[]))
            conn.request("GET", "/dashboard")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            self.assertEqual(response.headers.get_content_type(), "text/html")
            self.assertEqual(response.headers.get_content_charset(), "utf-8")
            self.assertEqual(response.read(), Path(__file__).with_name("dashboard.html").read_bytes())
            conn.request("GET", "/health")
            response = conn.getresponse()
            self.assertEqual(response.status, 200)
            response.read()

    def test_bearer_transport_preserves_exact_identity(self):
        with self.connection() as conn:
            def summary(token, *markers):
                conn.putrequest("GET", "/summary")
                conn.putheader("Authorization", "Bearer " + token)
                for marker in markers:
                    conn.putheader("X-Exposure-Token-Encoding", marker)
                conn.endheaders()
                response = conn.getresponse()
                response.read()
                return response.status

            mode = "percent-utf8"
            for original in (" leading", "trailing ", " ", "\t", "\xa0both\xa0",
                             "caf\xe9", "\u96ea\U0001f604", "a+b", "x\x00y", "a\r\nb"):
                wire = quote(original, safe="")
                for reverse in (False, True):
                    ops, team = (wire, original) if reverse else (original, wire)
                    reset = dict(RESET, ops_token=ops, teams=[{"team_id": "t", "token": team}])
                    self.assertEqual(self.post("/_test/reset", reset)[0], 204)
                    self.assertEqual(summary(wire, mode), 403 if reverse else 200)
                    self.assertEqual(summary(wire), 200 if reverse else 403)
                    self.assertEqual(summary(quote(wire, safe=""), mode), 200 if reverse else 403)
            self.post("/_test/reset", dict(RESET, ops_token="a+b", feed_token="a b"))
            self.assertEqual(summary("a+b", mode), 200)
            self.assertEqual(summary("a+b "), 401)
            self.assertEqual(summary("a+b", mode, mode), 401)
            self.assertEqual(summary("a+b", ""), 401)
            self.assertEqual(summary("a+b", "unknown"), 401)
            self.assertEqual(summary("a+b", mode + ", " + mode), 401)
            for malformed in ("%", "%A", "%xx", "%ff", "%c0%af", "%e2%82", "%ed%a0%80"):
                self.post("/_test/reset", dict(RESET, ops_token=malformed))
                self.assertEqual(summary(malformed), 200)
                self.assertEqual(summary(malformed, mode), 401)

if __name__ == "__main__":
    unittest.main()
