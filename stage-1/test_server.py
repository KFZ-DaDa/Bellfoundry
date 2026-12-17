"""Persistence, validation and transport checks for the stage 1 service."""

from http.client import HTTPConnection
import json
import sqlite3
import threading
import unittest
from unittest.mock import patch

from server import Service, Server
from storage import Archive, encode


RESET = {
    "feed_token": "f", "scanner_token": "s", "ops_token": "o",
    "teams": [{"team_id": "t", "token": "t"}],
    "deployments": [{"deployment_id": "d", "team_id": "t", "criticality": 4, "windows": [0]}],
}
RELEASE = {"day": 0, "package": "p", "version": "1.0.0"}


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
        self.assertEqual(self.post(path, {"day": 3, "packages": []}, "s2", "y")[0], 200)
        self.error(self.post(path, data, "s2", "st"), 409, "stale_time")
        before = self.export()
        self.post("/_test/reset", RESET)
        self.assertEqual(self.post("/_test/import", before)[0], 204)
        self.assertEqual(self.post(path, data, "s2", "k"), failed)
        self.assertEqual(self.post(path, data, "s2", "x"), receipt)
        self.error(self.post(path, {"day": 3, "packages": []}, "s2", "st"),
                   409, "idempotency_key_reuse")
        self.assertEqual(self.export(), before)

    def test_archive_rejects_forged_or_incomplete_histories_atomically(self):
        self.post("/releases", RELEASE, key="one")
        before = self.export()
        payload = json.loads(before)
        bad = [None, {}, dict(payload, extra="x"), dict(payload, blocks=[]),
               dict(payload, blocks=[0]), dict(payload, sha256="0" * 64)]
        events = list(Archive.unpack(payload))
        for event in [events[1], b"[]", b"null", encode(["scans", "z", "b", {}]),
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

    def test_write_failure_cannot_leak_uncommitted_state(self):
        original = self.export()
        with patch.object(self.api.journal, "append", side_effect=sqlite3.OperationalError):
            with self.assertRaises(sqlite3.OperationalError):
                self.post("/releases", RELEASE, key="k")
        self.assertEqual(self.export(), original)
        self.assertEqual(self.post("/releases", RELEASE, key="z")[0], 201)

    def test_chunked_upload_and_keep_alive(self):
        with Server(("127.0.0.1", 0), self.api) as httpd:
            worker = threading.Thread(target=httpd.serve_forever, args=(0.02,), daemon=True)
            worker.start()
            conn = HTTPConnection(*httpd.server_address, timeout=3)
            try:
                raw = encode(RELEASE)
                headers = {"Authorization": "Bearer f", "Idempotency-Key": "a" * 200}
                conn.request("POST", "/releases", iter([raw[:3], raw[3:]]),
                             headers=headers, encode_chunked=True)
                response = conn.getresponse()
                self.assertEqual(response.status, 201)
                self.assertEqual(json.loads(response.read())["release"], RELEASE)
                conn.request("GET", "/health")
                response = conn.getresponse()
                self.assertEqual(response.status, 200)
                response.read()
            finally:
                conn.close()
                httpd.shutdown()
                worker.join()


if __name__ == "__main__":
    unittest.main()
