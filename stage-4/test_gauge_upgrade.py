"""Stage 2 -> current transfer. Compare receipts as bytes, independently of replay.

In the workshop, obtain the document from the actual frozen stage 2 server
and check the compact commands below against its export. In a standalone
checkout assemble those same commands using only the standard library.
"""

import base64
from pathlib import Path
import tempfile
import unittest
import zlib

from test_contract import ApiCase, RESET, Service, advisory
from test_gauge_ecosystems import item
from test_gauge_migration import canonical, legacy_archive, legacy_trace


def stage_two_trace():
    """A failed scan, mixed ecosystems, alias reuse and a subsequently yanked plan."""
    packages = [item("wren", "1.0.0+read"), item("heron", "1"),
                item("plain", "1.0.0"), item("crane", "1")]
    scan = {"day": 0, "packages": packages}
    deployed = dict(RESET["deployments"][0], last_scan_day=0,
                    packages=sorted(packages, key=lambda p: p["ecosystem"]))

    def event(op, token, key, body, code, result, ident=None, record=None):
        endpoint = "/" + op
        if op in ("scans", "changes"):
            endpoint = f"/deployments/{ident}/{op}"
        if op == "exploited":
            endpoint = f"/advisories/{ident}/exploited"
        if isinstance(result, str):
            result = {"error": {"code": result, "message": result.replace("_", " ")}}
        return ((endpoint, token, body, key), (code, canonical(result)),
                record or canonical([op, ident, key, body]))

    yield event("scans", "scanner", "too soon", scan, 409, "unknown_release", "A")
    for index, pkg in enumerate([item("heron", "1.0"), item("heron", "2.0"),
                                 item("wren", "1.0.0+ship"), item("plain", "1.0.0"),
                                 item("crane", "01")]):
        release = dict(pkg, day=0)
        yield event("releases", "feed", f"old-{index}", release, 201, {"release": release})
    yield event("scans", "scanner", "first scan", scan, 200, {"deployment": deployed}, "A",
                b"SA 0 4002400080034004,1.0.0+read,1,1 first scan")
    issue = dict(advisory("old", "p", 95, (None, "2")), ecosystem="heron", day=1)
    published = dict(issue, published_day=1, exploited_day=None)
    del published["day"]
    yield event("advisories", "feed", "notice", issue, 201, {"advisory": published})
    deployed = dict(deployed, last_scan_day=3)
    yield event("scans", "scanner", "again", dict(scan, day=3), 200, {"deployment": deployed},
                "A", b"SA 3 c000c0018003c002 again")
    freeze = {"deployment_id": "A.", "day": 4, "from": 7, "until": 20}
    yield event("freezes", "east", "freeze", freeze, 201, {"freeze": freeze}, "E")
    yield event("freezes", "west", "freeze", freeze, 404, "not_found", "W")
    schedule = {"day": 7, "slots": 1}
    target = dict(item("heron", "2.0"), deployment_id="A")
    yield event("plans", "ops", "schedule", schedule, 201, {"plan": dict(schedule, upgrades=[target])},
                record=canonical(["plan", None, "schedule", schedule, "00000001"]))
    yield event("plans", "ops", "repeat", schedule, 409, "already_planned")
    yield event("yanks", "feed", "pull", dict(item("heron", "0!2"), day=7), 200,
                {"yank": dict(item("heron", "2.0"), day=7)})
    yield event("exploited", "feed", "alert", {"day": 7}, 200,
                {"advisory": dict(published, exploited_day=7)}, "old")
    settings = {"criticality": 4, "windows": [0, 4]}
    yield event("changes", "ops", "change", dict(settings, day=7), 200,
                {"deployment": dict(deployed, **settings)}, "A")
    yield event("scans", "scanner", "late", scan, 409, "stale_time", "A")
    for role, principal in (("feed", {"role": "feed"}), ("scanner", {"role": "scanner"}),
                            ("east", {"team_id": "E"})):
        payload = dict(principal, day=7)
        yield event("tokens", "ops", "rotate-" + role, dict(payload, token=role + "2"),
                    200, {"token": payload})


def stage_two_archive(case, trace, inherited=None):
    older = [canonical(RESET), *(record for _, _, record in inherited or [])]
    records = [*older, b"!2", *(record for _, _, record in trace)]
    sibling = Path(__file__).resolve().parents[1] / "stage-2"
    if not (sibling / "server.py").is_file():
        return legacy_archive(records, "exposure/2")
    with tempfile.TemporaryDirectory() as directory:
        previous = Service(directory, sibling)
        try:
            previous.restart()
            if inherited:
                case.assertEqual(previous.request("/_test/import", None, legacy_archive(older)), (204, None))
            else:
                case.assertEqual(previous.request("/_test/reset", None, RESET), (204, None))
            for args, expected, _ in trace:
                code, _, data = previous.exchange(*args)
                case.assertEqual((code, data), expected, (args[0], args[3]))
            code, archive = previous.request("/_test/export", None)
            case.assertEqual(code, 200)
            case.assertEqual(archive["format"], "exposure/2")
            raw = b"".join(zlib.decompress(base64.b64decode(b)) for b in archive["blocks"])
            case.assertEqual(raw, b"".join(r + b"\n" for r in records))
            return archive
        finally:
            previous.stop()


class StageTwoUpgradeTests(ApiCase):
    def retry(self, trace):
        for (path, token, body, key), expected, _ in trace:
            active = token + "2" if token in ("feed", "scanner", "east") else token
            code, _, data = self.server.exchange(path, active, body, key)
            self.assertEqual((code, data), expected, (path, key))

    def check_floor(self, day):
        for path in ("/exposures", "/summary", "/deployments/A"):
            self.call(f"{path}?as_of={day - 1}", status="validation_failed")
            self.call(f"{path}?as_of={day}")

    def test_floor_same_day_writes_and_wire_receipts_survive_two_transfers(self):
        trace = list(stage_two_trace())
        self.call("/_test/import", None, stage_two_archive(self, trace), status=204)
        self.server.restart()  # An import alone must persist the schema boundary.
        self.check_floor(7)
        self.retry(trace)
        self.call("/deployments/A?as_of=7", "east", status="unauthenticated")
        self.call("/deployments/A?as_of=7", "east2")
        self.call("/releases", "feed2", dict(item("heron", "1.0"), day=0, requires=[]),
                  key="old-0", status="idempotency_key_reuse")
        row = dict(item("heron", "1"), deployment_id="A", advisory_id="old", opened_day=1,
                   fix_by=8, exploited=True, overdue=False, via=["p"], accepted_until=None)
        self.call("/exposures?as_of=7", expected={"exposures": [row], "has_more": False})
        self.call("/summary?as_of=7", expected={"day": 7, "open_exposures": 1, "overdue": 0,
                                               "exploited_open": 1, "risk": 3800})
        current = self.call("/deployments/A")["deployment"]
        client = item("heron", "1.dev0", "app")
        req = {"package": "p", "range": {"introduced": "1", "fixed": "2"}}
        added = dict(client, day=7, requires=[req])
        self.call("/releases", "feed2", added, key="new-root", status=201, expected={"release": added})
        scan = {"day": 7, "packages": [dict(client, version="0!1.0.dev0"), *current["packages"]]}
        on_seven = self.report_new(scan)
        self.call("/deployments/A/changes", "ops", {"day": 8, "criticality": 1, "windows": [0]})
        self.call("/deployments/A/scans", "scanner2", {"day": 10, "packages": [item("heron", "2")]})
        self.call("/exposures", expected={"exposures": [], "has_more": False})
        archive = self.call("/_test/export", None)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/summary?as_of=0")
        self.call("/_test/import", None, archive, status=204)
        self.server.restart()
        self.check_floor(7)
        self.retry(trace)
        self.call("/releases", "feed2", added, key="new-root", status=201, expected={"release": added})
        self.same(self.report_new(scan), on_seven)
        self.call("/deployments/A?as_of=7", "east2", expected=on_seven)
        self.call("/exposures?as_of=7", "east2", expected={
            "exposures": [dict(row, via=["app"])], "has_more": False})
        for day, risk, overdue in [(7, 3800, 0), (8, 950, 0), (9, 4750, 1)]:
            self.call(f"/summary?as_of={day}", expected={
                "day": day, "risk": risk, "open_exposures": 1, "exploited_open": 1, "overdue": overdue})
        self.same(self.call("/_test/export", None), archive)

    def report_new(self, scan):
        return self.call("/deployments/A/scans", "scanner2", scan, key="new-scan")

    def test_two_legacy_shapes_in_one_stage_two_document(self):
        inherited = list(legacy_trace())
        body = dict(item("wren", "1.0.0"), day=11)
        second = [(("/releases", "feed2", body, "wren-old"), (201, canonical({"release": body})),
                   canonical(["releases", None, "wren-old", body]))]
        archive = stage_two_archive(self, second, inherited)
        self.call("/_test/import", None, archive, status=204)
        self.check_floor(11)
        self.retry(inherited + second)
        new = dict(body, version="1.0.1", day=12)
        self.call("/releases", "feed2", new, key="wren-new", status=201,
                  expected={"release": dict(new, requires=[])})
        self.call("/_test/import", None, self.call("/_test/export", None), status=204)
        self.server.restart()
        self.check_floor(11)
        self.retry(inherited + second)
        self.call("/releases", "feed2", new, key="wren-new", status=201,
                  expected={"release": dict(new, requires=[])})

    def test_correct_checksum_cannot_make_a_stage_three_request_legacy(self):
        release = dict(item("heron", "1.0"), requires=[], day=0)
        fake = canonical(["releases", None, "invalid", release])
        self.call("/deployments/A/changes", "ops", {"day": 5, "criticality": 5})
        original = self.call("/_test/export", None)
        for tail in ([b"!2", fake], [b"!2", b"!2"], [b"!2", b"!3"]):
            bad = legacy_archive([canonical(RESET), *tail], "exposure/2")
            self.call("/_test/import", None, bad, status="validation_failed")
            self.same(self.call("/_test/export", None), original)
        self.server.restart()
        self.same(self.call("/_test/export", None), original)
        self.call("/summary?as_of=0")


if __name__ == "__main__":
    unittest.main()
