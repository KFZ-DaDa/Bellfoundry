"""Stage 3 -> 4 upgrade through HTTP, including historical response bytes.

In the workshop the frozen stage 3 service must generate the exact document.
A standalone stage 4 checkout can reproduce it from these small command records.
The fixture is independent of stage 4's storage, replay and projection code.
"""

from pathlib import Path
import tempfile
import unittest

from test_contract import ApiCase, RESET, Service, advisory
from test_gauge_ecosystems import item
from test_gauge_history import requirement
from test_gauge_migration import canonical, legacy_archive
from test_gauge_upgrade import stage_two_trace


LIB = item("heron", "1", "lib")
APP = item("heron", "3", "agent")
TARGET = item("heron", "2.0", "lib")


def trace():
    """Each entry holds the original request, immutable reply and journal line."""
    def event(op, key, body, status, reply, ident=None, command=None):
        path = "/" + op
        if op == "exploited":
            path = f"/advisories/{ident}/{op}"
        if op in ("changes", "scans"):
            path = f"/deployments/{ident}/{op}"
        role = {"tokens": "ops", "changes": "ops", "plans": "ops", "scans": "scanner"}.get(op, "feed")
        if isinstance(reply, str):
            reply = {"error": {"code": reply, "message": reply.replace("_", " ")}}
        record = command or canonical([op, ident, key, body])
        return (path, role, body, key), (status, canonical(reply)), record

    for i, package in enumerate([dict(LIB, version="1.0"), TARGET, dict(APP, version="3.0")]):
        body = dict(package, day=0)
        if i == 2:
            body["requires"] = [requirement("lib", "1", "3")]
        release = dict(body, requires=body.get("requires", []))
        yield event("releases", f"v{i}", body, 201, {"release": release})
    issued = {}
    for aid, severity in (("late", 39), ("old", 90)):
        issue = dict(advisory(aid, "lib", severity, (None, "2")), day=1, ecosystem="heron")
        wire = dict(issue, published_day=1, exploited_day=None)
        del wire["day"]
        issued[aid] = wire
        yield event("advisories", aid, issue, 201, {"advisory": wire})

    dep = dict(RESET["deployments"][0], last_scan_day=2, packages=[APP, LIB])
    yield event("scans", "old scan", dict(day=2, packages=[LIB, APP]), 200, {"deployment": dep},
                "A", b"SA 2 40004002,1,3 old scan")
    dep = dict(dep, last_scan_day=5, packages=[LIB])
    yield event("scans", "again", dict(day=5, packages=[LIB]), 200, {"deployment": dep},
                "A", b"SA 5 c000 again")
    yield event("exploited", "flag", dict(day=5), 200,
                {"advisory": dict(issued["old"], exploited_day=5)}, "old")
    yield event("exploited", "twice", dict(day=6), 409, "already_exploited", "old")
    yield event("scans", "denied", dict(day=3, packages=[]), 409, "stale_time", "A")
    schedule = dict(day=7, slots=2)
    plan = dict(schedule, upgrades=[dict(TARGET, deployment_id="A")])
    yield event("plans", "plan", schedule, 201, {"plan": plan},
                command=canonical(["plan", None, "plan", schedule, "00000001"]))
    settings = dict(criticality=4, windows=[0, 6])
    yield event("changes", "edit", dict(settings, day=12), 200, {"deployment": dict(dep, **settings)}, "A")
    for who in ("feed", "scanner"):
        role = dict(role=who, day=12)
        yield event("tokens", "rotate-" + who, dict(role, token=who + "2"), 200, {"token": role})
    # A denied request must not raise either floor or the service clock.
    yield event("scans", "future", dict(day=99, packages=[dict(LIB, version="9")]),
                409, "unknown_release", "A")


def document(case, records, start=None):
    """Check a readable fixture against the actual previous HTTP service when present."""
    prefix = [canonical(RESET), b"!2", *(record for _, _, record in start or [])]
    expected = legacy_archive([*prefix, b"!3", *(record for _, _, record in records)], "exposure/3")
    sibling = Path(__file__).resolve().parents[1] / "stage-3"
    if not (sibling / "server.py").is_file():
        return expected
    with tempfile.TemporaryDirectory() as directory:
        old = Service(directory, sibling)
        try:
            old.restart()
            if start:
                initial = old.request("/_test/import", None, legacy_archive(prefix, "exposure/2"))
            else:
                initial = old.request("/_test/reset", None, RESET)
            case.assertEqual(initial, (204, None))
            rotated = {}
            for (path, caller, body, key), receipt, _ in records:
                status, _, wire = old.exchange(path, rotated.get(caller, caller), body, key)
                case.assertEqual((status, wire), receipt, key)
                if path == "/tokens" and "role" in body:
                    rotated[body["role"]] = body["token"]
            status, archive = old.request("/_test/export", None)
            case.assertEqual(status, 200)
            case.assertEqual(archive, expected)
            return archive
        finally:
            old.stop()


class StageThreeTransferTests(ApiCase):
    def repeat(self, records):
        for (path, role, body, key), receipt, _ in records:
            token = role + "2" if role in ("feed", "scanner", "east") else role
            status, _, wire = self.server.exchange(path, token, body, key)
            self.assertEqual((status, wire), receipt, key)

    def test_separate_floors_old_replies_and_changed_history(self):
        records = list(trace())
        self.call("/_test/import", None, document(self, records), status=204)
        self.server.restart()
        self.repeat(records)
        self.call("/summary", expected=dict(day=12, open_exposures=2, exploited_open=1,
                                            overdue=1, risk=18156))
        self.call("/deployments/A?as_of=2", "east", expected={"deployment": dict(
            RESET["deployments"][0], last_scan_day=2, packages=[APP, LIB])})
        initial = self.call("/advisories/late")["advisory"]
        self.assertIsNone(initial["amended_day"])
        self.assertIsNone(initial["withdrawn_day"])
        self.call("/deployments/A/scans", "scanner2", dict(day=11, packages=[]), status="stale_time")
        self.call("/advisories/old/exploited", "feed2", dict(day=5, since=5), key="flag",
                  status="idempotency_key_reuse")
        self.call("/acceptances", "east", dict(day=12, deployment_id="A", advisory_id="old", until=14),
                  key="carry", status=201)
        later = self.call("/deployments/A/scans", "scanner2", dict(day=13, packages=[TARGET]))
        self.call("/advisories/late/exploited", "feed2", dict(day=14, since=2),
                  expected={"advisory": dict(initial, exploited_day=2)})
        # Backfills right on the migration floor. Their receipts describe day 13.
        for key, packages in (("gap", []), ("return", [LIB, APP])):
            self.call("/deployments/A/scans", "scanner2", dict(day=12, packages=packages),
                      key=key, expected=later)
        self.call("/advisories/old/amendments", "feed2", dict(
            day=14, severity=100, ranges=[dict(introduced=None, fixed=None)]))
        self.call("/deployments/A/changes", "ops", dict(day=15, criticality=5))
        archive = self.call("/_test/export", None)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/summary?as_of=0&known=0")
        self.call("/_test/import", None, archive, status=204)
        self.server.restart()
        self.repeat(records)
        for key, packages in (("gap", []), ("return", [LIB, APP])):
            self.call("/deployments/A/scans", "scanner2", dict(day=12, packages=packages),
                      key=key, expected=later)
        for path in ("/summary", "/exposures"):
            self.call(path + "?as_of=2&known=11", status="validation_failed")
            self.call(path + "?as_of=2&known=12")
        before = dict(day=2, open_exposures=2, exploited_open=0, overdue=0, risk=258)
        self.call("/summary?as_of=2&known=13", expected=before)
        self.call("/summary?as_of=2", expected=dict(before, exploited_open=1, risk=960))
        self.call("/summary?as_of=12&known=12", expected=dict(
            day=12, open_exposures=2, exploited_open=1, overdue=0, risk=156))
        self.call("/summary?as_of=12&known=14", expected=dict(
            day=12, open_exposures=2, exploited_open=2, overdue=0, risk=1560))
        for known, opened, via in ((12, 2, "lib"), (13, 2, "lib"), (14, 12, "agent")):
            rows = self.call(f"/exposures?as_of=12&known={known}")["exposures"]
            self.same([(r["advisory_id"], r["opened_day"], r["via"], r["accepted_until"]) for r in rows],
                      [("late", opened, [via], None), ("old", opened, [via], 14)])
        self.call("/summary?as_of=14", expected=dict(
            day=14, open_exposures=1, overdue=0, exploited_open=1, risk=0))
        self.call("/summary", expected=dict(day=15, open_exposures=1, overdue=0, exploited_open=1, risk=5000))
        self.same(self.call("/_test/export", None), archive)
        self.call("/deployments/A/scans", "scanner2", dict(day=11, packages=[]), status="stale_time")

    def test_nested_stage_two_preserves_different_as_of_and_known_floors(self):
        older = list(stage_two_trace())
        body = dict(day=12, slots=0)
        plan = dict(body, upgrades=[])
        entry = (("/plans", "ops", body, "stage-three"), (201, canonical({"plan": plan})),
                 canonical(["plan", None, "stage-three", body, ""]))
        archive = document(self, [entry], older)
        self.call("/_test/import", None, archive, status=204)
        self.call("/_test/import", None, self.call("/_test/export", None), status=204)
        self.server.restart()
        self.repeat([*older, entry])
        self.call("/summary?as_of=6&known=12", status="validation_failed")
        self.call("/summary?as_of=7&known=11", status="validation_failed")
        self.call("/summary?as_of=7&known=12", expected=dict(
            day=7, open_exposures=1, exploited_open=1, overdue=0, risk=3800))
        self.call("/deployments/A/scans", "scanner2", dict(day=11, packages=[]), status="stale_time")
        self.call("/deployments/A/scans", "scanner2", dict(day=12, packages=[]))
        self.call("/summary?as_of=12&known=12", expected=dict(
            day=12, open_exposures=0, exploited_open=0, overdue=0, risk=0))

    def test_invalid_legacy_history_is_atomic_with_a_valid_checksum(self):
        records = [canonical(RESET), b"!2", b"!3", *(record for _, _, record in trace())]
        self.release("sentinel", "1.0.0", 12)
        self.report("A", dict(day=11, packages=[]))
        valid = self.call("/_test/export", None)
        for alien in (b"SA 11  stale", b"!3", b"!4",
                      canonical(["exploited", "late", "bad", dict(day=12, since=1)]),
                      canonical(["amendments", "old", "bad", dict(day=12, severity=77)]),
                      canonical(["withdrawal", "old", "bad", dict(day=12)]),
                      canonical(["acceptances", "E", "bad",
                                 dict(day=12, deployment_id="A", advisory_id="old", until=12)])):
            invalid = legacy_archive([*records, alien], "exposure/3")
            self.call("/_test/import", None, invalid, status="validation_failed")
            self.same(self.call("/_test/export", None), valid)
        self.server.restart()
        self.same(self.call("/_test/export", None), valid)


if __name__ == "__main__":
    unittest.main()
