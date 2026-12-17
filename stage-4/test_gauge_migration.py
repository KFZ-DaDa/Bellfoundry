"""Cross-version transfer, including historical *wire* replies.

The small, readable exposure/1 fixture also works in a standalone stage 4
checkout. In the workshop, run the same trace against the frozen sibling
service in a temporary directory and use its real export for the upgrade.
"""

import base64
from hashlib import sha256
import json
from pathlib import Path
import tempfile
import unittest
import zlib

from test_contract import ApiCase, RESET, Service, advisory, scan


def canonical(value):
    return json.dumps(value, separators=(",", ":"), sort_keys=True).encode()


def legacy_archive(records, format_name="exposure/1"):
    raw, size = b"".join(r + b"\n" for r in records), 256 * 1024
    blocks = [base64.b64encode(zlib.compress(raw[i:i + size], 3))
              for i in range(0, len(raw), size)]
    return {"format": format_name, "blocks": [block.decode("ascii") for block in blocks],
            "sha256": sha256(b"\n".join([format_name.encode(), *blocks])).hexdigest()}


def legacy_trace():
    """Yield request paths, expected answers and matching stage 1 command bytes."""
    reset, a2 = RESET["deployments"][0], RESET["deployments"][2]
    first = scan(0, ("z", "0.0.1"), ("p", "1.0.0"))
    installed = sorted(first["packages"], key=lambda p: p["package"])
    old = dict(reset, last_scan_day=0, packages=installed)
    changed = dict(old, criticality=5, windows=[0, 1])
    issue = dict(advisory("adv", "p", 90, (None, "1.0.1")), day=1)
    published = dict(issue, published_day=1, exploited_day=None)
    del published["day"]
    plan = {"day": 7, "slots": 2}

    def event(op, key, body, status, response, ident=None, record=None):
        path = "/" + op
        if op in ("scans", "changes"):
            path = f"/deployments/{ident}/{op}"
        if op == "exploited":
            path = f"/advisories/{ident}/exploited"
        role = {"scans": "scanner", "plans": "ops", "changes": "ops", "tokens": "ops"}.get(op, "feed")
        if isinstance(response, str):
            response = {"error": {"code": response, "message": response.replace("_", " ")}}
        return (path, role, body, key), (status, canonical(response)), record or canonical([op, ident, key, body])

    yield event("scans", "refused", first, 409, "unknown_release", "A")
    for i, (package, version) in enumerate([("p", "1.0.0"), ("z", "0.0.1"), ("p", "1.0.1")]):
        release = {"package": package, "version": version, "day": 0}
        yield event("releases", f"r{i}", release, 201, {"release": release})
    yield event("releases", "duplicate", dict(release, day=99), 409, "already_released")
    yield event("scans", "scan with spaces", first, 200, {"deployment": old}, "A",
                b"SA 0 00010000 scan with spaces")
    yield event("advisories", "published", issue, 201, {"advisory": published})
    yield event("exploited", "flag", {"day": 1}, 200,
                {"advisory": dict(published, exploited_day=1)}, "adv")
    yield event("exploited", "again", {"day": 1}, 409, "already_exploited", "adv")
    yield event("changes", "r0", {"day": 2, "criticality": 5, "windows": [0, 1]},
                200, {"deployment": changed}, "A")
    yield event("scans", "later", dict(first, day=2), 200,
                {"deployment": dict(changed, last_scan_day=2)}, "A", b"SA 2 00010000 later")
    yield event("scans", "empty", scan(2), 200, {"deployment": dict(a2, packages=[], last_scan_day=2)},
                "A.", b"SA. 2  empty")
    yield event("scans", "stale", first, 409, "stale_time", "A")
    yield event("plans", "sched", plan, 201, {"plan": dict(plan, upgrades=[
        {"deployment_id": "A", "package": "p", "version": "1.0.1"}])},
        record=canonical(["plan", None, "sched", plan, [["A", 2]]]))
    yield event("plans", "twice", plan, 409, "already_planned")
    yield event("tokens", "unknown", {"day": 7, "team_id": "absent", "token": "x"}, 404, "not_found")
    for who, target in [("feed", {"role": "feed"}), ("scanner", {"role": "scanner"}),
                        ("east", {"team_id": "E"})]:
        yield event("tokens", "rotate-" + who, dict(target, day=7, token=who + "2"),
                    200, {"token": dict(target, day=7)})
    yield event("tokens", "used", {"day": 7, "team_id": "W", "token": "east"}, 409, "token_taken")


def snapshot(case, trace):
    records = [canonical(RESET), *(record for _, _, record in trace)]
    sibling = Path(__file__).resolve().parents[1] / "stage-1"
    if not (sibling / "server.py").is_file():
        return legacy_archive(records)
    with tempfile.TemporaryDirectory() as directory:
        service = Service(directory, sibling)
        try:
            service.restart()
            case.assertEqual(service.request("/_test/reset", None, RESET), (204, None))
            for args, expected, _ in trace:
                code, _, raw = service.exchange(*args)
                case.assertEqual((code, raw), expected, (args[0], args[3]))
            status, archive = service.request("/_test/export", None)
            case.assertEqual(status, 200)
            raw = b"".join(zlib.decompress(base64.b64decode(block)) for block in archive["blocks"])
            case.assertEqual(raw, b"".join(record + b"\n" for record in records))
            return archive
        finally:
            service.stop()


class MigrationTests(ApiCase):
    def test_legacy_scan_spanning_archive_blocks_keeps_its_reply(self):
        records = [canonical(RESET), *(r for _, _, r in legacy_trace())]
        keys = [f"across block {i:04}".ljust(200, ".") for i in range(1350)]
        size_before = sum(len(r) + 1 for r in records)
        for key in keys:
            records.append(b"SA 7 00010000 " + key.encode())
        split = (256 * 1024 - size_before) // (len(records[-1]) + 1)
        archive = legacy_archive(records)
        self.assertEqual(len(archive["blocks"]), 2)
        self.call("/_test/import", None, archive, status=204)
        body = scan(7, ("z", "0.0.1"), ("p", "1.0.0"))
        new = self.call("/deployments/A/scans", "scanner2", body, key="after-boundary")
        packages = new["deployment"]["packages"]
        self.assertEqual([p["ecosystem"] for p in packages], ["plain", "plain"])
        combined = self.call("/_test/export", None)
        self.call("/_test/import", None, combined, status=204)
        self.server.restart()
        old = {"deployment": dict(new["deployment"], packages=body["packages"][::-1])}
        for key in (keys[0], keys[split], keys[-1]):
            self.call("/deployments/A/scans", "scanner2", body, key=key, expected=old)
        self.call("/deployments/A/scans", "scanner2", body, key="after-boundary", expected=new)

    def test_historical_receipts_survive_new_events_and_second_transfer(self):
        trace = list(legacy_trace())
        archive = snapshot(self, trace)
        self.call("/_test/import", None, archive, status=204)

        def retry():
            for (path, caller, body, key), expected, _ in trace:
                token = caller + "2" if caller in ("scanner", "feed") else caller
                code, _, raw = self.server.exchange(path, token, body, key)
                self.assertEqual((code, raw), expected, (path, key))

        retry()
        self.call("/plans", "ops", {"day": 7, "slots": 1}, status="already_planned")
        self.call("/deployments/A", "east", status="unauthenticated")
        self.call("/tokens", "ops", {"team_id": "W", "token": "east", "day": 7}, status="token_taken")
        self.call("/summary", expected={"day": 7, "risk": 4500, "open_exposures": 1,
                                        "overdue": 0, "exploited_open": 1})
        self.same(self.call("/advisories/adv")["advisory"]["ecosystem"], "plain")
        plain = {"ecosystem": "plain", "package": "p", "version": "1.0.0"}
        self.call("/deployments/A", "east2", expected={"deployment": dict(
            RESET["deployments"][0], criticality=5, windows=[0, 1], last_scan_day=2,
            packages=[plain, dict(plain, package="z", version="0.0.1")])})
        self.call("/exposures?ecosystem=plain", "east2", expected={"has_more": False, "exposures": [
            dict(plain, deployment_id="A", advisory_id="adv", opened_day=1,
                 fix_by=8, overdue=False, exploited=True, via=["p"], accepted_until=None)]})
        # Semantic defaults do not rewrite the body that owns an old key.
        self.call("/releases", "feed2", dict(plain, day=0), key="r0", status="idempotency_key_reuse")
        self.call("/deployments/A/scans", "scanner2", {"day": 0, "packages": [
            {"package": "z", "version": "0.0.1"}, plain]}, key="scan with spaces",
            status="idempotency_key_reuse")
        # Kill before appending any successful new-style package operation.
        self.server.restart()
        retry()
        self.call("/yanks", "feed2", {"package": "p", "version": "1.0.1", "day": 8},
                  expected={"yank": dict(plain, day=8, version="1.0.1")})
        self.call("/freezes", "east2", {"deployment_id": "A", "from": 14, "until": 14, "day": 8},
                  status=201)
        heron = {"ecosystem": "heron", "package": "p", "version": "1.0"}
        for version in ("1", "2.0"):
            self.call("/releases", "feed2", dict(heron, version=version, day=8), status=201)
        self.call("/advisories", "feed2", dict(advisory("second", "p", 89, ("1", "2")),
                                               ecosystem="heron", day=8), status=201)
        new_scan = {"packages": [plain, heron], "day": 9}
        result = self.call("/deployments/A/scans", "scanner2", new_scan, key="modern")
        self.same(result["deployment"]["packages"], [heron, plain])
        self.call("/summary", expected={"day": 9, "risk": 22945, "open_exposures": 2,
                                        "overdue": 1, "exploited_open": 1})
        combined = self.call("/_test/export", None)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/_test/import", None, combined, status=204)
        self.server.restart()
        retry()
        self.call("/deployments/A/scans", "scanner2", new_scan, key="modern", expected=result)
        self.call("/deployments/A", "east2", expected=result)
        self.call("/plans", "ops", {"day": 14, "slots": 10}, status=201,
                  expected={"plan": {"day": 14, "slots": 10, "upgrades": []}})
        self.call("/plans", "ops", {"day": 15, "slots": 10}, status=201,
                  expected={"plan": {"day": 15, "slots": 10, "upgrades": [
                      dict(heron, version="2.0", deployment_id="A")]}})
        retry()

    def test_impossible_legacy_document_is_atomic_even_with_correct_checksum(self):
        records = [canonical(RESET), *(r for _, _, r in legacy_trace())]
        self.release("sentinel", "1.0.0", 12)
        good = self.call("/_test/export", None)
        for changed in (records + [b"SA 7 ffff unknown"],
                        [records[0], canonical(["releases", None, "alien",
                         {"day": 0, "package": "p", "version": "1.0.0", "ecosystem": "wren"}])],
                        records + [canonical(["plan", None, "other", {"day": 14, "slots": 2}, []])]):
            self.call("/_test/import", None, legacy_archive(changed), status="validation_failed")
            self.same(self.call("/_test/export", None), good)
        self.server.restart()
        self.same(self.call("/_test/export", None), good)


if __name__ == "__main__":
    unittest.main()
