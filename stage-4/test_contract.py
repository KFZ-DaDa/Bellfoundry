"""Inherited service contract through the stage 4 HTTP interface.

Run from this directory with python -B -m unittest -v test_contract.
The service runs in a private temporary directory. No existing server is used.

Evidence map
  §§1, 3, 8–11    range boundaries, continuous exposure histories, exact weights,
                  pagination and exhaustive legal plans on small fleets
  §§4–8, 12       error precedence, visibility, key ownership and immutable replies
  §§2, 12–13      concurrent writers, abrupt process death, reset and transfer
  §14             policy choices are free within §§1 and 10

The test_gauge modules extend this map with ecosystem orders, shared slots,
yanks, freezes, stage 1 transfer and an optional isolated browser exercise.
"""

from concurrent.futures import ThreadPoolExecutor
from http.client import HTTPConnection, HTTPException
from itertools import count, product
import json
import os
from pathlib import Path
import shutil
import socket
import subprocess
import sys
import tempfile
from threading import Barrier
import time
import unittest
from urllib.parse import urlencode


RESET = {
    "teams": [{"team_id": "E", "token": "east"}, {"team_id": "W", "token": "west"}],
    "deployments": [
        {"deployment_id": "A", "team_id": "E", "criticality": 2, "windows": [0, 2]},
        {"deployment_id": "A-", "team_id": "W", "criticality": 5, "windows": [1]},
        {"deployment_id": "A.", "team_id": "E", "criticality": 1, "windows": [0, 1]},
        {"deployment_id": "z:2", "team_id": "W", "criticality": 3, "windows": [2]},
    ],
    "feed_token": "feed", "scanner_token": "scanner", "ops_token": "ops",
}
AUTO = object()
ERRORS = {
    "unauthenticated": 401, "forbidden": 403, "not_found": 404,
    "validation_failed": 422,
}


def scan(day, *pairs):
    return {"day": day, "packages": [{"package": p, "version": v} for p, v in pairs]}


def advisory(ident, package, severity, *intervals):
    return {"advisory_id": ident, "package": package, "severity": severity,
            "likelihood": 0, "day": 0,
            "ranges": [{"introduced": a, "fixed": b} for a, b in intervals]}


def matches(version, advisory_body):
    # A fixed width encoding orders version components numerically.
    def value(v):
        return "".join(part.zfill(9) for part in v.split("."))

    v = value(version)
    return any((r["introduced"] is None or value(r["introduced"]) <= v)
               and (r["fixed"] is None or v < value(r["fixed"]))
               for r in advisory_body["ranges"])


def legal_plans(day, slots, windows, runs, releases, advisories):
    """Enumerate, including upgrades without a benefit as permitted by §1."""
    choices = []
    can_close = set()
    for (dep, pkg), current in runs.items():
        if day % 7 not in windows[dep]:
            continue
        newer = [v for v in releases[pkg]
                 if list(map(int, v.split("."))) > list(map(int, current.split(".")))]
        choices.append([None] + [(dep, pkg, target) for target in newer])
        if any(matches(current, a) and not matches(target, a)
               for a in advisories if a["package"] == pkg for target in newer):
            can_close.add((dep, pkg))
    for candidate in product(*choices):
        chosen = frozenset(item for item in candidate if item)
        if len(chosen) == slots or (len(chosen) < slots and
                                    can_close <= {item[:2] for item in chosen}):
            yield chosen


class OracleTests(unittest.TestCase):
    def test_only_intermediate_version_can_close(self):
        a = advisory("gap", "pkg", 0, (None, "1.10.0"), ("2.0.0", None))
        args = ({"A": [0], "B": [1]}, {("A", "pkg"): "1.9.0", ("B", "pkg"): "1.9.0"},
                {"pkg": ["1.9.0", "2.0.0", "1.10.0", "1.8.0"]}, [a])
        # Omitting A, selecting B, downgrading or choosing both A targets fails.
        self.assertEqual(set(legal_plans(7, 2, *args)), {
            frozenset({("A", "pkg", "1.10.0")}), frozenset({("A", "pkg", "2.0.0")})})
        self.assertEqual(list(legal_plans(7, 0, *args)), [frozenset()])


class Service:
    def __init__(self, directory, source_root=Path(__file__).parent):
        self.directory = directory
        self.process = None
        for source in [*source_root.glob("*.py"), *source_root.glob("dashboard.html")]:
            if not source.name.startswith("test_"):
                shutil.copyfile(source, Path(directory, source.name))

    def stop(self):
        if self.process is not None:
            if self.process.poll() is None:
                self.process.kill()
            self.process.wait(timeout=10)
            self.process = None

    def restart(self):
        self.stop()
        with socket.socket() as sock:
            sock.bind(("127.0.0.1", 0))
            self.port = sock.getsockname()[1]
        self.process = subprocess.Popen(
            [sys.executable, "-B", "server.py"], cwd=self.directory,
            env=dict(os.environ, PORT=str(self.port), EXPOSURE_BIND="127.0.0.1",
                     EXPOSURE_DB="checks.sqlite3"),
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL,
        )
        deadline = time.monotonic() + 60
        while time.monotonic() < deadline:
            if self.process.poll() is not None:
                raise RuntimeError(f"server exited during startup ({self.process.returncode})")
            try:
                if self.request("/health", None)[0] == 200:
                    return
            except (OSError, HTTPException):
                pass
            time.sleep(0.03)
        raise TimeoutError("no healthy response within 60s")

    def exchange(self, path, token="ops", body=None, key=None):
        headers = {}
        if token is not None:
            headers["Authorization"] = "Bearer " + token
        if key is not None:
            headers["Idempotency-Key"] = key
        method = "GET" if body is None else "POST"
        if method == "POST":
            headers["Content-Type"] = "application/json"
            if not isinstance(body, bytes):
                body = json.dumps(body, allow_nan=False).encode()
        conn = HTTPConnection("127.0.0.1", self.port, timeout=10)
        try:
            conn.request(method, path, body, headers)
            response = conn.getresponse()
            return response.status, response.getheader("Content-Type"), response.read()
        finally:
            conn.close()

    def request(self, path, token="ops", body=None, key=None):
        status, _, payload = self.exchange(path, token, body, key)
        return status, (json.loads(payload) if payload and path != "/health" else None)


class ApiCase(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        directory = tempfile.TemporaryDirectory()
        cls.addClassCleanup(directory.cleanup)
        cls.server = Service(directory.name)
        cls.addClassCleanup(cls.server.stop)
        cls.server.restart()

    def setUp(self):
        self.serial = count()
        self.call("/_test/reset", None, RESET, status=204)

    def same(self, got, expected):
        # Python equality alone would accept True in place of the integer 1.
        self.assertEqual(json.dumps(got, sort_keys=True), json.dumps(expected, sort_keys=True))

    def call(self, path, token="ops", body=None, *, key=AUTO, status=200, expected=AUTO):
        if key is AUTO:
            key = f"key-{next(self.serial)}" if body is not None and not path.startswith("/_test/") else None
        code, data = self.server.request(path, token, body, key)
        if isinstance(status, str):
            self.assertEqual(code, ERRORS.get(status, 409), path)
            self.assertIsInstance(data["error"]["message"], str)
            self.same(data, {"error": {"code": status, "message": data["error"]["message"]}})
        else:
            self.assertEqual(code, status, path)
        if expected is not AUTO:
            self.same(data, expected)
        return data

    def release(self, pkg, version, day=0, **kwargs):
        body = {"package": pkg, "version": version, "day": day}
        self.call("/releases", "feed", body, status=201,
                  expected={"release": dict(body, ecosystem="plain", requires=[])}, **kwargs)

    def publish(self, body, **kwargs):
        wire = dict(body)
        wire.setdefault("ecosystem", "plain")
        wire["published_day"] = wire.pop("day")
        wire.update(exploited_day=None, amended_day=None, withdrawn_day=None)
        return self.call("/advisories", "feed", body, status=201, expected={"advisory": wire}, **kwargs)

    def report(self, dep, body, **kwargs):
        return self.call(f"/deployments/{dep}/scans", "scanner", body, **kwargs)


class ContractTests(ApiCase):
    def test_first_failure_and_clock(self):
        bad = b'{"day":'
        for path, caller, wrong in [
            ("/deployments/none/scans", "scanner", "ops"),
            ("/deployments/none/changes", "ops", "scanner"),
            ("/advisories/none/exploited", "feed", "ops"),
        ]:
            for token, outcome in [(None, "unauthenticated"), ("missing", "unauthenticated"),
                                   (wrong, "forbidden"), (caller, "not_found")]:
                self.call(path, token, bad, key=None, status=outcome)
        for path, who in [("/summary", "east"), ("/exposures", "scanner"),
                          ("/deployments/A", "feed"), ("/advisories/none", "west")]:
            self.call(path, who, status="forbidden")
        self.call("/deployments/A-", "east", status="not_found")
        self.call("/exposures?deployment_id=A-", "east", status="not_found")
        self.call("/exposures?deployment_id=none", status="not_found")
        self.call("/deployments/A", "east", expected={
            "deployment": dict(RESET["deployments"][0], packages=[], last_scan_day=None)})
        key = "k" * 200
        self.release("p", "0.0.0", 3, key=key)
        stale = {"package": "p", "version": "0.0.0", "day": 2}
        for invalid in (None, "", key + "x"):
            self.call("/releases", "feed", stale, key=invalid, status="validation_failed")
        self.call("/releases", "feed", bad, key=key, status="validation_failed")
        self.call("/releases", "feed", stale, key=key, status="idempotency_key_reuse")
        self.call("/releases", "feed", stale, status="stale_time")
        self.call("/releases", "feed", dict(stale, day=100), status="already_released")
        self.call("/tokens", "ops", {"day": 2, "team_id": "none", "token": "new"}, status="stale_time")
        self.call("/tokens", "ops", {"day": 100, "team_id": "none", "token": "new"}, status="not_found")
        self.call("/summary", expected={"day": 3, "open_exposures": 0, "overdue": 0,
                                        "exploited_open": 0, "risk": 0})

    def test_rejected_bodies_are_atomic(self):
        package = "9" + "-" * 63
        version = "999999999.999999999.999999999"
        self.release(package, version)
        old = self.report("A", scan(1, (package, version)))
        deployment = RESET["deployments"][0]
        for bad in [dict(RESET, teams=RESET["teams"] * 2),
                    dict(RESET, scanner_token="east"), dict(RESET, ops_token=""),
                    dict(RESET, deployments=[deployment, deployment]), dict(RESET, extra=[])] + [
                        dict(RESET, deployments=[dict(deployment, **change)]) for change in (
                            {"team_id": "missing"}, {"windows": []}, {"windows": [0, 0]},
                            {"windows": [True]}, {"windows": [7]}, {"criticality": False},
                            {"criticality": 6}, {"deployment_id": "x/"}, {"unknown": 1})]:
            self.call("/_test/reset", None, bad, status="validation_failed")
        release = {"package": "p", "version": "1.9.0", "day": 10}
        for change in [{"day": True}, {"day": -1}, {"day": 0.5}, {"extra": None},
                       {"package": package + "a"}, {"package": "-p"}, {"package": "p\n"},
                       {"package": "Z"}] + [{"version": v} for v in
                         ("1.9", "1.9.0.0", "1.09.0", "1000000000.0.0", "1.9.0\n", "1.０.0", None)]:
            self.call("/releases", "feed", dict(release, **change), status="validation_failed")
        adv = advisory("a", "p", 70, (None, None))
        for change in [{"severity": 101}, {"likelihood": -1}, {"likelihood": True},
                       {"advisory_id": "a" * 65}, {"ranges": []}, {"ranges": adv["ranges"] * 11},
                       {"ranges": [{"fixed": None}]}, {"ranges": [dict(adv["ranges"][0], extra=0)]},
                       {"ranges": [{"introduced": "1.10.0", "fixed": "1.9.0"}]},
                       {"ranges": [{"introduced": "1.9.0", "fixed": "1.9.0"}]}]:
            self.call("/advisories", "feed", dict(adv, **change), status="validation_failed")
        for path, changes in [
            ("/tokens", [{"team_id": "E", "role": "feed", "token": "x"}, {"role": "ops", "token": "x"},
                         {"token": "x"}, {"team_id": "E", "token": ""}]),
            ("/deployments/A/changes", [{}, {"criticality": 0}, {"windows": [-1]}, {"team_id": "W"}]),
            ("/plans", [{"slots": True}, {"slots": -1}, {"slots": 1001}]),
        ]:
            for change in changes:
                self.call(path, "ops", dict(change, day=10), status="validation_failed")
        self.report("A", scan(11, ("p", "1.0.0"), ("p", "2.0.0")), status="validation_failed")
        self.report("A", {"day": 2, "packages": [dict(release)]}, status="validation_failed")
        self.report("A", scan(12, ("p", "1.0.0")), status="unknown_release")
        self.call("/deployments/A", "east", expected=old)
        self.assertEqual(self.call("/summary")["day"], 1)

    def test_continuous_exposures_and_exact_deadlines(self):
        # A single scan can jump a gap between ranges. Exposure stays open as
        # long as every reported version is affected. Overlaps count once.
        deadlines = {0: 180, 39: 180, 40: 90, 69: 90, 70: 30, 89: 30, 90: 7, 100: 7}
        for severity in deadlines:
            self.publish(advisory(f"a{severity:03}", "p", severity,
                                  (None, "1.10.0"), ("1.9.0", "1.10.0"), ("2.0.0", None)))
        self.call("/advisories/a090/exploited", "feed", {"day": 0})
        for v in ("1.9.0", "1.10.0", "2.0.0"):
            self.release("p", v)
        self.report("A", scan(0, ("p", "1.9.0")))
        self.report("A", scan(4, ("p", "2.0.0")))

        def check(day, opened, criticality):
            rows = []
            risk = 0
            for severity, delay in deadlines.items():
                late = day > opened + delay
                rows.append({"deployment_id": "A", "advisory_id": f"a{severity:03}",
                             "ecosystem": "plain", "package": "p", "via": ["p"],
                             "version": "2.0.0", "opened_day": opened, "accepted_until": None,
                             "fix_by": opened + delay, "exploited": severity == 90, "overdue": late})
                risk += severity * criticality * (10 if severity == 90 else 1) * (5 if late else 1)
            self.call("/exposures", "east", expected={"exposures": rows, "has_more": False})
            self.call("/summary", expected={"day": day, "open_exposures": len(rows),
                                            "overdue": sum(r["overdue"] for r in rows),
                                            "exploited_open": 1, "risk": risk})

        check(4, 0, 2)
        for day in (7, 8, 30, 31, 90, 91):
            self.call("/deployments/A/changes", "ops", {"day": day, "criticality": 5})
            check(day, 0, 5)
        self.report("A", scan(91, ("p", "1.10.0")))
        self.call("/exposures", expected={"exposures": [], "has_more": False})
        self.report("A", scan(91, ("p", "2.0.0")))
        check(91, 91, 5)
        self.report("A", scan(92))
        self.call("/summary", expected={"day": 92, "open_exposures": 0, "exploited_open": 0,
                                        "overdue": 0, "risk": 0})

    def test_cursor_uses_an_ordered_pair_and_filters_before_limiting(self):
        self.release("p", "0.0.0")
        ids = [d["deployment_id"] for d in RESET["deployments"]]
        for dep in reversed(ids):
            self.report(dep, scan(0, ("p", "0.0.0")))
        names = ["B", "B-", "B.", "_"] + [f"a:{i}" for i in range(22)]
        for name in reversed(names):
            self.publish(dict(advisory(name, "p", 99, (None, None)), day=1))
        all_pairs = sorted(product(ids, names))

        def page(token, pairs, **query):
            response = self.call("/exposures" + ("?" + urlencode(query) if query else ""), token)
            limit = query.get("limit", 100)
            rows = [{"deployment_id": dep, "advisory_id": name, "ecosystem": "plain", "package": "p",
                     "version": "0.0.0", "via": ["p"], "opened_day": 1, "fix_by": 8,
                     "exploited": False, "overdue": False, "accepted_until": None}
                    for dep, name in pairs[:limit]]
            self.same(response, {"exposures": rows, "has_more": len(pairs) > limit})

        page("ops", all_pairs)
        page("ops", all_pairs[100:], after="/".join(all_pairs[99]))
        page("ops", all_pairs[1:], after="A/B", limit=500)
        page("ops", [p for p in all_pairs if p > ("A", "B:")], after="A/B:", limit=1)
        page("east", [p for p in all_pairs if p[0] == "A."], after="A-/Z", limit=26)
        page("west", [p for p in all_pairs if p[0] == "z:2"], deployment_id="z:2", limit=27)
        page("east", [], after="zz/zz")
        for query in ("limit=0", "limit=501", "limit=1.2", "after=x", "after=/a", "after=a/a/a"):
            self.call("/exposures?" + query, status="validation_failed")

    def test_exhaustive_small_plans_and_unchanged_scans(self):
        windows = {d["deployment_id"]: d["windows"] for d in RESET["deployments"]}
        releases = {"p": ["2.0.0", "1.9.0", "1.8.0", "1.10.0"], "q": ["0.0.0", "0.0.1"]}
        advisories = [
            advisory("gap", "p", 0, (None, "1.10.0"), ("2.0.0", None)),
            advisory("new", "p", 100, ("1.10.0", "2.0.0")),
            advisory("q1", "q", 90, (None, "0.0.1")),
            advisory("q2", "q", 89, (None, "0.0.1")),
        ]
        runs = {("A", "p"): "1.9.0", ("A", "q"): "0.0.0", ("A-", "p"): "1.9.0",
                ("A.", "q"): "0.0.0", ("z:2", "p"): "2.0.0"}
        for pkg, versions in releases.items():
            for version in versions:
                self.release(pkg, version)
        for a in advisories:
            self.publish(a)
        for dep in windows:
            pairs = [(p, v) for (d, p), v in runs.items() if d == dep]
            response = self.report(dep, scan(0, *reversed(pairs)))
            self.same(response["deployment"]["packages"], [
                {"ecosystem": "plain", "package": p, "version": v} for p, v in sorted(pairs)])
        for day, slots in ((0, 0), (1, 1), (2, 1000), (7, 3), (8, 20)):
            if day == 2:
                windows["A."] = [2, 3]
                self.call("/deployments/A./changes", "ops", {"day": 2, "windows": windows["A."]})
            before = [self.call("/deployments/" + d) for d in windows]
            body = {"day": day, "slots": slots}
            response = self.call("/plans", "ops", body, status=201)
            upgrades = response["plan"]["upgrades"]
            self.same(response, {"plan": dict(body, upgrades=upgrades)})
            self.assertIsInstance(upgrades, list)
            for upgrade in upgrades:
                self.assertEqual(set(upgrade), {"deployment_id", "ecosystem", "package", "version"})
                self.assertEqual(upgrade["ecosystem"], "plain")
            chosen = frozenset((u["deployment_id"], u["package"], u["version"]) for u in upgrades)
            self.assertEqual(len(chosen), len(upgrades))
            self.assertIn(chosen, set(legal_plans(day, slots, windows, runs, releases, advisories)))
            self.call("/plans", "ops", body, status="already_planned")
            self.same([self.call("/deployments/" + d) for d in windows], before)
            for dep, pkg, target in chosen:
                runs[dep, pkg] = target
            for dep in sorted({d for d, _, _ in chosen}):
                self.report(dep, scan(day, *((p, v) for (d, p), v in runs.items() if d == dep)))

    def test_full_receipts_across_rotation_crash_and_transfer(self):
        receipts = []

        def post(path, caller, body, key, status=200):
            result = self.call(path, caller, body, key=key, status=status)
            receipts.append((path, caller, body, key, status, result))
            return result

        path = "/deployments/A/scans"
        first = scan(0, ("p", "1.9.0"))
        refused = post(path, "scanner", first, "shared", "unknown_release")
        post("/releases", "feed", {"package": "p", "version": "1.9.0", "day": 0}, "shared", 201)
        self.call(path, "scanner", first, key="shared", status="unknown_release", expected=refused)
        post(path, "scanner", first, "accept")
        a = advisory("initial", "p", 90, (None, "1.10.0"))
        post("/advisories", "feed", a, "publish", 201)
        post("/advisories/initial/exploited", "feed", {"day": 0}, "flag")
        post("/advisories/initial/exploited", "feed", {"day": 1}, "twice", "already_exploited")
        post("/advisories", "feed", a, "duplicate", "already_exists")
        post("/deployments/A/changes", "ops", {"day": 1, "criticality": 4}, "shared")
        self.release("p", "1.10.0", 1)
        self.report("A", scan(2, ("p", "1.9.0")))
        post("/deployments/A/changes", "ops", {"day": 3, "criticality": 5}, "change")
        plan = {"day": 7, "slots": 1}
        self.same(post("/plans", "ops", plan, "plan", 201), {"plan": dict(plan, upgrades=[
            {"deployment_id": "A", "ecosystem": "plain", "package": "p", "version": "1.10.0"}])})
        new = {"scanner": "s2", "feed": "f2", "east": "e2"}
        for old, token in new.items():
            target = {"team_id": "E"} if old == "east" else {"role": old}
            result = post("/tokens", "ops", dict(target, token=token, day=7), "rotate-" + old)
            self.same(result, {"token": dict(target, day=7)})
        # A fresh key on the same day must see the plan even after a transfer.
        # Once the clock advances, stale_time would mask a missing plan record.
        at_plan = self.call("/_test/export", None)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/_test/import", None, at_plan, status=204)
        self.call("/plans", "ops", plan, status="already_planned")
        self.call("/deployments/A/changes", "ops", {"day": 8, "windows": [1]})

        def verify():
            for endpoint, caller, body, key, status, original in receipts:
                self.call(endpoint, new.get(caller, caller), body, key=key, status=status, expected=original)
            for old in new:
                self.call("/deployments/A", old, status="unauthenticated")
                self.call("/tokens", "ops", {"team_id": "W", "token": old, "day": 8}, status="token_taken")
            self.call("/deployments/A-/scans", "s2", first, key="accept", status="idempotency_key_reuse")
            self.call("/deployments/A", "e2", expected={"deployment": dict(
                RESET["deployments"][0], packages=[dict(first["packages"][0], ecosystem="plain")], last_scan_day=2,
                criticality=5, windows=[1])})
            metadata = dict(a, published_day=0, exploited_day=0, ecosystem="plain",
                            amended_day=None, withdrawn_day=None)
            del metadata["day"]
            self.call("/advisories/initial", expected={"advisory": metadata})
            self.call("/plans", "ops", plan, status="stale_time")
            self.call("/summary", expected={"day": 8, "open_exposures": 1, "overdue": 1,
                                            "exploited_open": 1, "risk": 22500})
            self.call("/exposures", "e2", expected={"exposures": [{
                "deployment_id": "A", "advisory_id": "initial", "ecosystem": "plain",
                "package": "p", "version": "1.9.0", "via": ["p"],
                "opened_day": 0, "fix_by": 7, "exploited": True,
                "overdue": True, "accepted_until": None}], "has_more": False})

        self.server.restart()
        verify()
        snapshot = self.call("/_test/export", None)
        invalid = dict(snapshot, foreign=True) if isinstance(snapshot, dict) else {"foreign": snapshot}
        self.call("/_test/import", None, invalid, status="validation_failed")
        verify()
        self.call("/_test/reset", None, RESET, status=204)
        self.release("p", "1.9.0", key="shared")
        self.assertEqual(self.call("/summary")["day"], 0)
        self.call("/_test/import", None, snapshot, status=204)
        verify()
        self.server.restart()
        verify()

    def test_fifty_concurrent_requests(self):
        self.release("p", "1.0.0")
        self.release("p", "1.0.1")
        self.publish(advisory("a", "p", 90, (None, "1.0.1")))
        self.report("A", scan(0, ("p", "1.0.0")))

        def race(requests):
            start = Barrier(len(requests), timeout=15)

            def submit(args):
                start.wait()
                return self.server.request(*args)

            with ThreadPoolExecutor(max_workers=len(requests)) as pool:
                return list(pool.map(submit, requests))

        plans = [("/plans", "ops", {"day": 7, "slots": 1}, f"plan-{i}") for i in range(5)]
        results = race(plans * 10)
        self.assertEqual(results, results[:5] * 10)
        self.assertEqual(sum(code == 201 for code, _ in results), 10)
        for code, data in results[:5]:
            if code == 201:
                self.same(data, {"plan": {"day": 7, "slots": 1, "upgrades": [
                    {"deployment_id": "A", "ecosystem": "plain", "package": "p", "version": "1.0.1"}]}})
            else:
                self.assertEqual((code, data["error"]["code"]), (409, "already_planned"))
        scans = [("/deployments/A/scans", "scanner", scan(8, ("p", v)), "race")
                 for v in ("1.0.0", "1.0.1")]
        responses = race(scans * 25)
        self.assertEqual(responses, responses[:2] * 25)
        self.assertEqual(sorted(code for code, _ in responses[:2]), [200, 409])
        winner = next(data for code, data in responses[:2] if code == 200)
        loser = next(data for code, data in responses[:2] if code == 409)
        self.assertEqual(loser["error"]["code"], "idempotency_key_reuse")
        self.server.restart()
        self.call("/deployments/A", expected=winner)
        self.assertEqual([self.server.request(*args) for args in plans], results[:5])
        self.assertEqual([self.server.request(*args) for args in scans], responses[:2])


if __name__ == "__main__":
    unittest.main()
