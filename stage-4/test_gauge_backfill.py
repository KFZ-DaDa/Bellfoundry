"""Optional stage 4 late-scan load probe. Run python -B test_gauge_backfill.py.

Create a valid history using the HTTP request handler with in-memory SQLite.
Measure import and reads on a separate disk-backed loopback process. Compare
with a closed-form reference, including the first 500 rows after a cursor.
No production history, version or weight routines compute expected results.
Pass --cpu to measure a separate in-memory restore before the loopback probe.

Every deployment receives one scan per effective day, arriving exactly 14 days
later. A periodic clean version interrupts every exposure. One notice per day
has its severity reduced, range adjusted and exploit backdated to day 0. Every
ninth day one further notice is withdrawn. All sites accept notice 0 through
day 100. Times are local observations, not a simulation of a specific CPU.
"""

import argparse
from contextlib import closing
from http.client import HTTPConnection
import json
from tempfile import TemporaryDirectory
from time import perf_counter, process_time

from test_contract import Service as LocalServer, advisory


DEPLOYMENTS = 300
PACKAGES = 30
ISSUES = 600
LAG = 14
GAP, PERIOD = 7, 23


def site(n):
    return f"site-{n:03}"


def package(n):
    return f"lib-{n:02}"


def notice(n):
    return f"issue-{n:03}"


def item(name, version):
    return dict(package=name, ecosystem="heron", version=version)


def installed(day, deployment, column):
    rank = 99 if day % PERIOD == GAP else (day + 7 * deployment + 11 * column) % 97
    return item(package(column), f"1.{rank}.0")


def seed(days):
    from server import Service
    api = Service(":memory:")
    count = 0

    def put(path, role, body, code=200):
        nonlocal count
        count += 1
        status, _ = api.handle("POST", path, "Bearer " + role, str(count), json.dumps(body).encode())
        if status != code:
            raise AssertionError((path, count, status))

    try:
        teams = [dict(team_id=f"team-{i}", token=f"example-{i}") for i in range(20)]
        fleet = [dict(deployment_id=site(i), team_id=teams[i % 20]["team_id"],
                      criticality=1 + i % 5, windows=list(range(7))) for i in range(DEPLOYMENTS)]
        put("/_test/reset", "ops", dict(teams=teams, deployments=fleet, ops_token="ops",
                                        feed_token="feed", scanner_token="scanner"), 204)
        for i in range(PACKAGES):
            for rank in range(100):
                put("/releases", "feed", dict(item(package(i), f"1.{rank}"), day=0), 201)
        for i in range(ISSUES):
            issue = advisory(notice(i), package(i % PACKAGES), 90, (None, "1.99"))
            put("/advisories", "feed", dict(issue, ecosystem="heron"), 201)
        for effective in range(days - LAG):
            frontier = effective + LAG
            endpoint = "/advisories/" + notice(effective)
            put(endpoint + "/amendments", "feed", dict(
                day=frontier, severity=70, ranges=[dict(introduced=None, fixed="1.98")]))
            put(endpoint + "/exploited", "feed", dict(day=frontier, since=0))
            if effective % 9 == 8:
                aid = notice(ISSUES - 1 - effective // 9)
                put(f"/advisories/{aid}/withdrawal", "feed", dict(day=frontier))
            for did in range(DEPLOYMENTS):
                packages = [installed(effective, did, i) for i in range(PACKAGES)]
                put(f"/deployments/{site(did)}/scans", "scanner", dict(day=effective, packages=packages))
                if effective == 0:
                    put("/acceptances", "ops", dict(day=frontier, until=100, deployment_id=site(did),
                                                    advisory_id=notice(0)), 201)
        status, wire = api.handle("GET", "/_test/export")
        if status != 200:
            raise AssertionError(("export", status))
        return count, wire
    finally:
        api.journal.close()


def expected(day, known):
    # Every as-of day sees the most recent effective scan revealed so far.
    scan_day = min(day, known - LAG)
    changed = max(0, day - LAG + 1)
    visible = ISSUES - changed // 9
    if scan_day < 0 or scan_day % PERIOD == GAP:
        visible = 0
    opened = max(0, GAP + 1 + PERIOD * ((scan_day - GAP) // PERIOD))
    flagged = max(0, known - LAG + 1)

    def state(i):
        accepted = 100 if not i and LAG <= day <= 100 else None
        due = opened + (30 if i < changed else 7)
        return dict(opened_day=opened, fix_by=due, exploited=i < flagged,
                    accepted_until=accepted, overdue=accepted is None and day > due)

    risk = overdue = 0
    for i in range(visible):
        row = state(i)
        overdue += row["overdue"]
        if row["accepted_until"] is None:
            risk += (70 if i < changed else 90) * (10 if row["exploited"] else 1) * (
                5 if row["overdue"] else 1)
    total_criticality = sum(1 + d % 5 for d in range(DEPLOYMENTS))
    totals = dict(day=day, open_exposures=visible * DEPLOYMENTS, overdue=overdue * DEPLOYMENTS,
                  risk=risk * total_criticality, exploited_open=min(flagged, visible) * DEPLOYMENTS)
    rows = []
    if visible:
        for d, offset in ((149, 574), (150, 0)):
            for i in range(offset, visible):
                pkg = installed(scan_day, d, i % PACKAGES)
                rows.append(dict(pkg, deployment_id=site(d), advisory_id=notice(i), via=[pkg["package"]],
                                 **state(i)))
    return totals, dict(exposures=rows[:500], has_more=len(rows) > 500)


def measure_cpu(wire):
    """Isolate application CPU from the disk-backed HTTP measurements."""
    from server import Service
    api = Service(":memory:")
    try:
        wall, cpu = perf_counter(), process_time()
        status, _ = api.handle("POST", "/_test/import", raw=wire)
        print(f"in-memory import {process_time() - cpu:.3f}s CPU, "
              f"{perf_counter() - wall:.3f}s elapsed", flush=True)
        if status != 204 or api.handle("GET", "/_test/export") != (200, wire):
            raise AssertionError("in-memory import or re-export failed")
    finally:
        api.journal.close()


def run(days, cpu=False):
    started = perf_counter()
    count, wire = seed(days)
    print(f"{count:,} writes, {days} days, {len(wire):,} export bytes in "
          f"{perf_counter() - started:.3f}s", flush=True)
    if cpu:
        measure_cpu(wire)
    timings = {}
    last = days - 1
    pairs = {(day, min(last, day + lag)) for day in (0, 7, 8, 14, 15, 21, 22, 30, 31, 89, 100, 101, last)
             if day <= last for lag in (0, 13, 14, last)}
    with TemporaryDirectory() as folder:
        server = LocalServer(folder)
        try:
            for phase in ("import", "restart"):
                start = perf_counter()
                server.restart()
                if phase == "restart":
                    print(f"restart {perf_counter() - start:.3f}s", flush=True)
                with closing(HTTPConnection('127.0.0.1', server.port, timeout=90)) as conn:
                    def request(path, payload=None):
                        start = perf_counter()
                        conn.request("POST" if payload else "GET", path, payload,
                                     {"Authorization": "Bearer ops", "Content-Type": "application/json"})
                        result = conn.getresponse()
                        raw = result.read()
                        elapsed = perf_counter() - start
                        endpoint = path.split("?")[0]
                        timings[endpoint] = max(elapsed, timings.get(endpoint, 0))
                        if result.status != (204 if payload else 200):
                            raise AssertionError((path, result.status))
                        return raw

                    if phase == "import":
                        request("/_test/import", wire)
                    if request("/_test/export") != wire:
                        raise AssertionError((phase, "archive mismatch"))
                    for day, known in sorted(pairs, reverse=True):
                        query = f"as_of={day}&known={known}"
                        summary, page = expected(day, known)
                        got = json.loads(request("/summary?" + query))
                        if got != summary:
                            raise AssertionError((phase, query, "summary", got, summary))
                        cursor = "/exposures?limit=500&after=site-149%2Fissue-573&"
                        actual = json.loads(request(cursor + query))
                        if actual != page:
                            mismatch = next(((x, y) for x, y in zip(actual["exposures"], page["exposures"])
                                             if x != y), "count or pagination")
                            raise AssertionError((phase, query, mismatch))
                    if json.loads(request("/summary")) != expected(last, last)[0]:
                        raise AssertionError((phase, "current"))
                    print(f"{phase} passed {len(pairs)} summary and page pairs", flush=True)
        finally:
            server.stop()
    for path, elapsed in sorted(timings.items()):
        print(f"max {path} {elapsed:.4f}s")
    if any(t > (10 if path == "/_test/import" else 1) for path, t in timings.items()):
        raise SystemExit("Local timing exceeded the published request budget")


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=180)
    parser.add_argument("--cpu", action="store_true", help="also time an in-memory import")
    args = parser.parse_args()
    if not LAG < args.days <= 180:
        parser.error("days must be in 15..180")
    run(args.days, args.cpu)
