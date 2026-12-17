"""Optional local stress check. Build a real service history, export and restore.

Measures the application and SQLite work, excluding HTTP transport. No existing
database, live endpoint or independent runner is involved.
"""

import argparse
from collections import defaultdict
import json
from pathlib import Path
import random
from tempfile import TemporaryDirectory
from time import perf_counter

from server import Service
from storage import encode


def run(days):
    api = Service(":memory:")
    rng = random.Random(307)
    names = [f"pkg-{p}" for p in range(30)]
    setup = {
        "teams": [{"team_id": f"t{i}", "token": f"team{i}"} for i in range(20)],
        "deployments": [{"deployment_id": f"d{i}", "team_id": f"t{i % 20}",
                         "windows": list(range(7)), "criticality": 1 + i % 5}
                        for i in range(300)],
        "feed_token": "f", "ops_token": "o", "scanner_token": "s",
    }
    assert api.handle("POST", "/_test/reset", raw=encode(setup))[0] == 204
    receipts = []
    sequence = 0

    def write(path, body, role, remember=False):
        nonlocal sequence
        sequence += 1
        args = ("POST", path, "Bearer " + role, str(sequence), encode(body))
        response = api.handle(*args)
        if response[0] not in (200, 201):
            raise AssertionError((path, response[0]))
        if remember:
            receipts.append((args, response))
        return response[1]

    for name in names:
        for v in range(100):
            write("/releases", {"day": 0, "package": name, "version": f"1.{v}.0"}, "f")
    for i in range(600):
        ranges = [{"introduced": f"1.{j * 10}.0", "fixed": f"1.{j * 10 + 1 + i % 9}.0"}
                  for j in range(10)]
        write("/advisories", {"advisory_id": f"a{i}", "package": names[i % len(names)],
                              "ranges": ranges, "severity": 90 + i % 11,
                              "likelihood": i, "day": 0}, "f")
    print("Created 300 deployments, 3,000 releases and 600 advisories.", flush=True)
    timings = []
    for day in range(days):
        # Independent daily deployments followed by the teams applying
        # every planned change on that day. All scans replace 30 packages.
        active = {}
        for dep in setup["deployments"]:
            did = dep["deployment_id"]
            packages = {p: f"1.{rng.randrange(10)}.0" for p in names}
            active[did] = packages
            _scan(write, day, did, packages, did == "d0" and day in (0, days - 1))
        start = perf_counter()
        response = write("/plans", {"day": day, "slots": 1000}, "o", day in (0, days - 1))
        timings.append(perf_counter() - start)
        upgrades = json.loads(response)["plan"]["upgrades"]
        assert len(upgrades) == 1000
        changes = defaultdict(dict)
        for job in upgrades:
            changes[job["deployment_id"]][job["package"]] = job["version"]
        for did, replacements in changes.items():
            active[did].update(replacements)
            _scan(write, day, did, active[did])
        if (day + 1) % 30 == 0:
            print("Finished day", day, "operations", sequence, flush=True)

    print("Plan time in seconds, median %.3f, maximum %.3f" %
          (sorted(timings)[days // 2], max(timings)))
    summary = api.handle("GET", "/summary", "Bearer o")
    page = api.handle("GET", "/exposures?limit=500", "Bearer o")
    start = perf_counter()
    status, archive = api.handle("GET", "/_test/export")
    print("Export %.3f s, %d bytes" % (perf_counter() - start, len(archive)), flush=True)
    assert status == 200
    api.journal.close()

    with TemporaryDirectory() as directory:
        path = str(Path(directory) / "recovered.sqlite3")
        recovered = Service(path)
        start = perf_counter()
        status, _ = recovered.handle("POST", "/_test/import", raw=archive)
        print("Import %.3f s" % (perf_counter() - start), flush=True)
        assert status == 204
        for attempt in range(2):
            if attempt:
                start = perf_counter()
                recovered = Service(path)
                print("Restart %.3f s" % (perf_counter() - start), flush=True)
            assert recovered.handle("GET", "/summary", "Bearer o") == summary
            assert recovered.handle("GET", "/exposures?limit=500", "Bearer o") == page
            for args, expected in receipts:
                assert recovered.handle(*args) == expected
            assert recovered.handle("GET", "/_test/export") == (200, archive)
            recovered.journal.close()
    print("Matched summary, first page, sampled receipts and exact archive after both recoveries.")


def _scan(write, day, did, packages, remember=False):
    body = {"day": day, "packages": [{"package": p, "version": v} for p, v in packages.items()]}
    write(f"/deployments/{did}/scans", body, "s", remember)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=180)
    args = parser.parse_args()
    if not 1 <= args.days <= 180:
        parser.error("days must be in [1, 180]")
    run(args.days)
