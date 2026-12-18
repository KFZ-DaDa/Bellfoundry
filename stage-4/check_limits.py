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
from time import perf_counter, process_time

from server import Service
from storage import encode


def run(days, pooled=False):
    api = Service(":memory:")
    rng = random.Random(307)
    names = [f"pkg-{p}" for p in range(30)]
    ecosystem = "heron" if pooled else "plain"
    setup = {
        "teams": [{"team_id": f"t{i}", "token": f"team{i}"} for i in range(20)],
        "deployments": [{"deployment_id": f"d{i}", "team_id": f"t{i % 20}",
                         "windows": list(range(7)), "criticality": 1 + i % 5}
                        for i in range(300)],
        "feed_token": "f", "ops_token": "o", "scanner_token": "s",
    }
    status, _ = api.handle("POST", "/_test/reset", raw=encode(setup))
    assert status == 204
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
            write("/releases", {"day": 0, "ecosystem": ecosystem, "package": name,
                                "version": f"1.{v}.0"}, "f")
    for i in range(600):
        ranges = [{"introduced": f"1.{j * 10}.0", "fixed": f"1.{j * 10 + 1 + i % 9}.0"}
                  for j in range(10)]
        write("/advisories", {"advisory_id": f"a{i}", "ecosystem": ecosystem,
                              "package": names[i % len(names)],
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
            packages = {p: (f"1.{rng.randrange(7)}" if pooled else f"1.{rng.randrange(10)}.0")
                        for p in names}
            active[did] = packages
            _scan(write, day, did, packages, did == "d0" and day in (0, days - 1), ecosystem)
        start = perf_counter()
        response = write("/plans", {"day": day, "slots": 1000}, "o", day in (0, days - 1))
        timings.append(perf_counter() - start)
        upgrades = json.loads(response)["plan"]["upgrades"]
        assert all(u["ecosystem"] == ecosystem for u in upgrades)
        assert len(upgrades) == (9000 if pooled else 1000)
        if pooled:
            assert len({(u["package"], u["version"]) for u in upgrades}) == 30
        changes = defaultdict(dict)
        for job in upgrades:
            changes[job["deployment_id"]][job["package"]] = job["version"]
        for did, replacements in changes.items():
            active[did].update(replacements)
            _scan(write, day, did, active[did], ecosystem=ecosystem)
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
        start, cpu = perf_counter(), process_time()
        status, _ = recovered.handle("POST", "/_test/import", raw=archive)
        print("Import %.3f s wall, %.3f s CPU" %
              (perf_counter() - start, process_time() - cpu), flush=True)
        assert status == 204
        for attempt in range(2):
            if attempt:
                start, cpu = perf_counter(), process_time()
                recovered = Service(path)
                print("Restart %.3f s wall, %.3f s CPU" %
                      (perf_counter() - start, process_time() - cpu), flush=True)
            assert recovered.handle("GET", "/summary", "Bearer o") == summary
            assert recovered.handle("GET", "/exposures?limit=500", "Bearer o") == page
            for args, expected in receipts:
                assert recovered.handle(*args) == expected
            assert recovered.handle("GET", "/_test/export") == (200, archive)
            recovered.journal.close()
    print("Matched summary, first page, sampled receipts and exact archive after both recoveries.")


def weekly(identical=False, pooled=False, contested=False):
    """Stress one simultaneous window, including ties at full fleet size."""
    rng = random.Random(148)
    api = Service(":memory:")
    setup = {
        "teams": [{"team_id": "t", "token": "team"}],
        "deployments": [{"deployment_id": str(i), "team_id": "t",
                         "windows": [0], "criticality": 5 if identical else i % 5 + 1}
                        for i in range(300)],
        "feed_token": "f", "ops_token": "o", "scanner_token": "s",
    }
    status, _ = api.handle("POST", "/_test/reset", raw=encode(setup))
    assert status == 204
    names = [f"p{i}" for i in range(30)]
    ecosystem = "wren" if pooled else "plain"

    def write(path, body, role, remember=False):
        if "package" in body:
            body["ecosystem"] = ecosystem
        key = str(len(api.session.archive.records))
        status, data = api.handle("POST", path, "Bearer " + role, key, encode(body))
        assert status in (200, 201)
        return data

    def version(i):
        return f"1.{i}.0"

    for name in names:
        for i in range(100):
            write("/releases", {"day": 0, "package": name, "version": version(i)}, "f")
        for i in range(20):
            if identical:
                # Each advisory can be closed at exactly one different release.
                aid = f"{name}-{i}"
                ranges = [{"introduced": None, "fixed": version(i + 1)},
                          {"introduced": version(i + 2), "fixed": None}]
                write("/advisories", {"day": 0, "advisory_id": aid, "package": name,
                                       "ranges": ranges, "severity": 100, "likelihood": 0}, "f")
                write(f"/advisories/{aid}/exploited", {"day": 0}, "f")
                continue
            endpoints = [0] + sorted(rng.sample(range(1, 100), 19))
            ranges = [{"introduced": version(a), "fixed": version(b)}
                      for a, b in zip(endpoints[::2], endpoints[1::2])]
            if i % 2:
                ranges[-1]["fixed"] = None
            write("/advisories", {"day": 0, "advisory_id": f"{name}-{i}", "package": name,
                                   "ranges": ranges, "severity": rng.randint(42, 100),
                                   "likelihood": rng.randrange(1001)}, "f")
    active = {}
    for i in range(300):
        installed = {p: version(0 if identical else rng.randrange(60)) for p in names}
        active[str(i)] = installed
        _scan(write, 0 if identical else i // 2, str(i), installed, ecosystem=ecosystem)
    if identical:
        status, snapshot = api.handle("GET", "/_test/export")
        assert status == 200
        expected = [(d, ecosystem, p, version(20)) for d in sorted(active)
                    for p in sorted(names)][:9000 if pooled else 1000]
    # Leave scans unchanged to measure repeated service decisions on the
    # same difficult inventory as its deadlines advance.
    days = (14, 21, 28) if identical else (154, 161, 168)
    for day, slots in zip(days, (8, 32, 150) if contested else (1000,) * 3):
        if identical:
            status, _ = api.handle("POST", "/_test/import", raw=snapshot)
            assert status == 204
        start = perf_counter()
        raw = write("/plans", {"day": day, "slots": slots}, "o")
        elapsed = perf_counter() - start
        upgrades = json.loads(raw)["plan"]["upgrades"]
        if identical:
            assert sorted((u["deployment_id"], u["ecosystem"], u["package"], u["version"])
                          for u in upgrades) == expected
            status, raw = api.handle("GET", "/summary", "Bearer o")
            assert status == 200 and json.loads(raw) == {
                "day": day, "open_exposures": 180000, "overdue": 180000,
                "exploited_open": 180000, "risk": 4500000000,
            }
        assert len(upgrades) == len({(u["deployment_id"], u["package"]) for u in upgrades})
        if pooled:
            assert 30 <= len(upgrades) <= 9000
            assert len({(u["package"], u["version"]) for u in upgrades}) <= slots
        else:
            assert len(upgrades) == 1000
        for item in upgrades:
            old = active[item["deployment_id"]][item["package"]]
            assert int(old.split(".")[1]) < int(item["version"].split(".")[1]) < 100
        mode = "Identical" if identical else "Varied"
        print("%s %s on day %d, %d slots, %d upgrades, plan %.3f s" %
              (mode, ecosystem, day, slots, len(upgrades), elapsed), flush=True)
    api.journal.close()


def linked(sites, dense_days=0):
    """A skewed scan in a cycle with a sharp cost boundary at 30 slots.

    Every release in the ring requires its successor at the same rank. A
    fix needs a rank above *every* installed package. By induction it must
    move all 30. The fleet can share exactly one destination per package.
    In the dense variant require the next ten packages and request plans
    against unchanged scans, so replay sees the same rollout many times.
    """
    api = Service(":memory:")
    ids = [f"d{i}" for i in range(sites)]
    names = [f"p-{i:02}" for i in range(30)]
    reset = dict(teams=[dict(team_id="t", token="team")],
                 deployments=[dict(deployment_id=d, team_id="t", windows=list(range(7)), criticality=4)
                              for d in ids], feed_token="f", ops_token="o", scanner_token="s")
    assert api.handle("POST", "/_test/reset", raw=encode(reset))[0] == 204

    def write(path, body, role="f", remember=False):
        key = str(len(api.session.archive.records))
        result, data = api.handle("POST", path, "Bearer " + role, key, encode(body))
        assert result in (200, 201), path
        return data

    width = 10 if dense_days else 1
    for j, name in enumerate(names):
        for r in range(100):
            links = [dict(package=names[(j + offset) % 30],
                          range=dict(introduced=f"1.{r}.0", fixed=f"1.{r+1}.0"))
                     for offset in range(1, width + 1)]
            write("/releases", dict(day=0, ecosystem="wren", package=name,
                                    version=f"1.{r}.0", requires=links))
        write("/advisories", dict(day=0, ecosystem="wren", package=name, advisory_id=f"risk{j}",
                                  severity=100, likelihood=0, ranges=[dict(introduced=None, fixed="1.33.0")]))
    current = {}
    for i, did in enumerate(ids):
        ranks = [((i+1) * 17 + (j+1) * 7 + i*j) % 33 for j in range(30)]
        current[did] = dict(zip(names, ranks))
        _scan(write, 0, did, {p: f"1.{r}.0" for p, r in current[did].items()}, ecosystem="wren")

    slowest = 0
    for day, slots in enumerate([30] * dense_days if dense_days else (29, 30)):
        start = perf_counter()
        data = write("/plans", {"day": day, "slots": slots}, "o")
        elapsed = perf_counter() - start
        slowest = max(slowest, elapsed)
        jobs = json.loads(data)["plan"]["upgrades"]
        after = {d: installed.copy() for d, installed in current.items()}
        changed = set()
        for u in jobs:
            did, p = u["deployment_id"], u["package"]
            rank = int(u["version"].split(".")[1])
            assert u["ecosystem"] == "wren" and u["version"] == f"1.{rank}.0"
            assert current[did][p] < rank < 100 and (did, p) not in changed
            changed.add((did, p))
            after[did][p] = rank
        assert len({(u["package"], u["version"]) for u in jobs}) <= slots
        for did, installed in after.items():
            for j, p in enumerate(names):
                q = names[(j + 1) % 30]
                if (did, p) in changed or (did, q) in changed:
                    assert installed[p] == installed[q]
        fixed = sum(r >= 33 for installed in after.values() for r in installed.values())
        assert fixed == (0 if slots == 29 else sites * 30)
        if not dense_days:
            print(f"Cycle, {sites} deployments, {slots} slots, {fixed} closed, plan {elapsed:.3f} s", flush=True)
    if dense_days:
        print(f"{dense_days} dense rollouts of {sites * 30} upgrades, slowest {slowest:.3f} s", flush=True)
    status, archive = api.handle("GET", "/_test/export")
    assert status == 200
    start = perf_counter()
    assert api.handle("POST", "/_test/import", raw=archive) == (204, b"")
    print(f"Cycle import {perf_counter() - start:.3f} s", flush=True)
    assert api.handle("GET", "/_test/export") == (200, archive)
    api.journal.close()


def _scan(write, day, did, packages, remember=False, ecosystem="plain"):
    body = {"day": day, "packages": [{"ecosystem": ecosystem, "package": p, "version": v}
                                     for p, v in packages.items()]}
    write(f"/deployments/{did}/scans", body, "s", remember)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=180)
    parser.add_argument("--weekly", action="store_true", help="run the simultaneous-window stress case")
    parser.add_argument("--pooled", action="store_true", help="share slots across installations")
    parser.add_argument("--contested", action="store_true", help="vary shared capacity from 8 to 150")
    parser.add_argument("--linked", type=int, metavar="SITES", help="probe a 30-package cycle on 1–300 deployments")
    parser.add_argument("--dense", action="store_true", help="replay repeated fleet-wide plans with ten links per release")
    args = parser.parse_args()
    if not 1 <= args.days <= 180:
        parser.error("days must be in [1, 180]")
    if args.linked is not None:
        if not 1 <= args.linked <= 300:
            parser.error("linked site count must be in [1, 300]")
        linked(args.linked)
    elif args.dense:
        linked(300, args.days)
    elif args.contested:
        weekly(pooled=True, contested=True)
    elif args.weekly:
        weekly(pooled=args.pooled)
        weekly(identical=True, pooled=args.pooled)
    else:
        run(args.days, args.pooled)
