"""Bounded, deterministic history/load check on a temporary Exposure fleet.

Save the live results before advancing each day. Revisit exactly those reads
in a permuted order after transfer and restart. No reference server or
external data is needed. Times exclude HTTP transport.
"""

import argparse
from hashlib import sha256
import json
from pathlib import Path
from random import Random
from statistics import median
from tempfile import TemporaryDirectory
from time import perf_counter

from server import Service
from storage import encode


def run(days):
    api = Service(":memory:")
    ids = [f"fleet-{i:03}" for i in range(300)]
    names = [f"unit-{i:02}" for i in range(30)]
    teams = [f"team-{i}" for i in range(20)]
    setup = dict(
        teams=[dict(team_id=t, token="test-" + t) for t in teams],
        deployments=[dict(deployment_id=d, team_id=teams[i % 20],
                          windows=[0, 2, 3, 5], criticality=i % 5 + 1)
                     for i, d in enumerate(ids)],
        ops_token="o", feed_token="f", scanner_token="s")
    assert api.handle("POST", "/_test/reset", raw=encode(setup))[0] == 204
    serial = 0

    def send(path, body, token="f"):
        nonlocal serial
        serial += 1
        status, _ = api.handle("POST", path, "Bearer " + token, str(serial), encode(body))
        assert status in (200, 201), (path, status)

    def read(path):
        status, data = api.handle("GET", path, "Bearer o")
        assert status == 200, (path, status)
        return data

    # Two roots share a long cycle. Some edges deliberately fail their
    # ranges because inventory is defined by scans, even for broken builds.
    for i, name in enumerate(names):
        peer = names[2 if i in (0, 1, 29) else i + 1]
        for v in range(100):
            required = [dict(package=peer, range=dict(introduced="1.1", fixed="1.80"))]
            if i == 1 and v % 2:
                required = []
            send("/releases", dict(day=0, ecosystem="heron", package=name,
                                   version=f"1.{v}", requires=required))
    for i in range(600):
        send("/advisories", dict(advisory_id=f"notice-{i:03}", day=0, ecosystem="heron",
                                 package=names[i % 30], likelihood=i, severity=100 - (i // 30) * 4,
                                 ranges=[dict(introduced=None, fixed="1.99")]))
    inventories = [
        [dict(package=name, version=f"1.{(v + 13 * j) % 99}.0", ecosystem="heron")
         for j, name in enumerate(names)] for v in range(99)]
    answers = []
    start = perf_counter()
    for day in range(days):
        for k in range(3):
            send(f"/advisories/notice-{day * 3 + k:03}/exploited", {"day": day})
        for i, did in enumerate(ids):
            index = (7 * i + 11 * day) % 99
            if (day + i) % 31 == 0:
                send(f"/deployments/{did}/changes",
                     dict(day=day, criticality=1 + ((i + day) // 31) % 5), "o")
                send(f"/deployments/{did}/scans", dict(day=day, packages=[]), "s")
            send(f"/deployments/{did}/scans", dict(day=day, packages=inventories[index]), "s")
        page = f"/exposures?limit=500&ecosystem=heron&after={ids[day % 297]}/notice-455"
        paths = ["/summary", page, f"/deployments/{ids[(day * 37) % 300]}"]
        snapshot = [read(path) for path in paths]
        assert json.loads(snapshot[0])["open_exposures"] == 180000
        assert len(json.loads(snapshot[1])["exposures"]) == 500
        answers.append([(path, sha256(data).digest()) for path, data in zip(paths, snapshot)])
    print(f"{serial:,} writes in {perf_counter() - start:.2f} s over {days} days, "
          "300 deployments, 3,000 releases, 180,000 open exposures", flush=True)
    start = perf_counter()
    blob = read("/_test/export")
    print(f"Export {perf_counter() - start:.3f} s, {len(blob):,} bytes", flush=True)

    def verify(label):
        assert read("/_test/export") == blob
        order = list(range(days))
        Random(1459).shuffle(order)
        elapsed = [[], [], []]
        for day in order:
            for i, (path, digest) in enumerate(answers[day]):
                start = perf_counter()
                data = read(path + ("&" if "?" in path else "?") + f"as_of={day}")
                elapsed[i].append((perf_counter() - start) * 1000)
                assert sha256(data).digest() == digest, (day, path)
        times = [f"{name} {median(v):.2f}/{max(v):.2f}"
                 for name, v in zip(("summary", "page", "deployment"), elapsed)]
        print(f"{label} matched {days * 3} reads, median/max ms, " + ", ".join(times), flush=True)

    verify("Live")
    api.journal.close()
    with TemporaryDirectory() as directory:
        path = str(Path(directory) / "transfer.db")
        api = Service(path)
        start = perf_counter()
        assert api.handle("POST", "/_test/import", raw=blob) == (204, b"")
        print(f"Import {perf_counter() - start:.3f} s", flush=True)
        verify("Imported")
        api.journal.close()
        start = perf_counter()
        api = Service(path)
        print(f"Restart {perf_counter() - start:.3f} s", flush=True)
        verify("Restarted")
        api.journal.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", default=180, type=int)
    args = parser.parse_args()
    if not 1 <= args.days <= 180:
        parser.error("days must be in [1, 180]")
    run(args.days)
