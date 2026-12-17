"""Bounded, deterministic history/load check on a temporary Exposure fleet.

Save the live results before advancing each day. Revisit exactly those reads
in a permuted order after transfer and restart. No reference server or
external data is needed. Pass --late to include corrections, risk decisions
and revisions, or --parallel for a separate loopback HTTP probe.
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


def run(days, late=False):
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
            flag = {"day": day}
            if late:
                flag["since"] = max(0, day - k * 7 - 1)
            send(f"/advisories/notice-{day * 3 + k:03}/exploited", flag)
        if late:
            # Coverage goes away, then returns before the day ends.
            path = f"/advisories/notice-{day:03}/amendments"
            send(path, dict(day=day, ranges=[dict(introduced="2", fixed=None)]))
            send(path, dict(day=day, severity=91, ranges=[dict(introduced=None, fixed="1.99")]))
        for i, did in enumerate(ids):
            index = (7 * i + 11 * day) % 99
            if (day + i) % 31 == 0:
                send(f"/deployments/{did}/changes",
                     dict(day=day, criticality=1 + ((i + day) // 31) % 5), "o")
                send(f"/deployments/{did}/scans", dict(day=day, packages=[]), "s")
            send(f"/deployments/{did}/scans", dict(day=day, packages=inventories[index]), "s")
            if late and (i + day) % 10 == 0:
                send("/acceptances", dict(day=day, until=day + 9, deployment_id=did,
                                          advisory_id=f"notice-{(i + 13 * day) % 600:03}"), "o")
                backfill = max(0, day - 14)
                # Leave the saved deployment lookup unchanged. It lacks
                # the known parameter of exposure and summary lookups.
                if day and i != (backfill * 37) % 300:
                    send(f"/deployments/{did}/scans", dict(day=backfill, packages=[]), "s")
        page = f"/exposures?limit=500&ecosystem=heron&after={ids[day % 297]}/notice-455"
        paths = ["/summary", page, f"/deployments/{ids[(day * 37) % 300]}"]
        snapshot = [read(path) for path in paths]
        assert json.loads(snapshot[0])["open_exposures"] == 180000
        assert len(json.loads(snapshot[1])["exposures"]) == 500
        queries = [path + ("&" if "?" in path else "?") + f"as_of={day}"
                   for path in paths]
        if late:
            queries[:2] = [q + f"&known={day}" for q in queries[:2]]
        answers.append([(q, sha256(data).digest()) for q, data in zip(queries, snapshot)])
    print(f"{serial:,} writes in {perf_counter() - start:.2f} s over {days} days, "
          "300 deployments, 3,000 releases, 180,000 open exposures", flush=True)
    start = perf_counter()
    blob = read("/_test/export")
    print(f"Export {perf_counter() - start:.3f} s, {len(blob):,} bytes", flush=True)
    if late:
        for reads in answers:
            for path, _ in reads[:2]:
                corrected = path.partition("&known=")[0]
                reads.append((corrected, sha256(read(corrected)).digest()))
        if days > 1:
            assert answers[0][0][1] != answers[0][3][1]

    def verify(label):
        assert read("/_test/export") == blob
        order = list(range(days))
        Random(1459).shuffle(order)
        elapsed = [[] for _ in answers[0]]
        for day in order:
            for i, (path, digest) in enumerate(answers[day]):
                start = perf_counter()
                data = read(path)
                elapsed[i].append((perf_counter() - start) * 1000)
                assert sha256(data).digest() == digest, (day, path)
        times = [f"{name} {median(v):.2f}/{max(v):.2f}"
                 for name, v in zip(("summary", "page", "deployment", "revised summary", "revised page"),
                                    elapsed)]
        print(f"{label} matched {days * len(elapsed)} reads, median/max ms, " + ", ".join(times),
              flush=True)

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


def parallel():
    """Time distinct historical reads with 50 in flight, including HTTP."""
    from concurrent.futures import ThreadPoolExecutor
    from http.client import HTTPConnection
    from threading import Barrier, Thread
    from server import Server
    from test_contract import RESET, advisory, scan

    api = Service(":memory:")
    serial = 0

    def post(path, token, body):
        nonlocal serial
        serial += 1
        code, _ = api.handle("POST", path, "Bearer " + token, str(serial), encode(body))
        assert code in (200, 201, 204), (code, path)

    deployments = [dict(RESET["deployments"][0], deployment_id=f"d{i:03}", criticality=2)
                   for i in range(300)]
    post("/_test/reset", "ops", dict(RESET, deployments=deployments))
    post("/releases", "feed", dict(day=0, package="lib", version="1.0.0"))
    roots = [f"client-{i:02}" + "x" * 40 for i in range(29)]
    link = dict(package="lib", range=dict(introduced=None, fixed=None))
    for name in roots:
        post("/releases", "feed", dict(day=0, package=name, version="1.0.0", requires=[link]))
    for i in range(600):
        post("/advisories", "feed", advisory(f"a{i:03}", "lib", 90, (None, "2.0.0")))
    body = scan(0, *((p, "1.0.0") for p in roots + ["lib"]))
    for dep in deployments:
        post(f"/deployments/{dep['deployment_id']}/scans", "scanner", body)
    post("/deployments/d001/changes", "ops", dict(day=101, criticality=3))

    def read(connection, path):
        connection.request("GET", path, headers={"Authorization": "Bearer ops"})
        response = connection.getresponse()
        data = response.read()
        assert response.status == 200, (path, response.status)
        return data

    clients = 50
    barrier = Barrier(clients, timeout=20)

    def probe(i):
        connection = connections[i]
        read(connection, "/health")
        summary = mode == "summary" or (mode == "mixed" and i % 2)
        day = i + (50 if mode == "mixed" else 0)
        path = (f"/summary?as_of={day}" if summary else
                f"/exposures?limit=500&after=d{i:03}/a120&as_of={day}")
        barrier.wait()
        start = perf_counter()
        data = read(connection, path)
        return (perf_counter() - start) * 1000, data, summary, day

    with Server(("127.0.0.1", 0), api) as server:
        worker = Thread(target=server.serve_forever, daemon=True)
        worker.start()
        connections = [HTTPConnection("127.0.0.1", server.server_port, timeout=30)
                       for _ in range(clients)]
        try:
            with ThreadPoolExecutor(max_workers=clients) as pool:
                for mode in ("summary", "pages", "mixed"):
                    # Start parsing after the batch so client-side decoding
                    # does not contend with the service for interpreter time.
                    batch = list(pool.map(probe, range(clients)))
                    elapsed = sorted(item[0] for item in batch)
                    for i, (_, raw, summary, day) in enumerate(batch):
                        result = json.loads(raw)
                        if summary:
                            assert result == dict(day=day, open_exposures=180000, exploited_open=0,
                                                  overdue=180000 if day > 7 else 0,
                                                  risk=180000 * 180 * (5 if day > 7 else 1))
                        else:
                            assert result["has_more"] and len(result["exposures"]) == 500
                            for n, row in enumerate(result["exposures"], 121):
                                assert row["deployment_id"] == f"d{i + n // 600:03}"
                                assert row["advisory_id"] == f"a{n % 600:03}"
                                assert row["overdue"] == (day > 7) and row["via"] == roots
                    print(f"{clients} {mode}, median/max {median(elapsed):.2f}/{max(elapsed):.2f} ms",
                          flush=True)
        finally:
            for connection in connections:
                connection.close()
            server.shutdown()
            worker.join()
            api.journal.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", default=180, type=int)
    parser.add_argument("--late", action="store_true", help="exercise stage 4 historical revisions")
    parser.add_argument("--parallel", action="store_true", help="run three 50-client HTTP batches")
    args = parser.parse_args()
    if not 1 <= args.days <= 180:
        parser.error("days must be in [1, 180]")
    if args.parallel:
        parallel()
    else:
        run(args.days, args.late)
