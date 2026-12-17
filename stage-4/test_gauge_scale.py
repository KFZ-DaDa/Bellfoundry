"""Optional dependency timing probe. Run `python -B test_gauge_scale.py`.

Time real loopback plan requests and replay of several consecutive plans.
The 30-package ring has 3,000 releases. Each release requires its successor
at the same rank. All installed versions are below the fix. Thus closing
even one exposure forces all 30 upgrades, regardless of the initial ranks.
Exercise both an aligned installation and scans with pre-existing mismatches.
Rotate the staggered ranks daily to force replay to inspect different inputs.

The measurements are host observations. The service uses in-memory SQLite
here, so these timings include HTTP but exclude durable disk synchronization.
"""

from http.client import HTTPConnection
import json
from threading import Thread
from time import perf_counter, process_time

from test_contract import RESET, advisory
from test_gauge_history import requirement


NAMES = [f"p-{i:02}" for i in range(30)]
FIX = 33


def package(name, rank):
    return {"package": name, "version": f"1.{rank}.0", "ecosystem": "wren"}


def seed(api):
    def post(path, role, body):
        nonlocal seq
        seq += 1
        status, _ = api.handle("POST", path, "Bearer " + role, str(seq), json.dumps(body).encode())
        assert status in (200, 201, 204), (path, status)

    seq = 0
    deployment = dict(RESET["deployments"][0], windows=list(range(7)))
    post("/_test/reset", "ops", dict(RESET, deployments=[deployment]))
    for j, name in enumerate(NAMES):
        peer = NAMES[(j + 1) % len(NAMES)]
        for rank in range(100):
            dep = requirement(peer, f"1.{rank}.0", f"1.{rank + 1}.0")
            post("/releases", "feed", dict(package(name, rank), day=0, requires=[dep]))
        issue = advisory(f"a{j}", name, 100, (None, f"1.{FIX}.0"))
        post("/advisories", "feed", dict(issue, ecosystem="wren"))


def check(plan, body, current):
    rows = plan["plan"]["upgrades"]
    assert plan == {"plan": dict(body, upgrades=rows)}
    moved = {}
    for row in rows:
        did, name = row["deployment_id"], row["package"]
        rank = int(row["version"].split(".")[1])
        assert did == "A" and row == dict(package(name, rank), deployment_id=did)
        assert current[name] < rank < 100 and name not in moved
        moved[name] = rank
    assert len(moved) <= body["slots"]
    final = {**current, **moved}
    for j, name in enumerate(NAMES):
        peer = NAMES[(j + 1) % len(NAMES)]
        if name in moved or peer in moved:
            assert final[name] == final[peer], (name, peer)
    closed = sum(rank >= FIX for rank in final.values())
    # When capacity allows the full cycle, also check the loss objective.
    assert closed == (len(NAMES) if body["slots"] >= len(NAMES) else 0)
    return len(rows), closed


def run(stride=7, budgets=(29, 29, 29, 29, 30)):
    from server import Server, Service
    slow = []
    api = Service(":memory:")
    with Server(("127.0.0.1", 0), api) as httpd:
        worker = Thread(target=httpd.serve_forever, daemon=True)
        worker.start()
        conn = HTTPConnection("127.0.0.1", httpd.server_port, timeout=60)
        try:
            seed(api)
            print(f"stride={stride}, deployments=1, releases=3000", flush=True)

            def exchange(path, data=None, key=None):
                headers = {"Content-Type": "application/json"}
                if key:
                    role = "ops" if path == "/plans" else "scanner"
                    headers.update({"Idempotency-Key": key, "Authorization": "Bearer " + role})
                wall, cpu = perf_counter(), process_time()
                conn.request("GET" if data is None else "POST", path, data, headers)
                result = conn.getresponse()
                wire = result.read()
                elapsed = perf_counter() - wall, process_time() - cpu
                expected = {"/_test/import": 204, "/plans": 201}.get(path, 200)
                assert result.status == expected, (path, result.status)
                limit = 10 if path == "/_test/import" else 1
                if elapsed[0] > limit:
                    slow.append(f"{path} {key or ''} took {elapsed[0]:.3f}s (limit {limit}s)")
                return wire, elapsed

            receipts = []
            for day, slots in enumerate(budgets):
                current = {p: (17 + day + stride * (j + 1)) % FIX for j, p in enumerate(NAMES)}
                scan = {"day": day, "packages": [package(p, v) for p, v in current.items()]}
                exchange("/deployments/A/scans", json.dumps(scan).encode(), f"scan-{day}")
                body = {"day": day, "slots": slots}
                args = ("/plans", json.dumps(body).encode(), f"plan-{day}")
                wire, elapsed = exchange(*args)
                count, closed = check(json.loads(wire), body, current)
                print(f"day={day} slots={slots} upgrades={count} closed={closed} "
                      f"wall={elapsed[0]:.4f}s CPU={elapsed[1]:.4f}s", flush=True)
                receipts.append((args, wire))
            archive, _ = exchange("/_test/export")
            _, elapsed = exchange("/_test/import", archive)
            print(f"import wall={elapsed[0]:.4f}s CPU={elapsed[1]:.4f}s", flush=True)
            for args, wire in receipts:
                assert exchange(*args)[0] == wire
            assert exchange("/_test/export")[0] == archive
        finally:
            conn.close()
            httpd.shutdown()
            worker.join()
            api.journal.close()
    return slow


if __name__ == "__main__":
    overruns = run() + run(stride=0, budgets=(29, 30))
    if overruns:
        raise SystemExit("Local timing overruns\n" + "\n".join(overruns))
