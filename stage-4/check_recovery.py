"""Bounded, repeatable recovery benchmark using the service's own journal format.

Generate a dense scan stream without spending time on 100,000 HTTP round
trips before each comparison. check_limits.py also exercises the full write
path and aliases. Here the scanner uses exactly the released spellings.
"""

import argparse
import json
import random
from struct import Struct
from time import perf_counter, process_time

from server import Service
from storage import Archive, BEGIN_STAGE_2, BEGIN_STAGE_3, BEGIN_STAGE_4, encode


def fixture(days, count, revisions=False):
    randomizer = random.Random(307)
    names = [f"pkg-{p}" for p in range(30)]
    sites = [f"d{i}" for i in range(count)]
    setup = {
        "teams": [{"team_id": "t", "token": "t"}],
        "deployments": [{"deployment_id": did, "team_id": "t", "windows": list(range(7)),
                         "criticality": 1 + i % 5} for i, did in enumerate(sites)],
        "feed_token": "f", "scanner_token": "s", "ops_token": "o",
    }
    book = Archive()
    for entry in (encode(setup), BEGIN_STAGE_2, BEGIN_STAGE_3, BEGIN_STAGE_4):
        book.append(entry)
    for p, name in enumerate(names):
        for j in range(100):
            body = {"day": 0, "package": name, "ecosystem": "heron", "version": f"1.{j}.0"}
            book.append(encode(["releases", None, f"r{p}-{j}", body]))
    for i in range(600):
        ranges = [{"introduced": f"1.{10 * j}.0", "fixed": f"1.{10 * j + 1 + i % 9}.0"}
                  for j in range(10)]
        body = {"day": 0, "ecosystem": "heron", "package": names[i % len(names)],
                "ranges": ranges, "severity": 90 + i % 11, "likelihood": i, "advisory_id": f"a{i}"}
        book.append(encode(["advisories", None, f"a{i}", body]))

    inventory = Struct(">30H")
    pair = Struct(">HH")
    offsets = list(range(0, 3000, 100))
    clean = [offset + 99 for offset in offsets]
    targets = b"".join(pair.pack(i, ref) for i in range(count) for ref in clean).hex()
    clean_scan = inventory.pack(*clean).hex()
    earlier_scan = inventory.pack(*offsets).hex()
    for day in range(days):
        if revisions:
            # Change a range without changing the admissibility of the
            # clean release. A late report replaces yesterday's final scan.
            ranges = [{"introduced": None, "fixed": f"1.{8 + day % 15}.0"}]
            book.append(encode(["amendments", "a0", f"range-{day}",
                                {"day": day, "ranges": ranges, "severity": day % 101}]))
            if day:
                book.append(f"Sd0 {day - 1} {earlier_scan} correction-{day}".encode())
        for did in sites:
            refs = inventory.pack(*(offset + randomizer.randrange(7) for offset in offsets)).hex()
            book.append(f"S{did} {day} {refs} first-{day}-{did}".encode())
        if revisions:
            acceptance = {"day": day, "until": day + 3, "deployment_id": sites[day % count],
                          "advisory_id": "a0"}
            book.append(encode(["acceptances", "t", f"waiver-{day}", acceptance]))
        book.append(encode(["plan", None, f"p{day}", {"day": day, "slots": 1000}, targets]))
        for did in sites:
            book.append(f"S{did} {day} {clean_scan} last-{day}-{did}".encode())
    return book.export()


def check(days, count, revisions=False):
    document = fixture(days, count, revisions)
    scans = count * days * 2 + (days - 1 if revisions else 0)
    print(f"{days} days, {scans} scans, {len(document)} bytes", flush=True)
    api = Service(":memory:")
    try:
        wall, cpu = perf_counter(), process_time()
        status, _ = api.handle("POST", "/_test/import", raw=document)
        duration = perf_counter() - wall, process_time() - cpu
        assert status == 204, status
        print("Import %.3f s wall, %.3f s CPU" % duration, flush=True)
        assert api.handle("GET", "/_test/export") == (200, document)
        for d in sorted({0, days // 2, days - 1}):
            empty = {"day": d, "open_exposures": 0, "exploited_open": 0, "overdue": 0, "risk": 0}
            assert api.handle("GET", f"/summary?as_of={d}&known={d}", "Bearer o") == (200, encode(empty))
            if revisions and d < days - 1:
                code, data = api.handle("GET", f"/summary?as_of={d}", "Bearer o")
                assert code == 200 and json.loads(data)["open_exposures"] == 600
            expected = [{"ecosystem": "heron", "package": f"pkg-{p}", "version": "1.99.0"}
                        for p in range(30)]
            assert api.handle("POST", "/deployments/d0/scans", "Bearer s", f"last-{d}-d0",
                              encode({"day": d, "packages": expected}))[0] == 200
        print("Verified original archive, dated summaries and scan retries.")
    finally:
        api.journal.close()


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--days", type=int, default=180)
    parser.add_argument("--sites", type=int, default=300)
    parser.add_argument("--revisions", action="store_true",
                        help="also amend coverage, accept risk and correct earlier scans")
    args = parser.parse_args()
    if not 1 <= args.days <= 180 or not 1 <= args.sites <= 300:
        parser.error("supply 1–180 days and 1–300 sites")
    check(args.days, args.sites, args.revisions)
