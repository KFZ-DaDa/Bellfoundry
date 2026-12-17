"""Independent stage 4 oracle. Run with python -B -m unittest test_gauge_moments.

Map from the contract to the checks:
* Moments and late scans: replay every individual accepted write in date order.
  Recompute all deployment/advisory matches after each step, even on the same day.
* Knowledge and exploits: truncate by receipt order first, then project flags
  by since. Check every legal (as_of, known) pair of a small adversarial trace.
* Accepted risk and §§8–11: compare exact rows, roots, deadlines and totals
  after closures, re-entry, overlapping terms, amendments and settings changes.
* §§2, 12–13: repeat the same reads and original wire receipts after recovery.

The oracle uses three preordered ranks per ecosystem. Its only graph is a client
pointing to a library. Neither production code nor server responses generate
the expected history. See test_gauge_history for general dependency graphs.
"""

from itertools import takewhile
import json
from random import Random
from typing import NamedTuple
import unittest

from test_contract import ApiCase, RESET, advisory
from test_gauge_history import requirement
from test_gauge_plans import VERSIONS, entry


RANK = {(eco, text): rank for eco, versions in VERSIONS.items()
        for rank, group in enumerate(versions) for text in group}
DEPLOYMENTS = {d["deployment_id"]: d for d in RESET["deployments"]}
W, H = "wren", "heron"


def ranges(eco, *ranks):
    bounds = [spellings[-1] for spellings in VERSIONS[eco]] + [None]
    return [{"introduced": bounds[i], "fixed": bounds[i + 1]} for i in ranks]


class Event(NamedTuple):
    op: str
    ident: str
    body: dict

    @property
    def day(self):
        return self.body["day"]

    def request(self):
        if self.op == "advisories":
            return "/advisories", "feed", 201
        if self.op == "acceptances":
            return "/acceptances", "ops", 201
        if self.op in ("changes", "scans"):
            return (f"/deployments/{self.ident}/{self.op}",
                    "ops" if self.op == "changes" else "scanner", 200)
        if self.op == "plans":
            return "/plans", "ops", 201
        return f"/advisories/{self.ident}/{self.op}", "feed", 200


def issue(day, aid, eco, severity, *ranks):
    payload = dict(advisory(aid, "lib", severity), day=day, ecosystem=eco,
                   ranges=ranges(eco, *ranks))
    return Event("advisories", aid, payload)


def scan(day, did, *installed):
    packages = []
    for eco, rank, client in installed:
        packages.append(entry(eco, "lib", rank))
        if client:
            packages.append(entry(eco, "client", 0))
    return Event("scans", did, dict(day=day, packages=packages))


def accept(day, did, aid, until):
    return Event("acceptances", did, dict(day=day, deployment_id=did,
                                          advisory_id=aid, until=until))


def snapshot(events, day, known):
    """Brute force over a tiny history. The cutoff is the first higher day."""
    prefix = list(takewhile(lambda event: event.day <= known, events))
    flagged = {ev.ident: ev.body.get("since", ev.day) for ev in prefix if ev.op == "exploited"}
    fleet = {k: dict(v, packages=[], last_scan_day=None) for k, v in DEPLOYMENTS.items()}
    issues, opened, accepted = {}, {}, {}
    # Stable sort retains receipt order within each day, including backfills.
    for event in sorted(prefix, key=lambda ev: ev.day):
        op, target, body = event
        if event.day > day:
            break
        if op == "advisories":
            issues[target] = dict(body, published_day=event.day, amended_day=None,
                                  withdrawn_day=None, exploited_day=flagged.get(target))
            del issues[target]["day"]
        elif op == "amendments":
            issues[target].update({k: v for k, v in body.items() if k != "day"},
                                  amended_day=event.day)
        elif op == "withdrawal":
            issues[target]["withdrawn_day"] = event.day
        elif op == "changes":
            fleet[target].update({k: v for k, v in body.items() if k != "day"})
        elif op == "scans":
            ordered = sorted(body["packages"], key=lambda p: (p["ecosystem"], p["package"]))
            fleet[target].update(last_scan_day=event.day, packages=ordered)
        elif op == "acceptances" and body["until"] >= day:
            key = target, body["advisory_id"]
            accepted[key] = max(accepted.get(key, -1), body["until"])

        visible = {}
        for did, dep in fleet.items():
            for aid, adv in issues.items():
                eco = adv["ecosystem"]
                if adv["withdrawn_day"] is not None:
                    continue
                for package in dep["packages"]:
                    if (package["ecosystem"], package["package"]) != (eco, "lib"):
                        continue
                    rank = RANK[eco, package["version"]]
                    if any(RANK[eco, r["introduced"]] <= rank and
                           (r["fixed"] is None or rank < RANK[eco, r["fixed"]])
                           for r in adv["ranges"]):
                        visible[did, aid] = opened.get((did, aid), event.day)
        opened = visible

    rows, risk = [], 0
    for pair, start in sorted(opened.items()):
        did, aid = pair
        dep, adv = fleet[did], issues[aid]
        severity, eco = adv["severity"], adv["ecosystem"]
        due = start + next(n for threshold, n in ((90, 7), (70, 30), (40, 90), (0, 180))
                           if severity >= threshold)
        packages = {p["package"]: p for p in dep["packages"] if p["ecosystem"] == eco}
        exploited = aid in flagged and flagged[aid] <= day
        overdue = pair not in accepted and due < day
        if pair not in accepted:
            risk += dep["criticality"] * severity * (10 if exploited else 1) * (5 if overdue else 1)
        rows.append(dict(packages["lib"], deployment_id=did, advisory_id=aid,
                         via=["client" if "client" in packages else "lib"], opened_day=start,
                         fix_by=due, exploited=exploited, overdue=overdue,
                         accepted_until=accepted.get(pair)))
    summary = dict(day=day, open_exposures=len(rows), risk=risk,
                   overdue=sum(r["overdue"] for r in rows),
                   exploited_open=sum(r["exploited"] for r in rows))
    return fleet, issues, rows, summary


def scenario():
    # L closes on the intermediate amendment on day 4. A- later backfills a
    # different version before that amendment, removing that closure for A-.
    return [
        issue(1, "L", W, 89, 0, 1), issue(1, "H", H, 100, 0, 1, 2),
        scan(2, "A", (W, 0, True), (H, 0, False)), scan(2, "A-", (W, 0, False)),
        Event("changes", "A", dict(day=4, criticality=4)),
        Event("amendments", "L", dict(day=4, ranges=ranges(W, 1))),
        scan(4, "A", (W, 1, True), (H, 2, False)),
        Event("amendments", "L", dict(day=4, ranges=ranges(W, 0, 1), severity=39)),
        scan(4, "A.", (W, 0, False)),
        accept(6, "A", "L", 13), accept(7, "A", "L", 9), accept(7, "A-", "L", 12),
        scan(8, "A", (W, 1, False), (H, 1, True)),
        Event("amendments", "L", dict(day=10, severity=90)),
        Event("plans", "", dict(day=11, slots=0)),
        Event("exploited", "L", dict(day=11, since=3)),
        scan(6, "A", (W, 2, True)), scan(4, "A."), scan(2, "A-", (W, 1, True)),
        # As known on day 11 A no longer has exposure L on day 6. Its earlier
        # acceptance still applies on day 8. A second day 6 scan changes it again.
        Event("amendments", "H", dict(day=12, severity=70)),
        scan(6, "A", (W, 0, False), (H, 1, False)),
        scan(1, "A.", (H, 2, True)), scan(8, "A"),
        scan(8, "A", (W, 0, True), (H, 1, False)),
        Event("exploited", "H", dict(day=13, since=1)),
        Event("amendments", "L", dict(day=14, severity=89)),
        Event("amendments", "L", dict(day=15, severity=90)),
        Event("changes", "A", dict(day=15, windows=[6, 3], criticality=5)),
        Event("withdrawal", "H", dict(day=16)),
    ]


class ReferenceTests(unittest.TestCase):
    def test_reference_distinguishes_overwrites_and_backfills(self):
        events = scenario()

        def fact(day, known, did="A", aid="L"):
            for row in snapshot(events, day, known)[2]:
                if (row["deployment_id"], row["advisory_id"]) == (did, aid):
                    return tuple(row[k] for k in ("opened_day", "fix_by", "exploited", "accepted_until"))

        self.assertEqual(fact(7, 10), (4, 184, False, 13))
        self.assertIsNone(fact(7, 11))
        self.assertEqual(fact(7, 12), (6, 186, True, 13))
        self.assertEqual(fact(10, 11), (8, 15, True, 13))
        self.assertEqual(fact(10, 10, "A-"), (4, 11, False, 12))
        self.assertEqual(fact(10, 11, "A-"), (2, 9, True, 12))
        self.assertEqual(fact(14, 16), (8, 38, True, None))
        self.assertEqual(snapshot(events, 16, 16)[3],
                         dict(day=16, open_exposures=2, overdue=2, exploited_open=2, risk=45000))


def varied_trace(seed):
    """Reproducible, valid histories, generated without consulting the server."""
    rng = Random(seed)
    deployments, ecosystems = list(DEPLOYMENTS), list(VERSIONS)
    severities = (0, 39, 40, 69, 70, 89, 90, 100)
    events = [issue(0, eco, eco, 95, 0, 2) for eco in ecosystems]
    for day in range(1, 26):
        events.append(Event("changes", rng.choice(deployments),
                            dict(day=day, criticality=rng.randint(1, 5), windows=[day % 7])))
        eco = rng.choice(ecosystems)
        affected = rng.sample(range(3), rng.randint(1, 3))
        events.append(Event("amendments", eco, dict(day=day, severity=rng.choice(severities),
                                                      ranges=ranges(eco, *affected))))
        if day in (5, 10, 15, 20):
            events.append(Event("exploited", ecosystems[day // 5 - 1],
                                dict(day=day, since=rng.randint(0, day))))
        for _ in range(2):
            packages = [(e, rng.randrange(3), rng.choice([True, False]))
                        for e in rng.sample(ecosystems, rng.randrange(5))]
            events.append(scan(rng.randint(max(0, day - 14), day), rng.choice(deployments), *packages))
        if day % 2 and (rows := snapshot(events, day, day)[2]):
            selected = rng.choice(rows)
            events.append(accept(day, selected["deployment_id"], selected["advisory_id"],
                                 day + rng.randrange(10)))
    return events


class MomentTests(ApiCase):
    def play(self, events):
        for name in sorted({e.body["ecosystem"] for e in events if e.op == "advisories"}):
            for rank in range(3):
                self.call("/releases", "feed", dict(entry(name, "lib", rank, True), day=0), status=201)
            client = dict(entry(name, "client", 0, True), day=0, requires=[requirement("lib")])
            self.call("/releases", "feed", client, status=201)

        high, receipts = 0, []
        for index, event in enumerate(events):
            with self.subTest(step=index, op=event.op, target=event.ident, day=event.day):
                high = max(high, event.day)
                fleet, issues, _, _ = snapshot(events[:index + 1], high, high)
                path, token, expected_status = event.request()
                args = path, token, event.body, "event " + str(index)
                status, _, raw = self.server.exchange(*args)
                self.assertEqual(status, expected_status)
                if event.op in ("scans", "changes"):
                    expected = {"deployment": fleet[event.ident]}
                elif event.op == "acceptances":
                    item = dict(event.body)
                    item["from"] = item.pop("day")
                    expected = {"acceptance": item}
                elif event.op == "plans":
                    expected = {"plan": dict(event.body, upgrades=[])}
                else:
                    expected = {"advisory": issues[event.ident]}
                self.same(json.loads(raw), expected)
                receipts.append((args, (status, raw)))
        return receipts

    def check(self, events, day, known=None, live=False):
        high = max(ev.day for ev in events)
        fleet, _, rows, summary = snapshot(events, day, high if known is None else known)
        suffix = "" if live else f"?as_of={day}"
        if known is not None:
            suffix += f"&known={known}"
        self.call("/summary" + suffix, expected=summary)
        self.call("/exposures" + suffix, expected={"exposures": rows, "has_more": False})
        if known is None:
            for did, dep in fleet.items():
                self.call("/deployments/" + did + suffix, expected={"deployment": dep})

    def test_every_cutoff_and_recovered_wire_replies(self):
        events = scenario()
        receipts = self.play(events)
        archive = self.call("/_test/export", None)
        self.check(events, 16, live=True)
        for day in range(17):
            self.check(events, day)
            for known in range(16, day - 1, -1):
                with self.subTest(as_of=day, known=known):
                    self.check(events, day, known)
        self.same(self.call("/_test/export", None), archive)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/_test/import", None, archive, status=204)
        self.server.restart()
        for args, expected in reversed(receipts):
            code, _, raw = self.server.exchange(*args)
            self.assertEqual((code, raw), expected, args[3])
        for day in (1, 4, 6, 7, 8, 10, 13, 16):
            self.check(events, day)
            for known in (10, 11, 12, 13, 16):
                if known >= day:
                    self.check(events, day, known)
        self.same(self.call("/_test/export", None), archive)

    def test_scoped_cursor_uses_knowledge_before_filtering_or_paging(self):
        events = scenario()
        self.play(events)
        for known in (10, 11, 12):
            for day in (3, 7, 9):
                rows = snapshot(events, day, known)[2]
                for token, team in [("ops", None), ("west", "W"), ("east", "E")]:
                    path = f"/exposures?known={known}&as_of={day}&ecosystem=wren&limit=1"
                    eligible = [r for r in rows if r["ecosystem"] == W and
                                (not team or DEPLOYMENTS[r["deployment_id"]]["team_id"] == team)]
                    self.call(path, token, expected={"exposures": eligible[:1], "has_more": len(eligible) > 1})
                    after = [r for r in eligible if (r["deployment_id"], r["advisory_id"]) > ("A", "L")]
                    self.call(path + "&after=A%2FL", token, expected={
                        "exposures": after[:1], "has_more": len(after) > 1})
                self.call(f"/exposures?known={known}&as_of={day}&deployment_id=A-", "east", status="not_found")

    def test_generated_mixed_histories_across_all_ecosystems(self):
        for seed in (123, 881):
            events = varied_trace(seed)
            self.call("/_test/reset", None, RESET, status=204)
            self.play(events)
            self.check(events, 25, live=True)
            self.server.restart()
            for day in range(26):
                with self.subTest(seed=seed, as_of=day):
                    self.check(events, day)
                    for known in sorted({day, min(25, day + 4), min(25, day + 14), 25}):
                        self.check(events, day, known)


if __name__ == "__main__":
    unittest.main()
