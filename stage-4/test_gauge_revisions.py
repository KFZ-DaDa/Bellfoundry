"""Stage 4 HTTP boundaries. No production imports or policy assumptions.

§§3–8, 12: identity, permissions, target, body and key precede time and state.
§§9–11: exploit counts survive acceptance, terms include both ends, expiry
restores overdue weight, and a closing/reopening pair retains its acceptance.
§§2, 12–13: concurrent callers and identical refusals after crash and transfer.
"""

from concurrent.futures import ThreadPoolExecutor
from threading import Barrier
import unittest

from test_contract import ApiCase, RESET, advisory, scan
from test_gauge_plans import VERSIONS


AMEND = "/advisories/x/amendments"
FLAG = "/advisories/x/exploited"
REMOVE = "/advisories/x/withdrawal"
ACCEPT = "/acceptances"


def term(day, until, did="A", aid="x"):
    return dict(day=day, until=until, deployment_id=did, advisory_id=aid)


def accepted(body):
    wire = dict(body)
    wire["from"] = wire.pop("day")
    return {"acceptance": wire}


class RevisionTests(ApiCase):
    def test_advisory_order_validation_and_exact_records(self):
        for path in (AMEND, FLAG, REMOVE):
            absent = path.replace("/x/", "/missing/")
            for caller, status in [(None, "unauthenticated"), ("unknown", "unauthenticated"),
                                   ("east", "forbidden"), ("ops", "forbidden"),
                                   ("scanner", "forbidden"), ("feed", "not_found")]:
                self.call(absent, caller, b"{", key=None, status=status)
        body = dict(advisory("x", "p", 70, ("1.dev0", "2")), day=4, ecosystem="heron")
        current = dict(body, published_day=4, exploited_day=None, amended_day=None, withdrawn_day=None)
        del current["day"]
        self.call("/advisories", "feed", body, status=201, expected={"advisory": current})
        key = "k" * 200
        changed = {"severity": 0, "day": 5, "ranges": [{"introduced": "1rc1", "fixed": "1"}] * 10}
        for path, good in ((AMEND, changed), (FLAG, {"day": 5}), (REMOVE, {"day": 5})):
            for bad in (b"{", b"null", b"[]", {}, dict(good, day=False), dict(good, day=-1),
                        dict(good, day=1.5), dict(good, day="5"), dict(good, advisory_id="x")):
                self.call(path, "feed", bad, key=key, status="validation_failed")
            for bad_key in (None, "", key + "x"):
                self.call(path, "feed", good, key=bad_key, status="validation_failed")
        for field in ("ranges", "severity", "since", "withdrawn_day"):
            self.call(REMOVE, "feed", {"day": 50, field: 0}, key=key, status="validation_failed")
        for bad in (None, False, -1, 6, "2", 1.5, {}, []):
            self.call(FLAG, "feed", {"day": 5, "since": bad}, key=key, status="validation_failed")
        for invalid in ({}, {"likelihood": 1}, {"severity": 90, "ecosystem": "heron"},
                        *({"severity": s} for s in (None, True, 1.5, -1, 101, [], "90")),
                        *({"ranges": r} for r in (None, [], "1", {}, [1], [{"fixed": "1"}],
                          changed["ranges"] * 2, [dict(changed["ranges"][0], extra=True)]))):
            self.call(AMEND, "feed", dict(invalid, day=50), key=key, status="validation_failed")
        self.assertEqual(self.call("/summary")["day"], 4)
        self.call("/advisories/x", expected={"advisory": current})
        current.update(severity=0, amended_day=5, ranges=changed["ranges"])
        first = self.call(AMEND, "feed", changed, key=key, expected={"advisory": current})
        self.call(AMEND, "feed", dict(day=0, severity=True), key=key, status="validation_failed")
        self.call(REMOVE, "feed", dict(day=0), key=key, status="idempotency_key_reuse")
        self.call(AMEND, "feed", dict(day=4, severity=1), key=key, status="idempotency_key_reuse")
        self.call(FLAG, "feed", dict(day=4, since=3), status="stale_time")
        refused = dict(day=50, since=3)
        denial = self.call(FLAG, "feed", refused, key="early", status="before_publication")
        self.assertEqual(self.call("/summary")["day"], 5)
        current.update(exploited_day=4)
        self.call(FLAG, "feed", dict(day=8, since=4), expected={"advisory": current})
        self.call(FLAG, "feed", dict(day=50), status="already_exploited")
        current.update(amended_day=9, severity=100)
        self.call(AMEND, "feed", dict(day=9, severity=100), expected={"advisory": current})
        current.update(withdrawn_day=9)
        withdrawn = self.call(REMOVE, "feed", dict(day=9), key="withdraw", expected={"advisory": current})
        for path, valid in [(AMEND, {"severity": 5}), (REMOVE, {}), (FLAG, {})]:
            self.call(path, "feed", dict(valid, day=8), status="stale_time")
            self.call(path, "feed", dict(valid, day=99), status="withdrawn")
        self.assertEqual(self.call("/summary")["day"], 9)
        self.call("/tokens", "ops", dict(role="feed", day=10, token="feed2"))
        self.server.restart()
        self.call(AMEND, "feed", changed, key=key, status="unauthenticated")
        self.call(AMEND, "feed2", dict(reversed(list(changed.items()))), key=key, expected=first)
        self.call(REMOVE, "feed2", dict(day=9), key="withdraw", expected=withdrawn)
        self.call(FLAG, "feed2", refused, key="early", status="before_publication", expected=denial)
        self.call("/advisories/x", expected={"advisory": current})

    def test_range_order_inherits_the_published_ecosystem(self):
        for eco, aliases in VERSIONS.items():
            body = dict(advisory(eco, "p", 1, (None, None)), ecosystem=eco)
            self.call("/advisories", "feed", body, status=201)
            path = f"/advisories/{eco}/amendments"
            low, equal = aliases[0][0], aliases[0][-1]
            high = aliases[1][0]
            for a, b in ((high, equal), (low, equal), ("", high), ("9" * 65, None), (False, low)):
                self.call(path, "feed", dict(day=0, ranges=[dict(introduced=a, fixed=b)]),
                          status="validation_failed")
            ranges = [dict(introduced=equal, fixed=high), dict(introduced=None, fixed=low)]
            response = self.call(path, "feed", dict(day=0, ranges=ranges))["advisory"]
            self.same(response["ranges"], ranges)
            self.same(response["amended_day"], 0)
            self.same(response["severity"], 1)

    def test_acceptance_scope_first_failure_and_immutable_refusals(self):
        body = term(3, 7)
        for caller, code in [(None, "unauthenticated"), ("scanner", "forbidden"), ("feed", "forbidden")]:
            self.call(ACCEPT, caller, b"[]", key=None, status=code)
        for key in (None, "", "x" * 201):
            self.call(ACCEPT, "east", body, key=key, status="validation_failed")
        for missing in body:
            self.call(ACCEPT, "east", {k: v for k, v in body.items() if k != missing},
                      key="shared", status="validation_failed")
        for edit in ({"from": 3}, {"day": -1}, {"day": True}, {"day": 0.2},
                     *({"until": u} for u in (-1, 2, "9", 7.0, True, [], None)),
                     *({k: v} for k in ("deployment_id", "advisory_id")
                       for v in (0, False, [], None, "", "bad/", "a" * 65))):
            self.call(ACCEPT, "east", dict(body, **edit), key="shared", status="validation_failed")
        self.call(ACCEPT, "ops", term(3, 7, "unknown"), status="not_found")
        self.call(ACCEPT, "east", term(3, 7, "A-"), status="not_found")
        self.call(ACCEPT, "west", body, key="shared", status="not_found")
        refusal = self.call(ACCEPT, "east", body, key="shared", status="not_exposed")
        self.assertEqual(self.call("/summary")["day"], 0)
        self.release("p", "1.0.0")
        self.call("/advisories", "feed", advisory("x", "p", 95, (None, None)), status=201)
        self.call(ACCEPT, "ops", body, status="not_exposed")  # known, but closed
        self.report("A", scan(3, ("p", "1.0.0")))
        self.call(ACCEPT, "ops", body, key="shared", status=201, expected=accepted(body))
        self.call(ACCEPT, "east", body, key="ok", status=201, expected=accepted(body))
        self.call("/tokens", "ops", dict(team_id="E", token="east2", day=4))
        self.call(REMOVE, "feed", dict(day=4))
        self.call(ACCEPT, "east2", term(4, 7), status="not_exposed")
        self.call(ACCEPT, "east2", term(3, 7, "A-"), status="stale_time")
        self.call(ACCEPT, "east2", term(3, 8), key="shared", status="idempotency_key_reuse")
        self.call(ACCEPT, "east2", term(3, 2), key="shared", status="validation_failed")
        archive = self.call("/_test/export", None)
        self.call("/_test/reset", None, RESET, status=204)
        self.call("/_test/import", None, archive, status=204)
        self.server.restart()
        self.call(ACCEPT, "east", body, key="shared", status="unauthenticated")
        self.call(ACCEPT, "east2", body, key="shared", status="not_exposed", expected=refusal)
        self.call(ACCEPT, "west", body, key="shared", status="not_found")
        for caller, key in (("east2", "ok"), ("ops", "shared")):
            self.call(ACCEPT, caller, body, key=key, status=201, expected=accepted(body))
        self.same(self.call("/_test/export", None), archive)

    def test_terms_zero_overlap_expiry_and_reentry(self):
        self.release("p", "1.0.0")
        self.report("A", scan(0, ("p", "1.0.0")))
        self.call("/advisories", "feed", advisory("x", "p", 95, (None, None)), status=201)
        self.call(FLAG, "feed", dict(day=0, since=0))
        for body in (term(0, 0), term(9, 10), term(10, 18), term(11, 12), term(15, 20)):
            self.call(ACCEPT, "east", body, status=201, expected=accepted(body))
        self.report("A", scan(17))
        self.call(ACCEPT, "ops", term(17, 30), status="not_exposed")
        self.report("A", scan(17, ("p", "1.0.0")))
        self.call("/plans", "ops", dict(day=25, slots=0), status=201)
        for day, until in [(0, 0), (1, None), (7, None), (8, None), (9, 10), (10, 18), (11, 18),
                           (12, 18), (14, 18), (15, 20), (17, 20), (20, 20), (21, None), (25, None)]:
            start = 17 if day >= 17 else 0
            late = until is None and day > start + 7
            risk = 0 if until is not None else 9500 if late else 1900
            self.call(f"/summary?as_of={day}", expected=dict(
                day=day, open_exposures=1, overdue=int(late), exploited_open=1, risk=risk))
            row = dict(deployment_id="A", advisory_id="x", ecosystem="plain", package="p",
                       version="1.0.0", via=["p"], opened_day=start, fix_by=start + 7,
                       exploited=True, overdue=late, accepted_until=until)
            self.call(f"/exposures?as_of={day}&known={day}", "east",
                      expected={"exposures": [row], "has_more": False})

    def test_known_bounds_and_exact_large_days(self):
        self.call("/plans", "ops", dict(day=8, slots=0), status=201)
        saved = self.call("/_test/export", None)
        for path in ("/exposures", "/summary"):
            self.call(path + "?known=8", status="validation_failed")
            self.call(path + "?known=0&as_of=-1", status="validation_failed")
            for bad in ("", "-1", "0", "3", "9", "4.0", "4e0", "false", "null", "0x4", "4%20",
                        "%EF%BC%94", "%204", "5%00", "5%0A", "4&known=4", "9" * 5000):
                with self.subTest(endpoint=path, raw=bad[:15]):
                    self.call(path + "?as_of=4&known=" + bad, status="validation_failed")
            for known in (4, 5, 8):
                self.same(self.call(f"{path}?as_of=4&known={known}"), self.call(path + "?as_of=4"))
        self.call("/summary?known=5", "east", status="forbidden")
        self.call("/exposures?as_of=-1&known=5", None, status="unauthenticated")
        self.same(self.call("/_test/export", None), saved)
        far = 10**24 + 1
        self.call("/plans", "ops", dict(day=far, slots=0), status=201)
        self.report("A", scan(far - 14))
        self.report("A", scan(far - 15), status="stale_time")
        self.call(f"/summary?as_of={far - 14}&known={far - 1}",
                  expected=dict(day=far - 14, open_exposures=0, exploited_open=0, overdue=0, risk=0))
        self.call(f"/summary?as_of=0&known={far + 1}", status="validation_failed")

    def test_lookback_and_release_checks_at_acceptance(self):
        self.call("/advisories", "feed", advisory("x", "p", 90, (None, None)), status=201)
        self.call("/tokens", "ops", dict(day=15, team_id="W", token="west2"))
        old = scan(1, ("p", "1.0.0"))
        self.report("A", scan(0, ("p", "1.0.0")), status="stale_time")
        self.report("A", old, key="unknown", status="unknown_release")
        self.release("p", "1.0.0", day=15)
        self.report("A", old, key="unknown", status="unknown_release")
        saved = self.report("A", old, key="permitted")
        self.same(saved["deployment"]["last_scan_day"], 1)
        self.call("/summary", expected=dict(day=15, open_exposures=1, overdue=1, exploited_open=0, risk=900))
        self.call("/summary?as_of=10&known=14", expected=dict(
            day=10, open_exposures=0, overdue=0, exploited_open=0, risk=0))
        self.call("/summary?as_of=10&known=15", expected=dict(
            day=10, open_exposures=1, overdue=1, exploited_open=0, risk=900))
        self.call("/deployments/A?as_of=1", expected=saved)
        self.call(AMEND, "feed", dict(day=14, severity=1), status="stale_time")
        self.call("/deployments/A/changes", "ops", dict(day=16, criticality=5))
        self.report("A", old, status="stale_time")
        self.report("A", scan(2))
        self.server.restart()
        self.report("A", old, key="permitted", expected=saved)
        self.report("A", old, key="unknown", status="unknown_release")
        self.call("/summary", expected=dict(day=16, open_exposures=0, overdue=0, exploited_open=0, risk=0))

    def test_concurrent_acceptances_and_caller_key_race(self):
        self.release("p", "1.0.0")
        self.report("A", scan(0, ("p", "1.0.0")))
        self.call("/advisories", "feed", advisory("x", "p", 93, (None, None)), status=201)
        gate = Barrier(24)

        def write(index):
            body = term(12, 12 + index) if index < 12 else term(12, 12 + index % 2)
            key = str(index) if index < 12 else "contested"
            gate.wait(timeout=10)
            return body, self.server.request(ACCEPT, "east", body, key)

        with ThreadPoolExecutor(max_workers=24) as pool:
            outcomes = list(pool.map(write, range(24)))
        wins = {body["until"] for body, (status, _) in outcomes[12:] if status == 201}
        self.assertEqual(len(wins), 1)
        for index, (body, (code, data)) in enumerate(outcomes):
            if index < 12 or body["until"] in wins:
                self.assertEqual(code, 201)
                self.same(data, accepted(body))
            else:
                self.assertEqual((code, data["error"]["code"]), (409, "idempotency_key_reuse"))
        self.server.restart()
        winner = term(12, next(iter(wins)))
        self.call(ACCEPT, "east", winner, key="contested", status=201, expected=accepted(winner))
        self.same(self.call("/exposures")["exposures"][0]["accepted_until"], 23)
        self.same(self.call("/summary")["risk"], 0)


if __name__ == "__main__":
    unittest.main()
