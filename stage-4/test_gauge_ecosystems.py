"""Semantic version boundaries, spelling, scope and retries.

All acceptance checks use HTTP. The separate pairwise crane comparison also
exercises the key interface shared by replay and planning. Its comparator
walks the two strings directly without constructing sortable keys.
"""

from itertools import product
import random
import unittest
from urllib.parse import urlencode

from test_contract import ApiCase, advisory


# Strictly increasing rows, semantically equal text within each row.
ORDER = {
    "plain": [("0.0.0",), ("1.9.999999999",), ("1.10.0",), ("2.0.0",)],
    "wren": [
        ("1.0.0--",), ("1.0.0-01a",), ("1.0.0-A",), ("1.0.0-a",),
        ("1.0.0-a.x",), ("1.0.0-a.2", "1.0.0-a.2+00001"),
        ("1.0.0-a.10",), ("1.0.0-zz",), ("1.0.0-0",), ("1.0.0-0.x",),
        ("1.0.0-999999999",), ("1.0.0+X", "1.0.0", "1.0.0+" + "0" * 58),
        ("1.0.1-a",),
    ],
    "heron": [
        ("1.9.post999999999",), ("1.10.dev0", "0!1.10.0.dev0"), ("1.10.dev2",),
        ("1.10a0",), ("1.10a10",), ("1.10b0",), ("1.10rc1", "1.10.0.0rc1"),
        ("1.10", "0!1.10.0.0.0"), ("1.10.post1",), ("1.10.post2",),
        ("1.10.0.0.1.dev0",), ("999999999",), ("1!0.dev0",), ("1!0", "1!0.0"),
    ],
    "crane": [
        ("0", "000-0", "0:00-000"), ("1~~",), ("1~rc",), ("1-~",),
        ("01-00", "1", "0:001-0"), ("1-0a",), ("1-1",), ("1-a", "1-a00"),
        ("1-.",), ("1-+",), ("1A",), ("1Z",), ("1a~",), ("1a", "1a000"),
        ("1a0a",), ("1a2", "01a002"), ("1a10",), ("1aa",), ("1.",),
        ("1+",), ("2",), ("10",), ("1:0", "1:000-00"),
    ],
}


def crane_compare(left, right):
    def split(text):
        epoch, colon, rest = text.partition(":")
        before, dash, revision = (rest if colon else text).partition("-")
        return int(epoch) if colon else 0, before, revision if dash else "0"

    def part(a, b):
        def rank(s):
            if not s or s[0].isdigit():
                return 0
            return {"~": -1, ".": 200, "+": 201}.get(s[0], ord(s[0]))

        def number(s):
            value = 0
            while s and s[0].isdigit():
                value = value * 10 + int(s[0])
                s = s[1:]
            return value, s

        while a or b:
            while rank(a) or rank(b):
                if rank(a) != rank(b):
                    return rank(a) - rank(b)
                a, b = a[1:], b[1:]
            x, a = number(a)
            y, b = number(b)
            if x != y:
                return x - y
        return 0

    e, u, r = split(left)
    f, v, s = split(right)
    return e - f or part(u, v) or part(r, s)


class ComparisonTests(unittest.TestCase):
    def test_reference_crane_has_known_end_and_zero_order(self):
        for i, row in enumerate(ORDER["crane"]):
            for j, other in enumerate(ORDER["crane"]):
                for a, b in product(row, other):
                    value = crane_compare(a, b)
                    self.assertEqual((value > 0) - (value < 0), (i > j) - (i < j), (a, b))

    def test_pairwise_crane_key_and_hash_agree_with_reference(self):
        from domain import version_key
        rng = random.Random(12049)
        parts = ["", "~", "~~", "A", "Z", "a", "aa", "a~", "A.", ".", "+", ".+", "~+"]
        numbers = ["", "0", "00", "01", "2", "10", "99999999"]
        versions = [v for row in ORDER["crane"] for v in row]
        for _ in range(128):
            letters = rng.choice(parts)
            run = rng.choice(numbers if letters else ["", "0"])
            revision = rng.choice(["", "-a", "-0", "-~2", "-0+", "-0009", "-01a0"])
            versions.append(rng.choice(["", "0:", "1:"]) + "1" + letters + run + revision)
        keys = {v: version_key(v, "crane") for v in versions}
        for a, b in product(keys, repeat=2):
            expected = crane_compare(a, b)
            x, y = keys[a], keys[b]
            self.assertEqual((x < y, x == y, x > y),
                             (expected < 0, expected == 0, expected > 0), (a, b))
            if not expected:
                self.assertEqual(hash(x), hash(y), (a, b))


def item(eco, version, package="p"):
    return {"ecosystem": eco, "package": package, "version": version}


class EcosystemTests(ApiCase):
    def test_release_scan_and_both_range_boundaries_follow_same_order(self):
        for ecosystem, groups in ORDER.items():
            with self.subTest(ecosystem=ecosystem):
                # Publish before releasing. Exactly one interval must match at a time.
                for i, group in enumerate(groups):
                    end = groups[i + 1][-1] if i + 1 < len(groups) else None
                    body = dict(advisory(ecosystem + str(i), "p", 70, (group[-1], end)),
                                ecosystem=ecosystem)
                    self.publish(body)
                    if len(group) > 1:
                        invalid = dict(body, ranges=[{"introduced": group[0], "fixed": group[-1]}])
                        self.call("/advisories", "feed", invalid, status="validation_failed")
                for group in reversed(groups):
                    release = dict(item(ecosystem, group[0]), day=0)
                    self.call("/releases", "feed", release, status=201,
                              expected={"release": dict(release, requires=[])})
                    for alias in group[1:]:
                        self.call("/releases", "feed", dict(release, version=alias), status="already_released")
                for i, group in enumerate(groups):
                    package = item(ecosystem, group[-1])
                    dep = self.report("A", {"day": 0, "packages": [package]})
                    self.same(dep["deployment"]["packages"], [package])
                    row = dict(package, deployment_id="A", advisory_id=ecosystem + str(i),
                               opened_day=0, fix_by=30, exploited=False, overdue=False, via=["p"],
                               accepted_until=None)
                    self.call("/exposures", "east", expected={"exposures": [row], "has_more": False})
        self.server.restart()
        self.call("/exposures?ecosystem=crane", expected={"exposures": [row], "has_more": False})

    def test_invalid_versions_and_ecosystems_rejected_everywhere(self):
        invalid = {
            "plain": ["1", "1.2.3-dev", "01.2.3", "1.2.3+1"],
            "wren": ["1.2.3-", "1.2.3+", "1.2.3-rc.", "1.2.3-rc..1", "1.2.3-01",
                     "1.2.3-1000000000", "1.2.3+ab_c", "1.2.3+a+b", "1.2.3+" + "a" * 59],
            "heron": ["!1", "00!1", "1!01", "1.2.3.4.5.6", "1rc", "1a01", "1RC1",
                      "1.dev1.post2", "1.post0rc1", "1.dev1000000000", "1.post1+build"],
            "crane": [":0", "01:0", "a1", "1-","1-a-b", "1:1:0", "1_1", "1-a0000000000",
                      "0000000000", "1" + "~" * 64],
        }
        for ecosystem in invalid:
            invalid[ecosystem].extend([None, True, 1, [], {}, "", "1.2.3\n", "１.2.3"])
        cases = [(eco, version) for eco, values in invalid.items() for version in values]
        cases.extend((e, "1.2.3") for e in (None, "", "Plain", "other", 1, False, [], {}))
        for eco, version in cases:
            with self.subTest(ecosystem=eco, version=version):
                pkg = item(eco, version)
                for endpoint in ("/releases", "/yanks"):
                    self.call(endpoint, "feed", dict(pkg, day=10), status="validation_failed")
                self.report("A", {"day": 10, "packages": [pkg]}, status="validation_failed")
                # null range bounds are permitted even though null scan versions are not.
                if version is not None:
                    bad = dict(advisory("bad", "p", 1, (None, version)), ecosystem=eco)
                    self.call("/advisories", "feed", bad, status="validation_failed")
        for eco in ("", "other", "CRANE", "heron\n", "plain ", "wren\x00"):
            self.call("/exposures?" + urlencode({"ecosystem": eco}), status="validation_failed")
        self.assertEqual(self.call("/summary")["day"], 0)
        for eco, version in [("crane", "1" + "~" * 63), ("wren", "1.2.3+" + "a" * 58),
                             ("heron", "999999999!" + ".".join(["999999999"] * 5) + ".dev0")]:
            self.assertEqual(len(version), 64)
            self.call("/releases", "feed", dict(item(eco, version), day=0), status=201)

    def test_one_name_four_ecosystems_filtered_pagination_and_alias_retries(self):
        source = [item("wren", "1.0.0+first"), item("plain", "1.0.0"), item("heron", "1"),
                  item("crane", "01"), item("heron", "1.2", "a")]
        installed = [item("wren", "1.0.0+scan"), item("plain", "1.0.0"), item("heron", "1.0"),
                     item("crane", "1-00"), item("heron", "0!1.2.0", "a")]
        for j, package in enumerate(source):
            self.call("/releases", "feed", dict(package, day=0), status=201)
            self.publish(dict(advisory(f"x{j}", package["package"], 90, (None, None)),
                              ecosystem=package["ecosystem"]))
        for dep in ("A", "A-", "A."):
            body = {"day": 1, "packages": installed}
            result = self.report(dep, body, key=dep)
            self.same(result["deployment"]["packages"],
                      sorted(installed, key=lambda p: (p["ecosystem"], p["package"])))
        for duplicate in [[installed[1], {"package": "p", "version": "1.0.0"}],
                          [installed[2], source[2]]]:
            self.report("A", {"day": 1, "packages": duplicate}, status="validation_failed")
        self.report("A", {"day": 1, "packages": source}, key="A", status="idempotency_key_reuse")
        self.report("A", {"day": 1, "packages": installed[::-1]}, key="A", status="idempotency_key_reuse")
        self.report("A", {"day": 4, "packages": source})
        self.call("/deployments/A/changes", "ops", {"day": 9, "criticality": 5})
        self.call("/advisories/x2/exploited", "feed", {"day": 9})
        before = self.call("/summary")
        self.same(before, {"day": 9, "open_exposures": 15, "overdue": 15,
                           "exploited_open": 3, "risk": 11 * 14 * 90 * 5})

        def check():
            for token, ids in (("east", ["A", "A."]), ("west", ["A-"]), ("ops", ["A", "A-", "A."])):
                expected = [dict(p, deployment_id=dep, advisory_id=f"x{i}", opened_day=1, fix_by=8,
                                 overdue=True, exploited=i == 2, via=[p["package"]], accepted_until=None)
                            for dep in ids for i, p in enumerate(source if dep == "A" else installed)
                            if p["ecosystem"] == "heron"]
                self.call("/exposures?ecosystem=heron&limit=2", token,
                          expected={"exposures": expected[:2], "has_more": len(expected) > 2})
                self.call("/exposures?ecosystem=heron&after=A%2Fx4", token, expected={
                    "exposures": [r for r in expected if r["deployment_id"] != "A"], "has_more": False})
            self.call("/exposures?ecosystem=heron&deployment_id=A-", "east", status="not_found")
            replay = self.report("A", body, key="A")
            self.assertEqual(replay["deployment"]["criticality"], 2)
            self.same(replay["deployment"]["packages"],
                      sorted(installed, key=lambda p: (p["ecosystem"], p["package"])))
            self.report("A", {"day": 1, "packages": source}, key="A", status="idempotency_key_reuse")
            self.same(self.call("/summary"), before)

        check()
        snapshot = self.call("/_test/export", None)
        self.call("/_test/import", None, snapshot, status=204)
        self.server.restart()
        check()


if __name__ == "__main__":
    unittest.main()
