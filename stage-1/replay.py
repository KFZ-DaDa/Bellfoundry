"""Compact, portable history for high-volume scans and completed plans.

A release's position in the successful release log is a stable identifier.
Scans save those positions in *request* order. Plan results save the chosen
release references, so recovery doesn't have to rerun the scheduling policy.
"""

from base64 import b64decode, b64encode
from collections import defaultdict
from functools import reduce
from operator import or_
from struct import pack, unpack

from domain import version_key
from planner import _intervals
from storage import encode


class Releases:
    def __init__(self):
        self.items = []
        self.names = []
        self.refs = {}

    def add(self, body):
        name, version = body["package"], body["version"]
        self.refs[name, version] = len(self.items)
        self.items.append({"package": name, "version": version})
        self.names.append(name)

    def scan(self, did, key, body):
        # Deployment IDs contain no spaces. Keys can contain spaces and
        # arbitrary header bytes, so the entire remainder belongs to the key.
        try:
            refs = [self.refs[p["package"], p["version"]] for p in body["packages"]]
        except KeyError:
            return None  # A changed retry mentions an unknown release.
        packed = b64encode(pack(f">{len(refs)}I", *refs))
        return b" ".join((b"S" + did.encode(), str(body["day"]).encode(), packed,
                          key.encode("latin1")))

    def plan(self, key, body, upgrades):
        targets = [(p["deployment_id"], self.refs[p["package"], p["version"]]) for p in upgrades]
        return encode(("plan", None, key, body, targets))

    def packages(self, refs):
        return sorted(map(self.items.__getitem__, refs), key=lambda item: item["package"])


class ScanReceipt:
    """Small immutable-in-practice snapshot. Expand packages only on retry."""

    __slots__ = ("team", "criticality", "windows")

    def __init__(self, dep):
        self.team = dep["team_id"]
        self.criticality = dep["criticality"]
        self.windows = tuple(dep["windows"])

    def response(self, did, body):
        return 200, encode({"deployment": {
            "deployment_id": did, "team_id": self.team, "criticality": self.criticality,
            "windows": self.windows, "last_scan_day": body["day"],
            "packages": sorted(body["packages"], key=lambda item: item["package"]),
        }})


class Recovery:
    """Validate scan/plan histories before making restored state visible."""

    def __init__(self, session):
        self.domain = session.domain
        self.book = session.book
        self.history = defaultdict(list)
        self._coverage_at = None

    def scan(self, did, raw_day, encoded):
        day = int(raw_day)
        raw = b64decode(encoded, validate=True)
        if (str(day).encode() != raw_day or day < self.domain.day or len(raw) % 4
                or b64encode(raw) != encoded):
            raise ValueError("bad scan")
        refs = unpack(f">{len(raw) // 4}I", raw)
        names = self.book.names
        if ((refs and max(refs) >= len(names))
                or len(set(map(names.__getitem__, refs))) != len(refs)):
            raise ValueError("bad scan")
        self.history[did].append((day, refs))
        self.domain.day = day
        return ScanReceipt(self.domain.deployments[did])

    def complete_change(self, dep):
        scans = self.history.get(dep["deployment_id"])
        if scans:
            dep["last_scan_day"], refs = scans[-1]
            dep["packages"] = self.book.packages(refs)

    def _coverage(self):
        # Build one integer membership mask per release. The number of
        # publications is sufficient for invalidation: ranges never change.
        revision = len(self.book.items), len(self.domain.advisories)
        if revision == self._coverage_at:
            return
        self._coverage_at = revision
        self._advisories = list(self.domain.advisories.values())
        groups = defaultdict(list)
        for i, advisory in enumerate(self._advisories):
            groups[advisory["package"]].append((i, advisory))
        releases = defaultdict(list)
        for ref, item in enumerate(self.book.items):
            releases[item["package"]].append((version_key(item["version"]), ref))
        self._masks = [0] * len(self.book.items)
        self._closable = [False] * len(self.book.items)
        for name, entries in releases.items():
            if name not in groups:
                continue
            entries.sort()
            versions = [entry[0] for entry in entries]
            toggle = [0] * (len(entries) + 1)
            for i, a in groups[name]:
                for start, end in _intervals(versions, a["ranges"]):
                    toggle[start] ^= 1 << i
                    toggle[end] ^= 1 << i
            mask = 0
            for delta, (_, ref) in zip(toggle, entries):
                mask ^= delta
                self._masks[ref] = mask
            common = -1
            for _, ref in reversed(entries):
                self._closable[ref] = bool(self._masks[ref] & ~common)
                common &= self._masks[ref]

    def plan(self, day, slots, targets):
        """A completed plan is data. Enforce §§1 and 10 independently of rank."""
        if type(targets) is not list or len(targets) > slots:
            raise ValueError("bad plan")
        assigned = set()
        upgrades = []
        items, names = self.book.items, self.book.names
        for pair in targets:
            if type(pair) is not list or len(pair) != 2:
                raise ValueError("bad upgrade")
            did, ref = pair
            if (type(did) is not str or did not in self.history
                    or type(ref) is not int or not 0 <= ref < len(items)
                    or day % 7 not in self.domain.deployments[did]["windows"]):
                raise ValueError("ineligible upgrade")
            name = names[ref]
            current = next((r for r in self.history[did][-1][1] if names[r] == name), None)
            if (current is None or (did, name) in assigned
                    or version_key(items[current]["version"]) >= version_key(items[ref]["version"])):
                raise ValueError("illegal upgrade")
            assigned.add((did, name))
            upgrades.append({"deployment_id": did, **items[ref]})
        if len(targets) < slots:
            self._coverage()
            for did, scans in self.history.items():
                if day % 7 in self.domain.deployments[did]["windows"]:
                    for ref in scans[-1][1]:
                        if self._closable[ref] and (did, names[ref]) not in assigned:
                            raise ValueError("unused slot")
        return upgrades

    def finish(self):
        # Only the final installation is needed in the live indices. For
        # each open advisory, walk backward through the uninterrupted run
        # of affected scans, never earlier than its publication.
        if not self.history:
            return
        self._coverage()
        domain = self.domain
        mask_of = self._masks.__getitem__
        for did, scans in self.history.items():
            since, latest = scans[-1]
            packages = {self.book.names[i]: self.book.items[i]["version"] for i in latest}
            opened = {}
            remaining = reduce(or_, map(mask_of, latest), 0)
            for j in range(len(scans) - 2, -2, -1):
                if not remaining:
                    break
                past = reduce(or_, map(mask_of, scans[j][1]), 0) if j >= 0 else 0
                starts = remaining & ~past
                while starts:
                    bit = starts & -starts
                    starts ^= bit
                    a = self._advisories[bit.bit_length() - 1]
                    opened[a["advisory_id"]] = max(since, a["published_day"])
                remaining &= past
                if j >= 0:
                    since = scans[j][0]
            domain.restore_scan(did, packages, scans[-1][0], opened)
