"""Compact, portable history for high-volume scans and completed plans.

A release's position in the successful release log is a stable identifier.
Scans save those positions in *request* order. Plan results save the chosen
release references, so recovery doesn't have to rerun the scheduling policy.
"""

from binascii import hexlify, unhexlify
from collections import defaultdict
from struct import pack, unpack

from domain import version_key
from planner import _intervals
from storage import encode


class Releases:
    def __init__(self):
        self.items = []
        self.names = []
        self.versions = []
        self.refs = {}

    def add(self, body):
        name, version = body["package"], body["version"]
        self.refs[name, version] = len(self.items)
        self.items.append({"package": name, "version": version})
        self.names.append(name)
        self.versions.append(version_key(version))

    def scan(self, did, key, body):
        # Deployment IDs contain no spaces. Keys can contain spaces and
        # arbitrary header bytes, so the entire remainder belongs to the key.
        try:
            refs = [self.refs[p["package"], p["version"]] for p in body["packages"]]
        except KeyError:
            return None  # A changed retry mentions an unknown release.
        # Two bytes cover the published ceiling of 3,000 release positions.
        packed = hexlify(pack(f">{len(refs)}H", *refs))
        return b" ".join((b"S" + did.encode(), str(body["day"]).encode(), packed,
                          key.encode("latin1")))

    def plan(self, key, body, upgrades):
        targets = [(p["deployment_id"], self.refs[p["package"], p["version"]]) for p in upgrades]
        return encode(("plan", None, key, body, targets))

    def packages(self, refs):
        return sorted(map(self.items.__getitem__, refs), key=lambda item: item["package"])


class ScanReceipt:
    """Freeze the settings at scan time. Expand packages only on retry."""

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


class PlanReceipt:
    """Keep a recovered plan compact until the caller needs its reply."""

    def __init__(self, targets):
        self.targets = targets

    def response(self, book, body):
        upgrades = [{"deployment_id": did, **book.items[ref]} for did, ref in self.targets]
        return 201, encode({"plan": {**body, "upgrades": upgrades}})


class Recovery:
    """Validate scan/plan histories before making restored state visible."""

    def __init__(self, session):
        self.domain = session.domain
        self.book = session.book
        self.history = defaultdict(list)
        self.receipts = {}
        self.last_day = (b"0", 0)
        self._coverage_at = None

    def scan(self, did, raw_day, encoded):
        previous, day = self.last_day
        if raw_day != previous:
            day = int(raw_day)
            if str(day).encode() != raw_day:
                raise ValueError("bad day")
            self.last_day = raw_day, day
        raw = unhexlify(encoded)
        if day < self.domain.day or len(raw) % 2 or hexlify(raw) != encoded:
            raise ValueError("bad scan")
        refs = unpack(f">{len(raw) // 2}H", raw)
        names = self.book.names
        try:
            if len({names[i] for i in refs}) != len(refs):
                raise ValueError("duplicate package")
        except IndexError as exc:
            raise ValueError("unknown release") from exc
        self.history[did].append((day, refs))
        self.domain.day = day
        if did not in self.receipts:
            self.receipts[did] = ScanReceipt(self.domain.deployments[did])
        return self.receipts[did]

    def complete_change(self, dep):
        self.receipts.pop(dep["deployment_id"], None)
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
        remaining = {}
        versions, names = self.book.versions, self.book.names
        n = len(names)
        for pair in targets:
            if type(pair) is not list or len(pair) != 2:
                raise ValueError("bad upgrade")
            did, ref = pair
            if type(did) is not str or type(ref) is not int or not 0 <= ref < n:
                raise ValueError("ineligible upgrade")
            if did not in remaining:
                if did not in self.history or day % 7 not in self.domain.deployments[did]["windows"]:
                    raise ValueError("ineligible deployment")
                remaining[did] = {names[r]: r for r in self.history[did][-1][1]}
            current = remaining[did].pop(names[ref], None)
            if current is None or versions[current] >= versions[ref]:
                raise ValueError("illegal upgrade")
        if len(targets) < slots:
            self._coverage()
            for did, scans in self.history.items():
                if day % 7 in self.domain.deployments[did]["windows"]:
                    refs = remaining[did].values() if did in remaining else scans[-1][1]
                    if any(map(self._closable.__getitem__, refs)):
                        raise ValueError("unused slot")
        return targets

    def finish(self):
        # Only the final installation is needed in the live indices. For
        # each open advisory, walk backward through the uninterrupted run
        # of affected scans, never earlier than its publication.
        if not self.history:
            return
        self._coverage()
        domain = self.domain
        masks = self._masks
        for did, scans in self.history.items():
            since, latest = scans[-1]
            packages = {self.book.names[i]: self.book.items[i]["version"] for i in latest}
            opened = {}
            remaining = 0
            for ref in latest:
                remaining |= masks[ref]
            for j in range(len(scans) - 2, -2, -1):
                if not remaining:
                    break
                past = 0
                if j >= 0:
                    for ref in scans[j][1]:
                        past |= masks[ref]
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
