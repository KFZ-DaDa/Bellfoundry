"""Compact, portable history for high-volume scans and completed plans.

A release's position in the successful release log is a stable identifier.
Scans save those positions in *request* order. Plan results save the chosen
release references, so recovery doesn't have to rerun the scheduling policy.
"""

from binascii import hexlify, unhexlify
from collections import defaultdict
from operator import itemgetter
from struct import iter_unpack, pack, unpack

from domain import package_id, version_key
from planner import _intervals
from storage import encode


# The published 3,000 release positions fit in 14 bits. A zero prefix
# identifies the release as written (plain implicitly). The three other
# prefixes distinguish explicit plain, a literal alias and a cached alias.
_EXPLICIT_PLAIN = 1 << 15
_ALIAS = 1 << 14
_KNOWN_ALIAS = _EXPLICIT_PLAIN | _ALIAS
_REFERENCE = _ALIAS - 1


class Releases:
    def __init__(self, deployments):
        self.deployments = tuple(deployments)
        self.dep_refs = {did: i for i, did in enumerate(self.deployments)}
        self.items = []
        self.names = []
        self.groups = []
        self.group_ids = {}
        self.versions = []
        self.refs = {}
        self._alias_ids = {}
        self._scan_items = {}

    def add(self, body):
        name, version = package_id(body), body["version"]
        key = version_key(version, name[0])
        ref = len(self.items)
        if ref > _REFERENCE:
            raise ValueError("release reference out of range")
        self.refs[name, key] = ref
        item = {"ecosystem": name[0], "package": name[1], "version": version}
        self.items.append(item)
        self.names.append(name)
        group = self.group_ids.setdefault(name, len(self.group_ids))
        self.groups.append(group)
        self.versions.append(key)
        self._scan_items[ref] = group, ref, item
        if name[0] == "plain":
            self._scan_items[_EXPLICIT_PLAIN | ref] = group, ref, item
            self._scan_items[ref] = group, ref, {"package": name[1], "version": version}

    def _remember(self, ref, text):
        # Spell an alias in full on first use, then reference that immutable
        # entry. Once the table is full, further aliases remain literal.
        if (ref, text) in self._alias_ids:
            raise ValueError("repeated alias definition")
        if len(self._alias_ids) <= _REFERENCE:
            code = _KNOWN_ALIAS | len(self._alias_ids)
            self._alias_ids[ref, text] = code
            self._scan_items[code] = self.groups[ref], ref, dict(self.items[ref], version=text)

    def scan(self, did, key, body):
        # Deployment IDs contain no spaces. Keys can contain spaces and
        # arbitrary header bytes, so the entire remainder belongs to the key.
        refs, aliases = [], []
        for item in body["packages"]:
            name, text = package_id(item), item["version"]
            ref = self.refs[name, version_key(text, name[0])]
            if text != self.items[ref]["version"]:
                code = self._alias_ids.get((ref, text))
                if code is None:
                    self._remember(ref, text)
                    ref |= _ALIAS
                    aliases.append(text.encode("ascii"))
                else:
                    ref = code
            elif name[0] == "plain" and "ecosystem" in item:
                ref |= _EXPLICIT_PLAIN
            refs.append(ref)
        packed = hexlify(pack(f">{len(refs)}H", *refs))
        if aliases:
            # No version grammar permits a comma or a space.
            packed += b"," + b",".join(aliases)
        return b" ".join((b"S" + did.encode(), str(body["day"]).encode(), packed,
                          key.encode("latin1")))

    def matches(self, saved, did, body):
        ident, day, encoded, _ = saved.split(b" ", 3)
        if ident[1:] != did.encode() or day != str(body["day"]).encode():
            return False
        # A retry of a first use must still match its literal spelling.
        # Resolve the original command without registering anything new.
        entries = self.decode_scan(encoded, legacy=False, remember=False)
        return [item for _, _, item in entries] == body["packages"]

    def plan(self, upgrades):
        # Preserve the planner's order without storing up to 9,000 copies
        # of long names in every completed response.
        pairs = []
        for item in upgrades:
            name = package_id(item)
            ref = self.refs[name, version_key(item["version"], name[0])]
            if item["version"] != self.items[ref]["version"]:
                raise ValueError("planner must use released spelling")
            pairs.extend((self.dep_refs[item["deployment_id"]], ref))
        return pack(f">{len(pairs)}H", *pairs)

    def legacy_plan(self, targets):
        if type(targets) is not list:
            raise ValueError("bad legacy plan")
        pairs = []
        for pair in targets:
            if type(pair) is not list or len(pair) != 2:
                raise ValueError("bad upgrade")
            did, ref = pair
            if (type(did) is not str or did not in self.dep_refs
                    or self.dep_refs[did] > 65535 or type(ref) is not int or not 0 <= ref < len(self.items)):
                raise ValueError("bad legacy target")
            pairs.extend((self.dep_refs[did], ref))
        return pack(f">{len(pairs)}H", *pairs)

    def decode_scan(self, encoded, legacy, *, remember=True):
        """Resolve each code into its package group, release and original scan item."""
        packed, sep, extra = encoded.partition(b",")
        if len(packed) > 4 * len(self.group_ids):
            raise ValueError("too many scan references")
        raw = unhexlify(packed)
        if len(raw) % 2 or hexlify(raw) != packed:
            raise ValueError("bad scan references")
        codes = unpack(f">{len(raw) // 2}H", raw)
        if legacy and (sep or max(codes, default=0) > _REFERENCE):
            raise ValueError("unexpected stage 1 scan flags")
        if not sep:
            try:
                if len(codes) > 1:
                    return itemgetter(*codes)(self._scan_items)
                return (self._scan_items[codes[0]],) if codes else ()
            except KeyError as exc:
                raise ValueError("unknown scan reference") from exc

        texts = iter(extra.split(b","))
        entries = []
        for code in codes:
            if _ALIAS <= code < _EXPLICIT_PLAIN:
                ref = code & _REFERENCE
                if ref >= len(self.items):
                    raise ValueError("unknown release")
                text = next(texts, b"").decode("ascii")
                if (text == self.items[ref]["version"]
                        or version_key(text, self.names[ref][0]) != self.versions[ref]):
                    raise ValueError("bad scan spelling")
                if remember:
                    self._remember(ref, text)
                entries.append((self.groups[ref], ref, dict(self.items[ref], version=text)))
            else:
                if code not in self._scan_items:
                    raise ValueError("unknown scan reference")
                entries.append(self._scan_items[code])
        if next(texts, None) is not None:
            raise ValueError("extra scan spelling")
        return tuple(entries)


class ScanReceipt:
    """Freeze the settings at scan time. Expand packages only on retry."""

    __slots__ = ("team", "criticality", "windows", "legacy")

    def __init__(self, dep, legacy=False):
        self.team = dep["team_id"]
        self.criticality = dep["criticality"]
        self.windows = tuple(dep["windows"])
        self.legacy = legacy

    def response(self, did, body):
        packages = sorted(body["packages"], key=package_id)
        if not self.legacy:
            packages = [{"ecosystem": "plain", **p} for p in packages]
        return 200, encode({"deployment": {
            "deployment_id": did, "team_id": self.team, "criticality": self.criticality,
            "windows": self.windows, "last_scan_day": body["day"],
            "packages": packages,
        }})


class PlanReceipt:
    """Keep a recovered plan compact until the caller needs its reply."""

    def __init__(self, targets, legacy):
        self.targets = targets
        self.legacy = legacy

    def response(self, book, body):
        upgrades = [{"deployment_id": book.deployments[i], **book.items[ref]}
                    for i, ref in iter_unpack(">HH", self.targets)]
        if self.legacy:
            for item in upgrades:
                del item["ecosystem"]
        return 201, encode({"plan": {**body, "upgrades": upgrades}})


class Recovery:
    """Validate scan/plan histories before making restored state visible."""

    def __init__(self, session):
        self.domain = session.domain
        self.book = session.book
        self.history = defaultdict(list)
        self.latest = {}
        self.installed = {}
        self.receipts = {}
        self.legacy = True
        self.last_day = (b"0", 0)
        self._coverage_at = None
        self._scans = {}
        self._plan_rules = {}

    def upgrade(self):
        if not self.legacy:
            raise ValueError("duplicate stage boundary")
        self.legacy = False
        self.receipts.clear()

    def scan(self, did, raw_day, encoded):
        previous, day = self.last_day
        if raw_day != previous:
            day = int(raw_day)
            if str(day).encode() != raw_day:
                raise ValueError("bad day")
            self.last_day = raw_day, day
        if day < self.domain.day:
            raise ValueError("bad scan")
        # Release references are append-only. A previously validated
        # installation stays valid even after a yank or a schema upgrade.
        cached = self._scans.get(encoded)
        if cached is None:
            items = self.book.decode_scan(encoded, self.legacy)
            installed = {group: ref for group, ref, _ in items}
            if len(installed) != len(items):
                raise ValueError("duplicate package")
            refs = tuple(installed.values())
            if len(self._scans) >= 2048:
                self._scans.clear()
            if b"," not in encoded:
                self._scans[encoded] = refs, items, installed
        else:
            refs, items, installed = cached
        self.history[did].append((day, refs))
        self.latest[did] = items
        self.installed[did] = installed
        self.domain.day = day
        if did not in self.receipts:
            self.receipts[did] = ScanReceipt(self.domain.deployments[did], self.legacy)
        return self.receipts[did]

    def _packages(self, did):
        return {self.book.names[ref]: item["version"] for _, ref, item in self.latest[did]}

    def complete_change(self, dep):
        self.receipts.pop(dep["deployment_id"], None)
        scans = self.history.get(dep["deployment_id"])
        if scans:
            dep["last_scan_day"] = scans[-1][0]
            packages = self._packages(dep["deployment_id"])
            dep["packages"] = [{"ecosystem": eco, "package": p, "version": v}
                               for (eco, p), v in sorted(packages.items())]

    def _revision(self):
        # All three are append-only. Exploitation and criticality change
        # ranking, but cannot change what a plan may legally upgrade.
        return (len(self.book.items), len(self.domain.advisories),
                sum(map(len, self.domain.yanked.values())))

    def _coverage(self):
        revision = self._revision()
        if revision == self._coverage_at:
            return
        self._coverage_at = revision
        self._plan_rules.clear()
        self._advisories = list(self.domain.advisories.values())
        groups = defaultdict(list)
        for i, advisory in enumerate(self._advisories):
            groups[package_id(advisory)].append((i, advisory))
        releases = defaultdict(list)
        for ref, name in enumerate(self.book.names):
            releases[name].append((self.book.versions[ref], ref))
        self._masks = [0] * len(self.book.items)
        self._closable = [False] * len(self.book.items)
        self._target = [0] * len(self.book.items)
        self._ordered = {}
        self._plain = [name[0] == "plain" for name in self.book.names]
        for name, entries in releases.items():
            entries.sort()
            self._ordered[self.book.group_ids[name]] = [ref for _, ref in entries]
            yanked = self.domain.yanked.get(name, ())
            for rank, (version, ref) in enumerate(entries, 1):
                # Ranks start at one. Zero marks an unavailable target.
                if version not in yanked:
                    self._target[ref] = rank
            if name not in groups:
                continue
            versions = [entry[0] for entry in entries]
            toggle = [0] * (len(entries) + 1)
            for i, a in groups[name]:
                for start, end in _intervals(versions, a["ranges"], name[0]):
                    toggle[start] ^= 1 << i
                    toggle[end] ^= 1 << i
            mask = 0
            for delta, (_, ref) in zip(toggle, entries):
                mask ^= delta
                self._masks[ref] = mask
            common = -1
            for _, ref in reversed(entries):
                self._closable[ref] = bool(self._masks[ref] & ~common)
                if self._target[ref]:
                    common &= self._masks[ref]

    def _compile_plan(self, packed):
        """Derive the conditions each deployment must meet for these targets."""
        selections = [[] for _ in self.book.deployments]
        plain, shared = 0, set()
        for i, ref in iter_unpack(">HH", packed):
            if i >= len(selections) or ref >= len(self._target) or not self._target[ref]:
                raise ValueError("ineligible upgrade")
            selections[i].append(ref)
            if self._plain[ref]:
                plain += 1
            else:
                shared.add(ref)  # Unique for one package and semantic version.

        groups = self.book.groups
        rules, by_selection = [], {}
        for refs in selections:
            selection = tuple(refs)
            if selection not in by_selection:
                required = {groups[ref] for ref in refs}
                if len(required) != len(refs):
                    raise ValueError("duplicate upgrade")
                # A release is ineligible as a source if it is at least as
                # new as the selected version of its own package.
                forbidden = set()
                for ref in refs:
                    forbidden.update(self._ordered[groups[ref]][self._target[ref] - 1:])
                by_selection[selection] = required, forbidden
            rules.append(by_selection[selection])
        return plain + len(shared), rules

    def plan(self, day, slots, targets):
        """A completed plan is data. Enforce §§1 and 10 independently of rank."""
        if self.legacy:
            packed = self.book.legacy_plan(targets)
        else:
            if type(targets) is not str or len(targets) > 8 * sum(map(len, self.installed.values())):
                raise ValueError("bad plan")
            packed = unhexlify(targets)
            if len(packed) % 4 or packed.hex() != targets:
                raise ValueError("bad plan encoding")

        # Reuse the conditions, never a prior verdict. Windows, freezes,
        # actual installations and the slot limit are checked on every day.
        self._coverage()
        if packed not in self._plan_rules:
            if len(self._plan_rules) >= 4:
                self._plan_rules.clear()
            self._plan_rules[packed] = self._compile_plan(packed)
        used, rules = self._plan_rules[packed]
        if used > slots:
            raise ValueError("slot limit exceeded")
        domain = self.domain
        for did, (required, forbidden) in zip(self.book.deployments, rules):
            installed = self.installed.get(did)
            if (not installed or day % 7 not in domain.deployments[did]["windows"]
                    or domain.frozen(did, day)):
                if required:
                    raise ValueError("ineligible deployment")
                continue
            if not required.issubset(installed) or not forbidden.isdisjoint(installed.values()):
                raise ValueError("illegal upgrade")
            if used < slots and len(required) < len(installed):
                if any(self._closable[r] and group not in required for group, r in installed.items()):
                    raise ValueError("unused slot")
        return packed

    def finish(self):
        # Only the final installation is needed in the live indices. For
        # each open advisory, walk backward through the uninterrupted run
        # of affected scans, never earlier than its publication.
        if self.legacy:
            raise ValueError("missing stage boundary")
        if not self.history:
            return
        self._coverage()
        domain = self.domain
        masks = self._masks
        # Many deployments can share an opening event. Reuse the mapping
        # for one affected set on one day, keeping each live view independent.
        batches = {}
        for did, scans in self.history.items():
            since, latest = scans[-1]
            packages = self._packages(did)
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
                if starts:
                    batch = batches.get((since, starts))
                    if batch is None:
                        if len(batches) >= 128:
                            batches.clear()
                        batch = batches[since, starts] = {}
                        while starts:
                            bit = starts & -starts
                            starts ^= bit
                            a = self._advisories[bit.bit_length() - 1]
                            batch[a["advisory_id"]] = max(since, a["published_day"])
                    opened.update(batch)
                remaining &= past
                if j >= 0:
                    since = scans[j][0]
            domain.restore_scan(did, packages, scans[-1][0], opened)
