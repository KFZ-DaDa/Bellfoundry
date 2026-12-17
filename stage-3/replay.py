"""Compact, portable history for high-volume scans and completed plans.

A release's position in the successful release log is a stable identifier.
Scans save those positions in *request* order. Plan results save the chosen
release references, so recovery doesn't have to rerun the scheduling policy.
"""

from binascii import hexlify, unhexlify
from collections import defaultdict
from operator import itemgetter
from struct import Struct, iter_unpack, pack

from domain import package_id, package_view, version_key
from solver import Feasibility, intervals
from storage import BEGIN_STAGE_2, BEGIN_STAGE_3, FROM_STAGE_1, encode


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
        self._scan_readers = {}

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
        self._scan_items[ref] = self._entry(ref, item)
        if name[0] == "plain":
            self._scan_items[_EXPLICIT_PLAIN | ref] = self._scan_items[ref]
            self._scan_items[ref] = self._entry(ref, {"package": name[1], "version": version})

    def _entry(self, ref, item):
        # Keep the wire spelling for retries and an immutable pair for
        # historical reads. Both can be shared across thousands of scans.
        return self.groups[ref], ref, item, (self.names[ref], item["version"])

    def _remember(self, ref, text):
        # Spell an alias in full on first use, then reference that immutable
        # entry. Once the table is full, further aliases remain literal.
        if (ref, text) in self._alias_ids:
            raise ValueError("repeated alias definition")
        if len(self._alias_ids) <= _REFERENCE:
            code = _KNOWN_ALIAS | len(self._alias_ids)
            self._alias_ids[ref, text] = code
            self._scan_items[code] = self._entry(ref, dict(self.items[ref], version=text))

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
        return [item for _, _, item, _ in entries] == body["packages"]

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
        size = len(raw)
        if size % 2 or hexlify(raw) != packed:
            raise ValueError("bad scan references")
        # Scans often change versions while keeping the same package count.
        reader = self._scan_readers.get(size)
        if reader is None:
            reader = self._scan_readers[size] = Struct(f">{size // 2}H").unpack
        codes = reader(raw)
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
                entries.append(self._entry(ref, dict(self.items[ref], version=text)))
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


class _SavedScan:
    """Share decoded release entries across scans, preserving every alias.

    Historical reads iterate package/version pairs on demand. Compute the
    affected set only once per shared inventory, after the last publication.
    """

    __slots__ = ("entries", "mask")

    def __init__(self, entries):
        self.entries = entries
        self.mask = None

    def __iter__(self):
        return map(itemgetter(3), self.entries)

    def coverage(self, masks):
        if self.mask is None:
            active = 0
            for entry in self.entries:
                active |= masks[entry[1]]
            self.mask = active
        return self.mask


class Recovery:
    """Validate scan/plan histories before making restored state visible."""

    def __init__(self, session):
        self.domain = session.domain
        self.book = session.book
        self.installed = {}
        self.receipts = {}
        self.stage = 1
        self.last_day = (b"0", 0)
        self._coverage_at = None
        self._scans = {}
        self._plan_rules = {}

    @property
    def legacy(self):
        return self.stage == 1

    def upgrade(self, marker):
        if marker == BEGIN_STAGE_2 and self.stage == 1:
            self.stage = 2
        elif marker == BEGIN_STAGE_3 and self.stage == 2:
            self.domain.history.floor = self.domain.day
            self.stage = 3
        elif marker == FROM_STAGE_1 and self.stage == 1:
            self.stage = 3
        else:
            raise ValueError("invalid stage boundary")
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
            installed = {item[0]: item[1] for item in items}
            if len(installed) != len(items):
                raise ValueError("duplicate package")
            snapshot = _SavedScan(items)
            if len(self._scans) >= 2048:
                self._scans.clear()
            if b"," not in encoded:
                self._scans[encoded] = snapshot, installed
        else:
            snapshot, installed = cached
        self.domain.history.by_deployment[did].add_scan(day, snapshot, 0)
        self.installed[did] = installed
        self.domain.day = day
        if did not in self.receipts:
            self.receipts[did] = ScanReceipt(self.domain.deployments[did], self.legacy)
        return self.receipts[did]

    def complete_change(self, dep):
        self.receipts.pop(dep["deployment_id"], None)
        log = self.domain.history.by_deployment[dep["deployment_id"]]
        if log.days:
            dep["last_scan_day"] = log.days[-1]
            dep["packages"] = package_view(log.packages[-1])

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
        self._links = {}
        for name, versions in self.domain.requirements.items():
            for key, dependencies in versions.items():
                ref = self.book.refs[name, key]
                self._links[ref] = [(self.book.group_ids.get(dep), low, high)
                                    for dep, low, high in dependencies]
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
                for start, end in intervals(versions, a["ranges"], name[0]):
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
                selected = {groups[ref]: ref for ref in refs}
                if len(selected) != len(refs):
                    raise ValueError("duplicate upgrade")
                # A release is ineligible as a source if it is at least as
                # new as the selected version of its own package.
                forbidden = set()
                for ref in refs:
                    forbidden.update(self._ordered[groups[ref]][self._target[ref] - 1:])
                by_selection[selection] = selected, forbidden, selection
            rules.append(by_selection[selection])
        return plain + len(shared), shared, rules, {}, set()

    def _check_dependencies(self, installed, selected):
        # A plan need only repair edges incident to an upgraded package.
        # Use its post-plan release on both ends of every such edge.
        for group, previous in installed.items():
            source = selected.get(group, previous)
            for dest, low, high in self._links.get(source, ()):
                if source == previous and dest not in selected:
                    continue
                ref = selected.get(dest, installed.get(dest))
                if ref is None:
                    raise ValueError("missing dependency")
                key = self.book.versions[ref]
                if (low is not None and key < low) or (high is not None and key >= high):
                    raise ValueError("incompatible dependency")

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

        # Windows, freezes, actual installations and the slot limit are
        # checked on every day. A catalog revision drops all compiled rules.
        self._coverage()
        if packed not in self._plan_rules:
            if len(self._plan_rules) >= 4:
                self._plan_rules.clear()
            self._plan_rules[packed] = self._compile_plan(packed)
        used, shared, rules, exhausted, verified = self._plan_rules[packed]
        if used > slots:
            raise ValueError("slot limit exceeded")
        domain = self.domain
        feasibility = None
        for did, (selected, forbidden, selection) in zip(self.book.deployments, rules):
            installed = self.installed.get(did)
            if (not installed or day % 7 not in domain.deployments[did]["windows"]
                    or domain.frozen(did, day)):
                if selected:
                    raise ValueError("ineligible deployment")
                continue
            # A scan with every known package already contains all targets.
            # No two entries have the same group, even across aliases.
            if ((len(installed) < len(self.book.group_ids) and not selected.keys() <= installed.keys())
                    or not forbidden.isdisjoint(installed.values())):
                raise ValueError("illegal upgrade")
            if self._links and selected:
                # Every edge is checked on the *final* releases. A repeated
                # rollout with the same targets and untouched versions has
                # the same incident edges, even if source versions differ.
                # Membership and strict upgrades were rechecked above.
                untouched = (() if len(selected) == len(installed) else
                             tuple(r for g, r in installed.items() if g not in selected))
                final = selection, untouched
                if final not in verified:
                    self._check_dependencies(installed, selected)
                    if len(verified) >= 2048:
                        verified.clear()
                    verified.add(final)
            if used >= slots or len(selected) == len(installed):
                continue
            if not any(self._closable[r] and g not in selected for g, r in installed.items()):
                continue
            if not self._links:
                raise ValueError("unused slot")
            # A newer fix may require a simultaneous move by other packages.
            # Preserve every existing upgrade and charge shared targets once.
            # With this exact catalog and plan (including all paid slots),
            # an identical installation and fixed local selection that had
            # no extension cannot gain one when capacity only decreases.
            signature = tuple(installed.values()), selection
            spare = slots - used
            if exhausted.get(signature, -1) >= spare:
                continue
            if feasibility is None:
                paid = [(self.book.names[r], self.book.versions[r]) for r in shared]
                feasibility = Feasibility(domain, paid)
            fixed = {self.book.names[r]: self.book.versions[r] for r in selected.values()}
            # Project exactly the scan that existed when this plan was
            # accepted. Other scans need no per-package dictionary on replay.
            log = domain.history.by_deployment[did]
            domain.deployments[did]["packages"] = dict(log.packages[-1])
            if feasibility.can_add(did, fixed, spare):
                raise ValueError("unused capacity")
            if len(exhausted) >= 2048:
                exhausted.clear()
            exhausted[signature] = spare
        return packed

    def finish(self):
        if self.stage != 3:
            raise ValueError("missing stage boundary")
        if not self.installed:
            return
        self._coverage()
        domain = self.domain
        masks = self._masks
        # Fill the entire scan index with one pass through release references.
        # Individual reads mask out advisories not yet published on that day.
        # Only the last scan needs to populate the live indices.
        for did in self.installed:
            log = domain.history.by_deployment[did]
            log.masks = [scan.coverage(masks) for scan in log.packages]
            opened = domain.history.opened(log, len(log.days), log.masks[-1])
            domain.restore_scan(did, dict(log.packages[-1]), log.days[-1], opened)
