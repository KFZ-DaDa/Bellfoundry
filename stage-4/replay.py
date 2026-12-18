"""Compact, portable history for high-volume scans and completed plans.

A release's position in the successful release log is a stable identifier.
Scans save those positions in *request* order. Plan results save the chosen
release references, so recovery doesn't have to rerun the scheduling policy.
"""

from binascii import hexlify, unhexlify
from collections import defaultdict
from dataclasses import dataclass
from operator import itemgetter
from struct import Struct, iter_unpack, pack

from domain import package_id, package_view, version_key
from history import _Scan, _record
from solver import Feasibility, bits, intervals
from storage import (BEGIN_STAGE_2, BEGIN_STAGE_3, BEGIN_STAGE_4, DIRECT_STAGE_1,
                     DIRECT_STAGE_2, FROM_STAGE_1, encode)


# The published 3,000 release positions fit in 14 bits. A zero prefix
# identifies the release as written (plain implicitly). The three other
# prefixes distinguish explicit plain, a literal alias and a cached alias.
_EXPLICIT_PLAIN = 1 << 15
_ALIAS = 1 << 14
_KNOWN_ALIAS = _EXPLICIT_PLAIN | _ALIAS
_REFERENCE = _ALIAS - 1


class _ScanColumns:
    """Index decoded releases by their 16-bit wire codes during long replays.

    A scan commonly reuses a deployment's package order with different
    versions. Check that order once, then gather its releases and spellings
    from parallel arrays. The tables are temporary and allocate no objects
    per package per scan.
    """

    def __init__(self, items):
        self.groups = [None] * 65536
        self.refs = [None] * 65536
        self.pairs = [None] * 65536
        for code, entry in items.items():
            self.add(code, entry)
        self.orders = set()

    def add(self, code, entry):
        self.groups[code], self.refs[code], _, self.pairs[code] = entry

    def resolve(self, codes):
        # itemgetter returns tuples when there are two or more references.
        fetch = itemgetter(*codes)
        order = fetch(self.groups)
        if order not in self.orders:
            if None in order or len(set(order)) != len(order):
                raise ValueError("unknown reference or duplicate package")
            if len(self.orders) >= 512:
                self.orders.clear()
            self.orders.add(order)
        return fetch(self.pairs), fetch(self.refs)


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
        self.columns = None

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
        if name[0] == "plain":
            self._register(_EXPLICIT_PLAIN | ref, ref, item)
            item = {"package": name[1], "version": version}
        self._register(ref, ref, item)

    def _register(self, code, ref, item):
        entry = self._scan_items[code] = self._entry(ref, item)
        if self.columns:
            self.columns.add(code, entry)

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
            self._register(code, ref, dict(self.items[ref], version=text))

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
        return [entry[2] for entry in entries] == body["packages"]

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

    def scan_codes(self, packed):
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
        return reader(raw)

    def decode_scan(self, encoded, legacy, *, remember=True):
        """Resolve each code into its package group, release and original scan item."""
        packed, sep, extra = encoded.partition(b",")
        codes = self.scan_codes(packed)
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

    __slots__ = ("team", "criticality", "windows", "legacy", "later")

    def __init__(self, dep, request_day, legacy=False):
        self.team = dep["team_id"]
        self.criticality = dep["criticality"]
        self.windows = tuple(dep["windows"])
        self.legacy = legacy
        # Backfills before an existing scan return that later scan, not
        # their input. Preserve its exact spelling and day, independently
        # of subsequent same-day replacements and settings changes.
        self.later = None
        if dep["last_scan_day"] > request_day:
            self.later = dep["last_scan_day"], tuple(dep["packages"].items())

    def response(self, did, body):
        if self.later is not None:
            day, pairs = self.later
            packages = package_view(pairs)
        else:
            day = body["day"]
            packages = sorted(body["packages"], key=package_id)
            if not self.legacy:
                packages = [{"ecosystem": "plain", **p} for p in packages]
        return 200, encode({"deployment": {
            "deployment_id": did, "team_id": self.team, "criticality": self.criticality,
            "windows": self.windows, "last_scan_day": day,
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


@dataclass(slots=True)
class _Observation:
    pairs: tuple
    installed: tuple
    active: int | None = None
    scan: _Scan | None = None

    def coverage(self, masks):
        if self.active is None:
            # No advisory bit can occur in two different package groups.
            refs = self.installed
            if len(refs) > 1:
                self.active = sum(itemgetter(*refs)(masks))
            else:
                self.active = masks[refs[0]] if refs else 0
        return self.active


class Recovery:
    """Validate scan/plan histories before making restored state visible."""

    def __init__(self, session):
        self.domain = session.domain
        self.book = session.book
        self.installed = {}
        self.receipts = {}
        self.stage = 1
        self.last_day = (b"0", 0)
        self._catalog_valid = False
        self._since_change = 0
        self._scans = {}
        self._pending = {}
        self._plan_rules = {}
        self._dirty = set()
        self._alerts = defaultdict(list)
        self._ids = []
        self._masks, self._closable, self._target = [], [], []
        self._ordered, self._links = {}, {}
        self._plain, self._semantic = [], []
        self._linked_groups = 0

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
        elif marker == BEGIN_STAGE_4 and self.stage == 3:
            self.domain.known_floor = self.domain.day
            self.stage = 4
        elif marker == DIRECT_STAGE_1 and self.stage == 1:
            self.stage = 4
        elif marker == DIRECT_STAGE_2 and self.stage == 2:
            self.domain.history.floor = self.domain.day
            self.stage = 4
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
        domain = self.domain
        late = day < domain.day
        if late and (self.stage < 4 or day < domain.known_floor or day < domain.day - 14):
            raise ValueError("bad scan")
        # Only on-time scans can use today's compiled release masks.
        # Backfills require historical coverage anyway, so they never
        # trigger a redundant whole-catalog sweep.
        if not late and not self._catalog_valid:
            self._since_change += 1
            threshold = 8 if self._masks and len(self._dirty) <= 2 else 64
            if self._since_change >= threshold:
                self._coverage()

        cached = self._scans.get(encoded)
        if cached is None:
            compact = b"," not in encoded
            if (compact and len(encoded) >= 8 and self.stage != 1
                    and (self._catalog_valid or len(self._scans) >= 64)):
                if self.book.columns is None:
                    self.book.columns = _ScanColumns(self.book._scan_items)
                snapshot, installed = self.book.columns.resolve(self.book.scan_codes(encoded))
            else:
                items = self.book.decode_scan(encoded, self.legacy)
                if len({item[0] for item in items}) != len(items):
                    raise ValueError("duplicate package")
                installed = tuple(map(itemgetter(1), items))
                snapshot = tuple(map(itemgetter(3), items))
            cached = _Observation(snapshot, installed)
            if len(self._scans) >= 2048:
                self._scans.clear()
            if compact:
                self._scans[encoded] = cached

        dep = domain.deployments[did]
        if not late and self._catalog_valid:
            prior = self._pending.get(did)
            if prior is not None:
                # No coverage change or backfill can intervene without
                # flushing this site. A clean replacement on the same day
                # leaves no opening to carry forward and its intersection
                # with any earlier inventory is empty. All other changes
                # still use the full chronological fold.
                previous_day = dep["last_scan_day"]
                if previous_day != day or (prior is not cached and cached.coverage(self._masks)):
                    self._record_scan(did, previous_day, prior)
            self._pending[did] = cached
            dep["last_scan_day"] = domain.day = day
        else:
            self.flush(did)
            domain.replay_scan(did, day, cached.pairs)
            if dep["last_scan_day"] > day:
                return ScanReceipt(dep, day)
        self.installed[did] = cached.installed
        if did not in self.receipts:
            self.receipts[did] = ScanReceipt(dep, day, self.legacy)
        return self.receipts[did]

    def _record_scan(self, did, day, item):
        history = self.domain.history
        if item.scan is None or item.scan.day != day:
            item.scan = _Scan(day, item.pairs, len(history._changes))
        events = history.by_deployment[did].events
        _record(events, day, item.coverage(self._masks), item.scan)
        history._dirty.add(did)

    def flush(self, did=None):
        """Materialize the latest moment before a consumer can observe it.

        Coverage changes need all current semantic versions. Settings
        receipts and backfills need only the named deployment. Plan replay
        uses the compact installed references except for dependency search.
        """
        pending = self._pending
        if not pending or (did is not None and did not in pending):
            return
        history = self.domain.history
        previous = None
        for site in tuple(pending) if did is None else (did,):
            item = pending.pop(site)
            self._record_scan(site, self.domain.deployments[site]["last_scan_day"], item)
            snapshot = item.pairs
            if snapshot is not previous:
                previous = snapshot
                packages = dict(snapshot)
                refs = self.installed[site]
                if len(refs) > 1:
                    keys = dict(itemgetter(*refs)(self._semantic))
                else:
                    keys = dict([self._semantic[refs[0]]]) if refs else {}
            # History shares immutable semantic maps. Deployments retain
            # their own mutable copy of the scanner's package spellings.
            self.domain.deployments[site]["packages"] = packages.copy()
            history._installed[site] = keys

    def invalidate_catalog(self, op, ident, body):
        """Record exactly which package's ranks or coverage need a new sweep."""
        if op in ("releases", "yanks"):
            name = package_id(body)
            # Eligibility, ordering and dependency edges can change.
            self._plan_rules.clear()
        else:
            if op == "advisories":
                ident = body["advisory_id"]
                a = self.domain.advisories[ident]
                self._alerts[package_id(a)].append((1 << len(self._ids), a))
                self._ids.append(ident)
            name = package_id(self.domain.advisories[ident])
            # Coverage affects extension proofs, but leaves already checked
            # release ranks, shared slot costs and dependency edges intact.
            for _, (_, _, _, exhausted, _) in self._plan_rules.values():
                exhausted.clear()
        self._dirty.add(name)
        self._catalog_valid = False
        self._since_change = 0
        # Decoded package names, spellings and release positions are
        # immutable. Retain them for late scans. The next range sweep
        # resets cached masks before an on-time scan can use one.

    def _coverage(self):
        if self._catalog_valid:
            return
        self._catalog_valid = True
        self._scans.clear()
        book, domain = self.book, self.domain
        count = len(self._masks)
        if count < len(book.items):
            added = len(book.items) - count
            self._masks.extend([0] * added)
            self._closable.extend([0] * added)
            self._target.extend([0] * added)
            self._plain.extend(p[0] == "plain" for p in book.names[count:])
            self._semantic.extend(zip(book.names[count:], book.versions[count:]))
            # A newly released package may satisfy a requirement that used
            # to reference an unknown name. Otherwise only new edges matter.
            first = count if self._linked_groups == len(book.group_ids) else 0
            self._linked_groups = len(book.group_ids)
            if domain.requirements:
                for ref in range(first, len(book.items)):
                    name, key = self._semantic[ref]
                    req = domain.requirements.get(name, {}).get(key)
                    if req:
                        self._links[ref] = [(book.group_ids.get(p), lo, hi) for p, lo, hi in req]

        for name in self._dirty:
            if name not in book.group_ids:
                continue
            versions = sorted(domain.releases[name])
            order = [book.refs[name, key] for key in versions]
            self._ordered[book.group_ids[name]] = order
            yanked = domain.yanked.get(name, ())
            toggle = [0] * (len(order) + 1)
            # Publication order is also the order of history's acceptance
            # bits. Withdrawal never reassigns or renumbers an earlier bit.
            for bit, advisory in self._alerts[name]:
                if advisory["withdrawn_day"] is None:
                    for start, end in intervals(versions, advisory["ranges"], name[0]):
                        toggle[start] ^= bit
                        toggle[end] ^= bit
            matches = domain.history._matches[name]
            mask = 0
            for rank, (delta, key, ref) in enumerate(zip(toggle, versions, order), 1):
                mask ^= delta
                self._masks[ref] = matches[key] = mask
                self._target[ref] = 0 if key in yanked else rank
            common = -1
            for ref in reversed(order):
                self._closable[ref] = self._masks[ref] & ~common
                if self._target[ref]:
                    common &= self._masks[ref]
        self._dirty.clear()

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
            key = self.book.legacy_plan(targets)
        elif type(targets) is str:
            key = targets
        else:
            raise ValueError("bad plan")
        self._coverage()
        if key not in self._plan_rules:
            if isinstance(key, bytes):
                packed = key
            else:
                if len(key) > 8 * sum(map(len, self.installed.values())):
                    raise ValueError("bad plan")
                packed = unhexlify(key)
                if len(packed) % 4 or packed.hex() != key:
                    raise ValueError("bad plan encoding")
            if len(self._plan_rules) >= 4:
                self._plan_rules.clear()
            self._plan_rules[key] = packed, self._compile_plan(packed)
        # Sharing the bytes of repeated rollouts never skips checking the
        # windows, freezes, actual installations or available capacity.
        packed, (used, shared, rules, exhausted, verified) = self._plan_rules[key]
        if used > slots:
            raise ValueError("slot limit exceeded")
        domain = self.domain
        feasibility = None
        groups = self.book.groups
        width = len(self.book.group_ids)
        weekday = day % 7
        frozen = domain.frozen if domain._freezes else None
        for did, (selected, forbidden, selection) in zip(self.book.deployments, rules):
            installed = self.installed.get(did)
            if (not installed or weekday not in domain.deployments[did]["windows"]
                    or (frozen and frozen(did, day))):
                if selected:
                    raise ValueError("ineligible deployment")
                continue
            # A scan with every known package already contains all targets.
            # No two entries have the same group, even across aliases.
            if ((selected and len(installed) < width
                 and not selected.keys() <= {groups[r] for r in installed})
                    or not forbidden.isdisjoint(installed)):
                raise ValueError("illegal upgrade")
            if self._links and selected:
                # Every edge is checked on the *final* releases. A repeated
                # rollout with the same targets and untouched versions has
                # the same incident edges, even if source versions differ.
                # Membership and strict upgrades were rechecked above.
                untouched = (() if len(selected) == len(installed) else
                             tuple(r for r in installed if groups[r] not in selected))
                final = selection, untouched
                if final not in verified:
                    self._check_dependencies({groups[r]: r for r in installed}, selected)
                    if len(verified) >= 2048:
                        verified.clear()
                    verified.add(final)
            if used >= slots or len(selected) == len(installed):
                continue
            ignored = domain.history.by_deployment[did].accepted(day) if domain.acceptances else 0
            if not any(self._closable[r] & ~ignored and groups[r] not in selected for r in installed):
                continue
            if not self._links:
                raise ValueError("unused slot")
            # A newer fix may require a simultaneous move by other packages.
            # Preserve every existing upgrade and charge shared targets once.
            # With this exact catalog and plan (including all paid slots),
            # an identical installation and fixed local selection that had
            # no extension cannot gain one when capacity only decreases.
            signature = installed, selection, ignored
            spare = slots - used
            if exhausted.get(signature, -1) >= spare:
                continue
            if feasibility is None:
                self.flush()
                paid = [(self.book.names[r], self.book.versions[r]) for r in shared]
                feasibility = Feasibility(domain, paid)
            fixed = {self.book.names[r]: self.book.versions[r] for r in selected.values()}
            exempt = (self._ids[i] for i in bits(ignored))
            if feasibility.can_add(did, fixed, spare, exempt):
                raise ValueError("unused capacity")
            if len(exhausted) >= 2048:
                exhausted.clear()
            exhausted[signature] = spare
        return packed

    def finish(self):
        if self.stage != 4:
            raise ValueError("missing stage boundary")
        self.book.columns = None
        self.flush()
