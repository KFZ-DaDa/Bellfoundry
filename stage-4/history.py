"""Exposure history ordered by effective day and by the acceptance frontier.

A deployment needs one row per day with a scan or a coverage transition.
Bit i represents advisory i in publication order. For each day keep both the
final matches and which of those had an interruption or first opened that
day. This captures same-day close/reopen even if the final masks are equal.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from dataclasses import dataclass
from operator import attrgetter, itemgetter

from versions import version_key


LATE_DAYS = 14
_day = attrgetter("day")
_first = itemgetter(0)


@dataclass(slots=True)
class _Inventory:
    packages: dict
    keys: dict
    revision: int = -1
    active: int = 0
    window: tuple | None = None
    late_scan: "_Scan | None" = None


@dataclass(slots=True)
class _Scan:
    day: int
    pairs: tuple
    # Number of coverage revisions before the FIRST scan on this day.
    first: int


@dataclass(slots=True)
class _Event:
    day: int
    scan: _Scan
    active: int
    started: int
    # Intersection of matches from the first scan through day's end.
    # Independent of the installation brought forward from the day before.
    common: int
    # Skip scan days without openings when walking a long run backwards.
    previous: "_Event | None"


def _last_start(events):
    if not events:
        return None
    last = events[-1]
    return last if last.started else last.previous


def _record(events, day, active, scan=None):
    """Fold one more moment into a day. Never edit a saved record in place."""
    previous = events[-1] if events else None
    if scan is None:
        scan = previous.scan
    started = active & ~previous.active if previous else active
    common = active
    if previous and previous.day == day:
        started |= active & previous.started
        if previous.scan.day == day:
            common &= previous.common
            if scan is not previous.scan:
                scan = _Scan(day, scan.pairs, previous.scan.first)
        events[-1] = _Event(day, scan, active, started, common, previous.previous)
    else:
        events.append(_Event(day, scan, active, started, common, _last_start(events)))


class DeploymentHistory:
    def __init__(self, deployment):
        self.settings = []
        self.change(0, deployment)
        self.events = []
        self._saved = []
        self._acceptance_edges = {}
        self._accepted = []

    def change(self, day, deployment):
        record = day, deployment["criticality"], tuple(deployment["windows"])
        if self.settings and self.settings[-1][0] == day:
            self.settings[-1] = record
        else:
            self.settings.append(record)

    def settings_at(self, day):
        return self.settings[bisect_right(self.settings, day, key=_first) - 1]

    def at(self, day, deployment):
        _, criticality, windows = self.settings_at(day)
        end = bisect_right(self.events, day, key=_day)
        scan = self.events[end - 1].scan if end else None
        return {**deployment, "criticality": criticality, "windows": list(windows),
                "last_scan_day": scan.day if scan else None,
                "packages": dict(scan.pairs) if scan else {}}

    def remember(self, frontier):
        # At the first late write with this highest accepted day, save the
        # suffix it could alter. No later correction can touch the prefix.
        if not self._saved or self._saved[-1][0] < frontier:
            start = len(self.events)
            if self.events and self.events[-1].day >= frontier - LATE_DAYS:
                start = bisect_left(self.events, frontier - LATE_DAYS, key=_day)
                suffix = self.events[start:]
            else:
                suffix = ()
            self._saved.append((frontier, start, suffix))

    def view(self, day, known):
        events = self.events
        if self._saved and known < self._saved[-1][0]:
            # The first correction *after* known captured exactly the old
            # data needed. Requests already dated beyond known are skipped
            # by the final effective-day search.
            i = bisect_right(self._saved, known, key=_first)
            frontier, start, suffix = self._saved[i]
            if day >= frontier - LATE_DAYS:
                end = bisect_right(suffix, day, key=_day)
                if end:
                    return suffix[end - 1]
                return events[start - 1] if start else None
        end = bisect_right(events, day, key=_day)
        return events[end - 1] if end else None

    def accept(self, bit, start, until, previous):
        # The old expiry is either cancelled or precedes a new interval.
        # Exclusive stops let adjacent spans meet without dropping a day.
        edges = self._acceptance_edges
        for date in (max(start, previous + 1), until + 1):
            edges[date] = edges.get(date, 0) ^ bit
            if not edges[date]:
                del edges[date]
        self._accepted = None

    def accepted(self, day):
        if self._accepted is None:
            active = 0
            self._accepted = []
            for date, toggle in sorted(self._acceptance_edges.items()):
                active ^= toggle
                self._accepted.append((date, active))
        if not self._accepted:
            return 0
        end = bisect_right(self._accepted, day, key=_first)
        return self._accepted[end - 1][1] if end else 0


@dataclass(slots=True)
class _Revision:
    day: int
    package: tuple
    bit: int
    previous: tuple


def _contains(rules, key):
    for low, high in rules:
        if (low is None or low <= key) and (high is None or key < high):
            return True
    return False


class _Risk:
    """Bit-sliced severity and deadline groups at the end of one feed day."""

    def __init__(self, previous=None):
        self.severity = previous.severity.copy() if previous else [0] * 7
        self.delays = previous.delays.copy() if previous else {}

    def set(self, bit, severity, delay):
        for i, mask in enumerate(self.severity):
            self.severity[i] = (mask | bit) if severity & (1 << i) else (mask & ~bit)
        for past in self.delays:
            self.delays[past] &= ~bit
        self.delays[delay] = self.delays.get(delay, 0) | bit

    def weight(self, mask, exploited):
        higher = mask & exploited
        total = 0
        for i, bits in enumerate(self.severity):
            total += ((mask & bits).bit_count() + 9 * (higher & bits).bit_count()) << i
        return total


class History:
    def __init__(self, deployments):
        self.floor = 0
        self.by_deployment = {did: DeploymentHistory(dep) for did, dep in deployments.items()}
        self._openings = {did: {} for did in deployments}
        self._dirty = set()
        self.ecosystems = defaultdict(int)
        self._ids = []
        self._bits = {}
        self._pairs = {}
        self._rules = defaultdict(dict)
        self._matches = defaultdict(dict)
        self._installed = {}
        self._inventory = {}
        self._decoded = {}
        self._changes = []
        self._late_offsets = [None] * LATE_DAYS
        self._severity = defaultdict(list)
        self._risk = [(0, _Risk())]
        self._flags = {}
        self._opening_batches = {}
        self._summaries = {}

    def change(self, did, day, deployment):
        self.by_deployment[did].change(day, deployment)
        self._summaries.clear()

    def accept(self, did, aid, start, until, previous):
        self.by_deployment[did].accept(self._bits[aid], start, until, previous)
        self._summaries.clear()

    def intern(self, packages):
        # The scanner's alias has to survive in history even if a different
        # spelling of the same version is used on the next scan.
        if len(self._pairs) > 32768:
            self._pairs.clear()
        return tuple(self._pairs.setdefault(pair, pair) for pair in packages.items())

    def publish(self, aid, ecosystem):
        bit = 1 << len(self._ids)
        self._ids.append(aid)
        self._bits[aid] = bit
        self.ecosystems[ecosystem] |= bit

    def severity(self, aid, day, value, delay):
        changes = self._severity[aid]
        if changes and changes[-1][0] == day:
            changes.pop()
        changes.append((day, value))
        last, risk = self._risk[-1]
        if day != last:
            risk = _Risk(risk)
            self._risk.append((day, risk))
        risk.set(self._bits[aid], value, delay)
        self._summaries.clear()

    def severity_at(self, aid, day):
        changes = self._severity[aid]
        if day >= changes[-1][0]:
            return changes[-1][1]
        return changes[bisect_right(changes, day, key=_first) - 1][1]

    def exploit(self, aid, day, since):
        self._flags[aid] = day, since
        self._summaries.clear()

    def exploited(self, aid, day, known):
        flag = self._flags.get(aid)
        return flag is not None and flag[0] <= known and flag[1] <= day

    def cover(self, aid, day, package, rules):
        """Update one advisory's range on each observed semantic version."""
        bit = self._bits[aid]
        catalog = self._rules[package]
        previous = catalog.get(bit, ())
        if rules == previous:
            return
        self._changes.append(_Revision(day, package, bit, previous))
        if rules:
            catalog[bit] = rules
        else:
            del catalog[bit]
        matches = self._matches[package]
        for key, mask in matches.items():
            matches[key] = mask | bit if _contains(rules, key) else mask & ~bit
        for did, keys in self._installed.items():
            key = keys.get(package)
            if key is None:
                continue
            events = self.by_deployment[did].events
            before = events[-1].active
            if not (before ^ matches[key]) & bit:
                continue
            _record(events, day, before ^ bit)
            self._dirty.add(did)
        self._summaries.clear()

    def _matches_now(self, keys):
        mask = 0
        for package, key in keys.items():
            matches = self._matches[package]
            if key not in matches:
                matches[key] = sum(bit for bit, rules in self._rules[package].items()
                                   if _contains(rules, key))
            mask |= matches[key]
        return mask

    def _rewind(self, item, first):
        """Return the installation's mask and subsequent coverage transitions.

        Inventories recur across deployments. After the first pass, advance
        the left edge through saved transitions and only rewind new feed
        revisions. The table is independent of any deployment's scans.
        """
        end = item.revision
        if first == end or not item.keys:
            return item.active, ()
        previous = item.window
        if previous and previous[0] <= first <= previous[1]:
            low, through, base, changes = previous
            if first == low and end == through:
                return base, changes
            if changes and changes[0][0] < first:
                offset = bisect_left(changes, first, key=_first)
                base = changes[offset - 1][1]
                changes = changes[offset:]
        else:
            through, base, changes = first, None, ()

        active = item.active
        newer = []
        for i in range(end - 1, through - 1, -1):
            revision = self._changes[i]
            key = item.keys.get(revision.package)
            if key is not None and bool(active & revision.bit) != _contains(revision.previous, key):
                newer.append((i, active))
                active ^= revision.bit
        if base is None:
            base = active
        if newer:
            changes += tuple(reversed(newer))
        # Retain at most a small window per cached installation. A burst of
        # amendments can still be applied without keeping their masks here.
        item.window = (first, end, base, changes) if len(changes) <= 64 else None
        return base, changes

    def _correct(self, log, day, frontier, pairs, item):
        """Insert after the last same-day request, up to the next scan.

        The following scan's final matches are independent of this
        correction. Check continuity across the first scan of its day.
        """
        log.remember(frontier)
        events = log.events
        # A fleet-wide delay often leaves each site's scans in order.
        # Only detach a suffix when that site actually has later events.
        following = None
        if events and events[-1].day > day:
            index = bisect_right(events, day, key=_day)
            stop = index
            while stop < len(events) and events[stop].scan.day != events[stop].day:
                stop += 1
            if stop < len(events):
                following = events[stop]
                tail = events[stop + 1:]
            del events[index:]

        # Once a date is late, the feed can no longer add a revision to
        # that day. Even an unchanged match needs the original revision
        # count in case an earlier scan is inserted with different packages.
        scan = item.late_scan
        if scan is None or scan.day != day:
            slot = day % LATE_DAYS
            offset = self._late_offsets[slot]
            if offset is None or offset[0] != day:
                offset = self._late_offsets[slot] = day, bisect_right(self._changes, day, key=_day)
            scan = item.late_scan = _Scan(day, pairs, offset[1])
        active, transitions = self._rewind(item, scan.first)
        _record(events, day, active, scan)
        for i, mask in transitions:
            if following is not None and i >= following.scan.first:
                break
            _record(events, self._changes[i].day, mask)
        if following is not None:
            carried = events[-1].active
            if events[-1].day == following.day:
                carried &= ~events.pop().started
            started = following.active & ~(carried & following.common)
            events.append(_Event(following.day, following.scan, following.active,
                                 started, following.common, _last_start(events)))
            # Refresh the start links only inside the bounded late window.
            # The saved suffix for earlier knowledge keeps its own links.
            for event in tail:
                events.append(_Event(event.day, event.scan, event.active,
                                     event.started, event.common, _last_start(events)))

    def _snapshot(self, pairs, packages, keys=None):
        # Recovery can pass the same immutable tuple many times. Index
        # only identities of tuples retained as keys by _inventory. Fall
        # back to exact spellings if a scan has been decoded again.
        item = self._decoded.get(id(pairs)) if packages is None else None
        if item is None:
            item = self._inventory.get(pairs)
        if item is None:
            if len(self._inventory) >= 2048:
                self._inventory.clear()
                self._decoded.clear()
            if packages is None:
                packages = dict(pairs)
            if keys is None:
                keys = {p: version_key(v, p[0]) for p, v in pairs}
            else:
                keys = keys.copy()
            item = self._inventory[pairs] = _Inventory(packages, keys)
            self._decoded[id(pairs)] = item
        revision = len(self._changes)
        if item.revision != revision:
            # When few advisories have changed it is cheaper to refresh
            # exactly those bits than to revisit every installed package.
            if item.revision < 0 or revision - item.revision >= len(item.keys):
                item.active = self._matches_now(item.keys)
            else:
                for change in self._changes[item.revision:]:
                    installed = item.keys.get(change.package)
                    if installed is not None:
                        matches = self._matches[change.package][installed]
                        item.active ^= (item.active ^ matches) & change.bit
            item.revision = revision
        return item

    def scan(self, did, day, frontier, pairs, latest, packages, keys=None):
        log = self.by_deployment[did]
        events = log.events
        item = self._snapshot(pairs, packages, keys)
        keys, active = item.keys, item.active
        if latest:
            self._installed[did] = keys
        if day < frontier:
            self._correct(log, day, frontier, pairs, item)
            self._dirty.add(did)
        else:
            before = events[-1].active if events else 0
            _record(events, day, active, _Scan(day, pairs, len(self._changes)))
            if before != active:
                self._dirty.add(did)
        self._summaries.clear()
        return item.packages

    def restore(self, did, last_scan_day, packages, opened):
        """Seed starts supplied with a legacy snapshot whose past is unavailable."""
        pairs = self.intern(packages)
        self._installed[did] = self._snapshot(pairs, packages).keys
        events = self.by_deployment[did].events
        starts = defaultdict(int)
        for aid, day in opened.items():
            starts[day] |= self._bits[aid]
        starts.setdefault(last_scan_day, 0)
        scan = _Scan(last_scan_day, pairs, len(self._changes))
        mask = 0
        for day, bits in sorted(starts.items()):
            mask |= bits
            _record(events, day, mask, scan)
        self._openings[did] = opened.copy()
        self._summaries.clear()

    def exposed(self, did, aid):
        events = self.by_deployment[did].events
        return bool(events and events[-1].active & self._bits.get(aid, 0))

    def current(self, did):
        # Keep the planner's complete mapping, including accepted pairs.
        # Repeated scans during recovery only need to refresh it once.
        if did in self._dirty:
            event = self.by_deployment[did].events[-1]
            self._openings[did] = self.opened(event, event.active)
            self._dirty.remove(did)
        return self._openings[did]

    def all_openings(self):
        if self._dirty:
            for did in tuple(self._dirty):
                self.current(did)
        return self._openings

    def _batch(self, day, mask):
        # A dense rollout often opens the same set at many sites.
        key = day, mask
        batches = self._opening_batches
        if key in batches:
            return batches[key]
        group = {}
        while mask:
            bit = mask & -mask
            mask ^= bit
            group[self._ids[bit.bit_length() - 1]] = day
        if len(batches) >= 128:
            batches.clear()
        batches[key] = group
        return group

    def opened(self, event, mask):
        """For each active bit, find the last day on which a new run began."""
        result = {}
        while mask:
            started = mask & event.started
            if started:
                result.update(self._batch(event.day, started))
                mask ^= started
            event = event.previous
        return result

    def summary(self, day, known):
        key = day, known
        if key in self._summaries:
            return self._summaries[key].copy()
        risk = self._risk[bisect_right(self._risk, day, key=_first) - 1][1]
        exploited = sum(self._bits[aid] for aid, (flag, since) in self._flags.items()
                        if flag <= known and since <= day)
        cutoffs = [(day - delay, mask) for delay, mask in sorted(risk.delays.items())
                   if mask and day > delay]
        weights = {0: 0}
        count = overdue = flagged = total = 0
        for log in self.by_deployment.values():
            event = log.view(day, known)
            if not event or not (active := event.active):
                continue
            count += active.bit_count()
            flagged += (active & exploited).bit_count()
            exposed = active & ~log.accepted(day)
            if not exposed:
                continue
            # An exposure is overdue only if its latest start is strictly
            # before the cutoff. Walk backwards once across all delay groups.
            remaining, late = exposed, 0
            for cutoff, eligible in cutoffs:
                if not remaining & eligible:
                    continue
                while event and event.day >= cutoff and remaining:
                    remaining &= ~event.started
                    event = event.previous
                late |= remaining & eligible
                remaining &= ~eligible
            overdue += late.bit_count()
            _, criticality, _ = log.settings_at(day)
            if exposed not in weights:
                weights[exposed] = risk.weight(exposed, exploited)
            if late not in weights:
                weights[late] = risk.weight(late, exploited)
            total += criticality * (weights[exposed] + 4 * weights[late])
        answer = {"day": day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": flagged, "risk": total}
        if len(self._summaries) >= 512:
            self._summaries.clear()
        self._summaries[key] = answer
        return answer.copy()
