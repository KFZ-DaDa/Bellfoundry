"""End-of-day reads from an append-only index of scans and settings.

One bit per advisory, in publication order. Keep every scan, including
intermediate scans within a day. A close followed by a reopen on the same
day breaks continuity even when both end-of-day installations match.
"""

from bisect import bisect_left, bisect_right
from collections import defaultdict
from functools import reduce
from operator import and_, itemgetter


class DeploymentHistory:
    def __init__(self, deployment):
        self.settings = []
        self.change(0, deployment)
        self.days = []
        self.packages = []
        self.masks = []

    def change(self, day, deployment):
        record = day, deployment["criticality"], tuple(deployment["windows"])
        if self.settings and self.settings[-1][0] == day:
            self.settings[-1] = record
        else:
            self.settings.append(record)

    def settings_at(self, day):
        position = bisect_right(self.settings, day, key=itemgetter(0)) - 1
        return self.settings[position]

    def add_scan(self, day, packages, mask):
        self.days.append(day)
        self.packages.append(packages)
        self.masks.append(mask)

    def at(self, day, deployment):
        _, criticality, windows = self.settings_at(day)
        end = bisect_right(self.days, day)
        return {**deployment, "criticality": criticality, "windows": list(windows),
                "last_scan_day": self.days[end - 1] if end else None,
                "packages": dict(self.packages[end - 1]) if end else {}}

    def starts(self, end, remaining):
        """Yield groups of advisories whose uninterrupted run started together."""
        for i in range(end - 1, -1, -1):
            if not remaining:
                break
            before = self.masks[i - 1] if i else 0
            started = remaining & ~before
            if started:
                yield self.days[i], started
            remaining &= before


class History:
    def __init__(self, deployments):
        self.floor = 0
        self.by_deployment = {did: DeploymentHistory(dep) for did, dep in deployments.items()}
        self._pairs = {}
        self._ids = []
        self._bits = {}
        self._published = []
        self._exploited_days = []
        self._exploited_masks = [0]
        self._ecosystems = defaultdict(int)
        self._delays = defaultdict(int)
        self._severity = [0] * 7
        self._summaries = {}
        self._opening_batches = {}

    def publish(self, advisory, delay):
        bit = 1 << len(self._ids)
        aid = advisory["advisory_id"]
        self._ids.append(aid)
        self._bits[aid] = bit
        self._published.append(advisory["published_day"])
        self._ecosystems[advisory["ecosystem"]] |= bit
        self._delays[delay] |= bit
        for i in range(7):
            if advisory["severity"] & (1 << i):
                self._severity[i] |= bit
        return bit

    def exploit(self, aid, day):
        self._exploited_days.append(day)
        self._exploited_masks.append(self._exploited_masks[-1] | self._bits[aid])

    def scan(self, did, day, packages, opened):
        # Share package names and scanner spellings across large repeated
        # installations. Bound the interning table even for unique aliases.
        if len(self._pairs) > 32768:
            self._pairs.clear()
        pairs = tuple(self._pairs.setdefault(pair, pair) for pair in packages.items())
        mask = sum(map(self._bits.__getitem__, opened))
        self.by_deployment[did].add_scan(day, pairs, mask)

    def published(self, day, ecosystem=None):
        mask = (1 << bisect_right(self._published, day)) - 1
        return mask if ecosystem is None else mask & self._ecosystems[ecosystem]

    def opened(self, log, end, mask):
        """For a run already underway at publication, the publication day wins."""
        # Advisory positions and publication days are immutable. The same
        # run start and bit set always expand to the same opening dates.
        batches = self._opening_batches
        result = {}
        for since, started in log.starts(end, mask):
            key = since, started
            if key in batches:
                result.update(batches[key])
                continue
            group = {}
            while started:
                bit = started & -started
                started ^= bit
                i = bit.bit_length() - 1
                group[self._ids[i]] = max(since, self._published[i])
            if len(batches) >= 128:
                batches.clear()
            batches[key] = group
            result.update(group)
        return result

    def _weight(self, mask, exploited):
        # Sum exact severities for a whole set at once. The seven masks
        # select the advisories with bit i set in their severity (0..100).
        higher = mask & exploited
        total = 0
        for i, b in enumerate(self._severity):
            total += ((mask & b).bit_count() + 9 * (higher & b).bit_count()) << i
        return total

    def summary(self, day):
        # Called only for days strictly before the live day. Monotonic
        # acceptance means later writes cannot invalidate these answers.
        if day in self._summaries:
            return self._summaries[day].copy()
        published = self.published(day)
        exploited = self._exploited_masks[bisect_right(self._exploited_days, day)]
        cutoffs = [(day - delay, mask & self.published(day - delay - 1))
                   for delay, mask in sorted(self._delays.items())]
        weights = {0: 0}
        count = overdue = flagged = risk = 0
        for log in self.by_deployment.values():
            end = bisect_right(log.days, day)
            if not end:
                continue
            active = published & log.masks[end - 1]
            if not active:
                continue
            late = 0
            continuous, last = active, end - 1
            for cutoff, eligible in cutoffs:
                # To be overdue, the exposure must already be open *before*
                # the cutoff, and survive every intervening scan. Visit
                # shorter deadlines first to intersect each scan only once.
                if not continuous & eligible:
                    continue
                start = bisect_left(log.days, cutoff, 0, last + 1) - 1
                if start < 0:
                    break
                continuous = reduce(and_, log.masks[start:last], continuous)
                if not continuous:
                    break
                late |= continuous & eligible
                last = start
            count += active.bit_count()
            overdue += late.bit_count()
            flagged += (active & exploited).bit_count()
            _, criticality, _ = log.settings_at(day)
            # Reuse severity totals across sites with the same advisories.
            if active not in weights:
                weights[active] = self._weight(active, exploited)
            if late not in weights:
                weights[late] = self._weight(late, exploited)
            risk += criticality * (weights[active] + 4 * weights[late])
        answer = {"day": day, "open_exposures": count, "overdue": overdue,
                  "exploited_open": flagged, "risk": risk}
        if len(self._summaries) >= 512:
            self._summaries.clear()
        self._summaries[day] = answer
        return answer.copy()
