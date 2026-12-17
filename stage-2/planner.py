"""Select one destination per installation, then compete for the day's slots."""

from bisect import bisect_left
from collections import defaultdict
from heapq import heappush, heapreplace
from itertools import islice
from operator import itemgetter
from sys import byteorder

from domain import fix_by, version_key


def _intervals(versions, ranges):
    """Union half-open ranges in release-index space, including overlaps."""
    spans = []
    for r in ranges:
        low, high = r["introduced"], r["fixed"]
        start = 0 if low is None else bisect_left(versions, version_key(low))
        end = len(versions) if high is None else bisect_left(versions, version_key(high))
        if start < end:
            spans.append((start, end))
    merged = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            prev, stop = merged[-1]
            merged[-1] = prev, max(stop, end)
        else:
            merged.append((start, end))
    return merged


class _Catalog:
    """Sweep the advisory endpoints once per package, shared across deployments."""

    def __init__(self, releases, advisories, day, likelihood):
        self.versions = sorted(releases, key=version_key)
        self.indices = {v: i for i, v in enumerate(self.versions)}
        keys = [version_key(v) for v in self.versions]
        n = len(keys)
        toggle = [0] * (n + 1)
        delta = [0] * (n + 1)
        self.terms = []
        self.potentially_due = [0] * 8
        self._profiles = {}
        self._order = None
        self._weights = {0: 0}
        self._neutral = {}
        self._matrix = None
        for i, a in enumerate(advisories):
            spans = _intervals(keys, a["ranges"])
            severity = a["severity"]
            weight = severity * (10000 if a["exploited_day"] is not None
                                 else 1000 + likelihood * a["likelihood"])
            self.terms.append((a["advisory_id"], fix_by(0, severity), weight, spans, 1 << i))
            for gap in range(1, 8):
                if day + gap - 1 > fix_by(a["published_day"], severity):
                    self.potentially_due[gap] |= 1 << i
            for start, end in spans:
                toggle[start] ^= 1 << i
                toggle[end] ^= 1 << i
                delta[start] += weight
                delta[end] -= weight

        self.masks, self.cost = [], []
        mask = total = 0
        for i in range(n):
            mask ^= toggle[i]
            total += delta[i]
            self.masks.append(mask)
            self.cost.append(total)
        # Intersection over the suffix. A missing bit means at least one
        # strictly newer release can close that exposure.
        self.can_close = [0] * n
        self.ideal = [None] * n
        self.after_min = [0] * n
        latest = {}
        common = -1
        cheapest = self.cost[-1]
        for i in reversed(range(n)):
            self.after_min[i] = cheapest
            cheapest = min(cheapest, self.cost[i])
            self.can_close[i] = self.masks[i] & ~common
            # If one release has only the exposures every newer choice
            # shares, it is optimal for every deployment and opening date.
            self.ideal[i] = latest.get(common)
            latest.setdefault(self.masks[i], i)
            common &= self.masks[i]
        # For equal advisory sets only the newest occurrence can win a tie.
        self._distinct = list(reversed(latest.values()))
        self.day = day

    def best(self, version, opened, gap):
        idx = self.indices[version]
        if not self.can_close[idx]:
            return None
        # Score conflicting releases together on bounded catalogs.
        if self.ideal[idx] is None and len(self._distinct) * len(self.terms) <= 65536:
            if self._matrix is None:
                self._matrix = _Scores(self)
            return self._matrix.best(self, idx, opened, gap)
        # Equal current advisory sets and identical newer choices have the
        # same cost function. The catalog lasts for a single plan.
        profile = self.masks[idx], bisect_left(self._distinct, idx + 1), gap
        entry = self._profiles.get(profile)
        if entry is None:
            bits = self.can_close[idx] & self.potentially_due[gap]
            terms = [t for t in self.terms if bits & t[4]]
            collect = itemgetter(*(t[0] for t in terms)) if terms else None
            oldest = self.day - max((t[1] for t in terms), default=0)
            entry = self._profiles[profile] = terms, collect, oldest, {}
        terms, collect, oldest, answers = entry
        days = collect(opened) if collect else ()
        if len(terms) == 1:
            days = (days,)
        # Once every fixable deadline has passed, exact dates cease to
        # affect the projected gain.
        key = () if days and max(days) < oldest else days
        if key not in answers:
            answers[key] = self._score(idx, gap, terms, days)
        return answers[key]

    def _score(self, idx, gap, terms, days):
        # Every newly opened exposure stays within its deadline until at
        # least the next window (gap <= 7). Only *retained* exposures can
        # have an older deadline. Add the extra 4x for those days.
        ideal = self.ideal[idx]
        if ideal is None:
            return self._wide_choice(idx, gap, terms, days)
        gain = gap * (self.cost[idx] - self.cost[ideal])
        for (_, lifetime, weight, _, _), opened in zip(terms, days):
            overdue = min(gap, self.day + gap - 1 - opened - lifetime)
            if overdue > 0:
                gain += 4 * overdue * weight
        return self.versions[ideal], gain

    def _wide_choice(self, idx, gap, terms, days):
        """Bound work when many releases have conflicting advisory ranges.

        Consider the cheapest closing releases, plus a risk minimum in
        each region of the release history. The first group guarantees
        coverage even when the only fix is a narrow gap far from a minimum.
        Score the resulting alternatives with exact per-installation dates.
        """
        if self._order is None:
            n = len(self._distinct)

            def rank(j):
                return self.cost[j], self.masks[j].bit_count(), -j

            self._order = sorted(self._distinct, key=rank)
            width = (n + 15) // 16
            self._minima = [min(self._distinct[i:i + width], key=rank)
                            for i in range(0, n, width)]
            # Bit k in an advisory weight contributes 2**k per set member.
            # Count intersections in parallel with arbitrary-precision ints.
            bits = max(t[2] for t in self.terms).bit_length()
            self._planes = [sum(t[4] for t in self.terms if t[2] & (1 << k))
                            for k in range(bits)]
        current = self.masks[idx]
        alternatives = (j for j in self._order if j > idx and current & ~self.masks[j])
        late = [0] * (gap + 1)
        for (_, life, _, _, bit), opened in zip(terms, days):
            count = self.day + gap - 1 - opened - life
            if count > 0:
                late[gap if count >= gap else count] |= bit
        penalties = [(4 * count, mask) for count, mask in enumerate(late) if mask]
        if not penalties:
            j = next(alternatives)
            return self.versions[j], gap * (self.cost[idx] - self.cost[j])

        choices = set(islice(alternatives, 3))
        choices.update(j for j in self._minima if j > idx and current & ~self.masks[j])
        best = None
        for j in choices:
            gain = gap * (self.cost[idx] - self.cost[j])
            for multiplier, mask in penalties:
                fixed = mask & ~self.masks[j]
                if fixed not in self._weights:
                    self._weights[fixed] = sum((fixed & plane).bit_count() << k
                                               for k, plane in enumerate(self._planes))
                gain += multiplier * self._weights[fixed]
            order = gain, -self.masks[j].bit_count(), j
            if best is None or order > best:
                best = order
        return self.versions[best[2]], best[0]

    def neutral(self, version):
        """Newest alternative that introduces no new known exposure."""
        idx = self.indices[version]
        if idx not in self._neutral:
            current = self.masks[idx]
            self._neutral[idx] = next(
                (j for j in range(len(self.masks) - 1, idx, -1) if not self.masks[j] & ~current),
                idx)
        j = self._neutral[idx]
        return self.versions[j], j - idx


class _Scores:
    """Compare releases in parallel, one 64-bit field per distinct set.

    Use a common reference cost so rewards stay nonnegative. The high
    bits hold that reward, then 10 for preferring fewer exposures and
    12 for preferring the newest version. Even with all 600 advisories
    overdue and exploited for a week, reward < 2**35, so fields never
    borrow from or carry into their neighbors.
    """

    def __init__(self, catalog):
        self.indices = catalog._distinct
        n = len(self.indices)
        ones = ((1 << (64 * n)) - 1) // ((1 << 64) - 1)
        self.reference = max(catalog.cost)
        self.base = sum((self.reference - catalog.cost[i]) << (64 * pos)
                        for pos, i in enumerate(self.indices))
        self.ties = sum((((1023 - catalog.masks[i].bit_count()) << 12) | i) << (64 * pos)
                        for pos, i in enumerate(self.indices))
        self.terms = []
        self.profiles = {}
        for name, lifetime, cost, spans, _ in catalog.terms:
            covered = 0
            for a, b in spans:
                lo = bisect_left(self.indices, a)
                hi = bisect_left(self.indices, b)
                covered |= (1 << (64 * hi)) - (1 << (64 * lo))
            fixes = ones & ~covered
            # Each late day saved contributes 4x on top of the base cost.
            bonus = fixes * (4 * cost)
            self.terms.append((name, lifetime, fixes, tuple(bonus * k for k in range(8))))

    def _winner(self, lanes, reward):
        packed = ((reward << 22) | self.ties) & lanes
        raw = packed.to_bytes(8 * len(self.indices), byteorder)
        return max(memoryview(raw).cast("Q"))

    def _profile(self, catalog, idx, first):
        valid = 0
        names, terms = [], []
        full = self.base
        bits = catalog.can_close[idx]
        while bits:
            bit = bits & -bits
            bits ^= bit
            name, lifetime, fixes, bonuses = self.terms[bit.bit_length() - 1]
            valid |= fixes
            if bit & catalog.potentially_due[7]:
                names.append(name)
                terms.append((catalog.day - lifetime, bonuses))
                full += bonuses[1]
        # Keep only newer release groups which can close an exposure.
        valid &= ~((1 << (64 * first)) - 1)
        lanes = valid * ((1 << 64) - 1)
        # First assume every potential overdue penalty applies for
        # the whole window. This yields an upper bound per day for
        # every candidate, with the same tie order for every gap.
        top = self._winner(lanes, full)
        dst = top & 4095
        value = (top >> 22) + catalog.cost[idx] - self.reference
        required = []
        bits = catalog.can_close[idx] & ~catalog.masks[dst] & catalog.potentially_due[7]
        while bits:
            bit = bits & -bits
            bits ^= bit
            name, lifetime, _, _ = self.terms[bit.bit_length() - 1]
            required.append((name, catalog.day - lifetime))
        collect = itemgetter(*names) if names else None
        return lanes, terms, collect, full, catalog.versions[dst], value, required, {}

    def best(self, catalog, idx, opened, gap):
        # Two versions can share a profile only when they expose the same
        # advisories and have the same suffix of distinct newer choices.
        first = bisect_left(self.indices, idx + 1)
        key = catalog.masks[idx], first
        profile = self.profiles.get(key)
        if profile is None:
            profile = self.profiles[key] = self._profile(catalog, idx, first)

        lanes, terms, collect, full, target, value, required, answers = profile
        # If every exposure saved by the optimistic winner is already late,
        # it attains its upper bound. No competitor can overtake it.
        for name, deadline in required:
            if opened[name] >= deadline:
                break
        else:
            return target, value * gap
        # Opening dates and the next maintenance window are deployment
        # specific. The outer caller applies criticality after this lookup.
        days = collect(opened)
        if len(terms) == 1:
            days = (days,)
        signature = gap, days
        answer = answers.get(signature)
        if answer is not None:
            return answer
        # Remove the extra 4x for each day the exposure is still on time.
        reward = full * gap
        for start, (deadline, bonuses) in zip(days, terms):
            if start >= deadline:
                early = start - deadline + 1
                reward -= bonuses[gap if early >= gap else early]
        winner = self._winner(lanes, reward)
        gain = (winner >> 22) + gap * (catalog.cost[idx] - self.reference)
        answer = catalog.versions[winner & 4095], gain
        answers[signature] = answer
        return answer


def _eligible(domain, day, catalogs, likelihood, windows):
    advisories = defaultdict(list)
    for a in domain.advisories.values():
        advisories[a["package"]].append(a)
    for did, dep in domain.deployments.items():
        opened = domain.exposures[did]
        if not opened or day % 7 not in dep["windows"]:
            continue
        gap = min((w - day) % 7 or 7 for w in dep["windows"]) if windows else 1
        for name, version in dep["packages"].items():
            if name not in advisories or len(domain.releases[name]) < 2:
                continue
            if name not in catalogs:
                catalogs[name] = _Catalog(domain.releases[name], advisories[name], day, likelihood)
            cat = catalogs[name]
            idx = cat.indices[version]
            if cat.can_close[idx]:
                yield did, name, version, dep["criticality"], gap


def _candidates(domain, day, *, likelihood=1, windows=True):
    """Exhaustive pair ranking for the immediate-loss comparison."""
    catalogs = {}
    for did, name, version, criticality, gap in _eligible(domain, day, catalogs, likelihood, windows):
        target, gain = catalogs[name].best(version, domain.exposures[did], gap)
        yield did, name, target, gain * criticality, gap


def choose(domain, day, slots):
    if not slots:
        return []
    catalogs = {}
    eligible = list(_eligible(domain, day, catalogs, 1, True))
    # Project the risk until the next eligible day. When the queue is long
    # everyone may wait longer, so lean more heavily on risk per day.
    excess = max(0, len(eligible) - slots)
    # 420 is a common multiple of all possible gaps, 1 through 7.
    factor = [0] + [(slots * gap + excess) * (420 // gap) for gap in range(1, 8)]
    bounds = []
    for did, name, version, criticality, gap in eligible:
        cat = catalogs[name]
        idx = cat.indices[version]
        # A job cannot remove more than the current cost (at most 5x
        # overdue), less the cheapest base cost of any newer release.
        multiplier = 5 if cat.can_close[idx] & cat.potentially_due[gap] else 1
        upper = (multiplier * cat.cost[idx] - cat.after_min[idx]) * gap * criticality
        bounds.append((-upper * factor[gap], did, name, version, criticality, gap))
    bounds.sort()
    jobs, top = [], []
    for bound, did, name, version, criticality, gap in bounds:
        # A strict inequality preserves the deterministic ID tie break.
        if len(top) == slots and top[0] >= 0 and -bound < top[0]:
            break
        target, gain = catalogs[name].best(version, domain.exposures[did], gap)
        gain *= criticality
        score = gain * factor[gap]
        if len(top) < slots:
            heappush(top, score)
        elif score > top[0]:
            heapreplace(top, score)
        jobs.append((did, name, target, gain, gap))
    jobs.sort(key=lambda j: (-j[3] * factor[j[4]], j[0], j[1]))
    if jobs and jobs[min(slots, len(jobs)) - 1][3] < 0:
        jobs = _avoid_harm(domain, day, slots, jobs, catalogs)
    return [{"deployment_id": d, "package": p, "version": v}
            for d, p, v, _, _ in jobs[:slots]]


def _avoid_harm(domain, day, slots, jobs, catalogs):
    """Prefer safe preventive work over knowingly increasing exposure risk."""
    chosen = [job for job in jobs if job[3] >= 0]
    used = {(d, p) for d, p, *_ in chosen}
    safe = []
    uncatalogued = defaultdict(list)
    for a in domain.advisories.values():
        if a["package"] not in catalogs:
            uncatalogued[a["package"]].append(a)
    for did, dep in domain.deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        for name, current in dep["packages"].items():
            if (did, name) in used:
                continue
            if name not in catalogs:
                catalogs[name] = _Catalog(domain.releases[name], uncatalogued[name], day, 1)
            version, distance = catalogs[name].neutral(current)
            if distance:
                safe.append((-distance * dep["criticality"], did, name, version))
    for _, did, name, version in sorted(safe):
        if len(chosen) >= slots:
            break
        chosen.append((did, name, version, 0, 1))
        used.add((did, name))
    # If capacity still remains, include every other possible close (§1.4).
    chosen.extend(j for j in jobs if (j[0], j[1]) not in used)
    return chosen
