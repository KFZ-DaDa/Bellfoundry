"""Select one destination per installation, then compete for the day's slots."""

from bisect import bisect_left
from collections import defaultdict
from itertools import islice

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
        self._answers = {}
        self._order = None
        self._weights = {0: 0}
        self._neutral = {}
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
        latest = {}
        common = -1
        for i in reversed(range(n)):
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
        # Only deadlines on exposures that can close can affect the gain.
        # Installations sharing these inputs have identical choices.
        profile = idx, gap
        terms = self._profiles.get(profile)
        if terms is None:
            terms = []
            bits = self.can_close[idx] & self.potentially_due[gap]
            while bits:
                bit = bits & -bits
                bits ^= bit
                terms.append(self.terms[bit.bit_length() - 1])
            self._profiles[profile] = terms
        days = tuple(opened[t[0]] for t in terms)
        key = idx, gap, days
        if key not in self._answers:
            self._answers[key] = self._score(idx, gap, terms, days)
        return self._answers[key]

    def _score(self, idx, gap, terms, days):
        # Every newly opened exposure stays within its deadline until at
        # least the next window (gap <= 7). Only *retained* exposures can
        # have an older deadline. Add the extra 4x for those days.
        before = self.cost[idx] * gap
        adjustment = None
        ideal = self.ideal[idx]
        if ideal is None and len(self.versions) - idx > 64:
            return self._wide_choice(idx, gap, terms, days)
        for (_, lifetime, weight, spans, _), opened in zip(terms, days):
            overdue = min(gap, self.day + gap - 1 - opened - lifetime)
            if overdue <= 0:
                continue
            extra = 4 * overdue * weight
            before += extra
            if ideal is None:
                if adjustment is None:
                    adjustment = [0] * (len(self.versions) + 1)
                for start, end in spans:
                    adjustment[start] += extra
                    adjustment[end] -= extra
        if ideal is not None:
            return self.versions[ideal], before - gap * self.cost[ideal]

        # Some upgrades introduce other advisories. Minimize the entire
        # residual risk, not just the weight of a single fixed advisory.
        current = self.masks[idx]
        residual = 0 if adjustment is None else sum(adjustment[:idx + 1])
        best = None
        for j in range(idx + 1, len(self.versions)):
            if adjustment is not None:
                residual += adjustment[j]
            if current & ~self.masks[j]:
                rank = (gap * self.cost[j] + residual, self.masks[j].bit_count(), -j)
                if best is None or rank < best:
                    best = rank
        return self.versions[-best[2]], before - best[0]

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
                late[min(count, gap)] |= bit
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


def _candidates(domain, day, *, likelihood=1, windows=True, catalogs=None):
    advisories = defaultdict(list)
    for a in domain.advisories.values():
        advisories[a["package"]].append(a)
    if catalogs is None:
        catalogs = {}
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
            target = catalogs[name].best(version, opened, gap)
            if target is not None:
                upgrade, gain = target
                yield did, name, upgrade, gain * dep["criticality"], gap


def choose(domain, day, slots):
    if not slots:
        return []
    catalogs = {}
    jobs = list(_candidates(domain, day, catalogs=catalogs))
    # Project the risk until the next eligible day. When the queue is long
    # everyone may wait longer, so lean more heavily on risk per day.
    excess = max(0, len(jobs) - slots)

    def priority(job):
        did, name, _, gain, gap = job
        # 420 is a common multiple of all possible gaps, 1 through 7.
        return -gain * (slots * gap + excess) * (420 // gap), did, name

    jobs.sort(key=priority)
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
