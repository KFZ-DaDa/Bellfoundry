"""Select one destination per installation, then compete for the day's slots."""

from bisect import bisect_left
from collections import defaultdict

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
        for i, a in enumerate(advisories):
            spans = _intervals(keys, a["ranges"])
            severity = a["severity"]
            weight = severity * (10000 if a["exploited_day"] is not None
                                 else 1000 + likelihood * a["likelihood"])
            self.terms.append((a["advisory_id"], fix_by(0, severity), weight, spans))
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
        for (_, lifetime, weight, spans), opened in zip(terms, days):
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


def _candidates(domain, day, *, likelihood=1, windows=True):
    advisories = defaultdict(list)
    for a in domain.advisories.values():
        advisories[a["package"]].append(a)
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
    jobs = list(_candidates(domain, day))
    # Project the risk until the next eligible day. When the queue is long
    # everyone may wait longer, so lean more heavily on risk per day.
    excess = max(0, len(jobs) - slots)
    def priority(job):
        did, name, _, gain, gap = job
        return -gain * (slots * gap + excess) * (420 // gap), did, name

    jobs.sort(key=priority)
    return [{"deployment_id": d, "package": p, "version": v}
            for d, p, v, _, _ in jobs[:slots]]
