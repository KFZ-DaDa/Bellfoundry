"""Rank plain upgrades and pooled release targets by marginal fleet risk saved.

Catalogs contain only feed data. All version comparisons are semantic. Indices
include yanked releases because deployments may still run them.
"""

from bisect import bisect_left
from collections import defaultdict
from heapq import heapify, heappop, heappush
from struct import pack, unpack

from domain import fix_by, version_key


def _intervals(versions, ranges, ecosystem="plain"):
    """Union half-open ranges in sorted release-key space."""
    spans = []
    for r in ranges:
        low, high = r["introduced"], r["fixed"]
        start = 0 if low is None else bisect_left(versions, version_key(low, ecosystem))
        end = len(versions) if high is None else bisect_left(versions, version_key(high, ecosystem))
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
    """Sweep ranges once. One bit per advisory, one cost per release."""

    def __init__(self, name, releases, yanked, advisories, likelihood):
        self.name = name
        keys = sorted(releases)
        self.text = [releases[key] for key in keys]
        self.index = {key: i for i, key in enumerate(keys)}
        n = len(keys)
        toggle = [0] * (n + 1)
        change = [0] * (n + 1)
        self.terms = []
        weights = {}
        for i, a in enumerate(advisories):
            spans = _intervals(keys, a["ranges"], name[0])
            if not spans:
                continue
            severity = a["severity"]
            weight = severity * (10000 if a["exploited_day"] is not None
                                 else 1000 + likelihood * a["likelihood"])
            weights[1 << i] = weight
            self.terms.append((a["advisory_id"], fix_by(0, severity), weight,
                               a["published_day"], spans))
            for start, end in spans:
                toggle[start] ^= 1 << i
                toggle[end] ^= 1 << i
                change[start] += weight
                change[end] -= weight

        mask = cost = 0
        self.masks, self.cost = [], []
        for i in range(n):
            mask ^= toggle[i]
            cost += change[i]
            self.masks.append(mask)
            self.cost.append(cost)

        # A bit absent from the suffix intersection has at least one fix.
        # Keep just the newest usable occurrence of each exposure set. A
        # later empty set dominates every earlier destination.
        self.can_close = [0] * n
        newest = {}
        common = -1
        for i in reversed(range(n)):
            self.can_close[i] = self.masks[i] & ~common
            if keys[i] not in yanked:
                if 0 not in newest:
                    newest.setdefault(self.masks[i], i)
                common &= self.masks[i]
        self.targets = list(reversed(newest.values()))
        self.competitive = self._prune(weights) if len(self.targets) > 8 else self.targets
        self.equivalent = {}
        # If most advisories start after the first release, a jump to the
        # latest line is less attractive. Keep earlier destinations with
        # the same advisory set in release order for the final tie break.
        if len(self.terms) >= 2 and self.masks[0].bit_count() * 3 < len(self.terms):
            for j, mask in enumerate(self.masks):
                if keys[j] not in yanked and mask in newest:
                    self.equivalent.setdefault(newest[mask], []).append(j)

    def _prune(self, weights):
        """Drop a target only when a newer choice always beats it.

        The advisories common to both have identical costs, even if overdue.
        For the rest, charge the newer target the worst possible deadline
        multiplier and the older one the best. Comparing a few low-cost
        witnesses keeps this pass linear. Missing a witness is harmless.
        """
        costs, masks = self.cost, self.masks
        unique = {0: 0}
        keep, later = [], []
        for j in reversed(self.targets):
            dominated = False
            for i in later:
                if costs[i] > costs[j]:
                    break
                added = masks[i] & ~masks[j]
                penalty = unique.get(added)
                if penalty is None:
                    bits, penalty = added, 0
                    while bits:
                        bit = bits & -bits
                        bits ^= bit
                        penalty += weights[bit]
                    penalty *= 4
                    unique[added] = penalty
                worst = costs[i] + penalty
                if worst < costs[j] or (worst == costs[j]
                                        and masks[i].bit_count() <= masks[j].bit_count()):
                    dominated = True
                    break
            if not dominated:
                keep.append(j)
                if len(later) < 3 or costs[j] < costs[later[-1]]:
                    later.append(j)
                    later.sort(key=costs.__getitem__)
                    del later[3:]
        return keep[::-1]

    def position(self, version):
        return self.index[version_key(version, self.name[0])]

    def neutral(self, idx):
        """Newest unyanked destination that adds no known exposure."""
        current = self.masks[idx]
        for j in reversed(self.targets):
            if j <= idx:
                break
            if not self.masks[j] & ~current:
                return j
        return None


# Each lane holds the projected cost of one installation, in a Python int.
# Even with 600 exploited and overdue advisories of severity 100, criticality
# five, seven days and a scheduling factor of 512, this is at most
# 53,760,000,000,000 before the 10-bit exposure count. The SUM across
# 300 installations fits in 64 bits. Bit 63 guards lane subtractions.
_BITS = 64
_BYTES = _BITS // 8
_WORD = (1 << _BITS) - 1
_SHIFT = 10
_FOLDS = tuple((width, (1 << width) - 1) for width in (10240, 5120, 2560, 1280))


def _total(vector):
    """Sum 64-bit lanes. Each fold preserves the residue modulo 2**64-1.

    Fold the long vectors first to avoid a full-width division for every
    shared target. The fleet bound makes the residue equal to the sum.
    """
    if vector.bit_length() > 1280:
        for width, mask in _FOLDS:
            vector = (vector >> width) + (vector & mask)
    return vector % _WORD


def _pack(values):
    return int.from_bytes(pack(f"<{len(values)}Q", *values), "little")


def _unpack(packed, n):
    raw = packed.to_bytes(n * _BYTES, "little")
    return unpack(f"<{n}Q", raw)


class _Bids:
    """Simultaneously price a destination for all installations of a package."""

    def __init__(self, catalog, jobs, exposures, day, urgency, scans=None):
        self.catalog = catalog
        self.jobs = sorted(jobs)  # ascending current version, then deployment
        self.n = len(jobs)
        self.ones = ((1 << (_BITS * self.n)) - 1) // _WORD
        self.guard = self.ones << (_BITS - 1)
        self.taken = 0
        self._choices = []
        self._price(exposures, day, urgency, scans)

    def _positive(self, a, b):
        """Per installation, max(a - b, 0), with no borrow between lanes."""
        diff = self.guard + a - b
        flags = (diff & self.guard) >> (_BITS - 1)
        keep = (flags << _BITS) - flags
        return diff & keep & ~self.guard

    def _price(self, exposures, day, urgency, scans):
        cat = self.catalog
        sources = [job[0] for job in self.jobs]
        # Interpolate between rate of loss and loss to the next window.
        # Use a 512-point fixed scale for a bounded integer priority.
        factors = [criticality * (16 * urgency + (16 * (32 - urgency) + gap // 2) // gap)
                   for _, _, gap, criticality in self.jobs]
        scales = [(factor * job[2]) << _SHIFT for factor, job in zip(factors, self.jobs)]
        rate = _pack(scales)
        current = _pack([cat.cost[i] * scale + cat.masks[i].bit_count()
                         for i, scale in zip(sources, scales)])
        # An exposure retained by the target keeps its original opening date.
        # A newly introduced one cannot be late within a seven-day window.
        # For every advisory, sweep the extra cost of retaining it over its
        # disjoint ranges. The vector is zero where it isn't already open.
        changes = [0] * (len(cat.text) + 1)
        rows = [(k, exposures[did], gap, factor << _SHIFT, scans[did] if scans else day)
                for k, ((_, did, gap, _), factor) in enumerate(zip(self.jobs, factors))]
        deadlines = {}
        prefix = None
        for aid, life, weight, published, spans in cat.terms:
            if not weight or day + 6 <= published + life:
                continue
            # An affected installation was already open by the later
            # of its last scan and publication. Price those guaranteed
            # overdue by intersecting source ranges with one packed mask.
            cutoff = day - life
            key = life, published < cutoff
            if key not in deadlines:
                guaranteed, uncertain = [0] * self.n, []
                for k, row, gap, factor, scanned in rows:
                    if scanned < cutoff and published < cutoff:
                        guaranteed[k] = scales[k]
                    else:
                        uncertain.append((k, row, gap, factor))
                deadlines[key] = _pack(guaranteed), uncertain
            guaranteed, uncertain = deadlines[key]
            extra = 0
            if guaranteed:
                if prefix is None:
                    prefix = [(1 << (_BITS * bisect_left(sources, v))) - 1
                              for v in range(len(cat.text) + 1)]
                active = 0
                for lo, hi in spans:
                    active |= prefix[hi] ^ prefix[lo]
                extra = guaranteed & active
            if uncertain:
                late = [0] * self.n
                for k, row, gap, factor in uncertain:
                    start = row.get(aid)
                    if start is None:
                        continue
                    if start < cutoff:
                        late[k] = scales[k]
                    elif start < cutoff + gap - 1:
                        late[k] = (cutoff + gap - 1 - start) * factor
                extra += _pack(late)
            extra *= 4 * weight
            if extra:
                current += extra
                for lo, hi in spans:
                    changes[lo] += extra
                    changes[hi] -= extra

        # Lower target cost wins. Prefer fewer exposures on a tie, and
        # finally the newest release when both projected costs are equal.
        best = self.guard - self.ones
        winners = extra = cursor = 0
        for j in cat.competitive:
            while cursor <= j:
                extra += changes[cursor]
                cursor += 1
            count = bisect_left(sources, j)
            if not count:
                continue
            eligible = (1 << (_BITS * count)) - 1
            cost = cat.cost[j] * rate + extra + cat.masks[j].bit_count() * self.ones
            lower = ((self.guard + best - cost) & self.guard) >> (_BITS - 1)
            use = ((lower << _BITS) - lower) & eligible
            best ^= (best ^ cost) & use
            winners ^= (winners ^ (j * self.ones)) & use
            if cat.name[0] != "plain":
                self._choices.append((j, cost, eligible))
        self.current = current
        self.winners = list(_unpack(winners, self.n))
        self.savings = [a - b for a, b in zip(_unpack(current, self.n), _unpack(best, self.n))]

    def offers(self):
        for j, cost, eligible in self._choices:
            gain = self._positive(self.current, cost) & eligible
            if gain:
                yield j, gain

    def marginal(self, gain):
        """Subtract the benefits already assigned to better or equal targets."""
        return self._positive(gain, self.taken) if self.taken else gain


def _eligible(domain, day, likelihood=1, windows=True):
    """Return all possible closures, plus other installations for prevention."""
    adv = defaultdict(list)
    for a in domain.advisories.values():
        adv[a["ecosystem"], a["package"]].append(a)
    # Catalogs live only with this domain. Releases, yanks, advisories and
    # exploit flags are append-only, so their counts identify a revision
    # for a given package. Scans and deadlines are always priced afresh.
    cache = vars(domain).setdefault("_planning_catalogs", {})
    catalogs, jobs = {}, defaultdict(list)
    other = []
    for did, dep in domain.deployments.items():
        if day % 7 not in dep["windows"] or domain.frozen(did, day):
            continue
        gap = 1
        if windows:
            while gap < 7 and ((day + gap) % 7 not in dep["windows"]
                               or domain.frozen(did, day + gap)):
                gap += 1
        for name, version in dep["packages"].items():
            releases = domain.releases[name]
            if len(releases) < 2:
                continue
            cat = catalogs.get(name)
            if cat is None:
                yanked, alerts = domain.yanked.get(name, ()), adv[name]
                revision = (len(releases), len(yanked), len(alerts),
                            sum(a["exploited_day"] is not None for a in alerts), likelihood)
                previous = cache.get(name)
                if previous is None or previous[0] != revision:
                    cat = _Catalog(name, releases, yanked, alerts, likelihood)
                    cache[name] = revision, cat
                else:
                    cat = previous[1]
                catalogs[name] = cat
            i = cat.position(version)
            if cat.can_close[i]:
                jobs[name].append((i, did, gap, dep["criticality"]))
            elif cat.targets and cat.targets[-1] > i:
                other.append((name, i, did, dep["criticality"]))
    return catalogs, jobs, other


def _slot(did, name, j):
    return name, did if name[0] == "plain" else j


def _allocate(groups, slots):
    """Lazy greedy maximization of additional risk removed by each slot.

    An installation takes its best selected destination. Its contribution to
    any other bid can only fall. A cached total is therefore an upper bound
    until that bid returns to the top of the heap.
    """
    # If every installation can get its favorite, this reaches the upper
    # bound without constructing any competition among shared targets.
    selected, used = {}, set()
    for name, bids in groups.items():
        for k, (_, did, _, _) in enumerate(bids.jobs):
            if bids.savings[k] > 0:
                j = bids.winners[k]
                selected[did, name] = j
                used.add(_slot(did, name, j))
                if len(used) > slots:
                    break
        if len(used) > slots:
            break
    if len(used) <= slots:
        return selected, used

    heap = []
    for name, bids in groups.items():
        if name[0] == "plain":
            for k, (_, did, _, _) in enumerate(bids.jobs):
                if bids.savings[k] > 0:
                    heap.append((-bids.savings[k], did, name, -bids.winners[k], 0))
        else:
            for j, gain in bids.offers():
                heap.append((-_total(gain), "", name, -j, gain))
    heapify(heap)
    selected = {}
    usage = defaultdict(int)
    while heap and len(usage) < slots:
        bound, owner, name, neg_j, gain = heappop(heap)
        j = -neg_j
        if owner:
            selected[owner, name] = j
            usage[name, owner] = 1
            continue
        bids = groups[name]
        added = bids.marginal(gain)
        if not added:
            continue
        value = _total(added) if bids.taken else -bound
        if value < -bound and heap and -value > heap[0][0]:
            heappush(heap, (-value, owner, name, neg_j, gain))
            continue
        bids.taken += added
        for k, increase in enumerate(_unpack(added, bids.n)):
            if not increase:
                continue
            did = bids.jobs[k][1]
            old = selected.get((did, name))
            if old is not None:
                usage[name, old] -= 1
                if not usage[name, old]:
                    del usage[name, old]
            selected[did, name] = j
            usage[name, j] += 1
    return selected, set(usage)


def _complete(catalogs, groups, other, slots, selected, used, prevent):
    """Handle zero-value and adverse fixes while respecting the fill rule."""
    deferred = []
    for name, bids in groups.items():
        for k, (_, did, _, _) in enumerate(bids.jobs):
            if (did, name) not in selected:
                deferred.append((-bids.savings[k], did, name, bids.winners[k]))
    deferred.sort()
    for loss, did, name, j in deferred:
        if loss > 0 or len(used) == slots:
            break
        selected[did, name] = j
        used.add(_slot(did, name, j))
    # When every remaining fix raises known risk, safe preventive work can
    # use the remaining capacity. Such work must add no known exposure.
    if len(used) < slots and (prevent or (deferred and deferred[-1][0] > 0)):
        safe = []
        for name, i, did, criticality in other:
            j = catalogs[name].neutral(i)
            if j is not None:
                safe.append((-(j - i) * criticality, did, name, j))
        for _, did, name, j in sorted(safe):
            slot = _slot(did, name, j)
            if len(used) < slots or slot in used:
                selected[did, name] = j
                used.add(slot)
    # When forced to take adverse work, prefer one installation per
    # remaining slot before taking additional losses on the same target.
    shared = []
    for _, did, name, j in deferred:
        if len(used) == slots:
            break
        if (did, name) not in selected:
            slot = _slot(did, name, j)
            if slot in used:
                shared.append((did, name, j))
            else:
                selected[did, name] = j
                used.add(slot)
    if len(used) < slots:
        for did, name, j in shared:
            selected[did, name] = j


def _prefer_mature(domain, catalogs, selected):
    """Prefer a smaller jump on tie-prone lines without splitting a slot.

    Each destination represents a distinct set of advisories. For each
    slot, find the earliest release with that exact set that is still
    newer than every source in the slot. This cannot merge two slots
    because their sets differ, or because the package is plain.
    """
    floors = {}
    for (did, name), j in selected.items():
        cat = catalogs[name]
        choices = cat.equivalent.get(j)
        if choices and len(choices) > 1:
            slot = _slot(did, name, j)
            floor = cat.position(domain.deployments[did]["packages"][name]) + 1
            floors[slot] = max(floors.get(slot, 0), floor)
    if floors:
        for pair, j in selected.items():
            did, name = pair
            floor = floors.get(_slot(did, name, j))
            if floor:
                choices = catalogs[name].equivalent[j]
                selected[pair] = choices[bisect_left(choices, floor)]


def _plan(domain, day, slots, *, likelihood=1, windows=True, prevent=False, mature=True):
    if not slots:
        return []
    catalogs, jobs, other = _eligible(domain, day, likelihood, windows)
    # Count distinct packages for pooled work when estimating contention.
    demand = sum(len(work) if name[0] == "plain" else 1 for name, work in jobs.items())
    if (not prevent and demand <= slots
            and all(not catalogs[p].masks[catalogs[p].targets[-1]] for p in jobs)):
        # All known risk can be removed in one pass. No deadline or
        # criticality can make another choice better.
        selected = {(d, p): catalogs[p].targets[-1]
                    for p, work in jobs.items() for _, d, _, _ in work}
    else:
        urgency = 32 * slots // max(slots, demand) if windows else 0
        scans = {did: dep.get("last_scan_day", day) for did, dep in domain.deployments.items()}
        groups = {name: _Bids(catalogs[name], work, domain.exposures, day, urgency, scans)
                  for name, work in jobs.items()}
        selected, used = _allocate(groups, slots)
        if len(used) < slots:
            _complete(catalogs, groups, other, slots, selected, used, prevent)
    if mature and any(c.equivalent for c in catalogs.values()):
        _prefer_mature(domain, catalogs, selected)
    return [{"deployment_id": did, "ecosystem": name[0], "package": name[1],
             "version": catalogs[name].text[j]} for (did, name), j in selected.items()]


def choose(domain, day, slots):
    return _plan(domain, day, slots)
