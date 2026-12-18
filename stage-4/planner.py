"""Rank plain upgrades and pooled release targets by marginal fleet risk saved.

Catalogs contain only feed data. All version comparisons are semantic. Indices
include yanked releases because deployments may still run them.
"""

from bisect import bisect_left
from collections import defaultdict
from heapq import heapify, heappop, heappush
from itertools import product
from struct import pack, unpack

from domain import fix_by
from solver import (Network, Releases, accepted_pairs, advisory_revision, bits,
                    exempt_masks, intervals as _intervals)


class _Catalog(Releases):
    """Sweep ranges once. One bit per advisory, one cost per release."""

    def __init__(self, name, releases, yanked, advisories, likelihood):
        super().__init__(name, releases, yanked, advisories)
        n = len(self.keys)
        change = [0] * (n + 1)
        self.terms = []
        self.amended = any(a.get("amended_day") is not None for a in advisories)
        weights = {}
        for i, a, spans in self.alerts:
            severity = a["severity"]
            weight = severity * (10000 if a["exploited_day"] is not None
                                 else 1000 + likelihood * a["likelihood"])
            weights[1 << i] = weight
            self.terms.append((a["advisory_id"], fix_by(0, severity), weight,
                               a["published_day"], spans))
            for start, end in spans:
                change[start] += weight
                change[end] -= weight

        cost = 0
        self.cost = []
        for i in range(n):
            cost += change[i]
            self.cost.append(cost)

        # Keep just the newest usable occurrence of each exposure set. A
        # later empty set dominates every earlier destination only on an
        # independent package. The joint solver uses all compatible classes.
        newest = {}
        for i in reversed(range(n)):
            if self.keys[i] not in yanked and 0 not in newest:
                newest.setdefault(self.masks[i], i)
        self.targets = list(reversed(newest.values()))
        self.competitive = self._prune(weights) if len(self.targets) > 8 else self.targets
        self.equivalent = {}
        # If most advisories start after the first release, a jump to the
        # latest line is less attractive. Keep earlier destinations with
        # the same advisory set in release order for the final tie break.
        if len(self.terms) >= 2 and self.masks[0].bit_count() * 3 < len(self.terms):
            for j, mask in enumerate(self.masks):
                if self.keys[j] not in yanked and mask in newest:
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


def _correction(start, life, weight, until, day, gap, scaled):
    """Adjustment to gap days at base weight and one open-exposure tie point.

    The accepted prefix contributes zero even if it overlaps days that
    would have been overdue. An upgrade cannot reset a retained deadline.
    """
    covered = 0 if until is None else min(gap, until - day + 1)
    late = 0 if start is None else min(gap - covered, max(0, day + gap - 1 - start - life))
    return (4 * late - covered) * weight * scaled - bool(covered)


class _Waivers(dict):
    """Index the active pairs for one plan and its seven-day price horizon.

    For a dense fleet, several deployments can have the same covered
    advisories and expiry dates on one package. Project each distinct set
    once. Nothing beyond the next maintenance cycle changes a bid.
    """

    def __init__(self, domain, day, catalogs):
        super().__init__()
        self.local = {}
        self.exempt = {}
        if not getattr(domain, "acceptances", None):
            return
        history = getattr(domain, "history", None)
        if not history or len(domain.acceptances) <= 4 * len(domain.deployments):
            for did, pairs in accepted_pairs(domain, day).items():
                self[did] = pairs
                self.exempt[did] = exempt_masks(domain, catalogs, pairs)
                lines = defaultdict(list)
                for aid, until in pairs.items():
                    a = domain.advisories[aid]
                    lines[a["ecosystem"], a["package"]].append((aid, until))
                self.local[did] = {p: tuple(entries) for p, entries in lines.items()}
            return

        packages, indexes = {}, {}
        for p, cat in catalogs.items():
            mask = 0
            for aid, local in cat.alert_bits.items():
                bit = history._bits[aid]
                mask |= bit
                indexes[bit] = aid, local
            packages[p] = mask

        projections = {}
        for did, dep in domain.deployments.items():
            if day % 7 not in dep["windows"] or domain.frozen(did, day):
                continue
            log = history.by_deployment[did]
            active = mask = log.accepted(day)
            if not active:
                continue
            # All accepted requests precede this plan. No new interval
            # can start during the forecast. Only expiry changes the set.
            ends = []
            for offset in range(1, 7):
                later = log.accepted(day + offset)
                if later != mask:
                    ends.append((day + offset - 1, mask & ~later))
                    mask = later
                    if not mask:
                        break
            if mask:
                ends.append((day + 6, mask))

            pairs, ignored, lines = {}, {}, {}
            for p in dep["packages"]:
                here = packages.get(p, 0) & active
                if not here:
                    continue
                key = tuple((until, m & here) for until, m in ends if m & here)
                row = projections.get(key)
                if row is None:
                    entries, exempt = {}, 0
                    for until, remaining in key:
                        while remaining:
                            bit = remaining & -remaining
                            remaining ^= bit
                            aid, local = indexes[bit]
                            entries[aid] = until
                            exempt |= local
                    row = projections[key] = entries, exempt, tuple(entries.items())
                entries, ignored[p], lines[p] = row
                pairs.update(entries)
            if pairs:
                self[did], self.exempt[did], self.local[did] = pairs, ignored, lines


class _Openings(dict):
    """Get opening dates lazily and recognize uniform deployment cohorts.

    If every active advisory opened at the latest event, one date prices
    every retained exposure for that deployment. Otherwise ask the history
    for individual dates only where a deadline can affect the bid.
    """

    def __init__(self, history):
        super().__init__()
        self.history = history
        self.uniform = {}
        for did, log in history.by_deployment.items():
            if log.events:
                last = log.events[-1]
                if last.started == last.active:
                    self.uniform[did] = last.day

    def __missing__(self, did):
        row = self[did] = self.history.current(did)
        return row


class _Bids:
    """Simultaneously price a destination for all installations of a package."""

    def __init__(self, catalog, jobs, exposures, day, urgency, scans=None, accepted=None):
        self.catalog = catalog
        self.jobs = sorted(jobs)  # ascending current version, then deployment
        self.n = len(jobs)
        self.ones = ((1 << (_BITS * self.n)) - 1) // _WORD
        self.guard = self.ones << (_BITS - 1)
        self.taken = 0
        self._choices = []
        # With amendments the last scan is no longer an upper bound on
        # when today's exposure opened. Use the actual opening for pricing.
        self._price(exposures, day, urgency, None if catalog.amended else scans, accepted)

    def _positive(self, a, b):
        """Per installation, max(a - b, 0), with no borrow between lanes."""
        diff = self.guard + a - b
        flags = (diff & self.guard) >> (_BITS - 1)
        keep = (flags << _BITS) - flags
        return diff & keep & ~self.guard

    def _clean_target(self, day, scans, scales, factors, accepted):
        """Price a common clean target when every deadline is unambiguous.

        A current exposure opened no later than the later of publication
        and the last scan. When a whole group is certainly late (or early)
        we can apply its multiplier by release once for every installation.
        """
        cat = self.catalog
        target = cat.targets[-1]
        if cat.masks[target] or (accepted and not isinstance(accepted, _Waivers)):
            return False
        last = max(scans[did] for _, did, _, _ in self.jobs) if scans else day
        end = day + max(gap for _, _, gap, _ in self.jobs) - 1
        changes = [0] * (len(cat.cost) + 1)
        prices = {}
        for aid, life, weight, published, spans in cat.terms:
            if weight and end > published + life:
                if day <= max(published, last) + life:
                    return False
                for a, b in spans:
                    changes[a] += 4 * weight
                    changes[b] -= 4 * weight
                weight *= 5
            if accepted:
                prices[aid] = weight
        extra = 0
        for i, cost in enumerate(cat.cost):
            extra += changes[i]
            changes[i] = cost + extra
        self.winners = [target] * self.n
        self.savings = [changes[i] * scale + cat.masks[i].bit_count()
                        for (i, _, _, _), scale in zip(self.jobs, scales)]
        if accepted:
            # Discount only the covered prefix of this window. Identical
            # versions and waiver schedules have the same per-unit credit.
            adjustments = {}
            for k, (i, did, gap, _) in enumerate(self.jobs):
                entries = accepted.local.get(did, {}).get(cat.name)
                if not entries:
                    continue
                key = i, gap, entries
                credit = adjustments.get(key)
                if credit is None:
                    reduction = count = 0
                    for aid, until in entries:
                        if cat.alert_bits.get(aid, 0) & cat.masks[i]:
                            reduction += prices[aid] * min(gap, until - day + 1)
                            count += 1
                    credit = adjustments[key] = reduction, count
                self.savings[k] -= credit[0] * (factors[k] << _SHIFT) + credit[1]
        self.current = _pack(self.savings)
        if cat.name[0] != "plain":
            self._choices.append((target, 0, (1 << (_BITS * self.n)) - 1))
        return True

    def _price(self, exposures, day, urgency, scans, accepted):
        cat = self.catalog
        sources = [job[0] for job in self.jobs]
        # Interpolate between rate of loss and loss to the next window.
        # Use a 512-point fixed scale for a bounded integer priority.
        factors = [_factor(criticality, urgency, gap)
                   for _, _, gap, criticality in self.jobs]
        scales = [(factor * job[2]) << _SHIFT for factor, job in zip(factors, self.jobs)]
        if self._clean_target(day, scans, scales, factors, accepted):
            return
        covered = set()
        if accepted:
            for _, did, _, _ in self.jobs:
                if did in accepted:
                    covered.update(cat.alert_bits.keys() & accepted[did].keys())
        rate = _pack(scales)
        current = _pack([cat.cost[i] * scale + cat.masks[i].bit_count()
                         for i, scale in zip(sources, scales)])
        # An exposure retained by the target keeps its original opening date.
        # A newly introduced one cannot be late within a seven-day window.
        # For every advisory, sweep the extra cost of retaining it over its
        # disjoint ranges. The vector is zero where it isn't already open.
        changes = [0] * (len(cat.text) + 1)
        uniform = exposures.uniform if isinstance(exposures, _Openings) else {}
        rows = [(k, did, gap, factor << _SHIFT, scans[did] if scans else day)
                for k, ((_, did, gap, _), factor) in enumerate(zip(self.jobs, factors))]
        deadlines = {}
        prefix = None
        for aid, life, weight, published, spans in cat.terms:
            if aid in covered:
                # An acceptance applies to this pair, even if a destination
                # reopens it. A signed correction can be negative. Pack with
                # a uniform bias and remove it before summing the sweep.
                bias = 1 << (_BITS - 2)
                delta, source_delta = [], []
                for k, did, gap, factor, _ in rows:
                    until = accepted.get(did, {}).get(aid)
                    start = exposures[did].get(aid)
                    value = _correction(start, life, weight, until, day, gap, factor)
                    delta.append(bias + value)
                    source_delta.append(bias + value if start is not None else bias)
                current += _pack(source_delta) - self.ones * bias
                extra = _pack(delta) - self.ones * bias
                for lo, hi in spans:
                    changes[lo] += extra
                    changes[hi] -= extra
                continue
            if not weight or day + 6 <= published + life:
                continue
            # An affected installation was already open by the later
            # of its last scan and publication. Price those guaranteed
            # overdue by intersecting source ranges with one packed mask.
            cutoff = day - life
            key = life, published < cutoff
            if key not in deadlines:
                guaranteed, uncertain = [0] * self.n, []
                for k, did, gap, factor, scanned in rows:
                    if scanned < cutoff and published < cutoff:
                        guaranteed[k] = scales[k]
                    elif did in uniform:
                        # Intersect this price with the source ranges below.
                        # The date is exact even after a late correction.
                        late = cutoff + gap - 1 - uniform[did]
                        if late > 0:
                            guaranteed[k] = scales[k] if late >= gap else late * factor
                    else:
                        uncertain.append((k, exposures[did], gap, factor))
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
        # The global dominance proof assumes all weights apply. An
        # acceptance can make an otherwise costly destination preferable.
        for j in (cat.targets if covered else cat.competitive):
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


def _gap(domain, did, dep, day, windows):
    gap = 1
    if windows:
        while gap < 7 and ((day + gap) % 7 not in dep["windows"]
                           or domain.frozen(did, day + gap)):
            gap += 1
    return gap


def _factor(criticality, urgency, gap):
    return criticality * (16 * urgency + (16 * (32 - urgency) + gap // 2) // gap)


def _eligible(domain, day, likelihood=1, windows=True):
    """Return all possible closures, plus other installations for prevention."""
    coupled = bool(getattr(domain, "requirements", None))
    adv = defaultdict(list)
    for a in domain.advisories.values():
        if a.get("withdrawn_day") is None:
            adv[a["ecosystem"], a["package"]].append(a)
    # Snapshot mutable advisory fields, including repeated same-day edits.
    # Scans, acceptances and deadlines are priced afresh on each plan.
    cache = vars(domain).setdefault("_planning_catalogs", {})
    catalogs, jobs = {}, defaultdict(list)
    other = []
    for did, dep in domain.deployments.items():
        if day % 7 not in dep["windows"] or domain.frozen(did, day):
            continue
        gap = _gap(domain, did, dep, day, windows)
        for name, version in dep["packages"].items():
            releases = domain.releases[name]
            if len(releases) < 2 and not coupled:
                continue
            cat = catalogs.get(name)
            if cat is None:
                yanked, alerts = domain.yanked.get(name, ()), adv[name]
                revision = (len(releases), len(yanked), advisory_revision(alerts), likelihood)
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


def _profits(cat, source, targets, opened, day, gap, factor, accepted=None):
    """Scalar form of _Bids for a sparse set of constrained destinations."""
    scale = factor << _SHIFT
    changes = None
    if cat.masks[source] or accepted:
        for aid, life, weight, published, spans in cat.terms:
            until = accepted.get(aid) if accepted else None
            if until is None and day + gap - 1 <= published + life:
                continue
            extra = _correction(opened.get(aid), life, weight, until, day, gap, scale)
            if extra:
                if changes is None:
                    changes = [0] * (len(cat.cost) + 1)
                for a, b in spans:
                    changes[a] += extra
                    changes[b] -= extra
    scale *= gap
    if changes is None:
        current = cat.cost[source] * scale + cat.masks[source].bit_count()
        return {j: current - cat.cost[j] * scale - cat.masks[j].bit_count() for j in bits(targets)}
    total = 0
    for i, cost in enumerate(cat.cost):
        total += changes[i]
        changes[i] = cost * scale + total + cat.masks[i].bit_count()
    return {j: changes[source] - changes[j] for j in bits(targets)}


def _components(names, links):
    """Partition packages by constraints, ignoring packages outside names."""
    remaining = set(names)
    for root in sorted(names):
        if root in remaining:
            remaining.remove(root)
            part = [root]
            for p in part:
                for q in links[p]:
                    if q in remaining:
                        remaining.remove(q)
                        part.append(q)
            yield part


def _record(table, cost, score, trace):
    if cost not in table or score > table[cost][0]:
        table[cost] = score, trace


def _frontier(table):
    """Discard a schedule only if a cheaper one scores at least as well."""
    best = 0
    rows = []
    for cost in sorted(table):
        score, trace = table[cost]
        if score > best:
            rows.append((cost, score, trace))
            best = score
    return rows


def _combine(rows):
    """Sites with the same target preference order can always move together.

    Given any funded set of destinations, each takes its best available
    assignment. Equal preference lists mean they all make the same choice.
    """
    cohorts = {}
    for did, row in rows:
        order = tuple(sorted(row, key=lambda m: (-row[m][0], m.bit_count())))
        if order in cohorts:
            members, options = cohorts[order]
            members.append(did)
            for mask in order:
                options[mask] = options[mask][0] + row[mask][0], row[mask][1]
        else:
            cohorts[order] = [did], {mask: row[mask] for mask in order}
    return list(cohorts.values())


def _pool_greedy(cohorts, slots):
    """Rank large portfolios by fleet savings for each set of targets."""
    offers = defaultdict(list)
    for i, (_, row) in enumerate(cohorts):
        for mask, (score, moves) in row.items():
            offers[mask].append((i, score, moves))
    totals = {m: sum(s for _, s, _ in group) for m, group in offers.items()}
    order = sorted(offers, key=lambda m: (-totals[m] * 1024 // m.bit_count(), m.bit_count()))
    table = {}
    chosen = {}
    paid = 0
    for mask in order:
        if (mask | paid).bit_count() > slots:
            continue
        improved = False
        for i, score, moves in offers[mask]:
            if i not in chosen or chosen[i][1] < score:
                chosen[i] = mask, score, moves
                improved = True
        if improved:
            paid = total = 0
            trace = None
            for i, (targets, score, moves) in chosen.items():
                trace = trace, cohorts[i][0], moves
                paid |= targets
                total += score
            _record(table, paid.bit_count(), total, trace)
    return _frontier(table)


def _pool(rows, slots, budget):
    """Exact union of target sets on small shared components.

    Keep the largest savings for each purchased set. A linked trace records
    assignments without copying all prior deployments at every transition.
    The ranking pass has a fixed work allowance. The independent rule 4
    pass below always uses the full, uncompressed search.
    """
    cohorts = _combine(rows)
    states = {0: (0, None)}
    for members, options in cohorts:
        budget -= len(states) * len(options)
        if budget < 0:
            return _pool_greedy(cohorts, slots)
        updated = states.copy()
        for bought, (saved, past) in states.items():
            for mask, (score, moves) in options.items():
                union = mask | bought
                if union.bit_count() <= slots:
                    _record(updated, union, saved + score, (past, members, moves))
        states = updated
    table = {}
    for mask, (score, trace) in states.items():
        _record(table, mask.bit_count(), score, trace)
    return _frontier(table)


def _knapsack(tables, slots):
    """Allocate slots among independent parts, one schedule per part."""
    if sum(row[-1][0] for row in tables) <= slots:
        return [row[-1][2] for row in tables]
    singles = sorted((row[0] for row in tables if row[-1][0] == 1), key=lambda r: -r[1])
    others = [row for row in tables if row[-1][0] > 1]
    # Use a prefix of the best independent single-slot moves. This avoids a
    # large dynamic program on a fleet of thousands of plain installations.
    if slots * sum(map(len, others)) > 100_000:
        bids = [(i, item) for i, row in enumerate(tables) for item in row]
        bids.sort(key=lambda b: -b[1][1] * 1024 // b[1][0])
        taken, selected = 0, {}
        for i, item in bids:
            old_cost, old_gain, _ = selected.get(i, (0, 0, None))
            if item[1] > old_gain and taken + item[0] - old_cost <= slots:
                taken += item[0] - old_cost
                selected[i] = item
        return [item[2] for item in selected.values()]
    totals = [0]
    for _, score, _ in singles[:slots]:
        totals.append(totals[-1] + score)
    states = {0: (0, None)}
    for row in others:
        updated = states.copy()
        for used, (saved, past) in states.items():
            for cost, score, trace in row:
                if used + cost > slots:
                    break
                _record(updated, used + cost, saved + score, (past, trace))
        states = updated
    best = max(states, key=lambda k: states[k][0] + totals[min(len(totals) - 1, slots - k)])
    selected = [r[2] for r in singles[:slots - best]]
    node = states[best][1]
    while node:
        node, trace = node
        selected.append(trace)
    return selected


def _choices(site, part, masks, opened, day, gap, factor, slots, budget, accepted):
    gains = {p: _profits(site.lines[p], site.here[p], masks[p], opened, day, gap, factor, accepted)
             for p in part}
    if len(part) == 1:
        p = part[0]
        for j, score in gains[p].items():
            if score > 0:
                yield score, {p: j}
        return

    domains = {p: masks[p] | site.current[p] for p in part}
    # Always include single upgrades, even if an expensive search for a
    # joint upgrade exhausts the optimization allowance.
    for p in part:
        for j in bits(site.singles(domains, p)):
            if gains[p][j] > 0:
                yield gains[p][j], {p: j}
    if slots > 1:
        yield from site.bundles(domains, gains, slots, budget)


def _schedules(network, sites, work, day, exposures, urgency, slots, accepted):
    reps = {p: network.representatives(p) for p in network.lines}

    groups = {p: part[0] for part in _components(network.lines, network.links) for p in part}
    tables, pooled = [], defaultdict(list)
    tasks = []
    for did, (targets, gap, criticality) in work.items():
        site = sites[did]
        factor = _factor(criticality, urgency, gap)
        masks = {p: domain & reps[p] & ~site.current[p] for p, domain in site.domains.items()}
        active = [p for p, mask in masks.items() if mask]
        for part in _components(active, network.links):
            if not targets.isdisjoint(part):
                tasks.append((did, part, masks, gap, factor))

    budget = max(16, min(8192, 36_000 // max(1, len(tasks))))
    for did, part, masks, gap, factor in tasks:
        plain = part[0][0] == "plain"
        row = {}
        for score, moves in _choices(sites[did], part, masks, exposures[did], day, gap,
                                     factor, slots, budget, accepted.get(did)):
            if plain:
                _record(row, len(moves), score, (None, (did,), moves))
            else:
                mask = sum(1 << (network.offsets[p] + j) for p, j in moves.items())
                _record(row, mask, score, moves)
        if row:
            if plain:
                tables.append(_frontier(row))
            else:
                pooled[groups[part[0]]].append((did, row))
    budget = 30_000 // max(1, len(pooled))
    for rows in pooled.values():
        tables.append(_pool(rows, slots, budget))
    return _knapsack(tables, slots)


def _compatible_groups(site, goals, network, slots):
    """Connect favorites that cannot be installed independently.

    Each bit in a group identifies a source version. A goal conflicting
    with a source must be carried out together with that source's goal.
    Reject the whole group if any member conflicts with the final state.
    """
    moving = sum(1 << (site.offsets[p] + site.here[p]) for p in goals)
    after = (site.running ^ moving) | sum(1 << (site.offsets[p] + j)
                                        for p, (j, _) in goals.items())
    rejected = 0
    parts = []
    for p, (j, _) in goals.items():
        current = 1 << (site.offsets[p] + site.here[p])
        conflicts = site.conflicts[p][j]
        if conflicts & after or not (site.domains[p] >> j) & 1:
            rejected |= current
        group = current | (conflicts & moving)
        rest = []
        for part in parts:
            if part & group:
                group |= part
            else:
                rest.append(part)
        rest.append(group)
        parts = rest
    for part in parts:
        if not rejected & part and part.bit_count() <= slots:
            yield [network.names[i] for i in bits(part)]


def _bulk(network, sites, work, bids, urgency, slots):
    """Reuse the vectorized favorites instead of repricing a large fleet.

    Join two favorites when installing just one would break an edge. Every
    subset of the resulting independent groups is safe. For conflicts try
    single moves compatible with both the scan and all remaining favorites.
    The exact completion pass can still discover entirely different bundles.
    """
    wishes = defaultdict(dict)
    for p, group in bids.items():
        for k, (_, did, _, _) in enumerate(group.jobs):
            if group.savings[k] > 0:
                wishes[did][p] = group.winners[k], group.savings[k]

    ranks, pooled, tables = {}, {}, []

    def destination(site, p, available, scale):
        cat = network.lines[p]
        if p not in ranks:
            ranks[p] = sorted(range(len(cat.keys)), key=lambda j: (
                cat.cost[j], cat.masks[j].bit_count(), -j))
        j = next(j for j in ranks[p] if (available >> j) & 1)
        i = site.here[p]
        # Charging the same rate to all current exposures is a lower
        # bound. Any overdue exposure removed adds still more savings.
        score = ((cat.cost[i] - cat.cost[j]) * scale
                 + cat.masks[i].bit_count() - cat.masks[j].bit_count())
        return j, score

    for did, (targets, gap, criticality) in work.items():
        site, goals = sites[did], wishes[did]
        factor = _factor(criticality, urgency, gap) * gap
        scale = factor << _SHIFT
        if not bids:  # The independent fast path found an unaffected latest release.
            for p in sorted(targets):
                cat = network.lines[p]
                i = site.here[p]
                goals[p] = cat.targets[-1], cat.cost[i] * scale + cat.masks[i].bit_count()
        if len(goals) < len(site.here):
            # Changes with no direct gain may be required by a favorite.
            # Try a compatible destination for each such package once.
            seen, forbidden = 0, 0
            for p, (j, _) in goals.items():
                seen |= 1 << (site.offsets[p] + site.here[p])
                forbidden |= site.conflicts[p][j]
            while needed := forbidden & site.running & ~seen:
                seen |= needed
                for i in bits(needed):
                    p = network.names[i]
                    available = site.domains[p] & ~(forbidden >> site.offsets[p])
                    if available:
                        goals[p] = destination(site, p, available, scale)
                        forbidden |= site.conflicts[p][goals[p][0]]
        keep, proposals = {}, []
        blocked = site.blocked
        for part in _compatible_groups(site, goals, network, slots):
            score = sum(goals[p][1] for p in part)
            if score <= 0:
                continue
            moves = {p: goals[p][0] for p in part}
            proposals.append((moves, score))
            keep.update(moves)
            for p, j in moves.items():
                blocked |= site.conflicts[p][j]
        for p in sorted(goals.keys() - keep.keys()):
            available = site.domains[p] & ~site.current[p] & ~(blocked >> site.offsets[p])
            if not available:
                continue
            j, score = destination(site, p, available, scale)
            if score > 0:
                proposals.append(({p: j}, score))
                blocked |= site.conflicts[p][j]
        for moves, score in proposals:
            if next(iter(moves))[0] == "plain":
                tables.append([(len(moves), score, (None, (did,), moves))])
            else:
                key = tuple(sorted(moves.items()))
                members, value = pooled.get(key, ([], 0))
                members.append(did)
                pooled[key] = members, score + value
    for key, (members, score) in pooled.items():
        tables.append([(len(key), score, (None, members, dict(key)))])
    return _knapsack(tables, slots)


def _joint(domain, day, slots, catalogs, jobs, urgency, bids, accepted, exempt):
    network = Network.cached(domain, catalogs)
    work = {}
    for p, entries in jobs.items():
        for _, did, gap, criticality in entries:
            work.setdefault(did, (set(), gap, criticality))[0].add(p)
    sites = {d: network.site(domain.deployments[d]["packages"]) for d in work}
    volume = sum(len(catalogs[p].keys) for site in sites.values() for p in site.here)
    # Count the unexposed support packages as well as the requested fixes.
    if volume > 9_000 or sum(len(site.here) for site in sites.values()) > 1_000:
        schedules = _bulk(network, sites, work, bids, urgency, slots)
    else:
        schedules = _schedules(network, sites, work, day, domain.exposures, urgency, slots, accepted)
    selected, paid, used = defaultdict(dict), defaultdict(int), set()

    def accept(did, moves):
        selected[did].update(moves)
        for p, j in moves.items():
            used.add(_slot(did, p, j))
            if p[0] != "plain":
                paid[p] |= 1 << j

    for trace in schedules:
        while trace:
            trace, members, moves = trace
            for did in members:
                accept(did, moves)

    # An infeasible extension cannot become possible later. Funding targets
    # elsewhere consumes at least as many slots as it saves here. Further
    # upgrades on this site could have been included in the original set.
    # Thus each deployment needs only one visit, including zero-cost additions.
    impossible = set()
    if len(used) < slots and len(sites) >= 8:
        pending = (site for did, site in sites.items() if did not in selected)
        impossible = {(site, ()) for site in network.ruled_out(pending, paid, slots - len(used))}
    # Before proving a difficult bundle necessary, take affordable direct
    # fixes anywhere in the fleet that introduce no new exposure. Changes
    # made during a walk must be compatible with one another too.
    for did, site in sites.items():
        if len(used) == slots:
            break
        if (did not in selected and (site, ()) in impossible) or work[did][0] <= selected[did].keys():
            continue
        blocked = 0
        for p, choices in site.direct_fixes(site.remaining(selected[did]), exempt.get(did)):
            choices &= ~(blocked >> site.offsets[p])
            cat = catalogs[p]
            current = cat.masks[site.here[p]]
            while choices:
                j = choices.bit_length() - 1
                if not cat.masks[j] & ~current:
                    accept(did, {p: j})
                    blocked |= site.conflicts[p][j]
                    break
                choices ^= 1 << j
            if len(used) == slots:
                break
    for did, site in sites.items():
        while len(used) < slots and not work[did][0] <= selected[did].keys():
            ignored = exempt.get(did)
            problem = site, tuple(sorted(selected[did].items()))
            if ignored:
                problem += (frozenset(ignored.items()),)
            if problem in impossible:
                break
            extra = site.extension(selected[did], paid, slots - len(used), ignored)
            if not extra:
                impossible.add(problem)
                break
            accept(did, extra)
    return {(did, p): j for did, moves in selected.items() for p, j in moves.items()}


def _compatible(domain, catalogs, selected):
    """Check the independent solution before invoking the joint optimizer."""
    by_site = defaultdict(dict)
    for (did, p), j in selected.items():
        by_site[did][p] = catalogs[p].keys[j]
    checked = set()
    for did, changes in by_site.items():
        packages = domain.deployments[did]["packages"]
        if len(changes) == len(packages):
            # A complete rollout has the same incoming and outgoing
            # constraints wherever its final package set is identical.
            fingerprint = tuple(changes.items())
            if fingerprint in checked:
                continue
            checked.add(fingerprint)
        for p, v in packages.items():
            requirements = domain.requirements.get(p)
            if not requirements:
                continue
            key = changes.get(p)
            if key is None:
                key = catalogs[p].keys[catalogs[p].position(v)]
            for q, low, high in requirements.get(key, ()):
                if p not in changes and q not in changes:
                    continue
                if q not in packages:
                    return False
                target = changes.get(q)
                if target is None:
                    target = catalogs[q].keys[catalogs[q].position(packages[q])]
                if (low is not None and target < low) or (high is not None and target >= high):
                    return False
    return True


def _small(domain, catalogs, day, slots, urgency, windows, accepted, exempt, incumbent=None):
    """Optimize the projected loss exactly when the whole product fits.

    Visit upgrades before 'stay'. All strict extensions of a plan are then
    visited before the plan itself. Propagate the identities of closures
    down through EVERY subset, even one that is illegal in isolation. This
    matters for cycles. A legal extension on several deployments implies an
    affordable one on a single deployment: keep just the additions on a
    deployment with a new closure. Removing the others cannot raise cost.
    """
    variables, size = [], 1
    coupled = bool(getattr(domain, "requirements", None))
    for did, dep in domain.deployments.items():
        if day % 7 not in dep["windows"] or domain.frozen(did, day):
            continue
        for p, v in dep["packages"].items():
            cat = catalogs.get(p)
            if cat is None:  # An independent package with only one release.
                continue
            i = cat.position(v)
            allowed = cat.live & (-2 << i)
            if allowed:
                size *= 1 + allowed.bit_count()
                if size > 2048:
                    return None
                variables.append((did, p, i, allowed))

    choices, payments = [], {}
    ordinal = 0
    for did, p, i, allowed in variables:
        dep = domain.deployments[did]
        gap = _gap(domain, did, dep, day, windows)
        factor = _factor(dep["criticality"], urgency, gap)
        cat = catalogs[p]
        gains = _profits(cat, i, allowed, domain.exposures[did], day, gap, factor, accepted.get(did))
        active = cat.masks[i] & ~exempt.get(did, {}).get(p, 0)
        row = []
        for j in reversed(gains):
            slot = _slot(did, p, j)
            charge = payments.setdefault(slot, 1 << len(payments))
            token = 1 << ordinal
            ordinal += 1
            closes = token if active & ~cat.masks[j] else 0
            row.append((token, charge, closes, (did, p), j, gains[j]))
        row.append(None)
        choices.append(row)

    reachable = {}
    best, result = None, None
    for items in product(*choices):
        signature = paid = closing = score = 0
        selected = {}
        for item in items:
            if item:
                token, charge, closes, pair, j, gain = item
                signature |= token
                paid |= charge
                closing |= closes
                selected[pair] = j
                score += gain
        extensions = reachable.pop(signature, 0)
        spent = paid.bit_count()
        if spent <= slots and (not coupled or _compatible(domain, catalogs, selected)):
            if spent == slots or not extensions & ~signature:
                # Keep existing tie breaks when the cheap allocation
                # already achieves the optimum on an independent fleet.
                value = score, selected == incumbent, -len(selected)
                if best is None or value > best:
                    best, result = value, selected
            extensions |= closing
        if extensions:
            for item in items:
                if item:
                    subset = signature ^ item[0]
                    reachable[subset] = reachable.get(subset, 0) | extensions
    return result


def _expiring(domain, day, slots, catalogs, selected, accepted):
    """Use remaining capacity when acceptance ends before the next window.

    Consider only direct moves that erase every known issue on the line.
    A candidate can neither displace a mandatory fix nor introduce another
    exposure. Charge shared targets once, including those already funded.
    """
    paid = {_slot(did, p, j) for (did, p), j in selected.items()}
    jobs = defaultdict(list)
    exposures = domain.exposures
    for did, lines in accepted.local.items():
        dep = domain.deployments[did]
        if day % 7 not in dep["windows"] or domain.frozen(did, day):
            continue
        gap = _gap(domain, did, dep, day, True)
        if gap <= 1:
            continue
        for name, entries in lines.items():
            cat = catalogs.get(name)
            if (not cat or not cat.targets or (did, name) in selected
                    or name not in dep["packages"]):
                continue
            j = cat.targets[-1]
            if cat.masks[j] or (len(paid) >= slots and _slot(did, name, j) not in paid):
                continue
            if not any(until < day + gap - 1 and aid in exposures[did] for aid, until in entries):
                continue
            source = cat.position(dep["packages"][name])
            if source < j:
                jobs[name].append((source, did, gap, dep["criticality"]))
    if not jobs:
        return
    offers = {}
    scans = {d: dep.get("last_scan_day", day) for d, dep in domain.deployments.items()}
    for name, work in jobs.items():
        cat = catalogs[name]
        bids = _Bids(cat, work, exposures, day, 32, scans, accepted)
        j = cat.targets[-1]
        for (_, did, _, _), value in zip(bids.jobs, bids.savings):
            if value > 0:
                slot = _slot(did, name, j)
                offer = offers.setdefault(slot, [0, name, j, []])
                offer[0] += value
                offer[3].append(did)
    network = Network.cached(domain, catalogs) if getattr(domain, "requirements", None) else None
    fixed = defaultdict(dict)
    if network:
        for (did, p), j in selected.items():
            fixed[did][p] = j
    for slot in sorted(offers, key=lambda k: (k not in paid, -offers[k][0], k)):
        if len(paid) >= slots and slot not in paid:
            break
        _, name, j, members = offers[slot]
        for did in sorted(members):
            if network:
                site = network.site(domain.deployments[did]["packages"])
                if not site.singles(site.remaining(fixed[did]), name, 1 << j):
                    continue
                fixed[did][name] = j
            selected[did, name] = j
            paid.add(slot)


def _plan(domain, day, slots, *, likelihood=1, windows=True, prevent=False, mature=True,
          expiring=False):
    if not slots:
        return []
    catalogs, jobs, other = _eligible(domain, day, likelihood, windows)
    accepted = _Waivers(domain, day, catalogs)
    exempt = accepted.exempt
    if exempt:
        # Accepted risks never force a slot. Their packages still belong
        # to the dependency graph and can move in support of another fix.
        for p in list(jobs):
            closable = catalogs[p].can_close
            jobs[p] = [job for job in jobs[p]
                       if closable[job[0]] & ~exempt.get(job[1], {}).get(p, 0)]
            if not jobs[p]:
                del jobs[p]
    # Count distinct packages for pooled work when estimating contention.
    demand = sum(len(work) if name[0] == "plain" else 1 for name, work in jobs.items())
    urgency = 32 * slots // max(slots, demand) if windows else 0
    coupled = bool(getattr(domain, "requirements", None))
    if coupled and jobs:
        selected = _small(domain, catalogs, day, slots, urgency, windows, accepted, exempt)
        if selected is not None:
            if accepted and expiring:
                _expiring(domain, day, slots, catalogs, selected, accepted)
            return _records(selected, catalogs)
    groups = {}
    if (not prevent and demand <= slots
            and all(not catalogs[p].masks[catalogs[p].targets[-1]] for p in jobs)):
        # All known risk can be removed in one pass. No deadline or
        # criticality can make another choice better.
        selected = {(d, p): catalogs[p].targets[-1]
                    for p, work in jobs.items() for _, d, _, _ in work}
    else:
        scans = {did: dep.get("last_scan_day", day) for did, dep in domain.deployments.items()}
        history = getattr(domain, "history", None)
        openings = _Openings(history) if hasattr(history, "by_deployment") else domain.exposures
        groups = {name: _Bids(catalogs[name], work, openings, day, urgency, scans, accepted)
                  for name, work in jobs.items()}
        selected, used = _allocate(groups, slots)
        if len(used) < slots:
            _complete(catalogs, groups, other, slots, selected, used, prevent)
    if mature and any(c.equivalent for c in catalogs.values()):
        _prefer_mature(domain, catalogs, selected)
    # If the solution of the relaxed problem happens to be legal, any
    # extension here would also have been an extension in that problem.
    if coupled and not _compatible(domain, catalogs, selected):
        selected = _joint(domain, day, slots, catalogs, jobs, urgency, groups, accepted, exempt)
    elif not coupled and groups and sum(map(len, jobs.values())) <= 11:
        # Shared targets and forced adverse moves can make even an
        # independent allocation suboptimal. Enumerate small portfolios.
        better = _small(domain, catalogs, day, slots, urgency, windows, accepted, exempt, selected)
        if better is not None:
            selected = better
    if accepted and expiring:
        _expiring(domain, day, slots, catalogs, selected, accepted)
    return _records(selected, catalogs)


def _records(selected, catalogs):
    return [{"deployment_id": did, "ecosystem": name[0], "package": name[1],
             "version": catalogs[name].text[j]} for (did, name), j in selected.items()]


def _forecast(domain):
    """Raise the allowance for exploitation that has yet to be reported.

    Include the report day and up to a week of preceding exploit days.
    Two zero-day observations temper the first reports. With only prompt
    reports, the rounded-down adjustment stays zero. Even at the cap a
    prediction costs less than a confirmed exploit.
    """
    flags = getattr(getattr(domain, "history", None), "_flags", {})
    days = sum(1 + min(7, reported - since) for reported, since in flags.values())
    return 1 + min(2, days // (len(flags) + 2))


def choose(domain, day, slots):
    return _plan(domain, day, slots, likelihood=_forecast(domain), expiring=True)
