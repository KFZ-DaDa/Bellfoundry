"""Find legal simultaneous upgrades of a deployment.

Version sets are bits in semantic release order. A pair of releases is
compatible iff the requirements between them hold in BOTH directions.
Only an upgrade activates these checks. Two unchanged packages can have
a pre-existing mismatch, and a scan may include a yanked version.
"""

from bisect import bisect_left
from collections import defaultdict

from versions import version_key


def _span(keys, low, high):
    return (0 if low is None else bisect_left(keys, low),
            len(keys) if high is None else bisect_left(keys, high))


def intervals(versions, ranges, ecosystem="plain"):
    """Union half-open ranges in sorted release-key space."""
    spans = []
    for r in ranges:
        low, high = r["introduced"], r["fixed"]
        start, end = _span(versions, None if low is None else version_key(low, ecosystem),
                           None if high is None else version_key(high, ecosystem))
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


def bits(mask):
    """Indices of set bits, oldest first."""
    while mask:
        bit = mask & -mask
        mask -= bit
        yield bit.bit_length() - 1


def advisory_revision(advisories):
    """A second amendment on one day may change the ranges again."""
    return tuple((a["advisory_id"], a["severity"], a["exploited_day"],
                  a.get("amended_day"), a.get("withdrawn_day"),
                  tuple((r["introduced"], r["fixed"]) for r in a["ranges"]))
                 for a in advisories)


def accepted_pairs(state, day):
    """Include covered pairs which a destination could expose again."""
    active = {}
    for did, aid in getattr(state, "acceptances", ()):
        until = state.accepted_until(did, aid, day)
        if until is not None:
            active.setdefault(did, {})[aid] = until
    return active


def exempt_masks(state, lines, accepted):
    """Project a deployment's active acceptances into package-local bits."""
    masks = {}
    for aid in accepted:
        a = state.advisories[aid]
        p = a["ecosystem"], a["package"]
        if p in lines:
            masks[p] = masks.get(p, 0) | lines[p].alert_bits.get(aid, 0)
    return masks


class Releases:
    """Index one feed line. Include yanked versions in range comparisons."""

    def __init__(self, name, releases, yanked, advisories):
        self.name = name
        self.keys = keys = sorted(releases)
        self.index = {key: i for i, key in enumerate(keys)}
        self.text = [releases[key] for key in keys]
        n = len(keys)
        self.live = (1 << n) - 1
        for key in yanked:
            self.live &= ~(1 << self.index[key])
        self.alerts = []
        self.alert_bits = {}
        self.fixes = {}
        toggle = [0] * (n + 1)
        for i, a in enumerate(advisories):
            if a.get("withdrawn_day") is not None:
                continue
            spans = intervals(keys, a["ranges"], name[0])
            if not spans:
                continue
            self.alerts.append((i, a, spans))
            self.alert_bits[a["advisory_id"]] = 1 << i
            fixes = self.live
            for start, end in spans:
                toggle[start] ^= 1 << i
                toggle[end] ^= 1 << i
                fixes &= ~((1 << end) - (1 << start))
            self.fixes[a["advisory_id"]] = fixes

        self.masks = []
        mask = 0
        for i in range(n):
            mask ^= toggle[i]
            self.masks.append(mask)
        # An active advisory outside the suffix intersection has a fix.
        self.can_close = [0] * n
        common = -1
        for i in reversed(range(n)):
            self.can_close[i] = self.masks[i] & ~common
            if keys[i] not in yanked:
                common &= self.masks[i]
        self._closing = {}

    def position(self, version):
        return self.index[version_key(version, self.name[0])]

    def closing(self, i, exempt=0):
        """Usable destinations closing at least one unaccepted exposure."""
        if not self.can_close[i] & ~exempt:
            return 0
        active = self.masks[i] & ~exempt
        if active not in self._closing:
            targets = 0
            for j, mask in enumerate(self.masks):
                if active & ~mask:
                    targets |= 1 << j
            self._closing[active] = targets & self.live
        return self._closing[active] & (-2 << i)


class Network:
    """Compatibility shared by all installations of this feed revision."""

    @classmethod
    def cached(cls, state, lines=None):
        """Keep one feed revision per use on this domain only.

        Releases and yanks are append-only. A range revision or withdrawal
        can change the set of fixes without changing the advisory count.
        The pricing catalogs already identify the complete feed revision.
        Scans and acceptances are specific to the request.
        """
        if lines is None:
            name = "_replay_network"
            revision = (advisory_revision(state.advisories.values()),
                        tuple((p, len(v), len(state.yanked.get(p, ())))
                              for p, v in state.releases.items()))
        else:
            name = "_planning_network"
            revision = tuple(lines.items())
        cached = getattr(state, name, None)
        if cached is None or cached[0] != revision:
            cached = revision, cls(state, lines)
            setattr(state, name, cached)
        return cached[1]

    def __init__(self, state, lines=None):
        if lines is None:
            advisories = defaultdict(list)
            for a in state.advisories.values():
                advisories[a["ecosystem"], a["package"]].append(a)
            lines = {p: Releases(p, releases, state.yanked.get(p, ()), advisories[p])
                     for p, releases in state.releases.items()}
        self.lines = lines
        self.needs = {p: {} for p in lines}
        self.absent = dict.fromkeys(lines, 0)
        self.links = {p: {} for p in lines}
        # One global bit per release. conflicts[p][i] marks every release
        # incompatible with that version, across all its neighbors at once.
        # Set outbound exclusions directly and sweep incoming range endpoints.
        self.offsets, self.names = {}, []
        self.conflicts, events = {}, {}
        for p, line in lines.items():
            self.offsets[p] = len(self.names)
            self.names.extend([p] * len(line.keys))
            self.conflicts[p] = [0] * len(line.keys)
            events[p] = [0] * (len(line.keys) + 1)
        ranges = {}
        for p, versions in getattr(state, "requirements", {}).items():
            if p not in lines:
                continue
            needs = self.needs[p]
            for key, requirements in versions.items():
                i = lines[p].index[key]
                release = 1 << (self.offsets[p] + i)
                for q, low, high in requirements:
                    if q not in lines:
                        self.absent[p] |= 1 << i
                        continue
                    needs[q] = needs.get(q, 0) | (1 << i)
                    bounds = q, low, high
                    entry = ranges.get(bounds)
                    if entry is None:
                        start, stop = _span(lines[q].keys, low, high)
                        n = len(lines[q].keys)
                        outside = ((1 << n) - 1) ^ ((1 << stop) - (1 << start))
                        entry = ranges[bounds] = start, stop, outside << self.offsets[q]
                    start, stop, forbidden = entry
                    if not forbidden:
                        continue
                    if q not in self.links[p]:
                        self.links[p][q] = self.offsets[q]
                        self.links[q][p] = self.offsets[p]
                    self.conflicts[p][i] |= forbidden
                    changes = events[q]
                    if start:
                        changes[0] ^= release
                        changes[start] ^= release
                    changes[stop] ^= release
        for p, rows in self.conflicts.items():
            active = 0
            for i in range(len(rows)):
                active ^= events[p][i]
                rows[i] |= active
        self._sites = {}
        self._layouts = {}
        self.common = {}
        self.verdicts = {}

    def layout(self, packages):
        """Share package-presence checks across different versions of a stack."""
        names = tuple(packages)
        known = self._layouts.get(names)
        if known is not None:
            return known
        allowed, edges = {}, {}
        for p in names:
            mask = self.lines[p].live & ~self.absent[p]
            for q, required in self.needs[p].items():
                if q not in packages:
                    mask &= ~required
            allowed[p] = mask
            edges[p] = [(q, offset) for q, offset in self.links[p].items() if q in packages]
        if len(self._layouts) >= 600:
            self._layouts.clear()
        self._layouts[names] = allowed, edges
        return allowed, edges

    def representatives(self, p):
        """Group targets with identical constraints and advisory memberships.

        Every site that can reach a member can also reach its newest member.
        Using the same representative everywhere preserves slot sharing.
        This is for ranking only. Replay must consider even an older prepaid
        member, so the exact search always uses the uncompressed domains.
        """
        line = self.lines[p]
        groups = {}
        needs = self.needs[p].values()
        for j in bits(line.live & ~self.absent[p]):
            signature = (line.masks[j], self.conflicts[p][j],
                         tuple(bool(required & (1 << j)) for required in needs))
            groups[signature] = j
        return sum(1 << j for j in groups.values())

    def site(self, packages):
        key = tuple(sorted((p, self.lines[p].position(v)) for p, v in packages.items()))
        if key not in self._sites:
            if len(self._sites) >= 600:
                self._sites.clear()
            self._sites[key] = Installation(self, dict(key))
        return self._sites[key]

    def ruled_out(self, sites, paid, spare):
        """Prove a group of uncommitted installations cannot fit a fix.

        For identical package lists, union the domains and allow each package
        to stay on ANY version seen in the group. This relaxes the problem:
        every real solution is present. Only a contradiction for every root
        can avoid an individual check. This helps large staggered fleets.
        """
        stacks = defaultdict(set)
        for site in sites:
            if spare < len(site.here):
                stacks[tuple(site.here)].add(site)
        impossible = set()
        for names, stack in stacks.items():
            if len(stack) < 8:
                continue
            domains, current, fixes = (dict.fromkeys(names, 0) for _ in range(3))
            for site in stack:
                for p, i in site.here.items():
                    domains[p] |= site.domains[p]
                    current[p] |= site.current[p]
                    fixes[p] |= self.lines[p].closing(i) & site.domains[p]
            # The unfiltered layout includes even edges that might have
            # been pruned from a particular installation by locked packages.
            edges = self.layout(domains)[1]
            representative = next(iter(stack))
            for p, targets in fixes.items():
                if targets:
                    initial = domains.copy()
                    initial[p] = targets
                    if representative.propagate(initial, current, edges, p, paid, spare, len(names)):
                        break
            else:
                impossible.update(stack)
        return impossible


class Installation:
    """Domains of legal releases for one scan, before reserving any slots."""

    def __init__(self, network, here):
        self.lines = network.lines
        self.here = here
        self.current = {p: 1 << i for p, i in here.items()}
        self.offsets, self.conflicts = network.offsets, network.conflicts
        self.common = network.common
        self.running = self.blocked = 0
        for p, i in here.items():
            self.running |= 1 << (self.offsets[p] + i)
            self.blocked |= self.conflicts[p][i]
        allowed, self.edges = network.layout(here)
        self.domains = {p: (allowed[p] & (-2 << i)) | self.current[p] for p, i in here.items()}

        # An immovable neighbor constrains upgrades, never the current scan.
        locked = [p for p in here if self.domains[p] == self.current[p]]
        if not locked:
            return
        while locked:
            p = locked.pop()
            blocked = self.conflicts[p][here[p]]
            for q, offset in self.edges[p]:
                if self.domains[q] != self.current[q]:
                    self.domains[q] &= ~(blocked >> offset) | self.current[q]
                    if self.domains[q] == self.current[q]:
                        locked.append(q)
        self.edges = {p: [(q, offset) for q, offset in edges if self.domains[q] != self.current[q]]
                      for p, edges in self.edges.items()}

    def remaining(self, fixed):
        """Exclude existing upgrades and enforce their incident requirements."""
        if not fixed:
            return self.domains
        blocked = 0
        for p, j in fixed.items():
            blocked |= self.conflicts[p][j]
        return {p: mask & ~(blocked >> self.offsets[p])
                for p, mask in self.domains.items() if p not in fixed}

    def _unchanged(self, domains):
        if len(domains) == len(self.domains):
            return self.blocked
        blocked = 0
        for q in domains:
            blocked |= self.conflicts[q][self.here[q]]
        return blocked

    def singles(self, domains, p, targets=-1):
        """Destinations possible without moving any further neighbor."""
        return domains[p] & targets & ~self.current[p] & ~(self._unchanged(domains) >> self.offsets[p])

    def direct_fixes(self, domains, exempt=None):
        blocked = self._unchanged(domains)
        for p, choices in domains.items():
            allowed = choices & ~self.current[p] & ~(blocked >> self.offsets[p])
            if allowed:
                targets = self.lines[p].closing(self.here[p], exempt.get(p, 0) if exempt else 0) & allowed
                if targets:
                    yield p, targets

    def _assign(self, domains, forced, p, j):
        """Propagate one upgrade, retaining only unassigned packages."""
        child = domains.copy()
        del child[p]
        pending = forced - {p}
        blocked = self.conflicts[p][j]
        for q, offset in self.edges[p]:
            if q in child:
                child[q] &= ~(blocked >> offset)
                if not child[q]:
                    return None
                if not child[q] & self.current[q]:
                    pending.add(q)
        return child, pending

    def bundles(self, choices, gains, slots, limit):
        """Enumerate profitable changes in a component for the ranking pass.

        A useful set must contain some individually profitable change. Start
        with these in order, then move any neighbors forced by that decision.
        Try further profitable changes even if the first set lost money,
        since they can share an expensive prerequisite. Only this optional
        optimization pass has a work limit.
        """
        order = {p: sorted(row, key=lambda j: (row[j], j), reverse=True)
                 for p, row in gains.items()}
        roots = sorted((-gains[p][v[0]], p) for p, v in order.items() if gains[p][v[0]] > 0)
        roots = [p for _, p in roots]
        picked = {}

        def visit(domains, forced, start, score):
            nonlocal limit
            left = slots - len(picked)
            if not forced:
                if score > 0:
                    yield score, picked.copy()
                if not left:
                    return
                candidates = roots[start:]
            else:
                if len(forced) > left:
                    return
                candidates = (min(forced, key=lambda x: (domains[x].bit_count(), x)),)
            for p in candidates:
                if not forced:
                    start += 1
                if p not in domains:
                    continue
                options = order[p]
                if forced and domains[p].bit_count() == 1:
                    options = (domains[p].bit_length() - 1,)
                for j in options:
                    if not forced and gains[p][j] <= 0:
                        break
                    if not (domains[p] >> j) & 1:
                        continue
                    if limit <= 0:
                        return
                    # Dense catalogs cost more per branch, since assigning
                    # one package visits every incident compatibility edge.
                    limit -= 4 + len(self.edges[p])
                    branch = self._assign(domains, forced, p, j)
                    if branch:
                        picked[p] = j
                        yield from visit(*branch, start, score + gains[p][j])
                        del picked[p]

        yield from visit(choices, set(), 0, 0)

    def find(self, domains, p, targets, paid, spare, *, max_changes=None):
        """Find an extension upgrading p to a member of targets, or prove none.

        A selected version removes incompatible neighbors' versions. Branch
        only when the current version is removed. In *any* solution such a
        package must change. Once all remaining packages can stay, they can
        do so together since no constraint between two of them is active.
        A package occurs at most once, so costs inside a deployment add.
        """
        targets &= domains[p] & ~self.current[p]
        if not spare:
            targets &= paid.get(p, 0)
        if not targets or max_changes == 0:
            return None
        if max_changes is None:
            max_changes = len(domains)
        one = self.singles(domains, p, targets)
        if one:
            return {p: next(bits(one & paid.get(p, 0) or one))}
        if max_changes < 2 or (spare < 2 and not paid):
            return None
        initial = domains.copy()
        initial[p] = targets
        forced = self.propagate(initial, self.current, self.edges, p, paid, spare, max_changes)
        if forced:
            return self._search(initial, forced, paid, spare, max_changes, {})
        return None

    def propagate(self, initial, current, edges, p, paid, spare, max_changes):
        """Prune unsupported choices and return the set forced to move."""
        # A neighbor can use only versions supported by some choice of a
        # forced upgrade. Pass on the entire restriction, including to an
        # already forced neighbor. In an equality cycle every package then
        # inherits the fix's lower bound, even with staggered initial ranks.
        # The queue grows only when at least one version is eliminated.
        forced = {p}
        queue = [p]
        due = int(not (initial[p] & paid.get(p, 0)))
        if due > spare:
            return None
        for x in queue:
            key = x, initial[x]
            unavoidable = self.common.get(key)
            if unavoidable is None:
                unavoidable = -1
                for j in bits(initial[x]):
                    unavoidable &= self.conflicts[x][j]
                    if not unavoidable:
                        break
                if len(self.common) < 8192:
                    self.common[key] = unavoidable
            if not unavoidable:
                continue
            if (not paid and current is self.current and len(initial) == len(self.domains)
                    and (unavoidable & self.running).bit_count() >= min(spare, max_changes)):
                return None
            for q, offset in edges[x]:
                if q not in initial:
                    continue
                supported = initial[q] & ~(unavoidable >> offset)
                if supported == initial[q]:
                    continue
                if not supported:
                    return None
                initial[q] = supported
                if not supported & current[q]:
                    queue.append(q)
                    if q not in forced:
                        forced.add(q)
                        due += not (supported & paid.get(q, 0))
                        if due > spare or len(forced) > max_changes:
                            return None
        return forced

    def _search(self, domains, forced, paid, spare, left, dead):
        if len(forced) > left:
            return None
        # Reserve one slot for each forced package lacking any prepaid target.
        due = sum(not (domains[p] & paid.get(p, 0)) for p in forced)
        if due > spare:
            return None
        p = min(forced, key=lambda x: (domains[x].bit_count(), -len(self.edges[x]), x))
        choices = domains[p]
        free = choices & paid.get(p, 0)
        if free and due == spare:
            choices = free
        # Prefer releases that force the fewest additional changes. A cheap
        # prepaid choice can otherwise lead into a large, avoidable cascade.
        order = bits(choices)
        if choices.bit_count() > 1:
            optional = sum(1 << (self.offsets[q] + self.here[q]) for q in domains if q not in forced)
            order = sorted(order, key=lambda j: (
                (self.conflicts[p][j] & optional).bit_count(), not (free & (1 << j))))
        for j in order:
            branch = self._assign(domains, forced, p, j)
            if not branch:
                continue
            child, pending = branch
            if not pending:
                return {p: j}
            # Different versions with identical effects leave exactly
            # the same subproblem. Bound cache space, never the proof.
            key = tuple(child.items())
            budget = spare if free & (1 << j) else spare - 1
            if dead.get(key, -1) >= budget:
                continue
            result = self._search(child, pending, paid, budget, left - 1, dead)
            if result is not None:
                result[p] = j
                return result
            if len(dead) < 4096:
                dead[key] = budget
        return None

    def extension(self, fixed, paid, spare, exempt=None):
        domains = self.remaining(fixed)
        for p, targets in self.direct_fixes(domains, exempt):
            free = targets & paid.get(p, 0)
            if spare or free:
                return {p: next(bits(free or targets))}
        if spare < 2 and not paid:
            return None
        for p in domains:
            choices = domains[p]
            if choices != self.current[p]:
                targets = self.lines[p].closing(self.here[p], exempt.get(p, 0) if exempt else 0)
                if targets & choices:
                    result = self.find(domains, p, targets, paid, spare)
                    if result:
                        return result
                    # This package cannot close an exposure in ANY feasible
                    # extension. Later roots cannot use those values either.
                    if domains is self.domains:
                        domains = domains.copy()
                    domains[p] &= ~targets
        return None


class Feasibility:
    """Rule 4 check for replay. The caller verifies rule 3 and eligibility.

    Use one instance per plan. Inputs use semantic version keys, including
    the fleet's set of paid (package, key) pairs and local fixed upgrades.
    """

    def __init__(self, state, paid):
        self.state = state
        self.network = Network.cached(state)
        self.paid = defaultdict(int)
        for p, key in paid:
            if p[0] != "plain":
                self.paid[p] |= 1 << self.network.lines[p].index[key]
        self._purchases = frozenset(self.paid.items())
        self._results = self.network.verdicts
        self._group_limit = -1
        self._ruled_out = set()

    def can_add(self, did, selected, spare, accepted=()):
        site = self.network.site(self.state.deployments[did]["packages"])
        fixed = {p: self.network.lines[p].index[key] for p, key in selected.items()}
        exempt = exempt_masks(self.state, self.network.lines, accepted)
        key = site, tuple(sorted(fixed.items())), spare, self._purchases, frozenset(exempt.items())
        if key not in self._results:
            if len(self._results) >= 1024:
                self._results.clear()
            if (not fixed and self._group_limit < 0 and spare < len(site.here)
                    and len(self.state.deployments) >= 8):
                sites = (self.network.site(d["packages"]) for d in self.state.deployments.values())
                self._ruled_out = self.network.ruled_out(sites, self.paid, spare)
                self._group_limit = spare
            excluded = not fixed and spare <= self._group_limit and site in self._ruled_out
            self._results[key] = not excluded and site.extension(fixed, self.paid, spare, exempt) is not None
        return self._results[key]
