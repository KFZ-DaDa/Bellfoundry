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
        self.fixes = {}
        toggle = [0] * (n + 1)
        for i, a in enumerate(advisories):
            spans = intervals(keys, a["ranges"], name[0])
            if not spans:
                continue
            self.alerts.append((i, a, spans))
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

    def closing(self, i):
        """All usable destinations closing at least one current exposure."""
        if not self.can_close[i]:
            return 0
        active = self.masks[i]
        if active not in self._closing:
            targets = 0
            for j, mask in enumerate(self.masks):
                if active & ~mask:
                    targets |= 1 << j
            self._closing[active] = targets & self.live
        return self._closing[active] & (-2 << i)


def _supports(n, m, forward, reverse):
    """For each of n versions, all compatible versions of its m-version peer.

    Sweep the reverse ranges. One event per endpoint avoids a Cartesian
    product of release lists, including for very wide catalogs.
    """
    events = [0] * (n + 1)
    allowed = (1 << m) - 1
    for j, (start, stop) in reverse.items():
        allowed ^= 1 << j
        events[start] ^= 1 << j
        events[stop] ^= 1 << j
    rows = []
    for i in range(n):
        allowed ^= events[i]
        rows.append(allowed)
    for i, (start, stop) in forward.items():
        rows[i] &= (1 << stop) - (1 << start)
    return rows


class Network:
    """Compatibility shared by all installations of this feed revision."""

    def __init__(self, state, lines=None):
        if lines is None:
            advisories = defaultdict(list)
            for a in state.advisories.values():
                advisories[a["ecosystem"], a["package"]].append(a)
            lines = {p: Releases(p, releases, state.yanked.get(p, ()), advisories[p])
                     for p, releases in state.releases.items()}
        self.lines = lines
        self.needs = {p: {} for p in lines}
        self.links = {p: {} for p in lines}
        limits = defaultdict(dict)
        for p, versions in getattr(state, "requirements", {}).items():
            if p not in lines:
                continue
            needs = self.needs[p]
            for key, requirements in versions.items():
                i = lines[p].index[key]
                for q, low, high in requirements:
                    needs[q] = needs.get(q, 0) | (1 << i)
                    if q in lines:
                        span = _span(lines[q].keys, low, high)
                        if span != (0, len(lines[q].keys)):
                            limits[p, q][i] = span
        for p, q in limits:
            if q in self.links[p]:
                continue
            n, m = len(lines[p].keys), len(lines[q].keys)
            forward, reverse = limits[p, q], limits.get((q, p), {})
            self.links[p][q] = _supports(n, m, forward, reverse)
            self.links[q][p] = _supports(m, n, reverse, forward)
        self._sites = {}

    def site(self, packages):
        key = tuple(sorted((p, self.lines[p].position(v)) for p, v in packages.items()))
        if key not in self._sites:
            self._sites[key] = Installation(self, dict(key))
        return self._sites[key]


class Installation:
    """Domains of legal releases for one scan, before reserving any slots."""

    def __init__(self, network, here):
        self.lines = network.lines
        self.here = here
        self.current = {p: 1 << i for p, i in here.items()}
        self.edges = {}
        self.domains = {}
        for p, i in here.items():
            choices = self.lines[p].live & (-2 << i)
            for q, required in network.needs[p].items():
                if q not in here:
                    choices &= ~required
            self.domains[p] = choices | self.current[p]
            self.edges[p] = [(q, rows) for q, rows in network.links[p].items() if q in here]

        # An immovable neighbor constrains upgrades, never the current scan.
        locked = [p for p in here if self.domains[p] == self.current[p]]
        while locked:
            p = locked.pop()
            for q, rows in self.edges[p]:
                if self.domains[q] != self.current[q]:
                    self.domains[q] &= rows[here[p]] | self.current[q]
                    if self.domains[q] == self.current[q]:
                        locked.append(q)
        self.edges = {p: [(q, rows) for q, rows in edges if self.domains[q] != self.current[q]]
                      for p, edges in self.edges.items()}
        self.links = network.links

    def remaining(self, fixed):
        """Exclude existing upgrades and enforce their incident requirements."""
        if not fixed:
            return self.domains
        domains = self.domains.copy()
        for p in fixed:
            del domains[p]
        for p, j in fixed.items():
            for q, rows in self.edges[p]:
                if q in domains:
                    domains[q] &= rows[j]
        return domains

    def singles(self, domains, p):
        """Destinations possible without moving any further neighbor."""
        choices = domains[p] & ~self.current[p]
        for q, _ in self.edges[p]:
            if q in domains:
                choices &= self.links[q][p][self.here[q]]
        return choices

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
        one = self.singles(domains, p) & targets
        if one:
            return {p: next(bits(one & paid.get(p, 0) or one))}
        if max_changes < 2 or (spare < 2 and not paid):
            return None
        initial = domains.copy()
        initial[p] = targets
        return self._search(initial, {p}, paid, spare, max_changes, {})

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
        for batch, cost in ((free, 0), (choices & ~free, 1)):
            for j in bits(batch):
                child = domains.copy()
                del child[p]
                pending = forced - {p}
                for q, rows in self.edges[p]:
                    if q in child:
                        child[q] &= rows[j]
                        if not child[q]:
                            break
                        if not child[q] & self.current[q]:
                            pending.add(q)
                else:
                    if not pending:
                        return {p: j}
                    # Different versions with identical effects leave exactly
                    # the same subproblem. Bound cache space, never the proof.
                    key = tuple(child.items())
                    budget = spare - cost
                    if dead.get(key, -1) >= budget:
                        continue
                    result = self._search(child, pending, paid, budget, left - 1, dead)
                    if result is not None:
                        result[p] = j
                        return result
                    if len(dead) < 4096:
                        dead[key] = budget
        return None

    def extension(self, fixed, paid, spare):
        domains = self.remaining(fixed)
        for p, choices in domains.items():
            if choices != self.current[p]:
                targets = self.lines[p].closing(self.here[p])
                if targets & choices:
                    result = self.find(domains, p, targets, paid, spare)
                    if result:
                        return result
        return None


class Feasibility:
    """Rule 4 check for replay. The caller verifies rule 3 and eligibility.

    Use one instance per plan. Inputs use semantic version keys, including
    the fleet's set of paid (package, key) pairs and local fixed upgrades.
    """

    def __init__(self, state, paid):
        self.state = state
        self.network = Network(state)
        self.paid = defaultdict(int)
        for p, key in paid:
            if p[0] != "plain":
                self.paid[p] |= 1 << self.network.lines[p].index[key]
        self._results = {}

    def can_add(self, did, selected, spare):
        site = self.network.site(self.state.deployments[did]["packages"])
        fixed = {p: self.network.lines[p].index[key] for p, key in selected.items()}
        key = site, tuple(sorted(fixed.items())), spare
        if key not in self._results:
            self._results[key] = site.extension(fixed, self.paid, spare) is not None
        return self._results[key]
