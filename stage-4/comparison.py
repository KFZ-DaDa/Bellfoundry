"""Measure post-scan daily loss on deterministic synthetic quarters.

These scenarios use published operations only. Every policy receives the same
external releases, deployments, flags, yanks, freezes, changes and daily capacity.
In the revision scenarios, acceptance requests and failed upgrades depend on
the installation. Their draws are fixed before any policy makes a choice.
Loss for those scenarios is recomputed after the last late reports arrive.
"""

import argparse
from collections import defaultdict
import random
from time import perf_counter, process_time

from domain import Domain, fix_by, version_key
from planner import _forecast, _plan, choose
from solver import Feasibility, Network, bits


def starting_policy(state, day, slots):
    """§14 with repeat walks, fewest-upgrades fallback and accepted risk."""
    if not slots:
        return []
    network = Network(state)
    sites = {}
    rows = []
    for did, dep in state.deployments.items():
        if day % 7 not in dep["windows"] or state.frozen(did, day):
            continue
        site = sites[did] = network.site(dep["packages"])
        for aid, opened in state.exposures[did].items():
            if (did, aid) in getattr(state, "acceptances", ()) and state.accepted_until(did, aid, day) is not None:
                continue
            a = state.advisories[aid]
            p = a["ecosystem"], a["package"]
            choices = site.lines[p].fixes[aid] & site.domains[p]
            if not choices:
                continue
            weight = dep["criticality"] * a["severity"]
            if a["exploited_day"] is not None:
                weight *= 10
            if day > fix_by(opened, a["severity"]):
                weight *= 5
            rows.append((-weight, did, aid, p, choices))
    rows.sort()
    upgrades, used = [], set()
    fixed, paid = defaultdict(dict), defaultdict(int)

    def add(did, moves):
        fixed[did].update(moves)
        for p, j in moves.items():
            used.add((p, did if p[0] == "plain" else j))
            if p[0] != "plain":
                paid[p] |= 1 << j
            upgrades.append(_record(p, sites[did].lines[p].text[j]) | {"deployment_id": did})

    while True:
        before = len(upgrades)
        for _, did, _, p, choices in rows:
            if p in fixed[did]:
                continue
            site = sites[did]
            one = site.singles(site.remaining(fixed[did]), p) & choices
            if len(used) == slots:
                one &= paid.get(p, 0)
            if one:
                add(did, {p: next(bits(one))})
        if len(upgrades) > before:
            continue
        for _, did, _, p, choices in rows:
            if p in fixed[did]:
                continue
            site = sites[did]
            domains = site.remaining(fixed[did])
            for count in range(2, len(domains) + 1):
                moves = site.find(domains, p, choices, paid, slots - len(used), max_changes=count)
                if moves:
                    add(did, moves)
                    break
            if len(upgrades) > before:
                break
        if len(upgrades) == before:
            break
    return upgrades


def net_today(state, day, slots):
    """Compare grouped immediate risk reduction without any forecast."""
    return _plan(state, day, slots, likelihood=0, windows=False)


def preventive(state, day, slots):
    """Spend spare slots on upgrades that add no known exposure."""
    return _plan(state, day, slots, likelihood=_forecast(state), expiring=True, prevent=True)


def newest(state, day, slots):
    """Always move to the newest release on ties in the known advisory set."""
    return _plan(state, day, slots, likelihood=_forecast(state), expiring=True, mature=False)


def expiring(state, day, slots):
    """Consider a clean target if an acceptance is about to lapse."""
    return _plan(state, day, slots, expiring=True)


def higher_likelihood(state, day, slots):
    """Forecast a larger chance of an exploit before the next window."""
    return _plan(state, day, slots, likelihood=3, expiring=True)


def damped(state, day, slots):
    """Increase the coefficient every two days of mean reporting lag."""
    flags = state.history._flags.values()
    count = len(flags) + 2
    delay = sum(min(7, seen - since) for seen, since in flags)
    factor = 1 + min(2, (delay + count) // (2 * count))
    return _plan(state, day, slots, likelihood=factor, expiring=True)


def fixed(state, day, slots):
    """Use the conservative forecast regardless of observed reporting delays."""
    return _plan(state, day, slots)


def _v(name, number, alias=False):
    if name[0] == "wren":
        return f"1.{number}.0" + ("+scan" if alias else "+build.1")
    if name[0] == "crane":
        return f"0:1.{number:04}-0" if alias else f"1.{number}"
    if name[0] == "heron":
        return f"1.{number}.0" if alias else f"1.{number}"
    return f"1.{number}.0"


def _record(name, version):
    return {"ecosystem": name[0], "package": name[1], "version": version}


def _scan(state, day, did, packages):
    items = [_record(p, v) for p, v in packages.items()]
    state.apply("scans", did, {"day": day, "packages": items}, None)


def _check(state, day, slots, upgrades):
    used, pairs, changed = set(), set(), {}
    for job in upgrades:
        did = job["deployment_id"]
        name = job["ecosystem"], job["package"]
        dep = state.deployments[did]
        assert day % 7 in dep["windows"] and not state.frozen(did, day)
        assert (did, name) not in pairs
        key = version_key(job["version"], name[0])
        assert key > version_key(dep["packages"][name], name[0])
        assert state.releases[name][key] == job["version"] and key not in state.yanked.get(name, ())
        used.add((name, key if name[0] != "plain" else did))
        pairs.add((did, name))
        if did not in changed:
            changed[did] = dep["packages"].copy()
        changed[did][name] = job["version"]
    assert len(used) <= slots
    for did, versions in changed.items():
        for p, v in versions.items():
            key = version_key(v, p[0])
            for q, low, high in state.requirements.get(p, {}).get(key, ()):
                if (did, p) in pairs or (did, q) in pairs:
                    selected = version_key(versions[q], q[0])
                    assert (low is None or low <= selected) and (high is None or selected < high)
    return used, changed


def _apply(state, day, slots, policy):
    _, result = state.apply("plans", None, {"day": day, "slots": slots}, policy)
    _, changed = _check(state, day, slots, result["plan"]["upgrades"])
    for did, versions in changed.items():
        _scan(state, day, did, versions)
    return state.read("summary", None, ("ops", None), {})["risk"]


def _requires(mode, p, number):
    eco, name = p
    index = int(name[3:])
    if mode == "cycles":
        target, low, high = (index + 1) % 4, number, number + 1
    elif mode in ("clients", "mixed") and index:
        target = index - 1 if mode == "mixed" else 0
        low = max(1, number - 2)
        high = number + 1 + (index % 2 if mode == "mixed" else 0)
    else:
        return []
    return [{"package": f"lib{target}",
             "range": {"introduced": _v((eco, name), low, True),
                       "fixed": _v((eco, name), high, True)}}]


class _Reports:
    """Synthetic corrections and failures, with no access to the plan policy."""

    def __init__(self, seed, days, mode):
        self.random = random.Random(seed * 65537 + 73)
        self.pending = defaultdict(list)
        self.days = days
        self.mode = mode
        self.actual = {}

    def deploy(self, did, day, versions):
        rng = self.random
        delay = rng.randint(0, 14) if day and self.mode != "failures" else 0
        self.actual[did] = versions
        arrives = min(self.days - 1, day + delay)
        self.pending[arrives].append((day, did, versions))

    def feed(self, state, day):
        rng = self.random
        for dated, did, versions in self.pending.pop(day, ()):
            _scan(state, dated, did, versions)
        if self.mode == "failures":
            return
        current = [aid for aid, a in state.advisories.items() if a["withdrawn_day"] is None]
        if not current:
            return
        for _ in range(rng.randrange(4)):
            if not current:
                break
            aid = rng.choice(current)
            a = state.advisories[aid]
            if rng.random() < .18:
                state.apply("withdrawal", aid, {"day": day}, None)
                current.remove(aid)
                continue
            body = {"day": day, "severity": rng.randrange(101)}
            if rng.random() < .45:
                p = a["ecosystem"], a["package"]
                stop = rng.randint(2, len(state.releases[p]) + 3)
                body["ranges"] = [{"introduced": None, "fixed": _v(p, stop)}]
            state.apply("amendments", aid, body, None)
        # Generate identical candidate pairs even when the two policies
        # have closed different exposures. Only exposed pairs can succeed.
        sites = tuple(state.deployments)
        for _ in range(90 if self.mode == "acceptances" else 15):
            did, aid = rng.choice(sites), rng.choice(current) if current else None
            until = day + rng.choice((0, 1, 4, 7, 14, 21))
            if aid in state.exposures[did]:
                state.apply("acceptances", None, {"day": day, "deployment_id": did,
                            "advisory_id": aid, "until": until}, None)

    def apply(self, state, day, slots, policy):
        rng = self.random
        # Draw for all sites before scheduling. Never use an upgrade's
        # position in a particular planner's output to decide failure.
        failure = .42 if self.mode == "failures" else .14
        skipped = {did for did in self.actual if rng.random() < failure}
        _, result = state.apply("plans", None, {"day": day, "slots": slots}, policy)
        jobs = result["plan"]["upgrades"]
        _check(state, day, slots, jobs)
        changed = {}
        for job in jobs:
            did = job["deployment_id"]
            if did in skipped:
                continue
            p = job["ecosystem"], job["package"]
            before = self.actual[did].get(p)
            if before is None or version_key(before, p[0]) >= version_key(job["version"], p[0]):
                continue
            if did not in changed:
                changed[did] = self.actual[did].copy()
            changed[did][p] = job["version"]
        for did, versions in changed.items():
            self.actual[did] = versions
            _scan(state, day, did, versions)


def _quarter(policy, seed, mode, days):
    rng = random.Random(seed)
    reports = _Reports(seed, days, mode) if mode in STAGE_FOUR else None
    profile = "clients" if mode == "revisions" else mode
    ecosystems = ("plain", "wren", "heron", "crane")
    names = [(eco, f"lib{i}") for eco in ecosystems for i in range(4)]
    deps = [{"deployment_id": f"d{i:02}", "team_id": "t",
             "criticality": rng.randint(1, 5),
             "windows": rng.sample(range(7), rng.choice((1, 1, 2, 3, 5, 7)))}
            for i in range(48)]
    state = Domain({"teams": [{"team_id": "t", "token": "team"}], "deployments": deps,
                    "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    if profile in ("cycles", "clients", "mixed"):
        packages = {}
        for dep in deps:
            families = rng.sample(ecosystems, 2)
            packages[dep["deployment_id"]] = [p for p in names if p[0] in families
                                             and (mode != "mixed" or rng.random() < .9)]
    else:
        packages = {dep["deployment_id"]: rng.sample(names, 8) for dep in deps}
    releases = {p: 0 for p in names}
    flags = defaultdict(list)
    yanked = set()
    aid = loss = 0
    for day in range(days):
        synchronized = {e: rng.random() < .20 for e in ecosystems} if mode == "cycles" else {}
        for p in names:
            release = synchronized[p[0]] if synchronized else rng.random() < .20
            for _ in range(6 if day == 0 else int(release)):
                releases[p] += 1
                state.apply("releases", None,
                            dict(_record(p, _v(p, releases[p])), day=day,
                                 requires=_requires(profile, p, releases[p])), None)
        if day and rng.random() < 0.3:
            p = rng.choice(names)
            v = releases[p] - rng.randrange(3)
            if (p, v) not in yanked:
                state.apply("yanks", None, dict(_record(p, _v(p, v, True)), day=day), None)
                yanked.add((p, v))
        for did, installed in packages.items():
            if day == 0 or rng.random() < 0.025:
                lag = rng.randrange(6) if profile in ("cycles", "clients") else None
                versions = {p: _v(p, max(1, releases[p] - (rng.randrange(6) if lag is None else lag)), True)
                            for p in installed}
                if reports:
                    reports.deploy(did, day, versions)
                else:
                    _scan(state, day, did, versions)
        if day and day % 5 == 0:
            state.apply("changes", rng.choice(deps)["deployment_id"],
                        {"day": day, "windows": rng.sample(range(7), rng.randint(1, 7)),
                         "criticality": rng.randint(1, 5)}, None)
        if rng.random() < 0.7:
            start = day + rng.randint(0, 3)
            state.apply("freezes", None, {"day": day, "deployment_id": rng.choice(deps)["deployment_id"],
                                          "from": start, "until": start + rng.randint(1, 10)}, None)
        n = rng.randint(1, 3)
        if mode == "bursts":
            n = 14 if day % 12 == 0 else int(rng.random() < 0.3)
        if day == 0:
            n += 12
        for _ in range(n):
            p = rng.choice(names)
            high = releases[p]
            fixed = max(2, high + rng.choice((-2, -1, 0, 0, 1, 2)))
            low = max(1, fixed - rng.randint(1, 5))
            if mode == "recent":
                low, fixed = max(1, high - rng.randrange(2)), high + rng.randint(1, 3)
            first = None if mode != "recent" and rng.random() < 0.65 else _v(p, low)
            ranges = [{"introduced": first, "fixed": _v(p, fixed)}]
            if rng.random() < (0.55 if mode == "gaps" else 0.10):
                ranges.append({"introduced": _v(p, fixed + 1),
                               "fixed": _v(p, fixed + 3) if rng.random() < 0.8 else None})
            likelihood = rng.randrange(1001)
            aid += 1
            body = {"ecosystem": p[0], "package": p[1], "day": day, "advisory_id": str(aid),
                    "ranges": ranges, "severity": rng.randint(0, 100), "likelihood": likelihood}
            state.apply("advisories", None, body, None)
            if rng.random() < (0.20 if mode == "noisy" else likelihood / 1000):
                flags[day + rng.randint(0, 21)].append(str(aid))
        for ident in flags.pop(day, ()):
            original = state.advisories[ident]
            if original.get("withdrawn_day") is not None:
                continue
            body = {"day": day}
            if reports and mode != "failures":
                body["since"] = rng.randint(original["published_day"], day)
            state.apply("exploited", ident, body, None)
        typical = SCENARIOS[mode]
        slots = rng.randint(typical // 2, typical + typical // 2)
        if reports:
            reports.feed(state, day)
            reports.apply(state, day, slots, policy)
        else:
            loss += _apply(state, day, slots, policy)
    if reports:
        assert not reports.pending
        return sum(state.read("summary", None, ("ops", None), {"as_of": [str(day)]})["risk"]
                   for day in range(days))
    return loss


STAGE_FOUR = {"revisions": 5, "acceptances": 4, "failures": 6, "late": 3}
SCENARIOS = {**STAGE_FOUR, "clients": 5, "cycles": 9, "mixed": 6, "tight": 2, "bursts": 8,
             "gaps": 6, "noisy": 5, "roomy": 25, "recent": 8}


def compare(policies, seeds, days=90, scenarios=SCENARIOS):
    print("Loss over", len(seeds), "seeds of", days, "days")
    print("scenario", *(p.__name__ for p in policies))
    totals = [0] * len(policies)
    for mode in scenarios:
        samples = [[_quarter(policy, seed, mode, days) for policy in policies] for seed in seeds]
        row = list(map(sum, zip(*samples)))
        print(mode, *row, "higher loss than first policy", sum(s[-1] > s[0] for s in samples), flush=True)
        totals = [x + y for x, y in zip(totals, row)]
    print("total", *totals)
    return totals


def stress_acceptances():
    """Time the same 180,000-exposure fleet with different expiry coverage."""
    sites = [{"deployment_id": f"d{j}", "team_id": "t", "criticality": 1 + j % 5,
              "windows": [0]} for j in range(300)]
    state = Domain({"teams": [{"team_id": "t", "token": "team"}], "deployments": sites,
                    "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    names = [("heron", f"p{j}") for j in range(30)]
    for p in names:
        for version in ("1.0", "1.1", "1.2"):
            state.apply("releases", None, dict(_record(p, version), day=0), None)
    for i in range(600):
        state.apply("advisories", None, {
            "advisory_id": f"a{i}", "package": names[i % 30][1], "ecosystem": "heron",
            "severity": 60 + i % 41, "likelihood": i, "day": 0,
            "ranges": [{"introduced": None, "fixed": "1.2"}]}, None)
    for did in state.deployments:
        _scan(state, 0, did, dict.fromkeys(names, "1.0"))

    previous = 0
    for count in (0, 6, 300, 600):
        for i, did in enumerate(state.deployments):
            for n in range(previous, count):
                state.apply("acceptances", None, {
                    "day": 0, "until": 2, "deployment_id": did,
                    "advisory_id": f"a{(i + n) % 600}"}, None)
        previous = count
        for day, slots in ((0, 8), (0, 30), (7, 8)):
            start, cpu = perf_counter(), process_time()
            jobs = choose(state, day, slots)
            elapsed = perf_counter() - start, process_time() - cpu
            used, _ = _check(state, day, slots, jobs)
            assert len(used) == slots and len(jobs) == slots * len(sites)
            print(len(state.acceptances), "acceptances, day", day, slots, "slots,",
                  len(jobs), "upgrades, %.3f s wall, %.3f s CPU" % elapsed, flush=True)


def stress(mode, eco, slots, count=300):
    """Measure cold and repeated scheduling, excluding storage and HTTP.

    The full test has 300 deployments, 9,000 installations, 3,000 releases
    and 180,000 open exposures. Scans may have pre-existing mismatches.
    """
    rng = random.Random(29)
    deps = [{"deployment_id": f"d{i}", "team_id": "t", "windows": [0],
             "criticality": 1 + i % 5} for i in range(count)]
    state = Domain({"teams": [{"team_id": "t", "token": "team"}], "deployments": deps,
                    "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    names = [(eco, f"p{i}") for i in range(30)]
    for i, p in enumerate(names):
        for j in range(100):
            if mode == "dense":
                rules = [(names[(i + k + 1) % 30], max(0, j - 12), min(100, j + 13))
                         for k in range(10)]
            elif mode == "ring":
                rules = [(names[(i + 1) % 30], j, j + 1)]
            elif mode == "random":
                peers = rng.sample([q for q in names if q != p], rng.choice([1, 3]))
                rules = [(q, *sorted(rng.sample(range(101), 2))) for q in peers]
            elif i % 3:
                rules = [(names[i - i % 3], max(0, j - 5), min(100, j + 4))]
            else:
                rules = []
            reqs = [{"package": q[1], "range": {"introduced": _v(q, low) if low else None,
                                                 "fixed": _v(q, high) if high < 100 else None}}
                    for q, low, high in rules]
            state.apply("releases", None, dict(_record(p, _v(p, j)), day=0, requires=reqs), None)
    for i in range(600):
        p = names[i % 30]
        ranges = [{"introduced": None, "fixed": _v(p, 50 + i % 50)}]
        state.apply("advisories", None, {"ecosystem": eco, "package": p[1], "advisory_id": str(i),
                                        "day": 0, "ranges": ranges, "severity": i % 100,
                                        "likelihood": 0}, None)
    for dep in deps:
        _scan(state, 0, dep["deployment_id"], {p: _v(p, rng.randrange(33), True) for p in names})
    assert state.read("summary", None, ("ops", None), {})["open_exposures"] == count * 600
    for day in (91, 98):
        start = perf_counter()
        _, result = state.apply("plans", None, {"day": day, "slots": slots}, choose)
        elapsed = perf_counter() - start
        upgrades = result["plan"]["upgrades"]
        used, changed = _check(state, day, slots, upgrades)
        if len(used) < slots:
            check = Feasibility(state, used)
            for did, dep in state.deployments.items():
                fixed = {p: version_key(v, p[0]) for p, v in changed.get(did, {}).items()
                         if v != dep["packages"][p]}
                assert not check.can_add(did, fixed, slots - len(used))
        print(mode, eco, count, "deployments on day", day, len(upgrades), "upgrades", len(used), "slots",
              f"{elapsed:.4f} s", flush=True)


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, default=3)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--days", type=int, default=90)
    parser.add_argument("--scenario", action="append", choices=SCENARIOS)
    parser.add_argument("--variants", action="store_true", help="include extra forecasting variants")
    parser.add_argument("--forecast", action="store_true", help="compare forecast sensitivity")
    parser.add_argument("--stress", action="store_true", help="time large plans instead of quarters")
    parser.add_argument("--acceptances", action="store_true", help="time large accepted-risk plans")
    args = parser.parse_args()
    if not 1 <= args.days <= 180 or args.seeds < 1:
        parser.error("supply positive --seeds and --days between 1 and 180")
    if args.acceptances:
        stress_acceptances()
    elif args.stress:
        for scenario in ("dense", "random", "ring", "sparse"):
            stress(scenario, "plain", 1000)
        stress("random", "heron", 40)
        stress("ring", "wren", 29)
        stress("random", "heron", 29, 20)
        stress("dense", "plain", 47, 3)
    else:
        policies = (starting_policy, net_today, preventive, newest, choose) if args.variants else (
            starting_policy, net_today, choose)
        if args.forecast:
            policies = (fixed, expiring, higher_likelihood, damped, choose)
        compare(policies, range(args.start, args.start + args.seeds), args.days, args.scenario or SCENARIOS)
