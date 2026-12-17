"""Measure post-scan daily loss on deterministic synthetic quarters.

These scenarios use published operations only. Every policy receives the same
external releases, scans, flags, yanks, freezes, changes and daily capacity.
"""

import argparse
from collections import defaultdict
import random
from time import perf_counter

from domain import Domain, fix_by, version_key
from planner import _plan, choose
from solver import Feasibility, Network, bits


def starting_policy(state, day, slots):
    """§14 with stage 3's repeat walks and fewest-upgrades fallback."""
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
    return _plan(state, day, slots, prevent=True)


def newest(state, day, slots):
    """Always move to the newest release on ties in the known advisory set."""
    return _plan(state, day, slots, mature=False)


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


def _quarter(policy, seed, mode, days):
    rng = random.Random(seed)
    ecosystems = ("plain", "wren", "heron", "crane")
    names = [(eco, f"lib{i}") for eco in ecosystems for i in range(4)]
    deps = [{"deployment_id": f"d{i:02}", "team_id": "t",
             "criticality": rng.randint(1, 5),
             "windows": rng.sample(range(7), rng.choice((1, 1, 2, 3, 5, 7)))}
            for i in range(48)]
    state = Domain({"teams": [{"team_id": "t", "token": "team"}], "deployments": deps,
                    "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    if mode in ("cycles", "clients", "mixed"):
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
                                 requires=_requires(mode, p, releases[p])), None)
        if day and rng.random() < 0.3:
            p = rng.choice(names)
            v = releases[p] - rng.randrange(3)
            if (p, v) not in yanked:
                state.apply("yanks", None, dict(_record(p, _v(p, v, True)), day=day), None)
                yanked.add((p, v))
        for did, installed in packages.items():
            if day == 0 or rng.random() < 0.025:
                lag = rng.randrange(6) if mode in ("cycles", "clients") else None
                _scan(state, day, did, {
                    p: _v(p, max(1, releases[p] - (rng.randrange(6) if lag is None else lag)), True)
                    for p in installed})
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
            state.apply("exploited", ident, {"day": day}, None)
        typical = SCENARIOS[mode]
        slots = rng.randint(typical // 2, typical + typical // 2)
        loss += _apply(state, day, slots, policy)
    return loss


SCENARIOS = {"clients": 5, "cycles": 9, "mixed": 6, "tight": 2, "bursts": 8,
             "gaps": 6, "noisy": 5, "roomy": 25, "recent": 8}


def compare(policies, seeds, days=90, scenarios=SCENARIOS):
    print("Loss over", len(seeds), "seeds of", days, "days")
    print("scenario", *(p.__name__ for p in policies))
    totals = [0] * len(policies)
    for mode in scenarios:
        samples = [[_quarter(policy, seed, mode, days) for policy in policies] for seed in seeds]
        row = list(map(sum, zip(*samples)))
        print(mode, *row, "above baseline", sum(s[-1] > s[0] for s in samples), flush=True)
        totals = [x + y for x, y in zip(totals, row)]
    print("total", *totals)
    return totals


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
    parser.add_argument("--stress", action="store_true", help="time large plans instead of quarters")
    args = parser.parse_args()
    if not 1 <= args.days <= 180 or args.seeds < 1:
        parser.error("supply positive --seeds and --days between 1 and 180")
    if args.stress:
        for scenario in ("dense", "random", "ring", "sparse"):
            stress(scenario, "plain", 1000)
        stress("random", "heron", 40)
        stress("ring", "wren", 29)
        stress("random", "heron", 29, 20)
        stress("dense", "plain", 47, 3)
    else:
        policies = (starting_policy, net_today, preventive, newest, choose) if args.variants else (
            starting_policy, net_today, choose)
        compare(policies, range(args.start, args.start + args.seeds), args.days, args.scenario or SCENARIOS)
