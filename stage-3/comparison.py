"""Measure post-scan daily loss on deterministic synthetic quarters.

These scenarios use published operations only. Every policy receives the same
external releases, scans, flags, yanks, freezes, changes and daily capacity.
"""

import argparse
from collections import defaultdict
import random

from domain import Domain, affected, fix_by, version_key
from planner import _plan, choose


def starting_policy(state, day, slots):
    """Stage 2 §14. After saturation keep walking for already funded targets."""
    if not slots:
        return []
    releases = {name: [(key, text) for key, text in sorted(versions.items())
                       if key not in state.yanked.get(name, ())]
                for name, versions in state.releases.items()}
    rows = []
    for did, dep in state.deployments.items():
        if day % 7 not in dep["windows"] or state.frozen(did, day):
            continue
        for aid, opened in state.exposures[did].items():
            a = state.advisories[aid]
            weight = dep["criticality"] * a["severity"]
            if a["exploited_day"] is not None:
                weight *= 10
            if day > fix_by(opened, a["severity"]):
                weight *= 5
            rows.append((-weight, did, aid))

    upgrades, seen, used = [], set(), set()
    for _, did, aid in sorted(rows):
        a = state.advisories[aid]
        name = a["ecosystem"], a["package"]
        if (did, name) in seen:
            continue
        current = version_key(state.deployments[did]["packages"][name], name[0])
        for key, text in releases[name]:
            if key <= current:
                continue
            slot = name, key if name[0] != "plain" else did
            if (len(used) < slots or slot in used) and not affected(text, a):
                upgrades.append({"deployment_id": did, "ecosystem": name[0],
                                 "package": name[1], "version": text})
                seen.add((did, name))
                used.add(slot)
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


def _apply(state, day, slots, policy):
    _, result = state.apply("plans", None, {"day": day, "slots": slots}, policy)
    used, pairs, changed = set(), set(), {}
    for job in result["plan"]["upgrades"]:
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
        _scan(state, day, did, versions)
    return state.read("summary", None, ("ops", None), {})["risk"]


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
    packages = {dep["deployment_id"]: rng.sample(names, 8) for dep in deps}
    releases = {p: 0 for p in names}
    flags = defaultdict(list)
    yanked = set()
    aid = loss = 0
    for day in range(days):
        for p in names:
            for _ in range(6 if day == 0 else int(rng.random() < 0.20)):
                releases[p] += 1
                state.apply("releases", None,
                            dict(_record(p, _v(p, releases[p])), day=day), None)
        if day and rng.random() < 0.3:
            p = rng.choice(names)
            v = releases[p] - rng.randrange(3)
            if (p, v) not in yanked:
                state.apply("yanks", None, dict(_record(p, _v(p, v, True)), day=day), None)
                yanked.add((p, v))
        for did, installed in packages.items():
            if day == 0 or rng.random() < 0.025:
                _scan(state, day, did, {p: _v(p, max(1, releases[p] - rng.randrange(6)), True)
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


SCENARIOS = {"tight": 2, "bursts": 8, "gaps": 6, "noisy": 5, "roomy": 25, "recent": 8}


def compare(policies, seeds, days=90):
    print("Loss over", len(seeds), "seeds of", days, "days")
    print("scenario", *(p.__name__ for p in policies))
    totals = [0] * len(policies)
    for mode in SCENARIOS:
        row = [sum(_quarter(policy, seed, mode, days) for seed in seeds) for policy in policies]
        print(mode, *row, flush=True)
        totals = [x + y for x, y in zip(totals, row)]
    print("total", *totals)
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, default=3)
    parser.add_argument("--start", type=int, default=0)
    parser.add_argument("--days", type=int, default=90)
    args = parser.parse_args()
    if not 1 <= args.days <= 180 or args.seeds < 1:
        parser.error("supply positive --seeds and --days between 1 and 180")
    compare((starting_policy, net_today, preventive, newest, choose),
            range(args.start, args.start + args.seeds), args.days)
