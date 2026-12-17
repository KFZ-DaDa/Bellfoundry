"""Repeatable, synthetic quarter comparisons using only the published rules.

Run `python -B comparison.py`. The scenarios are sensitivity tests, not a
model of a particular organization. Policies see the same external events.
"""

import argparse
from collections import defaultdict
import random

from domain import Domain, affected, fix_by, version_key
from planner import _candidates, choose


def starting_policy(state, day, slots):
    """§14. Highest individual weight, then oldest version that fixes it."""
    if not slots:
        return []
    releases = {p: sorted(vs, key=version_key) for p, vs in state.releases.items()}
    rows = []
    for did, dep in state.deployments.items():
        if day % 7 not in dep["windows"]:
            continue
        for aid, opened in state.exposures[did].items():
            a = state.advisories[aid]
            name = a["package"]
            current = version_key(dep["packages"][name])
            version = next((v for v in releases[name]
                            if version_key(v) > current and not affected(v, a)), None)
            if version is None:
                continue
            weight = dep["criticality"] * a["severity"]
            if a["exploited_day"] is not None:
                weight *= 10
            if day > fix_by(opened, a["severity"]):
                weight *= 5
            rows.append((-weight, did, aid, name, version))
    upgrades = []
    seen = set()
    for _, did, _, name, version in sorted(rows):
        if (did, name) not in seen:
            upgrades.append({"deployment_id": did, "package": name, "version": version})
            seen.add((did, name))
            if len(upgrades) == slots:
                break
    return upgrades


def net_today(state, day, slots):
    """A second baseline. Maximize immediate net weight removed per pair."""
    pairs = _candidates(state, day, likelihood=0, windows=False)
    ranked = sorted(pairs, key=lambda j: (-j[3], j[0], j[1]))
    return [{"deployment_id": d, "package": p, "version": v}
            for d, p, v, _, _ in ranked[:slots]]


def _v(n):
    return f"1.{n}.0"


def _scan(state, day, did, packages):
    items = [{"package": p, "version": v} for p, v in packages.items()]
    state.apply("scans", did, {"day": day, "packages": items}, None)


def _quarter(policy, seed, mode, days):
    rng = random.Random(seed)
    count, names = 40, [f"lib{i}" for i in range(12)]
    deps = [{"deployment_id": f"d{i:02}", "team_id": "t",
             "criticality": rng.randint(1, 5),
             "windows": rng.sample(range(7), rng.choice((1, 1, 2, 3, 5, 7)))}
            for i in range(count)]
    state = Domain({"teams": [{"team_id": "t", "token": "team"}], "deployments": deps,
                    "feed_token": "f", "scanner_token": "s", "ops_token": "o"})
    packages = {dep["deployment_id"]: rng.sample(names, 6) for dep in deps}
    releases = {p: 0 for p in names}
    flags = defaultdict(list)
    aid = loss = 0
    for day in range(days):
        for p in names:
            for _ in range(6 if day == 0 else int(rng.random() < 0.20)):
                releases[p] += 1
                state.apply("releases", None,
                            {"day": day, "package": p, "version": _v(releases[p])}, None)
        # The destinations of independent deployments do not depend on the
        # planning policy. Only scans carrying out plans depend on its output.
        for did, installed in packages.items():
            if day == 0 or rng.random() < 0.025:
                _scan(state, day, did, {p: _v(max(1, releases[p] - rng.randrange(6)))
                                        for p in installed})
        if day and day % 5 == 0:
            state.apply("changes", rng.choice(deps)["deployment_id"],
                        {"day": day, "windows": rng.sample(range(7), rng.randint(1, 7)),
                         "criticality": rng.randint(1, 5)}, None)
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
            ranges = [{"introduced": None if rng.random() < 0.65 else _v(low),
                       "fixed": _v(fixed)}]
            if rng.random() < (0.55 if mode == "gaps" else 0.10):
                ranges.append({"introduced": _v(fixed + 1),
                               "fixed": _v(fixed + 3) if rng.random() < 0.8 else None})
            likelihood = rng.randrange(1001)
            aid += 1
            body = {"package": p, "day": day, "advisory_id": str(aid), "ranges": ranges,
                    "severity": rng.randint(0, 100), "likelihood": likelihood}
            state.apply("advisories", None, body, None)
            if rng.random() < (0.20 if mode == "noisy" else likelihood / 1000):
                flags[day + rng.randint(0, 21)].append(str(aid))
        for ident in flags.pop(day, ()):
            state.apply("exploited", ident, {"day": day}, None)
        slots = {"tight": 3, "bursts": 10, "gaps": 8, "noisy": 6, "roomy": 25}[mode]
        slots = rng.randint(slots // 2, slots + slots // 2)
        _, result = state.apply("plans", None, {"day": day, "slots": slots}, policy)
        changed = {}
        for job in result["plan"]["upgrades"]:
            did = job["deployment_id"]
            if did not in changed:
                changed[did] = state.deployments[did]["packages"].copy()
            changed[did][job["package"]] = job["version"]
        for did, versions in changed.items():
            _scan(state, day, did, versions)
        loss += state.read("summary", None, ("ops", None), {})["risk"]
    return loss


def compare(policies, seeds, days=90):
    print("Loss over", len(seeds), "seeds of", days, "days")
    print("scenario", *(p.__name__ for p in policies))
    totals = [0] * len(policies)
    for mode in ("tight", "bursts", "gaps", "noisy", "roomy"):
        row = [sum(_quarter(policy, seed, mode, days) for seed in seeds) for policy in policies]
        print(mode, *row, flush=True)
        totals = [x + y for x, y in zip(totals, row)]
    print("total", *totals)
    return totals


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--seeds", type=int, default=3)
    parser.add_argument("--start", type=int, default=0)
    args = parser.parse_args()
    compare((starting_policy, net_today, choose), range(args.start, args.start + args.seeds))
