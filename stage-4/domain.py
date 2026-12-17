"""Validated Exposure state. The HTTP layer serializes calls and handles retries."""

import re
from bisect import bisect_left, bisect_right
from collections import defaultdict
from operator import itemgetter

from history import History, LATE_DAYS
from versions import ECOSYSTEMS, version_key


class Problem(Exception):
    def __init__(self, status, code, message=None):
        self.status = status
        self.code = code
        self.message = message if message is not None else code.replace("_", " ")
        super().__init__(self.message)


_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_ROLES = ("feed", "scanner", "ops")


def package_id(record):
    return record.get("ecosystem", "plain"), record["package"]


def affected(version, advisory):
    return _affected(version_key(version, advisory.get("ecosystem", "plain")), advisory)


def _affected(key, advisory):
    if advisory.get("withdrawn_day") is not None:
        return False
    ecosystem = advisory.get("ecosystem", "plain")
    for interval in advisory["ranges"]:
        low, high = interval["introduced"], interval["fixed"]
        if ((low is None or version_key(low, ecosystem) <= key) and
                (high is None or key < version_key(high, ecosystem))):
            return True
    return False


def fix_by(opened_day, severity):
    if severity >= 90:
        return opened_day + 7
    if severity >= 70:
        return opened_day + 30
    if severity >= 40:
        return opened_day + 90
    return opened_day + 180


def _require(condition):
    if not condition:
        raise Problem(422, "validation_failed")


def _fields(obj, *names):
    _require(isinstance(obj, dict) and obj.keys() == set(names))


def _text(value, pattern=None):
    _require(isinstance(value, str) and value and
             (pattern is None or pattern.fullmatch(value)))


def _integer(value, minimum, maximum=None):
    # JSON booleans are instances of int in Python.
    _require(type(value) is int and minimum <= value and
             (maximum is None or value <= maximum))


def _windows(values):
    _require(isinstance(values, list) and 1 <= len(values) <= 7)
    for value in values:
        _integer(value, 0, 6)
    _require(len(values) == len(set(values)))


def validate_reset(body):
    _fields(body, "teams", "deployments", "feed_token", "scanner_token", "ops_token")
    _require(isinstance(body["teams"], list) and isinstance(body["deployments"], list))
    tokens = set()
    for role in _ROLES:
        token = body[role + "_token"]
        _text(token)
        _require(token not in tokens)
        tokens.add(token)

    teams = set()
    for team in body["teams"]:
        _fields(team, "team_id", "token")
        team_id, token = team["team_id"], team["token"]
        _text(team_id, _ID)
        _text(token)
        _require(team_id not in teams and token not in tokens)
        teams.add(team_id)
        tokens.add(token)

    ids = teams.copy()
    for dep in body["deployments"]:
        _fields(dep, "deployment_id", "team_id", "criticality", "windows")
        _text(dep["deployment_id"], _ID)
        _text(dep["team_id"], _ID)
        _require(dep["team_id"] in teams and dep["deployment_id"] not in ids)
        ids.add(dep["deployment_id"])
        _integer(dep["criticality"], 1, 5)
        _windows(dep["windows"])


def _version(text, ecosystem):
    _text(text)
    try:
        return version_key(text, ecosystem)
    except ValueError as exc:
        raise Problem(422, "validation_failed") from exc


def _package_fields(record, *fields):
    _require(isinstance(record, dict))
    expected = {"package", *fields}
    if "ecosystem" in record:
        expected.add("ecosystem")
    _require(record.keys() == expected)
    ecosystem, package = package_id(record)
    _require(ecosystem in ECOSYSTEMS)
    _text(package, _PACKAGE)
    if "version" in record:
        _version(record["version"], ecosystem)
    return ecosystem, package


def _bounds(interval, ecosystem):
    _fields(interval, "introduced", "fixed")
    low, high = interval["introduced"], interval["fixed"]
    if low is not None:
        low = _version(low, ecosystem)
    if high is not None:
        high = _version(high, ecosystem)
    if low is not None and high is not None:
        _require(low < high)
    return low, high


def _validate_release(body):
    if "requires" not in body:
        _package_fields(body, "version", "day")
        return
    ecosystem, package = _package_fields(body, "version", "day", "requires")
    requirements = body["requires"]
    _require(isinstance(requirements, list) and len(requirements) <= 10)
    seen = {package}
    for entry in requirements:
        _fields(entry, "package", "range")
        name = entry["package"]
        _text(name, _PACKAGE)
        _require(name not in seen)
        seen.add(name)
        _bounds(entry["range"], ecosystem)


def _validate_ranges(ranges, ecosystem):
    _require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
    for interval in ranges:
        _bounds(interval, ecosystem)


def validate(op, body, ecosystem="plain"):
    """An amendment inherits the ecosystem of the advisory in its path."""
    _require(isinstance(body, dict))
    _integer(body.get("day"), 0)
    if op == "releases":
        _validate_release(body)
    elif op == "yanks":
        _package_fields(body, "version", "day")
    elif op == "freezes":
        _fields(body, "day", "deployment_id", "from", "until")
        _text(body["deployment_id"], _ID)
        _integer(body["from"], body["day"])
        _integer(body["until"], body["from"])
    elif op == "advisories":
        ecosystem, _ = _package_fields(body, "day", "advisory_id", "ranges", "severity", "likelihood")
        _text(body["advisory_id"], _ID)
        _integer(body["severity"], 0, 100)
        _integer(body["likelihood"], 0, 1000)
        _validate_ranges(body["ranges"], ecosystem)
    elif op == "amendments":
        _require(len(body) > 1 and body.keys() <= {"day", "ranges", "severity"})
        if "ranges" in body:
            _validate_ranges(body["ranges"], ecosystem)
        if "severity" in body:
            _integer(body["severity"], 0, 100)
    elif op == "withdrawal":
        _fields(body, "day")
    elif op == "exploited":
        _require(body.keys() <= {"day", "since"})
        if "since" in body:
            _integer(body["since"], 0, body["day"])
    elif op == "acceptances":
        _fields(body, "day", "deployment_id", "advisory_id", "until")
        _text(body["deployment_id"], _ID)
        _text(body["advisory_id"], _ID)
        _integer(body["until"], body["day"])
    elif op == "scans":
        _fields(body, "day", "packages")
        _require(isinstance(body["packages"], list))
        packages = set()
        for item in body["packages"]:
            package = _package_fields(item, "version")
            _require(package not in packages)
            packages.add(package)
    elif op == "changes":
        _require(len(body) > 1 and body.keys() <= {"day", "criticality", "windows"})
        if "criticality" in body:
            _integer(body["criticality"], 1, 5)
        if "windows" in body:
            _windows(body["windows"])
    elif op == "tokens":
        if "team_id" in body:
            _fields(body, "team_id", "token", "day")
            _text(body["team_id"], _ID)
        else:
            _fields(body, "role", "token", "day")
            _require(body["role"] in ("feed", "scanner"))
        _text(body["token"])
    elif op == "plans":
        _fields(body, "day", "slots")
        _integer(body["slots"], 0, 1000)
    else:
        raise ValueError("Unknown operation")


def _advisory_view(advisory):
    return {**advisory, "ranges": [interval.copy() for interval in advisory["ranges"]]}


def package_view(pairs):
    return [{"ecosystem": eco, "package": p, "version": v}
            for (eco, p), v in sorted(pairs)]


def _deployment_view(dep):
    return {
        **dep,
        "windows": dep["windows"].copy(),
        "packages": package_view(dep["packages"].items()),
    }


class Domain:
    """One reset and the successful operations since it, applied in order."""

    def __init__(self, reset_body):
        self.day = 0
        self.known_floor = 0
        self._tokens = {(role, None): reset_body[role + "_token"] for role in _ROLES}
        for team in reset_body["teams"]:
            self._tokens["team", team["team_id"]] = team["token"]
        self._callers = {token: caller for caller, token in self._tokens.items()}

        self.deployments = {
            dep["deployment_id"]: {**dep, "windows": dep["windows"].copy(),
                                   "packages": {}, "last_scan_day": None}
            for dep in reset_body["deployments"]
        }
        self.releases = {}
        self.requirements = {}
        self.history = History(self.deployments)
        self.yanked = {}
        self._freezes = defaultdict(list)
        self.advisories = {}
        self.acceptances = {}
        self._planned = set()
        self._ordered_ids = sorted(self.deployments)

    @property
    def exposures(self):
        return self.history.all_openings()

    def caller(self, token):
        return self._callers.get(token)

    def check_path(self, op, ident, caller):
        if op in ("advisory", "exploited", "amendments", "withdrawal"):
            if ident not in self.advisories:
                raise Problem(404, "not_found")
        else:
            dep = self.deployments.get(ident)
            if dep is None or (caller[0] == "team" and caller[1] != dep["team_id"]):
                raise Problem(404, "not_found")

    def apply(self, op, ident, body, choose):
        """For freezes and acceptances, ident is the caller's team or None for ops."""
        day = body["day"]
        minimum = max(self.known_floor, self.day - LATE_DAYS) if op == "scans" else self.day
        if day < minimum:
            raise Problem(409, "stale_time")
        if op == "releases":
            package = package_id(body)
            key = version_key(body["version"], package[0])
            versions = self.releases.setdefault(package, {})
            if key in versions:
                raise Problem(409, "already_released")
            versions[key] = body["version"]
            requires = body.get("requires", [])
            if requires:
                self.requirements.setdefault(package, {})[key] = tuple(
                    ((package[0], entry["package"]), *_bounds(entry["range"], package[0]))
                    for entry in requires)
            result = 201, {"release": {**body, "ecosystem": package[0], "requires": requires}}
        elif op == "yanks":
            package = package_id(body)
            key = version_key(body["version"], package[0])
            original = self.releases.get(package, {}).get(key)
            if original is None:
                raise Problem(409, "unknown_release")
            removed = self.yanked.setdefault(package, set())
            if key in removed:
                raise Problem(409, "already_yanked")
            removed.add(key)
            result = 200, {"yank": {**body, "ecosystem": package[0], "version": original}}
        elif op == "freezes":
            self._freeze(ident, body)
            result = 201, {"freeze": body.copy()}
        elif op == "acceptances":
            result = 201, {"acceptance": self._accept(ident, body)}
        elif op == "advisories":
            result = 201, {"advisory": self._publish(body)}
        elif op in ("amendments", "withdrawal", "exploited"):
            result = 200, {"advisory": self._revise(op, ident, body)}
        elif op == "scans":
            self._scan(ident, body)
            result = 200, {"deployment": _deployment_view(self.deployments[ident])}
        elif op == "changes":
            dep = self.deployments[ident]
            if "criticality" in body:
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = body["windows"].copy()
            self.history.change(ident, day, dep)
            result = 200, {"deployment": _deployment_view(dep)}
        elif op == "tokens":
            result = 200, {"token": self._rotate(body)}
        elif op == "plans":
            if day in self._planned:
                raise Problem(409, "already_planned")
            upgrades = choose(self, day, body["slots"])
            self._planned.add(day)
            result = 201, {"plan": {**body, "upgrades": upgrades}}
        else:
            raise ValueError("Unknown operation")
        self.day = max(self.day, day)
        return result

    def _freeze(self, team, body):
        did = body["deployment_id"]
        self.check_path("deployment", did, ("team", team) if team is not None else ("ops", None))
        # Store the union as alternating start and exclusive stop days.
        # Inserting an interval consumes all boundaries it touches.
        edges = self._freezes[did]
        start, stop = body["from"], body["until"] + 1
        i, j = bisect_left(edges, start), bisect_right(edges, stop)
        edges[i:j] = ([] if i % 2 else [start]) + ([] if j % 2 else [stop])

    def frozen(self, did, day):
        return bisect_right(self._freezes.get(did, ()), day) % 2 == 1

    def _accept(self, team, body):
        did, aid = body["deployment_id"], body["advisory_id"]
        self.check_path("deployment", did, ("team", team) if team is not None else ("ops", None))
        if not self.history.exposed(did, aid):
            raise Problem(409, "not_exposed")
        day, until = body["day"], body["until"]
        # Start days never decrease. A shorter acceptance can never win
        # against an earlier one that lasts at least as long.
        spans = self.acceptances.setdefault((did, aid), [])
        previous = spans[-1][1] if spans else -1
        if until > previous:
            if spans and spans[-1][0] == day:
                spans.pop()
            spans.append((day, until))
            self.history.accept(did, aid, day, until, previous)
        return {"deployment_id": did, "advisory_id": aid, "from": day, "until": until}

    def accepted_until(self, did, aid, day):
        spans = self.acceptances.get((did, aid))
        if not spans:
            return None
        if spans[-1][0] <= day:
            until = spans[-1][1]
        else:
            end = bisect_right(spans, day, key=itemgetter(0))
            if not end:
                return None
            until = spans[end - 1][1]
        return until if until >= day else None

    def _rotate(self, body):
        target = ("team", body["team_id"]) if "team_id" in body else (body["role"], None)
        token = body["token"]
        if target not in self._tokens:
            raise Problem(404, "not_found")
        if token in self._callers:
            raise Problem(409, "token_taken")
        # Retain revoked tokens as unavailable, without an active identity.
        self._callers[self._tokens[target]] = None
        self._tokens[target] = token
        self._callers[token] = target
        return {k: v for k, v in body.items() if k != "token"}

    def _publish(self, body):
        aid, package, day = body["advisory_id"], package_id(body), body["day"]
        if aid in self.advisories:
            raise Problem(409, "already_exists")
        advisory = _advisory_view(body)
        advisory["ecosystem"] = package[0]
        advisory["published_day"] = advisory.pop("day")
        advisory.update(exploited_day=None, amended_day=None, withdrawn_day=None)
        self.advisories[aid] = advisory
        self.history.publish(aid, package[0])
        self._index_advisory(advisory, day, body)
        return _advisory_view(advisory)

    def _index_advisory(self, advisory, day, changes):
        aid = advisory["advisory_id"]
        if "severity" in changes:
            severity = advisory["severity"]
            self.history.severity(aid, day, severity, fix_by(0, severity))
        if "ranges" in changes:
            package = package_id(advisory)
            rules = tuple(_bounds(r, package[0]) for r in advisory["ranges"])
            self.history.cover(aid, day, package, rules)

    def _revise(self, op, aid, body):
        advisory, day = self.advisories[aid], body["day"]
        if advisory["withdrawn_day"] is not None:
            raise Problem(409, "withdrawn")
        if op == "withdrawal":
            advisory["withdrawn_day"] = day
            self.history.cover(aid, day, package_id(advisory), ())
        elif op == "amendments":
            if "ranges" in body:
                advisory["ranges"] = [interval.copy() for interval in body["ranges"]]
            if "severity" in body:
                advisory["severity"] = body["severity"]
            advisory["amended_day"] = day
            self._index_advisory(advisory, day, body)
        else:
            if advisory["exploited_day"] is not None:
                raise Problem(409, "already_exploited")
            since = body.get("since", day)
            if since < advisory["published_day"]:
                raise Problem(409, "before_publication")
            advisory["exploited_day"] = since
            self.history.exploit(aid, day, since)
        return _advisory_view(advisory)

    def _scan(self, did, body):
        packages = {}
        for item in body["packages"]:
            package, version = package_id(item), item["version"]
            if version_key(version, package[0]) not in self.releases.get(package, ()):
                raise Problem(409, "unknown_release")
            packages[package] = version
        self._install(did, body["day"], packages, self.history.intern(packages))

    def begin_replay(self):
        """Start a recovery stream of validated records in acceptance order."""
        self.history.begin_replay()

    def finish_replay(self):
        """Prepare the restored fleet for its first live request."""
        self.history.finish_replay()

    def replay_scan(self, did, day, pairs, keys=None):
        """Keep exact scanner spellings and optionally reuse decoded semantic keys."""
        self._install(did, day, None, tuple(pairs), keys)
        if day > self.day:
            self.day = day

    def _install(self, did, day, packages, pairs, keys=None):
        dep = self.deployments[did]
        latest = dep["last_scan_day"] is None or day >= dep["last_scan_day"]
        inventory = self.history.scan(did, day, self.day, pairs, latest, packages, keys)
        if latest:
            dep["packages"] = inventory.copy()
            dep["last_scan_day"] = day

    def restore_scan(self, did, packages, last_scan_day, opened):
        """Install a final snapshot with known openings, for pre-history restores."""
        dep = self.deployments[did]
        if dep["last_scan_day"] is not None:
            raise ValueError("deployment already scanned")
        dep["packages"] = packages.copy()
        dep["last_scan_day"] = last_scan_day
        self.history.restore(did, last_scan_day, packages, opened)

    def _query_day(self, values, floor):
        _require(len(values) == 1)
        raw = values[0]
        _require(raw.isascii() and raw.isdecimal())
        digits = raw.lstrip("0") or "0"
        _require(len(digits) <= len(str(self.day)))
        day = int(digits)
        _require(floor <= day <= self.day)
        return day

    def _as_of(self, query):
        if "as_of" not in query:
            return self.day
        return self._query_day(query["as_of"], self.history.floor)

    def _dates(self, query):
        day = self._as_of(query)
        if "known" not in query:
            return day, self.day
        _require("as_of" in query)
        return day, self._query_day(query["known"], max(day, self.known_floor))

    def _via(self, packages):
        # An installed dependency is an edge even if its version is
        # outside the required range. Walk each root once through cycles.
        edges, incoming = {}, set()
        for package, version in packages.items():
            releases = self.requirements.get(package)
            if releases:
                requirements = releases.get(version_key(version, package[0]), ())
                edges[package] = [target for target, _, _ in requirements if target in packages]
                incoming.update(edges[package])
        if not incoming:
            return {key: [key[1]] for key in packages}
        via = {key: [] for key in packages}
        for root in sorted(packages.keys() - incoming):
            seen, stack = set(), [root]
            while stack:
                current = stack.pop()
                if current not in seen:
                    seen.add(current)
                    via[current].append(root[1])
                    stack.extend(edges.get(current, ()))
        return via

    def read(self, op, ident, caller, query):
        if op == "deployment":
            _require(query.keys() <= {"as_of"})
            day = self._as_of(query)
            dep = self.deployments[ident]
            if day < self.day:
                dep = self.history.by_deployment[ident].at(day, dep)
            return {"deployment": _deployment_view(dep)}
        if op == "advisory":
            return {"advisory": _advisory_view(self.advisories[ident])}
        if op == "exposures":
            return self._page(caller, query)
        if op == "summary":
            _require(query.keys() <= {"as_of", "known"})
            return self.history.summary(*self._dates(query))
        raise ValueError("Unknown operation")

    def _page(self, caller, query):
        _require(query.keys() <= {"deployment_id", "after", "limit", "ecosystem", "as_of", "known"})
        _require(all(len(values) == 1 for name, values in query.items() if name not in ("as_of", "known")))
        if "deployment_id" in query:
            ident = query["deployment_id"][0]
            self.check_path("deployment", ident, caller)
            ids = [ident]
        else:
            ids = self._ordered_ids

        ecosystem = None
        if "ecosystem" in query:
            ecosystem = query["ecosystem"][0]
            _require(ecosystem in ECOSYSTEMS)

        limit = 100
        if "limit" in query:
            raw = query["limit"][0]
            _require(raw.isascii() and raw.isdecimal())
            raw = raw.lstrip("0")
            _require(1 <= len(raw) <= 3)
            limit = int(raw)
            _require(limit <= 500)
        after_dep, after_adv = "", ""
        if "after" in query:
            after_dep, _, after_adv = query["after"][0].partition("/")
            _text(after_dep, _ID)
            _text(after_adv, _ID)

        day, known = self._dates(query)
        history = self.history
        rows = []
        for did in ids:
            dep = self.deployments[did]
            if did < after_dep or (caller[0] == "team" and dep["team_id"] != caller[1]):
                continue
            log = history.by_deployment[did]
            record = log.view(day, known)
            if not record:
                continue
            active = record.active
            if ecosystem is not None:
                active &= history.ecosystems[ecosystem]
            if not active:
                continue
            openings = (history.current(did) if day == self.day and ecosystem is None
                        else history.opened(record, active))
            has_acceptance = active & log.accepted(day)
            via = None
            for aid in sorted(openings):
                if did == after_dep and aid <= after_adv:
                    continue
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                if via is None:
                    packages = dep["packages"] if day == self.day else dict(record.scan.pairs)
                    via = self._via(packages)
                package = package_id(self.advisories[aid])
                opened = openings[aid]
                deadline = fix_by(opened, history.severity_at(aid, day))
                accepted = self.accepted_until(did, aid, day) if has_acceptance else None
                rows.append({
                    "deployment_id": did, "advisory_id": aid,
                    "ecosystem": package[0], "package": package[1],
                    "version": packages[package], "via": via[package], "opened_day": opened,
                    "fix_by": deadline, "exploited": history.exploited(aid, day, known),
                    "overdue": accepted is None and day > deadline, "accepted_until": accepted,
                })
        return {"exposures": rows, "has_more": False}
