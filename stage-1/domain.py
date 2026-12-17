"""Validated Exposure state. The HTTP layer serializes calls and handles retries."""

import re
from collections import defaultdict
from dataclasses import dataclass
from functools import lru_cache


class Problem(Exception):
    def __init__(self, status, code, message=None):
        self.status = status
        self.code = code
        self.message = message if message is not None else code.replace("_", " ")
        super().__init__(self.message)


_ID = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
_PACKAGE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
_NUMBER = r"(?:0|[1-9][0-9]{0,8})"
_VERSION = re.compile(rf"{_NUMBER}\.{_NUMBER}\.{_NUMBER}")
_ROLES = ("feed", "scanner", "ops")


@lru_cache(maxsize=16384)
def version_key(version):
    """Compare validated versions as triples. Cache releases and range endpoints."""
    return tuple(map(int, version.split(".")))


def affected(version, advisory):
    key = version_key(version)
    for interval in advisory["ranges"]:
        low, high = interval["introduced"], interval["fixed"]
        if ((low is None or version_key(low) <= key) and
                (high is None or key < version_key(high))):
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


def _validate_advisory(body):
    _fields(body, "day", "advisory_id", "package", "ranges", "severity", "likelihood")
    _text(body["advisory_id"], _ID)
    _text(body["package"], _PACKAGE)
    _integer(body["severity"], 0, 100)
    _integer(body["likelihood"], 0, 1000)
    ranges = body["ranges"]
    _require(isinstance(ranges, list) and 1 <= len(ranges) <= 10)
    for interval in ranges:
        _fields(interval, "introduced", "fixed")
        low, high = interval["introduced"], interval["fixed"]
        if low is not None:
            _text(low, _VERSION)
        if high is not None:
            _text(high, _VERSION)
        if low is not None and high is not None:
            _require(version_key(low) < version_key(high))


def validate(op, body):
    """Validate the complete body independently of current state and retry keys."""
    _require(isinstance(body, dict))
    _integer(body.get("day"), 0)
    if op == "releases":
        _fields(body, "package", "version", "day")
        _text(body["package"], _PACKAGE)
        _text(body["version"], _VERSION)
    elif op == "advisories":
        _validate_advisory(body)
    elif op == "exploited":
        _fields(body, "day")
    elif op == "scans":
        _fields(body, "day", "packages")
        _require(isinstance(body["packages"], list))
        packages = set()
        for item in body["packages"]:
            _fields(item, "package", "version")
            _text(item["package"], _PACKAGE)
            _text(item["version"], _VERSION)
            _require(item["package"] not in packages)
            packages.add(item["package"])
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


def _deployment_view(dep):
    return {
        **dep,
        "windows": dep["windows"].copy(),
        "packages": [{"package": p, "version": v} for p, v in sorted(dep["packages"].items())],
    }


@dataclass(slots=True)
class _Due:
    """Totals for one fix-by day, before applying the overdue multiplier."""
    count: int = 0
    exploited: int = 0
    weight: int = 0


class Domain:
    """One reset and the successful operations since it, applied in order."""

    def __init__(self, reset_body):
        self.day = 0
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
        self.advisories = {}
        self.exposures = {ident: {} for ident in self.deployments}
        self._planned = set()
        self._ordered_ids = sorted(self.deployments)
        self._due = defaultdict(_Due)

        # A package links its advisory IDs, previously scanned versions and
        # current installations. Every installation has a cached match set.
        self._advisory_ids = {}
        self._matches = {}
        self._installed = {}

    def caller(self, token):
        return self._callers.get(token)

    def check_path(self, op, ident, caller):
        if op in ("advisory", "exploited"):
            if ident not in self.advisories:
                raise Problem(404, "not_found")
        else:
            dep = self.deployments.get(ident)
            if dep is None or (caller[0] == "team" and caller[1] != dep["team_id"]):
                raise Problem(404, "not_found")

    def apply(self, op, ident, body, choose):
        """Commit a validated operation. All refusals precede changes to state."""
        day = body["day"]
        if day < self.day:
            raise Problem(409, "stale_time")
        if op == "releases":
            versions = self.releases.setdefault(body["package"], set())
            if body["version"] in versions:
                raise Problem(409, "already_released")
            versions.add(body["version"])
            result = 201, {"release": body.copy()}
        elif op == "advisories":
            result = 201, {"advisory": self._publish(body)}
        elif op == "exploited":
            result = 200, {"advisory": self._exploit(ident, day)}
        elif op == "scans":
            self._scan(ident, body)
            result = 200, {"deployment": _deployment_view(self.deployments[ident])}
        elif op == "changes":
            dep = self.deployments[ident]
            if "criticality" in body:
                delta = body["criticality"] - dep["criticality"]
                for aid, opened in self.exposures[ident].items():
                    self._adjust(aid, opened, delta)
                dep["criticality"] = body["criticality"]
            if "windows" in body:
                dep["windows"] = body["windows"].copy()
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
        self.day = day
        return result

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
        aid, package, day = body["advisory_id"], body["package"], body["day"]
        if aid in self.advisories:
            raise Problem(409, "already_exists")
        advisory = _advisory_view(body)
        advisory["published_day"] = advisory.pop("day")
        advisory["exploited_day"] = None
        self.advisories[aid] = advisory
        self._advisory_ids.setdefault(package, []).append(aid)
        matches = self._matches.get(package, {})
        for version, ids in matches.items():
            if affected(version, advisory):
                ids.add(aid)
        for did, version in self._installed.get(package, {}).items():
            if aid in matches[version]:
                self._open(did, aid, day)
        return _advisory_view(advisory)

    def _exploit(self, aid, day):
        advisory = self.advisories[aid]
        if advisory["exploited_day"] is not None:
            raise Problem(409, "already_exploited")
        advisory["exploited_day"] = day
        severity = advisory["severity"]
        for did in self._installed.get(advisory["package"], ()):
            opened = self.exposures[did].get(aid)
            if opened is not None:
                due = self._due[fix_by(opened, severity)]
                due.exploited += 1
                due.weight += 9 * severity * self.deployments[did]["criticality"]
        return _advisory_view(advisory)

    def _adjust(self, aid, opened, criticality_delta, count_delta=0):
        advisory = self.advisories[aid]
        severity = advisory["severity"]
        exploited = advisory["exploited_day"] is not None
        deadline = fix_by(opened, severity)
        due = self._due[deadline]
        due.count += count_delta
        due.exploited += count_delta * exploited
        due.weight += criticality_delta * severity * (10 if exploited else 1)
        if not due.count:
            del self._due[deadline]

    def _open(self, did, aid, day):
        self.exposures[did][aid] = day
        self._adjust(aid, day, self.deployments[did]["criticality"], 1)

    def restore_scan(self, did, packages, last_scan_day, opened):
        """Install a validated final scan once, after all advisory and change events."""
        dep = self.deployments[did]
        if dep["last_scan_day"] is not None:
            raise ValueError("deployment already scanned")
        dep["packages"] = packages.copy()
        dep["last_scan_day"] = last_scan_day
        for package, version in packages.items():
            self._installed.setdefault(package, {})[did] = version
            self._matches.setdefault(package, {}).setdefault(version, set())

        # Reverse history already found every match. Share those IDs by version,
        # but account for each deployment's own uninterrupted opening dates.
        for aid, day in opened.items():
            package = self.advisories[aid]["package"]
            self._matches[package][packages[package]].add(aid)
            self._open(did, aid, day)

    def _matching(self, package, version):
        if version is None:
            return set()
        matches = self._matches.setdefault(package, {})
        if version not in matches:
            matches[version] = {
                aid for aid in self._advisory_ids.get(package, ())
                if affected(version, self.advisories[aid])
            }
        return matches[version]

    def _scan(self, ident, body):
        packages = {}
        for item in body["packages"]:
            package, version = item["package"], item["version"]
            if version not in self.releases.get(package, ()):
                raise Problem(409, "unknown_release")
            packages[package] = version

        dep = self.deployments[ident]
        previous, opened = dep["packages"], self.exposures[ident]
        for package in previous.keys() | packages.keys():
            old, new = previous.get(package), packages.get(package)
            if old == new:
                continue
            before = self._matching(package, old)
            after = self._matching(package, new)
            # A change between affected versions, even in different ranges,
            # is one continuous exposure. Only the set differences transition.
            for aid in before - after:
                self._adjust(aid, opened.pop(aid), -dep["criticality"], -1)
            for aid in after - before:
                self._open(ident, aid, body["day"])
            if new is None:
                del self._installed[package][ident]
            else:
                self._installed.setdefault(package, {})[ident] = new
        dep["packages"] = packages
        dep["last_scan_day"] = body["day"]

    def read(self, op, ident, caller, query):
        if op == "deployment":
            return {"deployment": _deployment_view(self.deployments[ident])}
        if op == "advisory":
            return {"advisory": _advisory_view(self.advisories[ident])}
        if op == "exposures":
            return self._page(caller, query)
        if op == "summary":
            return self._summary()
        raise ValueError("Unknown operation")

    def _page(self, caller, query):
        _require(query.keys() <= {"deployment_id", "after", "limit"})
        _require(all(len(values) == 1 for values in query.values()))
        if "deployment_id" in query:
            ident = query["deployment_id"][0]
            self.check_path("deployment", ident, caller)
            ids = [ident]
        else:
            ids = self._ordered_ids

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

        rows = []
        for did in ids:
            dep = self.deployments[did]
            if did < after_dep or (caller[0] == "team" and dep["team_id"] != caller[1]):
                continue
            for aid in sorted(self.exposures[did]):
                if did == after_dep and aid <= after_adv:
                    continue
                if len(rows) == limit:
                    return {"exposures": rows, "has_more": True}
                advisory = self.advisories[aid]
                package = advisory["package"]
                opened = self.exposures[did][aid]
                deadline = fix_by(opened, advisory["severity"])
                rows.append({
                    "deployment_id": did, "advisory_id": aid, "package": package,
                    "version": dep["packages"][package], "opened_day": opened,
                    "fix_by": deadline, "exploited": advisory["exploited_day"] is not None,
                    "overdue": self.day > deadline,
                })
        return {"exposures": rows, "has_more": False}

    def _summary(self):
        # At most four distinct deadlines per opening day. A day jump needs
        # neither an update to every exposure nor a loop over elapsed days.
        count = overdue = exploited = risk = 0
        for deadline, due in self._due.items():
            count += due.count
            exploited += due.exploited
            if self.day > deadline:
                overdue += due.count
                risk += 5 * due.weight
            else:
                risk += due.weight
        return {"day": self.day, "open_exposures": count, "overdue": overdue,
                "exploited_open": exploited, "risk": risk}
