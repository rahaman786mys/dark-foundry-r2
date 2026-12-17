#!/usr/bin/env python3
"""Exposure, stage 1 - the HTTP API.

Tracks what each deployment runs, which published advisories that software is exposed to,
and which upgrades to put on each day's patch plan. Standard library only; no outbound
network is needed at run time.
"""

from __future__ import annotations

import bisect
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
VERSION_RE = re.compile(r"(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})\.(0|[1-9][0-9]{0,8})")

# spec 9: severity floor -> days from opening to the fix-by day
FIX_DAYS = ((90, 7), (70, 30), (40, 90), (0, 180))

FEED, SCANNER, OPS, TEAM = "feed", "scanner", "ops", "team"


class Refusal(Exception):
    """The answer to a request the service will not carry out."""

    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def refuse(status, code, message):
    raise Refusal(status, code, message)


# --- validation (spec 3 and 4) ----------------------------------------------------------

def body_object(value, required, optional=()):
    """A JSON object with exactly the named fields."""
    if not isinstance(value, dict):
        refuse(422, "validation_failed", "request body must be a JSON object")
    allowed = set(required) | set(optional)
    for key in value:
        if key not in allowed:
            refuse(422, "validation_failed", f"unknown field {key!r}")
    for key in required:
        if key not in value:
            refuse(422, "validation_failed", f"missing field {key!r}")
    return value


def an_int(value, name, low, high=None):
    if not isinstance(value, int) or isinstance(value, bool):
        refuse(422, "validation_failed", f"{name} must be an integer")
    if value < low or (high is not None and value > high):
        refuse(422, "validation_failed", f"{name} is out of range")
    return value


def a_version(value, name="version"):
    """A MAJOR.MINOR.PATCH string, as comparable numbers."""
    if isinstance(value, str):
        found = VERSION_RE.fullmatch(value)
        if found:
            return tuple(int(part) for part in found.groups())
    refuse(422, "validation_failed", f"{name} must be MAJOR.MINOR.PATCH")


def a_package(value, name="package"):
    if isinstance(value, str) and PACKAGE_RE.fullmatch(value):
        return value
    refuse(422, "validation_failed", f"{name} is not a package name")


def an_id(value, name):
    if isinstance(value, str) and ID_RE.fullmatch(value):
        return value
    refuse(422, "validation_failed", f"{name} is not an id")


def a_token(value, name="token"):
    if isinstance(value, str) and value:
        return value
    refuse(422, "validation_failed", f"{name} must be a non-empty string")


def a_day(value, name="day"):
    return an_int(value, name, 0)


def a_windows(value):
    if not isinstance(value, list) or not value:
        refuse(422, "validation_failed", "windows must be a non-empty list")
    seen = set()
    for one in value:
        an_int(one, "windows entry", 0, 6)
        if one in seen:
            refuse(422, "validation_failed", "windows must be distinct")
        seen.add(one)
    return list(value)


def a_ranges(value):
    """1 to 10 ranges, each {introduced, fixed} with introduced older than fixed."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        refuse(422, "validation_failed", "ranges must hold 1 to 10 ranges")
    out = []
    for item in value:
        body_object(item, ("introduced", "fixed"))
        introduced, fixed = item["introduced"], item["fixed"]
        low = None if introduced is None else a_version(introduced, "introduced")
        high = None if fixed is None else a_version(fixed, "fixed")
        if low is not None and high is not None and low >= high:
            refuse(422, "validation_failed", "introduced must be older than fixed")
        out.append({"introduced": introduced, "fixed": fixed, "low": low, "high": high})
    return out


def inside(version, ranges):
    """Whether `version` lies inside any range (spec 3)."""
    return any((one["low"] is None or version >= one["low"])
               and (one["high"] is None or version < one["high"]) for one in ranges)


def covered(version, spans):
    """Whether `version` lies inside any (low, high) span - the hot inner test."""
    for low, high in spans:
        if (low is None or version >= low) and (high is None or version < high):
            return True
    return False


def fix_by(opened_day, severity):
    """An exposure's fix-by day (spec 9)."""
    return opened_day + next(days for floor, days in FIX_DAYS if severity >= floor)


def canonical(value):
    """One body's canonical text, so a retry with the same body matches (§12)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def caller_key(caller):
    """A caller as §12 scopes its keys: not its token."""
    kind, team_id = caller
    return f"{kind}:{team_id}" if kind == TEAM else kind


# --- state -------------------------------------------------------------------------------

class Deployment:
    """One deployment: its team, its settings by day, and what its latest scan reported."""

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.settings = [(0, criticality, list(windows))]   # [(day, criticality, windows)]
        self.on_day = {}                                    # day -> criticality
        self.runs = {}                                      # package -> version text
        self.last_scan_day = None
        self.scans = []                                     # [(day, {package: version})]

    @property
    def criticality(self):
        return self.settings[-1][1]

    @property
    def windows(self):
        return self.settings[-1][2]

    def criticality_on(self, day):
        """The criticality this deployment has on `day` (spec 8), cached per day."""
        found = self.on_day.get(day)
        if found is None:
            found = [criticality for when, criticality, _windows in self.settings
                     if when <= day][-1]
            self.on_day[day] = found
        return found

    def change(self, day, criticality, windows):
        self.settings.append((day, criticality, windows))
        self.on_day.clear()


class State:
    """Everything the service has been told, as of the highest accepted day."""

    def __init__(self):
        self.teams = {}        # team_id -> current token
        self.deployments = {}  # deployment_id -> Deployment
        self.tokens = {}       # token -> (caller kind, team_id or None)
        self.held = set()      # every token any caller holds or has held
        self.releases = {}     # package -> {version text: version tuple}
        self.advisories = {}   # advisory_id -> internal record
        self.by_package = {}   # package -> [advisory_id]
        self.exposures = {}    # (deployment_id, advisory_id) -> internal exposure
        self.plans = {}        # day -> plan record
        self.accepted = 0      # the highest day a 200 or 201 has accepted
        self.idem = {}         # (caller key, Idempotency-Key) -> completed response
        self._sorted_keys = None   # cached sorted (deployment, advisory) keys
        self._summary = None       # cached summary once nothing has changed

    def sorted_keys(self):
        if self._sorted_keys is None:
            self._sorted_keys = sorted(self.exposures)
        return self._sorted_keys

    def touched(self):
        """Something about the fleet changed: drop what was derived from it."""
        self._sorted_keys = None
        self._summary = None


def public_advisory(record):
    return {
        "advisory_id": record["advisory_id"],
        "package": record["package"],
        "ranges": [{"introduced": one["introduced"], "fixed": one["fixed"]}
                   for one in record["ranges"]],
        "severity": record["severity"],
        "likelihood": record["likelihood"],
        "published_day": record["published_day"],
        "exploited_day": record["exploited_day"],
    }


def internal_advisory(record):
    """An advisory record with its ranges ready to compare."""
    ranges = []
    for one in record["ranges"]:
        introduced, fixed = one["introduced"], one["fixed"]
        ranges.append({
            "introduced": introduced, "fixed": fixed,
            "low": None if introduced is None else tuple(
                int(part) for part in introduced.split(".")),
            "high": None if fixed is None else tuple(int(part) for part in fixed.split(".")),
        })
    return {"advisory_id": record["advisory_id"], "package": record["package"],
            "ranges": ranges, "severity": record["severity"],
            "likelihood": record["likelihood"], "published_day": record["published_day"],
            "exploited_day": record["exploited_day"]}


def open_exposure(state, deployment, advisory_id, version, day):
    """Open one exposure, or refresh the version of one already open (spec 9)."""
    key = (deployment.deployment_id, advisory_id)
    existing = state.exposures.get(key)
    if existing is not None:
        existing["version"] = version
        state._summary = None
        return
    record = state.advisories[advisory_id]
    state.exposures[key] = {
        "package": record["package"], "version": version, "opened_day": day,
        "fix_by": fix_by(day, record["severity"]),
    }
    state.touched()


def refresh_exposures(state, deployment, day):
    """Open and close a deployment's exposures from what its latest scan reported."""
    holding = {}
    for package, text in deployment.runs.items():
        released = state.releases.get(package, {}).get(text)
        if released is None:
            continue
        for advisory_id in state.by_package.get(package, ()):
            if inside(released[0], state.advisories[advisory_id]["ranges"]):
                holding[advisory_id] = text
    for key in [one for one in state.exposures
                if one[0] == deployment.deployment_id and one[1] not in holding]:
        del state.exposures[key]
        state.touched()
    for advisory_id, text in holding.items():
        open_exposure(state, deployment, advisory_id, text, day)


def make_state(body):
    """A whole new state from a reset body; raises before anything is replaced."""
    body_object(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    teams, deployments = body["teams"], body["deployments"]
    if not isinstance(teams, list) or not isinstance(deployments, list):
        refuse(422, "validation_failed", "teams and deployments must be lists")
    state = State()
    for entry in teams:
        body_object(entry, ("team_id", "token"))
        team_id = an_id(entry["team_id"], "team_id")
        token = a_token(entry["token"])
        if team_id in state.teams:
            refuse(422, "validation_failed", "team ids must be unique")
        if token in state.held:
            refuse(422, "validation_failed", "tokens must be unique")
        state.teams[team_id] = token
        state.tokens[token] = (TEAM, team_id)
        state.held.add(token)
    for entry in deployments:
        body_object(entry, ("deployment_id", "team_id", "criticality", "windows"))
        deployment_id = an_id(entry["deployment_id"], "deployment_id")
        if deployment_id in state.deployments:
            refuse(422, "validation_failed", "deployment ids must be unique")
        team_id = entry["team_id"]
        if not isinstance(team_id, str) or team_id not in state.teams:
            refuse(422, "validation_failed", "every deployment's team must be listed")
        criticality = an_int(entry["criticality"], "criticality", 1, 5)
        windows = a_windows(entry["windows"])
        state.deployments[deployment_id] = Deployment(
            deployment_id, team_id, criticality, windows)
    for name, kind in (("feed_token", FEED), ("scanner_token", SCANNER),
                       ("ops_token", OPS)):
        token = a_token(body[name], name)
        if token in state.held:
            refuse(422, "validation_failed", "tokens must be unique")
        state.tokens[token] = (kind, None)
        state.held.add(token)
    return state


EXPORT_KEYS = {"service", "format", "teams", "deployments", "tokens", "releases",
               "advisories", "exposures", "plans", "accepted_day", "idempotency"}


def document_state(doc):
    """The state an export document describes; raises if the document is not ours."""
    if not isinstance(doc, dict) or doc.get("service") != "exposure-stage1" \
            or doc.get("format") != 1:
        refuse(422, "validation_failed", "that document is not an export of this service")
    if set(doc) != EXPORT_KEYS:
        refuse(422, "validation_failed", "the export has the wrong fields")
    for name in EXPORT_KEYS - {"service", "format", "accepted_day"}:
        if not isinstance(doc[name], list):
            refuse(422, "validation_failed", f"{name} must be a list")
    accepted = an_int(doc["accepted_day"], "accepted_day", 0)
    state = State()

    def in_past(day, name):
        value = an_int(day, name, 0)
        if value > accepted:
            refuse(422, "validation_failed", f"{name} is after the accepted day")
        return value

    for entry in doc["tokens"]:
        body_object(entry, ("token", "kind", "team_id"))
        token = a_token(entry["token"])
        kind, team_id = entry["kind"], entry["team_id"]
        if kind not in (FEED, SCANNER, OPS, TEAM):
            refuse(422, "validation_failed", "a token names an unknown caller kind")
        if kind == TEAM:
            an_id(team_id, "team_id")
        elif team_id is not None:
            refuse(422, "validation_failed", "only a team token names a team")
        if token in state.held:
            refuse(422, "validation_failed", "a token appears twice")
        state.tokens[token] = (kind, team_id)
        state.held.add(token)
    for entry in doc["teams"]:
        body_object(entry, ("team_id", "token"))
        team_id = an_id(entry["team_id"], "team_id")
        token = a_token(entry["token"])
        if team_id in state.teams or state.tokens.get(token) != (TEAM, team_id):
            refuse(422, "validation_failed", "a team does not match its token")
        state.teams[team_id] = token
    for kind, team_id in state.tokens.values():
        if kind == TEAM and team_id not in state.teams:
            refuse(422, "validation_failed", "a token names an unknown team")
    for kind in (FEED, SCANNER, OPS):
        if (kind, None) not in set(state.tokens.values()):
            refuse(422, "validation_failed", f"the export holds no {kind} token")
    for entry in doc["releases"]:
        if not isinstance(entry, list) or len(entry) != 3:
            refuse(422, "validation_failed", "a release is [package, version, day]")
        package, text = a_package(entry[0]), entry[1]
        version = a_version(text)
        day = in_past(entry[2], "a release day")
        versions = state.releases.setdefault(package, {})
        if text in versions:
            refuse(422, "validation_failed", "a release appears twice")
        versions[text] = (version, day)
    for entry in doc["advisories"]:
        body_object(entry, ("advisory_id", "package", "ranges", "severity", "likelihood",
                            "published_day", "exploited_day"))
        advisory_id = an_id(entry["advisory_id"], "advisory_id")
        if advisory_id in state.advisories:
            refuse(422, "validation_failed", "an advisory appears twice")
        ranges = a_ranges(entry["ranges"])
        published = in_past(entry["published_day"], "published_day")
        exploited = entry["exploited_day"]
        if exploited is not None:
            exploited = in_past(exploited, "exploited_day")
        record = {"advisory_id": advisory_id, "package": a_package(entry["package"]),
                  "ranges": ranges,
                  "severity": an_int(entry["severity"], "severity", 0, 100),
                  "likelihood": an_int(entry["likelihood"], "likelihood", 0, 1000),
                  "published_day": published, "exploited_day": exploited}
        state.advisories[advisory_id] = record
        state.by_package.setdefault(record["package"], []).append(advisory_id)

    def running_packages(entries, what):
        running = {}
        if not isinstance(entries, list):
            refuse(422, "validation_failed", f"{what} must be a list")
        for pair in entries:
            if not isinstance(pair, list) or len(pair) != 2:
                refuse(422, "validation_failed", f"{what} holds [package, version] pairs")
            package, text = a_package(pair[0]), pair[1]
            a_version(text)
            if text not in state.releases.get(package, ()):
                refuse(422, "validation_failed", "a scan names an unreleased version")
            if package in running:
                refuse(422, "validation_failed", "a scan names a package twice")
            running[package] = text
        return running

    for entry in doc["deployments"]:
        body_object(entry, ("deployment_id", "team_id", "settings", "runs",
                            "last_scan_day", "scans"))
        deployment_id = an_id(entry["deployment_id"], "deployment_id")
        if deployment_id in state.deployments:
            refuse(422, "validation_failed", "a deployment appears twice")
        team_id = entry["team_id"]
        if team_id not in state.teams:
            refuse(422, "validation_failed", "a deployment names an unknown team")
        settings = entry["settings"]
        if not isinstance(settings, list) or not settings:
            refuse(422, "validation_failed", "a deployment needs its settings")
        parsed = []
        for row in settings:
            if not isinstance(row, list) or len(row) != 3:
                refuse(422, "validation_failed", "a setting is [day, criticality, windows]")
            day = in_past(row[0], "a change day")
            if parsed and day < parsed[-1][0]:
                refuse(422, "validation_failed", "settings are out of order")
            parsed.append((day, an_int(row[1], "criticality", 1, 5), a_windows(row[2])))
        if parsed[0][0] != 0:
            refuse(422, "validation_failed", "the first setting is day 0")
        deployment = Deployment(deployment_id, team_id, 1, [0])
        deployment.settings = parsed
        deployment.runs = running_packages(entry["runs"], "runs")
        last_scan = entry["last_scan_day"]
        if last_scan is not None:
            last_scan = in_past(last_scan, "last_scan_day")
        if not isinstance(entry["scans"], list):
            refuse(422, "validation_failed", "scans must be a list")
        scans = []
        for row in entry["scans"]:
            if not isinstance(row, list) or len(row) != 2:
                refuse(422, "validation_failed", "a scan is [day, packages]")
            scans.append((in_past(row[0], "a scan day"),
                          running_packages(row[1], "a scan")))
        if scans:
            if scans[-1][1] != deployment.runs or last_scan != scans[-1][0]:
                refuse(422, "validation_failed", "the latest scan is what runs")
        elif deployment.runs or last_scan is not None:
            refuse(422, "validation_failed", "a deployment runs only what a scan reported")
        deployment.scans = scans
        deployment.last_scan_day = last_scan
        state.deployments[deployment_id] = deployment

    for entry in doc["exposures"]:
        if not isinstance(entry, list) or len(entry) != 6:
            refuse(422, "validation_failed",
                   "an exposure is [deployment, advisory, package, version, opened, fix_by]")
        deployment_id = an_id(entry[0], "deployment_id")
        advisory_id = an_id(entry[1], "advisory_id")
        package, text = a_package(entry[2]), entry[3]
        a_version(text)
        opened = in_past(entry[4], "opened_day")
        due = an_int(entry[5], "fix_by", 0)
        deployment = state.deployments.get(deployment_id)
        advisory = state.advisories.get(advisory_id)
        if deployment is None or advisory is None or advisory["package"] != package \
                or deployment.runs.get(package) != text \
                or due != fix_by(opened, advisory["severity"]) \
                or not inside(state.releases[package][text][0], advisory["ranges"]):
            refuse(422, "validation_failed", "an exposure does not follow from the state")
        state.exposures[(deployment_id, advisory_id)] = {
            "package": package, "version": text, "opened_day": opened, "fix_by": due}
    expected = set()
    for deployment in state.deployments.values():
        for package, text in deployment.runs.items():
            for advisory_id in state.by_package.get(package, ()):
                if inside(state.releases[package][text][0],
                          state.advisories[advisory_id]["ranges"]):
                    expected.add((deployment.deployment_id, advisory_id))
    if expected != set(state.exposures):
        refuse(422, "validation_failed", "the exposures are not the ones the state holds")

    for plan in doc["plans"]:
        body_object(plan, ("day", "slots", "upgrades"))
        day = in_past(plan["day"], "a plan day")
        slots = an_int(plan["slots"], "slots", 0, 1000)
        if not isinstance(plan["upgrades"], list):
            refuse(422, "validation_failed", "upgrades must be a list")
        upgrades = []
        for one in plan["upgrades"]:
            body_object(one, ("deployment_id", "package", "version"))
            deployment_id = an_id(one["deployment_id"], "deployment_id")
            package, text = a_package(one["package"]), one["version"]
            a_version(text)
            deployment = state.deployments.get(deployment_id)
            if deployment is None or text not in state.releases.get(package, ()):
                refuse(422, "validation_failed", "an upgrade does not follow from the state")
            upgrades.append({"deployment_id": deployment_id, "package": package,
                             "version": text})
        if day in state.plans:
            refuse(422, "validation_failed", "a plan day appears twice")
        state.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}
    for entry in doc["idempotency"]:
        if not isinstance(entry, list) or len(entry) != 6:
            refuse(422, "validation_failed",
                   "an idempotency row is [caller, key, path, body, status, response]")
        who, key, path, text, status, response = entry
        if not isinstance(who, str) or not isinstance(key, str) \
                or not isinstance(path, str) or not isinstance(text, str) \
                or not isinstance(status, int) or isinstance(status, bool):
            refuse(422, "validation_failed", "an idempotency row has the wrong types")
        state.idem[(who, key)] = {"caller": who, "key": key, "path": path, "body": text,
                                  "status": status, "response": response}
    state.accepted = accepted
    return state


def apply_op(state, op):
    """Carry out one journal record; a reset or an import replaces the whole state."""
    kind = op["op"]
    if kind == "reset":
        return make_state(op["body"])
    if kind == "import":
        return document_state(op["document"])
    state.accepted = max(state.accepted, op["day"])
    if kind == "release":
        state.releases.setdefault(op["package"], {})[op["version"]] = (
            tuple(int(part) for part in op["version"].split(".")), op["day"])
    elif kind == "advisory":
        record = internal_advisory(op["record"])
        state.advisories[record["advisory_id"]] = record
        state.by_package.setdefault(record["package"], []).append(record["advisory_id"])
        for deployment in state.deployments.values():
            text = deployment.runs.get(record["package"])
            released = state.releases.get(record["package"], {}).get(text)
            if released is not None and inside(released[0], record["ranges"]):
                open_exposure(state, deployment, record["advisory_id"], text, op["day"])
    elif kind == "exploited":
        state.advisories[op["advisory_id"]]["exploited_day"] = op["day"]
    elif kind == "scan":
        deployment = state.deployments[op["deployment_id"]]
        deployment.runs = dict(op["packages"])
        deployment.last_scan_day = op["day"]
        deployment.scans.append((op["day"], dict(deployment.runs)))
        refresh_exposures(state, deployment, op["day"])
    elif kind == "change":
        deployment = state.deployments[op["deployment_id"]]
        deployment.change(
            op["day"],
            op["criticality"] if op["criticality"] is not None else deployment.criticality,
            op["windows"] if op["windows"] is not None else list(deployment.windows))
    elif kind == "tokens":
        target, token = op["target"], op["token"]
        if "team_id" in target:
            old = state.teams[target["team_id"]]
            state.teams[target["team_id"]] = token
            who = (TEAM, target["team_id"])
        else:
            role = target["role"]
            old = next((held for held, value in state.tokens.items()
                        if value == (role, None)), None)
            who = (role, None)
        state.tokens.pop(old, None)
        state.tokens[token] = who
        state.held.add(token)
    elif kind == "plan":
        state.plans[op["plan"]["day"]] = op["plan"]
    else:
        raise ValueError(f"unknown journal op {kind!r}")
    state.touched()
    return None


class Store:
    """An append-only journal: every accepted response is on disk before it is sent."""

    def __init__(self, path):
        self.path = path
        folder = os.path.dirname(path)
        if folder:
            os.makedirs(folder, exist_ok=True)
        self.fd = None
        self.open()

    @staticmethod
    def line(record):
        return (json.dumps(record, separators=(",", ":")) + "\n").encode("utf-8")

    def append(self, record):
        os.write(self.fd, self.line(record))
        os.fsync(self.fd)

    def replace(self, record):
        """Start the journal over with one record, atomically."""
        self.close()
        temporary = f"{self.path}.new"
        handle = os.open(temporary, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o644)
        try:
            os.write(handle, self.line(record))
            os.fsync(handle)
        finally:
            os.close(handle)
        os.replace(temporary, self.path)
        try:
            folder = os.open(os.path.dirname(self.path) or ".", os.O_RDONLY)
            try:
                os.fsync(folder)
            finally:
                os.close(folder)
        except OSError:
            pass
        self.open()

    def close(self):
        if self.fd is not None:
            os.close(self.fd)
            self.fd = None

    def open(self):
        self.fd = os.open(self.path, os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o644)

    def records(self):
        try:
            with open(self.path, "r", encoding="utf-8") as handle:
                for line in handle:
                    if not line.endswith("\n"):
                        break            # a write cut short by a crash
                    try:
                        yield json.loads(line)
                    except ValueError:
                        break
        except FileNotFoundError:
            return


class App:
    """The whole service behind one lock: every call sees the state its predecessors left."""

    def __init__(self, store=None):
        self.lock = threading.RLock()
        self.store = store
        self.state = State()
        if store is not None:
            for record in store.records():
                self.apply_record(record)

    # ---- the journal (spec 2, 12, 13) ---------------------------------------------------

    def apply_record(self, record):
        """One journal record: its mutation (if any) and its completed response."""
        op = record.get("op")
        if op is not None:
            replacement = apply_op(self.state, op)
            if replacement is not None:
                self.state = replacement
        entry = record.get("idem")
        if entry:
            self.state.idem[(entry["caller"], entry["key"])] = entry

    def commit(self, op, entry):
        """Write the response to disk, then carry it out."""
        if self.store is not None:
            self.store.append({"op": op, "idem": entry})
        replacement = apply_op(self.state, op)
        if replacement is not None:
            self.state = replacement
        self.state.idem[(entry["caller"], entry["key"])] = entry

    def remember(self, entry):
        """Keep a refusal so a retry of it gets the same answer (§12)."""
        if self.store is not None:
            self.store.append({"idem": entry})
        self.state.idem[(entry["caller"], entry["key"])] = entry

    def reset(self, body):
        state = make_state(body)          # raises before anything is replaced
        if self.store is not None:
            self.store.replace({"op": {"op": "reset", "body": body}})
        self.state = state

    def guarded(self, caller, headers, path, body, run):
        """§12: a key's first answer is replayed; a different body or path is reuse."""
        key = headers.get("Idempotency-Key")
        if key is None or not 1 <= len(key) <= 200:
            refuse(422, "validation_failed",
                   "an Idempotency-Key of 1 to 200 characters is required")
        who = caller_key(caller)
        text = canonical(body)
        seen = self.state.idem.get((who, key))
        if seen is not None:
            if seen["path"] != path or seen["body"] != text:
                refuse(409, "idempotency_key_reuse", "that key answered another request")
            return seen["status"], seen["response"]
        try:
            op, status, payload = run()
        except Refusal as refusal:
            self.remember({"caller": who, "key": key, "path": path, "body": text,
                           "status": refusal.status,
                           "response": {"error": {"code": refusal.code,
                                                  "message": refusal.message}}})
            raise
        self.commit(op, {"caller": who, "key": key, "path": path, "body": text,
                         "status": status, "response": payload})
        return status, payload

    # ---- entry point -------------------------------------------------------------------

    def dispatch(self, method, path, query, headers, raw):
        with self.lock:
            return self._dispatch(method, path, query, headers, raw)

    def _dispatch(self, method, path, query, headers, raw):  # pylint: disable=too-many-return-statements
        parts = [part for part in path.split("/") if part]
        if parts == ["health"]:
            if method != "GET":
                refuse(405, "method_not_allowed", "use GET")
            return 200, {"status": "ok"}
        if parts and parts[0] == "_test":
            return self._test(method, parts, raw)

        caller = self.caller(headers)

        if method == "POST" and parts == ["tokens"]:
            self.need(caller, (OPS,))
            return self.post_tokens(caller, headers, self.json_body(raw))
        if method == "POST" and parts == ["releases"]:
            self.need(caller, (FEED,))
            return self.post_releases(caller, headers, self.json_body(raw))
        if method == "POST" and parts == ["advisories"]:
            self.need(caller, (FEED,))
            return self.post_advisories(caller, headers, self.json_body(raw))
        if method == "GET" and len(parts) == 2 and parts[0] == "advisories":
            self.need(caller, (OPS,))
            return self.get_advisory(self.path_id(parts[1]))
        if method == "POST" and len(parts) == 3 and parts[0] == "advisories" \
                and parts[2] == "exploited":
            self.need(caller, (FEED,))
            return self.post_exploited(caller, headers, self.path_id(parts[1]), raw)
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "scans":
            self.need(caller, (SCANNER,))
            return self.post_scan(caller, headers, self.path_id(parts[1]), raw)
        if method == "GET" and len(parts) == 2 and parts[0] == "deployments":
            self.need(caller, (OPS, TEAM))
            return self.get_deployment(caller, self.path_id(parts[1]))
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "changes":
            self.need(caller, (OPS,))
            return self.post_changes(caller, headers, self.path_id(parts[1]), raw)
        if method == "GET" and parts == ["exposures"]:
            self.need(caller, (OPS, TEAM))
            return self.get_exposures(caller, query)
        if method == "GET" and parts == ["summary"]:
            self.need(caller, (OPS,))
            return self.get_summary()
        if method == "POST" and parts == ["plans"]:
            self.need(caller, (OPS,))
            return self.post_plans(caller, headers, self.json_body(raw))
        refuse(404, "not_found", f"no route {method} {path}")

    # ---- callers (spec 4, 5) -----------------------------------------------------------

    def caller(self, headers):
        raw = headers.get("Authorization")
        if not raw:
            refuse(401, "unauthenticated", "missing bearer token")
        scheme, _, token = raw.partition(" ")
        token = token.strip()
        if scheme.lower() != "bearer" or not token:
            refuse(401, "unauthenticated", "expected 'Bearer <token>'")
        who = self.state.tokens.get(token)
        if who is None:
            refuse(401, "unauthenticated", "unknown token")
        return who

    @staticmethod
    def need(caller, kinds):
        if caller[0] not in kinds:
            refuse(403, "forbidden", "this caller may not make that call")

    @staticmethod
    def path_id(text):
        if not ID_RE.fullmatch(text):
            refuse(404, "not_found", "no such id")
        return text

    @staticmethod
    def json_body(raw):
        if not raw:
            refuse(422, "validation_failed", "a JSON body is required")
        try:
            value = json.loads(raw.decode("utf-8"))
        except (UnicodeDecodeError, ValueError):
            refuse(422, "validation_failed", "body must be JSON")
        if not isinstance(value, dict):
            refuse(422, "validation_failed", "body must be a JSON object")
        return value

    # ---- /_test (spec 4) ---------------------------------------------------------------

    def _test(self, method, parts, raw):
        if method == "POST" and parts == ["_test", "reset"]:
            self.reset(self.json_body(raw))
            return 204, None
        if method == "GET" and parts == ["_test", "export"]:
            return 200, self.export()
        if method == "POST" and parts == ["_test", "import"]:
            document = self.json_body(raw)
            state = document_state(document)      # raises before anything is replaced
            if self.store is not None:
                self.store.replace({"op": {"op": "import", "document": document}})
            self.state = state
            return 204, None
        refuse(404, "not_found", f"no route {method} /{'/'.join(parts)}")

    def export(self):
        """A document from which this service's whole state can be restored (§13)."""
        state = self.state
        return {
            "service": "exposure-stage1",
            "format": 1,
            "teams": [{"team_id": team_id, "token": token}
                      for team_id, token in state.teams.items()],
            "tokens": [{"token": token, "kind": who[0],
                        "team_id": who[1] if who[0] == TEAM else None}
                       for token, who in state.tokens.items()],
            "deployments": [
                {"deployment_id": deployment.deployment_id,
                 "team_id": deployment.team_id,
                 "settings": [[day, criticality, list(windows)]
                              for day, criticality, windows in deployment.settings],
                 "runs": [[package, text] for package, text in sorted(deployment.runs.items())],
                 "last_scan_day": deployment.last_scan_day,
                 "scans": [[day, [[package, text] for package, text in sorted(found.items())]]
                           for day, found in deployment.scans]}
                for deployment in state.deployments.values()],
            "releases": [[package, text, released[1]]
                         for package, versions in sorted(state.releases.items())
                         for text, released in sorted(versions.items())],
            "advisories": [public_advisory(record) for record in state.advisories.values()],
            "exposures": [[deployment_id, advisory_id, exposure["package"],
                           exposure["version"], exposure["opened_day"], exposure["fix_by"]]
                          for (deployment_id, advisory_id), exposure
                          in state.exposures.items()],
            "plans": list(state.plans.values()),
            "accepted_day": state.accepted,
            "idempotency": [[entry["caller"], entry["key"], entry["path"], entry["body"],
                             entry["status"], entry["response"]]
                            for entry in state.idem.values()],
        }

    # ---- tokens (spec 5) ---------------------------------------------------------------

    def post_tokens(self, caller, headers, body):
        body_object(body, ("token", "day"), ("role", "feed", "scanner", "team_id"))
        targets = [name for name in ("role", "feed", "scanner", "team_id")
                   if name in body]
        if len(targets) != 1:
            refuse(422, "validation_failed", "name exactly one caller")
        token = a_token(body["token"])
        day = a_day(body["day"])
        choice = targets[0]
        if choice == "team_id":
            team_id = an_id(body["team_id"], "team_id")
        elif choice == "role":
            team_id = None
            if body["role"] not in (FEED, SCANNER):
                refuse(422, "validation_failed", "role must be feed or scanner")
        else:
            team_id = None
            if body[choice] is not True:
                refuse(422, "validation_failed", f"{choice} must be true")

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            if choice == "team_id":
                if team_id not in state.teams:
                    refuse(404, "not_found", "no such team")
                target = {"team_id": team_id}
                answer = {"token": {"team_id": team_id, "day": day}}
            else:
                role = body["role"] if choice == "role" else choice
                target = {"role": role}
                answer = {"token": {"role": role, "day": day}}
            if token in state.held:
                refuse(409, "token_taken", "a caller holds or held that token")
            return ({"op": "tokens", "target": target, "token": token, "day": day},
                    200, answer)

        return self.guarded(caller, headers, "/tokens", body, run)

    # ---- releases (spec 6) -------------------------------------------------------------

    def post_releases(self, caller, headers, body):
        body_object(body, ("package", "version", "day"))
        package = a_package(body["package"])
        text = body["version"]
        a_version(text)
        day = a_day(body["day"])

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            if text in state.releases.get(package, ()):
                refuse(409, "already_released", "that version is already released")
            return ({"op": "release", "package": package, "version": text, "day": day},
                    201, {"release": {"package": package, "version": text, "day": day}})

        return self.guarded(caller, headers, "/releases", body, run)

    # ---- advisories (spec 7) -----------------------------------------------------------

    def post_advisories(self, caller, headers, body):
        body_object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        advisory_id = an_id(body["advisory_id"], "advisory_id")
        package = a_package(body["package"])
        ranges = a_ranges(body["ranges"])
        severity = an_int(body["severity"], "severity", 0, 100)
        likelihood = an_int(body["likelihood"], "likelihood", 0, 1000)
        day = a_day(body["day"])

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            if advisory_id in state.advisories:
                refuse(409, "already_exists", "that advisory id is known")
            public = public_advisory({
                "advisory_id": advisory_id, "package": package, "ranges": ranges,
                "severity": severity, "likelihood": likelihood,
                "published_day": day, "exploited_day": None})
            return ({"op": "advisory", "record": public, "day": day},
                    201, {"advisory": public})

        return self.guarded(caller, headers, "/advisories", body, run)

    def get_advisory(self, advisory_id):
        record = self.state.advisories.get(advisory_id)
        if record is None:
            refuse(404, "not_found", "no such advisory")
        return 200, {"advisory": public_advisory(record)}

    def post_exploited(self, caller, headers, advisory_id, raw):
        record = self.state.advisories.get(advisory_id)
        if record is None:
            refuse(404, "not_found", "no such advisory")
        body = self.json_body(raw)
        body_object(body, ("day",))
        day = a_day(body["day"])

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            if record["exploited_day"] is not None:
                refuse(409, "already_exploited", "that advisory is already flagged")
            public = dict(public_advisory(record))
            public["exploited_day"] = day
            return ({"op": "exploited", "advisory_id": advisory_id, "day": day},
                    200, {"advisory": public})

        return self.guarded(caller, headers, f"/advisories/{advisory_id}/exploited",
                            body, run)

    # ---- deployments (spec 8) ----------------------------------------------------------

    def get_deployment(self, caller, deployment_id):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None:
            refuse(404, "not_found", "no such deployment")
        if caller[0] == TEAM and caller[1] != deployment.team_id:
            refuse(404, "not_found", "no such deployment")
        return 200, {"deployment": self.deployment_json(deployment)}

    @staticmethod
    def deployment_json(deployment):
        return {
            "deployment_id": deployment.deployment_id,
            "team_id": deployment.team_id,
            "criticality": deployment.criticality,
            "windows": list(deployment.windows),
            "packages": [{"package": package, "version": deployment.runs[package]}
                         for package in sorted(deployment.runs)],
            "last_scan_day": deployment.last_scan_day,
        }

    def post_changes(self, caller, headers, deployment_id, raw):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None:
            refuse(404, "not_found", "no such deployment")
        body = self.json_body(raw)
        body_object(body, ("day",), ("criticality", "windows"))
        if "criticality" not in body and "windows" not in body:
            refuse(422, "validation_failed", "a change needs criticality or windows")
        day = a_day(body["day"])
        criticality = (an_int(body["criticality"], "criticality", 1, 5)
                       if "criticality" in body else None)
        windows = a_windows(body["windows"]) if "windows" in body else None

        def run():
            if day < self.state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            answer = self.deployment_json(deployment)
            if criticality is not None:
                answer["criticality"] = criticality
            if windows is not None:
                answer["windows"] = list(windows)
            return ({"op": "change", "deployment_id": deployment_id, "day": day,
                     "criticality": criticality, "windows": windows},
                    200, {"deployment": answer})

        return self.guarded(caller, headers, f"/deployments/{deployment_id}/changes",
                            body, run)

    # ---- scans (spec 8) ----------------------------------------------------------------

    def post_scan(self, caller, headers, deployment_id, raw):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None:
            refuse(404, "not_found", "no such deployment")
        body = self.json_body(raw)
        body_object(body, ("day", "packages"))
        day = a_day(body["day"])
        listed = body["packages"]
        if not isinstance(listed, list):
            refuse(422, "validation_failed", "packages must be a list")
        running = {}
        for entry in listed:
            body_object(entry, ("package", "version"))
            package = a_package(entry["package"])
            text = entry["version"]
            a_version(text)
            if package in running:
                refuse(422, "validation_failed", "a package is listed twice")
            running[package] = text
        pairs = [[package, text] for package, text in sorted(running.items())]

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            for package, text in running.items():
                if text not in state.releases.get(package, ()):
                    refuse(409, "unknown_release",
                           f"{package} {text} has not been released")
            answer = self.deployment_json(deployment)
            answer["packages"] = [{"package": package, "version": text}
                                  for package, text in pairs]
            answer["last_scan_day"] = day
            return ({"op": "scan", "deployment_id": deployment_id, "day": day,
                     "packages": pairs},
                    200, {"deployment": answer})

        return self.guarded(caller, headers, f"/deployments/{deployment_id}/scans",
                            body, run)

    # ---- the exposure list (spec 9) ----------------------------------------------------

    def get_exposures(self, caller, query):
        wanted = self.query_one(query, "deployment_id")
        limit_text = self.query_one(query, "limit")
        after_text = self.query_one(query, "after")
        limit = 100
        if limit_text is not None:
            if not limit_text.isdigit() or not 1 <= int(limit_text) <= 500:
                refuse(422, "validation_failed", "limit must be 1 to 500")
            limit = int(limit_text)
        after = None
        if after_text is not None:
            first, _, second = after_text.partition("/")
            if not first or not second or "/" in second \
                    or not ID_RE.fullmatch(first) or not ID_RE.fullmatch(second):
                refuse(422, "validation_failed", "after must be <deployment_id>/<advisory_id>")
            after = (first, second)
        state = self.state
        if wanted is not None:
            deployment = state.deployments.get(wanted) if ID_RE.fullmatch(wanted) else None
            if deployment is None:
                refuse(404, "not_found", "no such deployment")
            if caller[0] == TEAM and caller[1] != deployment.team_id:
                refuse(404, "not_found", "no such deployment")
        keys = state.sorted_keys()
        start = bisect.bisect_left(keys, (wanted, "")) if wanted is not None else 0
        if after is not None:
            start = max(start, bisect.bisect_right(keys, after))
        rows = []
        for index in range(start, len(keys)):
            key = keys[index]
            deployment_id, advisory_id = key
            if wanted is not None and deployment_id != wanted:
                if deployment_id > wanted:
                    break
                continue
            deployment = state.deployments.get(deployment_id)
            if deployment is None:
                continue
            if caller[0] == TEAM and deployment.team_id != caller[1]:
                continue
            if after is not None and key <= after:
                continue
            exposure = state.exposures[key]
            advisory = state.advisories[advisory_id]
            rows.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "package": exposure["package"],
                "version": exposure["version"],
                "opened_day": exposure["opened_day"],
                "fix_by": exposure["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": state.accepted > exposure["fix_by"],
            })
            if len(rows) > limit:
                break
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    @staticmethod
    def query_one(query, name):
        """A query parameter's first value; an empty one counts as absent."""
        values = query.get(name)
        if not values or values[0] == "":
            return None
        return values[0]

    # ---- plans (spec 10) ---------------------------------------------------------------

    def post_plans(self, caller, headers, body):
        body_object(body, ("day", "slots"))
        day = a_day(body["day"])
        slots = an_int(body["slots"], "slots", 0, 1000)

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            if day in state.plans:
                refuse(409, "already_planned", "that day already has a plan")
            plan = self.make_plan(day, slots)
            return ({"op": "plan", "plan": plan, "day": day}, 201, {"plan": plan})

        return self.guarded(caller, headers, "/plans", body, run)

    def make_plan(self, day, slots):
        """Rules 3 and 4 of spec 1: the upgrades that close the most weight per slot."""
        state = self.state
        if not slots:
            return {"day": day, "slots": slots, "upgrades": []}
        criticality = {deployment_id: deployment.criticality_on(day)
                       for deployment_id, deployment in state.deployments.items()}
        groups = {}   # (deployment, package) -> [(advisory, running version)]
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            deployment = state.deployments[deployment_id]
            if day % 7 not in deployment.windows:
                continue
            groups.setdefault((deployment_id, exposure["package"]), []).append(
                (advisory_id, exposure["fix_by"]))
        spans = {advisory_id: [(one["low"], one["high"])
                              for one in advisory["ranges"]]
                 for advisory_id, advisory in state.advisories.items()}
        ordered = {}     # package -> [(version tuple, text)] sorted
        candidates = []
        for (deployment_id, package), held in groups.items():
            deployment = state.deployments[deployment_id]
            running = deployment.runs.get(package)
            if running is None:
                continue
            versions = state.releases.get(package, {})
            released = versions.get(running)
            if released is None:
                continue
            current = released[0]
            ladder = ordered.get(package)
            if ladder is None:
                ladder = sorted((value[0], text) for text, value in versions.items())
                ordered[package] = ladder
            later = [(value, text) for value, text in ladder if value > current]
            if not later:
                continue
            held_spans = [(advisory_id, fix, spans[advisory_id]) for advisory_id, fix in held]
            probe = {later[-1][1]}      # the newest release closes the most, at worst
            ladder_values = [value for value, _text in later]
            for _advisory_id, _fix, span in held_spans:
                escape = None           # the first version at or above the span that holds
                for low, high in span:
                    if (low is None or current >= low) and (high is None or current < high):
                        if high is not None and (escape is None or high < escape):
                            escape = high
                if escape is None:
                    probe.add(later[0][1])      # nothing above closes it: any move helps
                else:
                    index = bisect.bisect_left(ladder_values, escape)
                    if index < len(later):
                        probe.add(later[index][1])
            held_ids = {advisory_id for advisory_id, _fix, _span in held_spans}
            best = None
            for text in probe:
                version = versions[text][0]
                closed = 0
                for advisory_id, fix, span in held_spans:
                    if covered(version, span):
                        continue
                    advisory = state.advisories[advisory_id]
                    exploited = advisory["exploited_day"] is not None \
                        and advisory["exploited_day"] <= day
                    closed += (criticality[deployment_id] * advisory["severity"]
                               * (10 if exploited else 1) * (5 if day > fix else 1))
                if not closed:
                    continue
                opened = 0
                for advisory_id in state.by_package.get(package, ()):
                    if advisory_id in held_ids:
                        continue
                    advisory = state.advisories[advisory_id]
                    if not covered(version, spans[advisory_id]):
                        continue
                    exploited = advisory["exploited_day"] is not None \
                        and advisory["exploited_day"] <= day
                    opened += criticality[deployment_id] * advisory["severity"] * (
                        10 if exploited else 1)
                score = (closed - opened, closed)
                if best is None or score > best[0] or (score == best[0] and version < best[1]):
                    best = (score, version, text)
            if best is not None:
                candidates.append((best[0], deployment_id, package, best[2]))
        candidates.sort(key=lambda one: (-one[0][0], -one[0][1], one[1], one[2]))
        return {"day": day, "slots": slots,
                "upgrades": [{"deployment_id": deployment_id, "package": package,
                              "version": text}
                             for _score, deployment_id, package, text in candidates[:slots]]}

    def criticality(self, deployment_id, day):
        return self.state.deployments[deployment_id].criticality_on(day)

    def weight(self, deployment_id, advisory_id, fix, day):
        """An open exposure's weight on `day` (spec 11)."""
        advisory = self.state.advisories[advisory_id]
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
        return (self.criticality(deployment_id, day) * advisory["severity"]
                * (10 if exploited else 1) * (5 if day > fix else 1))

    def opening_weight(self, deployment_id, advisory_id, day):
        """The weight a version would carry if it opened this exposure on `day`."""
        advisory = self.state.advisories[advisory_id]
        exploited = advisory["exploited_day"] is not None and advisory["exploited_day"] <= day
        return self.criticality(deployment_id, day) * advisory["severity"] * (
            10 if exploited else 1)

    # ---- summary (spec 11) -------------------------------------------------------------

    def get_summary(self):
        state = self.state
        if state._summary is not None:
            return 200, state._summary
        day = state.accepted
        overdue = exploited_open = risk = 0
        criticality = {deployment_id: deployment.criticality_on(day)
                       for deployment_id, deployment in state.deployments.items()}
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            advisory = state.advisories[advisory_id]
            if day > exposure["fix_by"]:
                overdue += 1
            if advisory["exploited_day"] is not None:
                exploited_open += 1
            exploited = advisory["exploited_day"] is not None \
                and advisory["exploited_day"] <= day
            risk += (criticality[deployment_id] * advisory["severity"]
                     * (10 if exploited else 1) * (5 if day > exposure["fix_by"] else 1))
        state._summary = {"day": day, "open_exposures": len(state.exposures),
                          "overdue": overdue, "exploited_open": exploited_open,
                          "risk": risk}
        return 200, state._summary

# --- HTTP --------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure/1.0"
    disable_nagle_algorithm = True

    def log_message(self, *_args):
        pass

    def do_GET(self):  # noqa: N802
        self.serve("GET")

    def do_POST(self):  # noqa: N802
        self.serve("POST")

    def do_PUT(self):  # noqa: N802
        self.serve("PUT")

    def do_DELETE(self):  # noqa: N802
        self.serve("DELETE")

    def serve(self, method):
        try:
            raw = self.read_body()
            parsed = urlsplit(self.path)
            status, payload = APP.dispatch(method, parsed.path, parse_qs(parsed.query),
                                           self.headers, raw)
        except Refusal as refusal:
            status, payload = refusal.status, {"error": {"code": refusal.code,
                                                         "message": refusal.message}}
        except Exception:  # pylint: disable=broad-except
            status, payload = 500, {"error": {"code": "internal",
                                              "message": "the service failed"}}
        self.answer(status, payload)

    def read_body(self):
        if self.headers.get("Transfer-Encoding", "").lower() == "chunked":
            chunks = []
            while True:
                line = self.rfile.readline(65537).split(b";")[0].strip()
                size = int(line or b"0", 16)
                if size == 0:
                    while True:
                        trailer = self.rfile.readline(65537)
                        if trailer in (b"\r\n", b"\n", b""):
                            break
                    break
                chunks.append(self.rfile.read(size))
                self.rfile.read(2)
            return b"".join(chunks)
        length = int(self.headers.get("Content-Length") or 0)
        return self.rfile.read(length) if length > 0 else b""

    def answer(self, status, payload):
        body = b"" if payload is None else json.dumps(payload).encode("utf-8")
        reason = self.responses.get(status, ("",))[0]
        head = f"HTTP/1.1 {status} {reason}\r\n"
        if payload is not None:
            head += "Content-Type: application/json\r\n"
        head += f"Content-Length: {len(body)}\r\n\r\n"
        self.wfile.write(head.encode("latin-1") + body)
        self.wfile.flush()


APP = App()


def main():
    port = int(os.environ.get("PORT", "8080"))
    folder = os.environ.get("DATA_DIR") or os.path.join(
        os.path.dirname(os.path.abspath(__file__)), "data")
    os.makedirs(folder, exist_ok=True)
    global APP  # pylint: disable=global-statement
    APP = App(Store(os.path.join(folder, "state.log")))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.request_queue_size = 256
    server.serve_forever()


if __name__ == "__main__":
    main()
