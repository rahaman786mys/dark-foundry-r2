#!/usr/bin/env python3
"""Exposure, stage 3 - the HTTP API.

Tracks what each deployment runs, which published advisories that software is exposed to,
and which upgrades to put on each day's patch plan. Packages belong to one of four
ecosystems, each with its own version text and order; a release says which versions of
other packages it requires, an exposure names the top-level packages that bring it in, and
the fleet can be read as it stood at the end of an earlier day. Standard library only; no
outbound network is needed at run time.
"""

from __future__ import annotations

import bisect
import functools
import json
import os
import re
import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlsplit

ID_RE = re.compile(r"[A-Za-z0-9_.:-]{1,64}")
PACKAGE_RE = re.compile(r"[a-z0-9][a-z0-9-]{0,63}")
DAY_RE = re.compile(r"[0-9]+")

ECOSYSTEMS = ("plain", "wren", "heron", "crane")
DEFAULT_ECOSYSTEM = "plain"
LONGEST_VERSION = 64

NUMBER = r"(?:0|[1-9][0-9]{0,8})"          # a number: no leading zero, at most 9 digits
PLAIN_TEXT = re.compile(rf"({NUMBER})\.({NUMBER})\.({NUMBER})")

# spec 9: severity floor -> days from opening to the fix-by day
FIX_DAYS = ((90, 7), (70, 30), (40, 90), (0, 180))

# The plan search's state budgets: a hostile requirement graph cannot run it long. The
# rule-4 search is exact under its budget; when it runs out the plan spends its remaining
# slots instead (see make_plan), so rule 4 never asks whether a set was missed.
RULE_FOUR_NODES = 20_000      # states the exact rule-4 search may visit in one plan
RULE_FOUR_SET_NODES = 2_000   # states one exposure's closing set may visit
FILL_NODES = 20_000           # states the slot-filling fallback may visit

FEED, SCANNER, OPS, TEAM = "feed", "scanner", "ops", "team"


class Refusal(Exception):
    """The answer to a request the service will not carry out."""

    def __init__(self, status, code, message):
        super().__init__(message)
        self.status, self.code, self.message = status, code, message


def refuse(status, code, message):
    raise Refusal(status, code, message)


# --- versions (spec "Versions") ---------------------------------------------------------

def plain_order(text):
    """`MAJOR.MINOR.PATCH` compared component by component."""
    found = PLAIN_TEXT.fullmatch(text)
    if not found:
        raise ValueError(f"not a plain version: {text!r}")
    return tuple(int(part) for part in found.groups())


WREN_TEXT = re.compile(
    rf"({NUMBER})\.({NUMBER})\.({NUMBER})"
    r"(?:-([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?"
    r"(?:\+([0-9A-Za-z-]+(?:\.[0-9A-Za-z-]+)*))?")
HERON_TEXT = re.compile(
    rf"(?:({NUMBER})!)?({NUMBER}(?:\.{NUMBER}){{0,4}})"
    rf"(?:(a|b|rc)({NUMBER})|\.(post|dev)({NUMBER}))?")
CRANE_TEXT = re.compile(
    rf"(?:({NUMBER}):)?([0-9][0-9A-Za-z.+~]*)(?:-([0-9A-Za-z.+~]+))?")
CRANE_LONG_RUN = re.compile(r"[0-9]{10}")
HERON_RANKS = {"dev": 0, "a": 1, "b": 2, "rc": 3, None: 4, "post": 5}


def wren_order(text):
    """`MAJOR.MINOR.PATCH[-pre][+build]`, compared as spec "wren" says."""
    found = WREN_TEXT.fullmatch(text)
    if not found:
        raise ValueError(f"not a wren version: {text!r}")
    core = tuple(int(part) for part in found.groups()[:3])
    pre = found.group(4)
    if pre is None:
        return core, 1, ()
    identifiers = []
    for identifier in pre.split("."):
        if identifier.isdigit():
            if not re.fullmatch(NUMBER, identifier):
                raise ValueError(f"not a wren version: {text!r}")
            identifiers.append((1, int(identifier)))
        else:
            identifiers.append((0, identifier))
    return core, 0, tuple(identifiers)


def heron_order(text):
    """`[epoch!]release[suffix]`, compared as spec "heron" says."""
    found = HERON_TEXT.fullmatch(text)
    if not found:
        raise ValueError(f"not a heron version: {text!r}")
    epoch, release, pre, pre_n, other, other_n = found.groups()
    numbers = [int(part) for part in release.split(".")]
    numbers += [0] * (5 - len(numbers))
    kind, number = (pre, pre_n) if pre else (other, other_n)
    return int(epoch or 0), tuple(numbers), HERON_RANKS[kind], int(number or 0)


def _crane_letters(letters):
    """A non-digit run: `~` < end < letters < `.` < `+`, letters as strings."""
    weights = [-1 if char == "~" else 300 if char == "." else 301 if char == "+"
               else ord(char) for char in letters]
    return tuple(weights + [0])          # the end of the run sorts after `~`


def _crane_part(text):
    """A crane part as alternating non-digit, digit runs from the left."""
    runs = []
    for letters, digits in re.findall(r"([^0-9]*)([0-9]*)", text):
        if letters or digits:
            runs.append((_crane_letters(letters), int(digits or 0)))
    return (*runs, (_crane_letters(""), 0))      # the end of the part, as a run of its own


def crane_order(text):
    """`[epoch:]upstream[-revision]`, compared as spec "crane" says."""
    found = CRANE_TEXT.fullmatch(text)
    if not found or CRANE_LONG_RUN.search(text):
        raise ValueError(f"not a crane version: {text!r}")
    epoch, upstream, revision = found.groups()
    return int(epoch or 0), _crane_part(upstream), _crane_part(revision or "0")


ORDERS = {"plain": plain_order, "wren": wren_order, "heron": heron_order,
          "crane": crane_order}


@functools.lru_cache(maxsize=16384)
def version_order(ecosystem, text):
    """What `text` sorts by in `ecosystem`; raises ValueError when it is not a version."""
    if not isinstance(text, str) or len(text) > LONGEST_VERSION or not text.isascii():
        raise ValueError(f"not a {ecosystem} version: {text!r}")
    return ORDERS[ecosystem](text)


def a_version(text, ecosystem=DEFAULT_ECOSYSTEM, name="version"):
    """The order of a version, or a refusal for text that is not one of its ecosystem."""
    try:
        return version_order(ecosystem, text)
    except ValueError:
        refuse(422, "validation_failed", f"{name} is not a {ecosystem} version")


def order_of(ecosystem, text):
    """A version's order, or None for text the state somehow holds that does not parse."""
    try:
        return version_order(ecosystem, text)
    except ValueError:
        return None


def same_version(ecosystem, a, b):
    """Whether `a` and `b` are the same version, however they are written."""
    try:
        return version_order(ecosystem, a) == version_order(ecosystem, b)
    except ValueError:
        return False


def inside(at, ranges):
    """Whether an order `at` lies inside any advisory range."""
    return any((one["low"] is None or at >= one["low"])
               and (one["high"] is None or at < one["high"]) for one in ranges)


def in_spans(at, spans):
    """Whether an order `at` lies inside any (low, high) span."""
    for low, high in spans:
        if (low is None or at >= low) and (high is None or at < high):
            return True
    return False


# --- validation (spec 3 and 4, stage 2 "Ecosystems") ------------------------------------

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


def an_ecosystem(value, name="ecosystem"):
    """An ecosystem name; absent means `plain`, anything else is refused."""
    if value is None:
        return DEFAULT_ECOSYSTEM
    if isinstance(value, str) and value in ECOSYSTEMS:
        return value
    refuse(422, "validation_failed", f"{name} is not an ecosystem")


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


def a_ranges(value, ecosystem=DEFAULT_ECOSYSTEM):
    """1 to 10 ranges, each {introduced, fixed} with introduced older than fixed."""
    if not isinstance(value, list) or not 1 <= len(value) <= 10:
        refuse(422, "validation_failed", "ranges must hold 1 to 10 ranges")
    out = []
    for item in value:
        body_object(item, ("introduced", "fixed"))
        introduced, fixed = item["introduced"], item["fixed"]
        low = None if introduced is None else a_version(introduced, ecosystem, "introduced")
        high = None if fixed is None else a_version(fixed, ecosystem, "fixed")
        if low is not None and high is not None and low >= high:
            refuse(422, "validation_failed", "introduced must be older than fixed")
        out.append({"introduced": introduced, "fixed": fixed, "low": low, "high": high})
    return out


def a_requires(value, ecosystem, own_package):
    """A release's `requires`: up to 10 requirements, each another package of its
    ecosystem, each package named at most once (stage 3, Requirements)."""
    if not isinstance(value, list):
        refuse(422, "validation_failed", "requires must be a list")
    if len(value) > 10:
        refuse(422, "validation_failed", "requires holds at most 10 requirements")
    seen, out = set(), []
    for item in value:
        body_object(item, ("package", "range"))
        package = a_package(item["package"])
        if package == own_package:
            refuse(422, "validation_failed", "a release cannot require its own package")
        if package in seen:
            refuse(422, "validation_failed", "a release requires a package at most once")
        seen.add(package)
        one = a_ranges([item["range"]], ecosystem)[0]
        out.append({"package": package, "introduced": one["introduced"],
                    "fixed": one["fixed"], "low": one["low"], "high": one["high"]})
    return out


def shown_requires(requires):
    """A release's requirements as its record and its export name them."""
    return [{"package": one["package"],
             "range": {"introduced": one["introduced"], "fixed": one["fixed"]}}
            for one in requires]


def internal_requires(ecosystem, shown):
    """A release's requirements with their bounds ready to compare, in its ecosystem."""
    out = []
    for one in shown or ():
        low, high = one["range"]["introduced"], one["range"]["fixed"]
        out.append({"package": one["package"], "introduced": low, "fixed": high,
                    "low": None if low is None else order_of(ecosystem, low),
                    "high": None if high is None else order_of(ecosystem, high)})
    return out


def fix_by(opened_day, severity):
    """An exposure's fix-by day (spec 9)."""
    return opened_day + next(days for floor, days in FIX_DAYS if severity >= floor)


def canonical(value):
    """One body's canonical text, so a retry with the same body matches (spec 12)."""
    return json.dumps(value, sort_keys=True, separators=(",", ":"), ensure_ascii=True)


def caller_key(caller):
    """A caller as spec 12 scopes its keys: not its token."""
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
        self.runs = {}                                      # (ecosystem, package) -> text
        self.last_scan_day = None
        self.scans = []                                     # [(day, {(eco, package): text})]
        self.via = None                                     # cached top-level map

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

    def windows_on(self, day):
        """The windows this deployment has on `day` (spec 8)."""
        return [windows for when, _criticality, windows in self.settings if when <= day][-1]

    def runs_on(self, day):
        """What its latest scan up to `day` reported, or {} before the first."""
        for when, found in reversed(self.scans):
            if when <= day:
                return found
        return {}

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
        self.releases = {}     # (ecosystem, package) -> {order: {"text", "day"}}
        self.advisories = {}   # advisory_id -> internal record
        self.by_package = {}   # (ecosystem, package) -> [advisory_id]
        self.exposures = {}    # (deployment_id, advisory_id) -> internal exposure
        self.plans = {}        # day -> plan record
        self.yanked = {}       # (ecosystem, package) -> {order: text}
        self.freezes = []      # [(deployment_id, from, until, day)]
        self.accepted = 0      # the highest day a 200 or 201 has accepted
        self.idem = {}         # (caller key, Idempotency-Key) -> completed response
        self.history = {}      # (deployment, advisory) -> [the exposure on each segment]
        self.floor = None      # the earliest day `as_of` may name, after an import
        self._sorted_keys = None   # cached sorted (deployment, advisory) keys
        self._history_keys = None  # cached sorted keys of every exposure ever opened
        self._summary = None       # cached summary once nothing has changed

    def open_at(self, day):
        """The exposures that were open at the end of `day` (stage 3, Reading the past)."""
        found = {}
        for key, segments in self.history.items():
            for segment in reversed(segments):
                if segment["from"] <= day:
                    if segment["to"] is None or day < segment["to"]:
                        found[key] = segment
                    break
        return found

    def sorted_keys(self):
        if self._sorted_keys is None:
            self._sorted_keys = sorted(self.exposures)
        return self._sorted_keys

    def history_keys(self):
        if self._history_keys is None:
            self._history_keys = sorted(self.history)
        return self._history_keys

    def touched(self):
        """Something about the fleet changed: drop what was derived from it."""
        self._sorted_keys = None
        self._history_keys = None
        self._summary = None

    def frozen_on(self, day):
        """The deployments some freeze covers on `day` (stage 2, Freezes)."""
        return {deployment_id for deployment_id, start, until, _day in self.freezes
                if start <= day <= until}


def public_advisory(record):
    return {
        "advisory_id": record["advisory_id"],
        "ecosystem": record["ecosystem"],
        "package": record["package"],
        "ranges": [{"introduced": one["introduced"], "fixed": one["fixed"]}
                   for one in record["ranges"]],
        "severity": record["severity"],
        "likelihood": record["likelihood"],
        "published_day": record["published_day"],
        "exploited_day": record["exploited_day"],
    }


def internal_advisory(record):
    """An advisory record with its ranges ready to compare, in its ecosystem."""
    ecosystem = record.get("ecosystem") or DEFAULT_ECOSYSTEM
    ranges = []
    for one in record["ranges"]:
        introduced, fixed = one["introduced"], one["fixed"]
        ranges.append({
            "introduced": introduced, "fixed": fixed,
            "low": None if introduced is None else a_version(introduced, ecosystem),
            "high": None if fixed is None else a_version(fixed, ecosystem),
        })
    return {"advisory_id": record["advisory_id"], "ecosystem": ecosystem,
            "package": record["package"], "ranges": ranges,
            "severity": record["severity"], "likelihood": record["likelihood"],
            "published_day": record["published_day"],
            "exploited_day": record["exploited_day"]}


def open_exposure(state, deployment, advisory_id, key, version, day):
    """Open one exposure, or refresh the version of one already open (spec 9)."""
    exposure_key = (deployment.deployment_id, advisory_id)
    existing = state.exposures.get(exposure_key)
    if existing is not None:
        if existing["version"] != version:
            segments = state.history.setdefault(exposure_key, [])
            if segments and segments[-1]["to"] is None:
                segments[-1]["to"] = day
            segments.append({"from": day, "to": None, "opened": existing["opened_day"],
                             "due": existing["fix_by"], "version": version,
                             "ecosystem": key[0], "package": key[1]})
        existing["version"] = version
        state._summary = None
        return
    record = state.advisories[advisory_id]
    state.exposures[exposure_key] = {
        "ecosystem": key[0], "package": key[1], "version": version,
        "opened_day": day, "fix_by": fix_by(day, record["severity"]),
    }
    state.history.setdefault(exposure_key, []).append(
        {"from": day, "to": None, "opened": day,
         "due": fix_by(day, record["severity"]), "version": version,
         "ecosystem": key[0], "package": key[1]})
    state.touched()


def refresh_exposures(state, deployment, day):
    """Open and close a deployment's exposures from what its latest scan reported."""
    holding = {}
    for key, text in deployment.runs.items():
        at = order_of(key[0], text)
        if at is None or at not in state.releases.get(key, {}):
            continue
        for advisory_id in state.by_package.get(key, ()):
            if inside(at, state.advisories[advisory_id]["ranges"]):
                holding[advisory_id] = (key, text)
    for exposure_key in [one for one in state.exposures
                         if one[0] == deployment.deployment_id and one[1] not in holding]:
        del state.exposures[exposure_key]
        segments = state.history.get(exposure_key)
        if segments and segments[-1]["to"] is None:
            segments[-1]["to"] = day
        state.touched()
    for advisory_id, (key, text) in holding.items():
        open_exposure(state, deployment, advisory_id, key, text, day)


def requirements_of(state, key, text):
    """What the release of `key` that `text` is the same version as requires."""
    released = state.releases.get(key, {}).get(order_of(key[0], text))
    return () if released is None else released.get("requires", ())


def vias_from(state, running):
    """For each package in `running`, the top-level packages that reach it (stage 3,
    Top-level packages), by package name, sorted."""
    edges = {}
    for key, text in running.items():
        edges[key] = [(key[0], one["package"])
                      for one in requirements_of(state, key, text)
                      if (key[0], one["package"]) in running]
    required = {dep for found in edges.values() for dep in found}
    reached = {key: set() for key in running}
    for top in sorted(set(running) - required):
        seen, stack = set(), [top]
        while stack:
            key = stack.pop()
            if key in seen:
                continue
            seen.add(key)
            reached[key].add(top[1])
            stack.extend(edges[key])
    return {key: sorted(names) for key, names in reached.items()}


def via_map(state, deployment):
    """`vias_from` for what the deployment runs now, cached until it rescans."""
    if deployment.via is None:
        deployment.via = vias_from(state, deployment.runs)
    return deployment.via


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


STAGE2_KEYS = {"service", "format", "teams", "deployments", "tokens", "releases",
               "advisories", "exposures", "plans", "yanks", "freezes", "accepted_day",
               "idempotency"}
EXPORT_KEYS = STAGE2_KEYS | {"history"}


def stage1_document(doc):
    """A stage-1 export, widened: every package it names is in `plain`."""
    mixed = {name: doc[name] for name in doc}
    mixed["service"], mixed["format"] = "exposure-stage2", 1
    mixed["releases"] = [["plain", package, text, day]
                         for package, text, day in doc["releases"]]
    mixed["advisories"] = [{**record, "ecosystem": "plain"}
                           for record in doc["advisories"]]
    mixed["deployments"] = [
        {**row,
         "runs": [["plain", package, text] for package, text in row["runs"]],
         "scans": [[day, [["plain", package, text] for package, text in found]]
                   for day, found in row["scans"]]}
        for row in doc["deployments"]]
    mixed["exposures"] = [[deployment_id, advisory_id, "plain", package, text, opened, due]
                          for deployment_id, advisory_id, package, text, opened, due
                          in doc["exposures"]]
    mixed["plans"] = [
        {**plan,
         "upgrades": [{**one, "ecosystem": "plain"} for one in plan["upgrades"]]}
        for plan in doc["plans"]]
    mixed["yanks"], mixed["freezes"] = [], []
    return mixed


def document_state(doc):
    """The state an export document describes; raises if the document is not ours."""
    if not isinstance(doc, dict):
        refuse(422, "validation_failed", "that document is not an export of this service")
    service, fmt = doc.get("service"), doc.get("format")
    if service == "exposure-stage1" and fmt == 1 and set(doc) == STAGE2_KEYS - {
            "yanks", "freezes"}:
        doc = stage1_document(doc)
        service = doc["service"]
    elif service not in ("exposure-stage2", "exposure-stage3") or fmt != 1:
        refuse(422, "validation_failed", "that document is not an export of this service")
    if set(doc) not in (STAGE2_KEYS, EXPORT_KEYS):
        refuse(422, "validation_failed", "the export has the wrong fields")
    for name in set(doc) - {"service", "format", "accepted_day"}:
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

    def package_key(entry, what):
        """[ecosystem, package] or [ecosystem, package, version]."""
        if not isinstance(entry, list) or len(entry) not in (2, 3):
            refuse(422, "validation_failed", f"{what} names an ecosystem and a package")
        ecosystem = an_ecosystem(entry[0])
        package = a_package(entry[1])
        return (ecosystem, package), entry[2] if len(entry) == 3 else None

    for entry in doc["releases"]:
        if not isinstance(entry, list) or len(entry) not in (4, 5):
            refuse(422, "validation_failed",
                   "a release is [ecosystem, package, version, day, requires]")
        key, text = package_key(entry[:3], "a release")
        at = a_version(text, key[0])
        day = in_past(entry[3], "a release day")
        requires = a_requires(entry[4] if len(entry) == 5 else [], key[0], key[1])
        versions = state.releases.setdefault(key, {})
        if at in versions:
            refuse(422, "validation_failed", "a release appears twice")
        versions[at] = {"text": text, "day": day, "requires": requires}
    for entry in doc["advisories"]:
        body_object(entry, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                            "likelihood", "published_day", "exploited_day"))
        advisory_id = an_id(entry["advisory_id"], "advisory_id")
        if advisory_id in state.advisories:
            refuse(422, "validation_failed", "an advisory appears twice")
        ecosystem = an_ecosystem(entry["ecosystem"])
        ranges = a_ranges(entry["ranges"], ecosystem)
        published = in_past(entry["published_day"], "published_day")
        exploited = entry["exploited_day"]
        if exploited is not None:
            exploited = in_past(exploited, "exploited_day")
        record = {"advisory_id": advisory_id, "ecosystem": ecosystem,
                  "package": a_package(entry["package"]), "ranges": ranges,
                  "severity": an_int(entry["severity"], "severity", 0, 100),
                  "likelihood": an_int(entry["likelihood"], "likelihood", 0, 1000),
                  "published_day": published, "exploited_day": exploited}
        state.advisories[advisory_id] = record
        state.by_package.setdefault((ecosystem, record["package"]), []).append(advisory_id)

    def running_packages(entries, what):
        running = {}
        if not isinstance(entries, list):
            refuse(422, "validation_failed", f"{what} must be a list")
        for entry in entries:
            key, text = package_key(entry, what)
            a_version(text, key[0])
            if order_of(key[0], text) not in state.releases.get(key, {}):
                refuse(422, "validation_failed", "a scan names an unreleased version")
            if key in running:
                refuse(422, "validation_failed", "a scan names a package twice")
            running[key] = text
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
        if not isinstance(entry, list) or len(entry) != 7:
            refuse(422, "validation_failed",
                   "an exposure is [deployment, advisory, ecosystem, package, version, "
                   "opened, fix_by]")
        deployment_id = an_id(entry[0], "deployment_id")
        advisory_id = an_id(entry[1], "advisory_id")
        key, text = package_key(entry[2:5], "an exposure")
        a_version(text, key[0])
        opened = in_past(entry[5], "opened_day")
        due = an_int(entry[6], "fix_by", 0)
        deployment = state.deployments.get(deployment_id)
        advisory = state.advisories.get(advisory_id)
        if deployment is None or advisory is None \
                or (advisory["ecosystem"], advisory["package"]) != key \
                or deployment.runs.get(key) is None \
                or not same_version(key[0], deployment.runs[key], text) \
                or due != fix_by(opened, advisory["severity"]) \
                or not inside(a_version(text, key[0]), advisory["ranges"]):
            refuse(422, "validation_failed", "an exposure does not follow from the state")
        state.exposures[(deployment_id, advisory_id)] = {
            "ecosystem": key[0], "package": key[1], "version": text,
            "opened_day": opened, "fix_by": due}
    expected = set()
    for deployment in state.deployments.values():
        for key, text in deployment.runs.items():
            at = order_of(key[0], text)
            if at is None:
                continue
            for advisory_id in state.by_package.get(key, ()):
                if inside(at, state.advisories[advisory_id]["ranges"]):
                    expected.add((deployment.deployment_id, advisory_id))
    if expected != set(state.exposures):
        refuse(422, "validation_failed", "the exposures are not the ones the state holds")

    if "history" in doc:
        rebuilt = {}
        for entry in doc["history"]:
            if not isinstance(entry, list) or len(entry) != 9:
                refuse(422, "validation_failed",
                       "a history row is [deployment, advisory, ecosystem, package, from, "
                       "to, opened, due, version]")
            deployment_id = an_id(entry[0], "deployment_id")
            advisory_id = an_id(entry[1], "advisory_id")
            segment_key, text = package_key(entry[2:4], "a history row")
            start = in_past(entry[4], "a history start")
            end = None if entry[5] is None else in_past(entry[5], "a history end")
            opened = in_past(entry[6], "opened_day")
            due = an_int(entry[7], "fix_by", 0)
            text = entry[8]
            a_version(text, segment_key[0])
            advisory = state.advisories.get(advisory_id)
            if advisory is None or deployment_id not in state.deployments \
                    or (advisory["ecosystem"], advisory["package"]) != segment_key \
                    or (end is not None and end < start) or opened > start \
                    or due != fix_by(opened, advisory["severity"]):
                refuse(422, "validation_failed", "a history row does not follow")
            rebuilt.setdefault((deployment_id, advisory_id), []).append(
                {"from": start, "to": end, "opened": opened, "due": due, "version": text,
                 "ecosystem": segment_key[0], "package": segment_key[1]})
        for segments in rebuilt.values():
            for before, after in zip(segments, segments[1:]):
                if before["to"] is not None and after["from"] < before["to"]:
                    refuse(422, "validation_failed", "the history overlaps")
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            segments = rebuilt.get((deployment_id, advisory_id))
            if not segments or segments[-1]["to"] is not None \
                    or segments[-1]["version"] != exposure["version"]:
                refuse(422, "validation_failed", "the history does not match the exposures")
        state.history = rebuilt
    else:
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            state.history[(deployment_id, advisory_id)] = [
                {"from": exposure["opened_day"], "to": None,
                 "opened": exposure["opened_day"], "due": exposure["fix_by"],
                 "version": exposure["version"], "ecosystem": exposure["ecosystem"],
                 "package": exposure["package"]}]
        state.floor = accepted

    for plan in doc["plans"]:
        body_object(plan, ("day", "slots", "upgrades"))
        day = in_past(plan["day"], "a plan day")
        slots = an_int(plan["slots"], "slots", 0, 1000)
        if not isinstance(plan["upgrades"], list):
            refuse(422, "validation_failed", "upgrades must be a list")
        upgrades = []
        for one in plan["upgrades"]:
            body_object(one, ("deployment_id", "ecosystem", "package", "version"))
            deployment_id = an_id(one["deployment_id"], "deployment_id")
            key, text = package_key(
                [one["ecosystem"], one["package"], one["version"]], "an upgrade")
            a_version(text, key[0])
            deployment = state.deployments.get(deployment_id)
            if deployment is None or order_of(key[0], text) not in state.releases.get(key, {}):
                refuse(422, "validation_failed", "an upgrade does not follow from the state")
            upgrades.append({"deployment_id": deployment_id, "ecosystem": key[0],
                             "package": key[1], "version": text})
        if day in state.plans:
            refuse(422, "validation_failed", "a plan day appears twice")
        state.plans[day] = {"day": day, "slots": slots, "upgrades": upgrades}

    for entry in doc["yanks"]:
        if not isinstance(entry, list) or len(entry) != 4:
            refuse(422, "validation_failed", "a yank is [ecosystem, package, version, day]")
        key, text = package_key(entry[:3], "a yank")
        at = a_version(text, key[0])
        in_past(entry[3], "a yank day")
        released = state.releases.get(key, {}).get(at)
        if released is None:
            refuse(422, "validation_failed", "a yank names an unreleased version")
        state.yanked.setdefault(key, {})[at] = released["text"]

    for entry in doc["freezes"]:
        if not isinstance(entry, list) or len(entry) != 4:
            refuse(422, "validation_failed",
                   "a freeze is [deployment_id, from, until, day]")
        deployment_id = an_id(entry[0], "deployment_id")
        if deployment_id not in state.deployments:
            refuse(422, "validation_failed", "a freeze names an unknown deployment")
        start = in_past(entry[1], "from")
        until = in_past(entry[2], "until")
        day = in_past(entry[3], "a freeze day")
        if until < start or start < day:
            refuse(422, "validation_failed", "a freeze covers the days it says")
        state.freezes.append((deployment_id, start, until, day))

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
        key = (op["ecosystem"], op["package"])
        at = order_of(key[0], op["version"])
        state.releases.setdefault(key, {})[at] = {
            "text": op["version"], "day": op["day"],
            "requires": internal_requires(key[0], op.get("requires", []))}
    elif kind == "advisory":
        record = internal_advisory(op["record"])
        state.advisories[record["advisory_id"]] = record
        key = (record["ecosystem"], record["package"])
        state.by_package.setdefault(key, []).append(record["advisory_id"])
        for deployment in state.deployments.values():
            text = deployment.runs.get(key)
            at = None if text is None else order_of(key[0], text)
            if at is not None and inside(at, record["ranges"]):
                open_exposure(state, deployment, record["advisory_id"], key, text, op["day"])
    elif kind == "exploited":
        state.advisories[op["advisory_id"]]["exploited_day"] = op["day"]
    elif kind == "scan":
        deployment = state.deployments[op["deployment_id"]]
        deployment.runs = {(eco, package): text for eco, package, text in op["packages"]}
        deployment.via = None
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
    elif kind == "yank":
        key = (op["ecosystem"], op["package"])
        state.yanked.setdefault(key, {})[order_of(key[0], op["version"])] = op["version"]
    elif kind == "freeze":
        state.freezes.append((op["deployment_id"], op["start"], op["until"], op["day"]))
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
        """Keep a refusal so a retry of it gets the same answer (spec 12)."""
        if self.store is not None:
            self.store.append({"idem": entry})
        self.state.idem[(entry["caller"], entry["key"])] = entry

    def reset(self, body):
        state = make_state(body)          # raises before anything is replaced
        if self.store is not None:
            self.store.replace({"op": {"op": "reset", "body": body}})
        self.state = state

    def guarded(self, caller, headers, path, body, run):
        """Spec 12: a key's first answer is replayed; a different body or path is reuse."""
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
        parts = [part for part in path.split("/") if part]
        if parts == ["health"]:
            if method != "GET":
                refuse(405, "method_not_allowed", "use GET")
            return 200, {"status": "ok"}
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
        if method == "GET" and parts == ["dashboard"]:
            return 200, DASHBOARD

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
            return self.get_deployment(caller, self.path_id(parts[1]), query)
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "changes":
            self.need(caller, (OPS,))
            return self.post_changes(caller, headers, self.path_id(parts[1]), raw)
        if method == "GET" and parts == ["exposures"]:
            self.need(caller, (OPS, TEAM))
            return self.get_exposures(caller, query)
        if method == "GET" and parts == ["summary"]:
            self.need(caller, (OPS,))
            return self.get_summary(query)
        if method == "POST" and parts == ["plans"]:
            self.need(caller, (OPS,))
            return self.post_plans(caller, headers, self.json_body(raw))
        if method == "POST" and parts == ["yanks"]:
            self.need(caller, (FEED,))
            return self.post_yanks(caller, headers, self.json_body(raw))
        if method == "POST" and parts == ["freezes"]:
            self.need(caller, (TEAM, OPS))
            return self.post_freezes(caller, headers, self.json_body(raw))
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
        """A document from which this service's whole state can be restored (spec 13)."""
        state = self.state
        return {
            "service": "exposure-stage3",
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
                 "runs": [[eco, package, text]
                          for (eco, package), text in sorted(deployment.runs.items())],
                 "last_scan_day": deployment.last_scan_day,
                 "scans": [[day, [[eco, package, text]
                                  for (eco, package), text in sorted(found.items())]]
                           for day, found in deployment.scans]}
                for deployment in state.deployments.values()],
            "releases": [[eco, package, released["text"], released["day"],
                          shown_requires(released.get("requires", []))]
                         for (eco, package), versions in sorted(state.releases.items())
                         for _at, released in sorted(versions.items())],
            "advisories": [public_advisory(record) for record in state.advisories.values()],
            "exposures": [[deployment_id, advisory_id, exposure["ecosystem"],
                           exposure["package"], exposure["version"],
                           exposure["opened_day"], exposure["fix_by"]]
                          for (deployment_id, advisory_id), exposure
                          in state.exposures.items()],
            "history": [[deployment_id, advisory_id, segment["ecosystem"],
                         segment["package"], segment["from"], segment["to"],
                         segment["opened"], segment["due"], segment["version"]]
                        for (deployment_id, advisory_id), segments
                        in sorted(state.history.items()) for segment in segments],
            "plans": list(state.plans.values()),
            "yanks": [[eco, package, text, day]
                      for (eco, package), found in sorted(state.yanked.items())
                      for _at, text in sorted(found.items())],
            "freezes": [[deployment_id, start, until, day]
                        for deployment_id, start, until, day in state.freezes],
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
        body_object(body, ("package", "version", "day"), ("ecosystem", "requires"))
        ecosystem = an_ecosystem(body.get("ecosystem"))
        package = a_package(body["package"])
        at = a_version(body["version"], ecosystem)
        text = body["version"]
        day = a_day(body["day"])
        requires = a_requires(body.get("requires", []), ecosystem, package)
        key = (ecosystem, package)

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            if at in state.releases.get(key, {}):
                refuse(409, "already_released", "that version is already released")
            record = {"ecosystem": ecosystem, "package": package, "version": text, "day": day,
                      "requires": shown_requires(requires)}
            return ({"op": "release", "ecosystem": ecosystem, "package": package,
                     "version": text, "day": day, "requires": shown_requires(requires)},
                    201, {"release": record})

        return self.guarded(caller, headers, "/releases", body, run)

    # ---- advisories (spec 7) ------------------------------------------------------------

    def post_advisories(self, caller, headers, body):
        body_object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"),
                    ("ecosystem",))
        ecosystem = an_ecosystem(body.get("ecosystem"))
        advisory_id = an_id(body["advisory_id"], "advisory_id")
        package = a_package(body["package"])
        ranges = a_ranges(body["ranges"], ecosystem)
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
                "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
                "ranges": ranges, "severity": severity, "likelihood": likelihood,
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

    def get_deployment(self, caller, deployment_id, query):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None:
            refuse(404, "not_found", "no such deployment")
        if caller[0] == TEAM and caller[1] != deployment.team_id:
            refuse(404, "not_found", "no such deployment")
        as_of = query.get("as_of")
        if as_of:
            return 200, {"deployment": self.deployment_json(
                deployment, self.as_of_day(as_of[0]))}
        return 200, {"deployment": self.deployment_json(deployment)}

    @staticmethod
    def deployment_json(deployment, day=None):
        if day is None:
            criticality, windows = deployment.criticality, list(deployment.windows)
            runs, last_scan = deployment.runs, deployment.last_scan_day
        else:
            criticality, windows = deployment.criticality_on(day), deployment.windows_on(day)
            runs = deployment.runs_on(day)
            last_scan = max((when for when, _found in deployment.scans if when <= day),
                            default=None)
        return {
            "deployment_id": deployment.deployment_id,
            "team_id": deployment.team_id,
            "criticality": criticality,
            "windows": list(windows),
            "packages": [{"ecosystem": ecosystem, "package": package,
                          "version": runs[(ecosystem, package)]}
                         for ecosystem, package in sorted(runs)],
            "last_scan_day": last_scan,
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
            body_object(entry, ("package", "version"), ("ecosystem",))
            ecosystem = an_ecosystem(entry.get("ecosystem"))
            package = a_package(entry["package"])
            text = entry["version"]
            a_version(text, ecosystem)
            key = (ecosystem, package)
            if key in running:
                refuse(422, "validation_failed", "a package is listed twice")
            running[key] = text
        pairs = [[ecosystem, package, text]
                 for (ecosystem, package), text in sorted(running.items())]

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            for (ecosystem, package), text in running.items():
                if order_of(ecosystem, text) not in state.releases.get(
                        (ecosystem, package), {}):
                    refuse(409, "unknown_release",
                           f"{ecosystem} {package} {text} has not been released")
            answer = self.deployment_json(deployment)
            answer["packages"] = [{"ecosystem": ecosystem, "package": package,
                                   "version": text} for ecosystem, package, text in pairs]
            answer["last_scan_day"] = day
            return ({"op": "scan", "deployment_id": deployment_id, "day": day,
                     "packages": pairs},
                    200, {"deployment": answer})

        return self.guarded(caller, headers, f"/deployments/{deployment_id}/scans",
                            body, run)

    # ---- the exposure list (spec 9) ----------------------------------------------------

    def get_exposures(self, caller, query):
        wanted = self.query_one(query, "deployment_id")
        ecosystem = self.query_one(query, "ecosystem")
        if ecosystem is not None and ecosystem not in ECOSYSTEMS:
            refuse(422, "validation_failed", "ecosystem is not an ecosystem")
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
        as_of_text = query.get("as_of")
        as_of = None
        if as_of_text:
            as_of = self.as_of_day(as_of_text[0])
        state = self.state
        if wanted is not None:
            deployment = state.deployments.get(wanted) if ID_RE.fullmatch(wanted) else None
            if deployment is None:
                refuse(404, "not_found", "no such deployment")
            if caller[0] == TEAM and caller[1] != deployment.team_id:
                refuse(404, "not_found", "no such deployment")
        keys = state.sorted_keys() if as_of is None else state.history_keys()
        start = bisect.bisect_left(keys, (wanted, "")) if wanted is not None else 0
        if after is not None:
            start = max(start, bisect.bisect_right(keys, after))
        if as_of is not None:
            return 200, self.past_exposures(caller, keys, start, as_of, wanted,
                                           ecosystem, after, limit)
        rows, shown_via = [], {}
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
            if ecosystem is not None and exposure["ecosystem"] != ecosystem:
                continue
            advisory = state.advisories[advisory_id]
            found = shown_via.get(deployment_id)
            if found is None:
                found = via_map(state, deployment)
                shown_via[deployment_id] = found
            rows.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "ecosystem": exposure["ecosystem"],
                "package": exposure["package"],
                "version": exposure["version"],
                "via": found.get((exposure["ecosystem"], exposure["package"]), []),
                "opened_day": exposure["opened_day"],
                "fix_by": exposure["fix_by"],
                "exploited": advisory["exploited_day"] is not None,
                "overdue": state.accepted > exposure["fix_by"],
            })
            if len(rows) > limit:
                break
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    def past_exposures(self, caller, keys, start, as_of, wanted, ecosystem, after, limit):
        """The exposure list as it stood at the end of day `as_of` (stage 3)."""
        state = self.state
        still_open = state.open_at(as_of)
        rows, shown_via = [], {}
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
            segment = still_open.get(key)
            if segment is None:
                continue
            if ecosystem is not None and segment["ecosystem"] != ecosystem:
                continue
            advisory = state.advisories[advisory_id]
            found = shown_via.get(deployment_id)
            if found is None:
                found = vias_from(state, deployment.runs_on(as_of))
                shown_via[deployment_id] = found
            rows.append({
                "deployment_id": deployment_id,
                "advisory_id": advisory_id,
                "ecosystem": segment["ecosystem"],
                "package": segment["package"],
                "version": segment["version"],
                "via": found.get((segment["ecosystem"], segment["package"]), []),
                "opened_day": segment["opened"],
                "fix_by": segment["due"],
                "exploited": advisory["exploited_day"] is not None
                and advisory["exploited_day"] <= as_of,
                "overdue": as_of > segment["due"],
            })
            if len(rows) > limit:
                break
        return {"exposures": rows[:limit], "has_more": len(rows) > limit}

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

    # ---- yanked releases (stage 2) ------------------------------------------------------

    def post_yanks(self, caller, headers, body):
        body_object(body, ("package", "version", "day"), ("ecosystem",))
        ecosystem = an_ecosystem(body.get("ecosystem"))
        package = a_package(body["package"])
        at = a_version(body["version"], ecosystem)
        day = a_day(body["day"])
        key = (ecosystem, package)

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            released = state.releases.get(key, {}).get(at)
            if released is None:
                refuse(409, "unknown_release",
                       f"{ecosystem} {package} {body['version']} has not been released")
            if at in state.yanked.get(key, {}):
                refuse(409, "already_yanked", "that release is already yanked")
            text = released["text"]
            answer = {"yank": {"ecosystem": ecosystem, "package": package,
                               "version": text, "day": day}}
            return ({"op": "yank", "ecosystem": ecosystem, "package": package,
                     "version": text, "day": day}, 200, answer)

        return self.guarded(caller, headers, "/yanks", body, run)

    # ---- freezes (stage 2) --------------------------------------------------------------

    def post_freezes(self, caller, headers, body):
        body_object(body, ("deployment_id", "from", "until", "day"))
        deployment_id = an_id(body["deployment_id"], "deployment_id")
        start = a_day(body["from"], "from")
        until = a_day(body["until"], "until")
        day = a_day(body["day"])
        if start < day:
            refuse(422, "validation_failed", "from is before the freeze's day")
        if until < start:
            refuse(422, "validation_failed", "until is before from")
        answer = {"freeze": {"deployment_id": deployment_id, "from": start,
                             "until": until, "day": day}}

        def run():
            state = self.state
            if day < state.accepted:
                refuse(409, "stale_time", "day is behind the highest accepted day")
            deployment = state.deployments.get(deployment_id)
            if deployment is None:
                refuse(404, "not_found", "no such deployment")
            if caller[0] == TEAM and caller[1] != deployment.team_id:
                refuse(404, "not_found", "no such deployment")
            return ({"op": "freeze", "deployment_id": deployment_id, "start": start,
                     "until": until, "day": day}, 201, answer)

        return self.guarded(caller, headers, "/freezes", body, run)

    def make_plan(self, day, slots, node_budget=None):
        """The policy of spec "A starting policy", with rule 3 of stage 3 and slots as
        "Plans" counts them.

        Exposures are walked by weight, lower ids first on a tie. An upgrade is added only
        when the deployment's upgrades carried out together leave every requirement of an
        upgraded package, and every requirement on one, holding; the version is the oldest
        closing one that rule 3 allows. A walk that adds nothing takes the first exposure a
        set of one deployment's upgrades would close, adds the fewest upgrades found, and
        walks again, so rule 4 never finds a set the plan left unused.
        """
        state = self.state
        if slots <= 0:
            return {"day": day, "slots": slots, "upgrades": []}
        frozen = state.frozen_on(day)
        weekday = day % 7
        ladders = {}          # key -> (non-yanked orders sorted, release records)
        edges = {}            # deployment id -> requirements of what it runs
        inward = {}           # deployment id -> package -> requirements on it

        def ladder(key):
            found = ladders.get(key)
            if found is None:
                versions = state.releases.get(key, {})
                gone = state.yanked.get(key, {})
                found = ([at for at in sorted(versions) if at not in gone], versions)
                ladders[key] = found
            return found

        def needs_at(key, at):
            record = state.releases.get(key, {}).get(at)
            return () if record is None else record.get("requires", ())

        def edges_for(deployment):
            found = edges.get(deployment.deployment_id)
            if found is None:
                found = []
                for key, text in deployment.runs.items():
                    at = order_of(key[0], text)
                    for one in needs_at(key, at):
                        found.append((key, (key[0], one["package"]),
                                      one["low"], one["high"]))
                edges[deployment.deployment_id] = found
            return found

        def inward_for(deployment):
            """For each package, the requirements on it from the versions now running."""
            found = inward.get(deployment.deployment_id)
            if found is None:
                found = {}
                for holder, dep_key, low, high in edges_for(deployment):
                    found.setdefault(dep_key, []).append((holder, low, high))
                inward[deployment.deployment_id] = found
            return found

        def holds(at, low, high):
            return (low is None or at >= low) and (high is None or at < high)

        def closing_orders(key, running_at, ranges):
            """The released, non-yanked orders above `running_at` outside every range."""
            found, _versions = ladder(key)
            index = bisect.bisect_right(found, running_at)
            out = []
            while index < len(found):
                at = found[index]
                if not any(holds(at, one["low"], one["high"]) for one in ranges):
                    out.append(at)
                    index += 1
                    continue
                escape = None
                for one in ranges:
                    if holds(at, one["low"], one["high"]) and one["high"] is not None \
                            and (escape is None or one["high"] < escape):
                        escape = one["high"]
                if escape is None:
                    break
                index = bisect.bisect_left(found, escape, index)
            return out

        used = set()          # the slot keys the plan already takes
        upgrades = {}         # (deployment_id, key) -> order
        moved_by = {}         # deployment_id -> {key: order}
        stamp = {}            # deployment_id -> how many times the plan has moved it
        tried = {}            # a ranked row's index -> the stamp it was last tried at

        def affordable(key, at):
            if key[0] == "plain":
                return len(used) < slots
            return (key[0], key[1], at) in used or len(used) < slots

        def take(deployment_id, key, at):
            if key[0] == "plain":
                used.add(("plain", deployment_id, key, at))
            else:
                used.add((key[0], key[1], at))
            upgrades[(deployment_id, key)] = at
            moved_by.setdefault(deployment_id, {})[key] = at
            stamp[deployment_id] = stamp.get(deployment_id, 0) + 1

        def moved_of(deployment_id):
            return moved_by.get(deployment_id, {})

        def effective(moved, deployment, key):
            at = moved.get(key)
            if at is not None:
                return at
            text = deployment.runs.get(key)
            return None if text is None else order_of(key[0], text)

        def violation(deployment, moved):
            """The first requirement of or on an upgraded package that does not hold once
            `moved`'s upgrades are carried out, or None (rule 3, third sentence)."""
            for holder, at in moved.items():
                for one in needs_at(holder, at):
                    dep_key = (holder[0], one["package"])
                    found = effective(moved, deployment, dep_key)
                    if found is None or not holds(found, one["low"], one["high"]):
                        return holder, dep_key, one["low"], one["high"]
            for dep_key in moved:
                for holder, low, high in inward_for(deployment).get(dep_key, ()):
                    if holder in moved:
                        continue
                    found = effective(moved, deployment, dep_key)
                    if found is None or not holds(found, low, high):
                        return holder, dep_key, low, high
            return None

        def consistent(deployment, moved):
            return violation(deployment, moved) is None

        criticality = {deployment_id: deployment.criticality_on(day)
                       for deployment_id, deployment in state.deployments.items()}
        ranked = []
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            deployment = state.deployments[deployment_id]
            if weekday not in deployment.windows or deployment_id in frozen:
                continue
            key = (exposure["ecosystem"], exposure["package"])
            running = deployment.runs.get(key)
            if running is None:
                continue
            running_at = order_of(key[0], running)
            ranges = state.advisories[advisory_id]["ranges"]
            if not closing_orders(key, running_at, ranges):
                continue
            advisory = state.advisories[advisory_id]
            exploited = advisory["exploited_day"] is not None \
                and advisory["exploited_day"] <= day
            weight = (criticality[deployment_id] * advisory["severity"]
                      * (10 if exploited else 1) * (5 if day > exposure["fix_by"] else 1))
            ranked.append(((-weight, deployment_id, advisory_id), key, running_at,
                           closing_orders(key, running_at, ranges)))
        ranked.sort(key=lambda row: row[0])

        def try_add(deployment, key, closers):
            for at in closers:
                if not affordable(key, at):
                    continue      # a later closer may share a slot the plan already takes
                if consistent(deployment, {**moved_of(deployment.deployment_id), key: at}):
                    take(deployment.deployment_id, key, at)
                    return True
            return False

        def walk():
            """Add upgrades in the policy's one global order: every open exposure the
            deployment's windows include and some rule-3-allowed version would close, by
            weight, then lower deployment_id, then lower advisory_id. A row is tried again
            only after its deployment's upgrades change, which is the policy's re-walk."""
            while True:
                added = False
                for index, (_rank, key, _running_at, closers) in enumerate(ranked):
                    deployment_id = _rank[1]
                    if (deployment_id, key) in upgrades:
                        continue
                    if tried.get(index) == stamp.get(deployment_id, 0):
                        continue
                    tried[index] = stamp.get(deployment_id, 0)
                    if try_add(state.deployments[deployment_id], key, closers):
                        added = True
                if not added:
                    return

        walk()

        above_cache = {}
        safe_cache = {}
        search_purse = {"nodes": 0, "cap": node_budget or RULE_FOUR_NODES, "spent": False}
        fill_purse = {"nodes": 0, "cap": FILL_NODES, "spent": False}

        def above(deployment, key):
            """The released, non-yanked orders above the version the deployment runs."""
            found = above_cache.get((deployment.deployment_id, key))
            if found is None:
                if key not in deployment.runs:
                    found = ()
                else:
                    base = order_of(key[0], deployment.runs[key])
                    orders, _versions = ladder(key)
                    found = tuple(orders[bisect.bisect_right(orders, base):])
                above_cache[(deployment.deployment_id, key)] = found
            return found

        def newer(deployment, key):
            if key in moved_of(deployment.deployment_id):
                return ()
            return above(deployment, key)

        def covered(key, at):
            """Whether a known advisory's range covers `at` (an upgrade would open an
            exposure)."""
            found = safe_cache.get((key, at))
            if found is None:
                found = any(holds(at, one["low"], one["high"])
                            for advisory_id in state.by_package.get(key, ())
                            for one in state.advisories[advisory_id]["ranges"])
                safe_cache[(key, at)] = found
            return found

        def requirement_on(holder, at, dep_key):
            """The requirement `holder`'s release at `at` puts on `dep_key`, or None."""
            record = state.releases.get(holder, {}).get(at)
            if record is None:
                return None
            for one in record.get("requires", ()):
                if (holder[0], one["package"]) == dep_key:
                    return one["low"], one["high"]
            return None

        def satisfiable(deployment, dep_key, low, high):
            """Whether some released, non-yanked version newer than the one the deployment
            runs lies in [low, high): the only versions rule 3 lets a plan move to."""
            if dep_key not in deployment.runs:
                return False
            orders, _versions = ladder(dep_key)
            index = bisect.bisect_right(
                orders, order_of(dep_key[0], deployment.runs[dep_key]))
            if low is not None:
                index = max(index, bisect.bisect_left(orders, low))
            return index < len(orders) and (high is None or orders[index] < high)

        def priced(chosen):
            return sum(1 if key[0] == "plain"
                       else (key[0], key[1], at) not in used
                       for key, at in chosen.items())

        dead = {}             # deployment -> requirements no choice can ever satisfy

        def repair(deployment, seed, seen, cap, purse):
            """A set of upgrades, starting from `seed`, that rule 3 allows the plan to add
            together, or None. Bounded: `cap` states for this call and the plan's shared
            node budget, so a hostile requirement graph cannot run the plan long."""
            local = [0]

            def step(chosen):
                if purse["spent"]:
                    return None
                purse["nodes"] += 1
                if purse["nodes"] > purse["cap"]:
                    purse["spent"] = True
                    return None
                local[0] += 1
                if local[0] > cap:
                    return None
                mark = frozenset(chosen.items())
                if mark in seen:
                    return None
                seen.add(mark)
                if len(used) + priced(chosen) > slots:
                    return None
                trial = {**moved_of(deployment.deployment_id), **chosen}
                problem = violation(deployment, trial)
                if problem is None:
                    return chosen
                holder, dep_key, low, high = problem
                at_holder = effective(trial, deployment, holder)
                mark = (holder, at_holder, dep_key, low, high)
                known = dead.setdefault(deployment.deployment_id, set())
                if mark in known:
                    return None
                # A requirement no released version can satisfy is dead: moving the required
                # package cannot mend it, and a newer holder that still asks the impossible
                # is no better. Recording that keeps a deep infeasible chain cheap.
                options = [(dep_key, at) for at in newer(deployment, dep_key)
                           if dep_key not in chosen and holds(at, low, high)]
                movable = holder not in chosen
                if movable:
                    for at in newer(deployment, holder):
                        wanted = requirement_on(holder, at, dep_key)
                        if wanted is None or satisfiable(deployment, dep_key,
                                                         wanted[0], wanted[1]):
                            options.append((holder, at))
                if not options:
                    if movable:
                        known.add(mark)
                    return None
                for package_key, at in options:
                    got = step({**chosen, package_key: at})
                    if got is not None:
                        return got
                return None

            return step(seed)

        def close_set(deployment, key, closers):
            """The fewest upgrades of `deployment` that rule 3 lets the plan add together
            and that close the exposure, or None."""
            for at in closers:
                if not affordable(key, at):
                    continue
                if search_purse["spent"]:
                    return None
                got = repair(deployment, {key: at}, set(), RULE_FOUR_SET_NODES,
                             search_purse)
                if got is not None:
                    return got
            return None

        failures = set()      # a set search that failed stays failed: the plan only grows
        while not search_purse["spent"]:
            progress = False
            for _rank, key, _running_at, closers in ranked:
                deployment_id = _rank[1]
                if (deployment_id, key) in upgrades:
                    continue
                deployment = state.deployments[deployment_id]
                # each advisory's row is its own search: the same package can have
                # different closing versions for different advisories
                mark = (deployment_id, key, _rank[2],
                        frozenset(moved_of(deployment_id).items()))
                if mark in failures:
                    continue
                found = close_set(deployment, key, closers)
                if not found:
                    failures.add(mark)
                    continue
                for package_key, at in found.items():
                    take(deployment_id, package_key, at)
                walk()
                progress = True
                break
            if not progress:
                break

        if search_purse["spent"] and len(used) < slots:
            # The exact rule-4 search hit its budget, so the plan cannot claim that no set
            # is left. Spend the remaining slots on upgrades rule 3 allows anyway, oldest
            # version outside every known advisory range first: a plan that uses `slots`
            # never makes rule 4 ask the question. Each call is bounded like the search.
            for deployment_id in sorted(state.deployments):
                if len(used) >= slots or fill_purse["spent"]:
                    break
                deployment = state.deployments[deployment_id]
                if weekday not in deployment.windows or deployment_id in frozen:
                    continue
                for key in sorted(deployment.runs):
                    if len(used) >= slots or fill_purse["spent"]:
                        break
                    if (deployment_id, key) in upgrades:
                        continue
                    choices = sorted(above(deployment, key),
                                     key=lambda at: (covered(key, at), at))[:4]
                    for at in choices:
                        if not affordable(key, at):
                            break
                        got = repair(deployment, {key: at}, set(),
                                     RULE_FOUR_SET_NODES, fill_purse)
                        if got is not None:
                            for package_key, target in got.items():
                                take(deployment_id, package_key, target)
                            break

        answer = []
        for (deployment_id, key), at in sorted(upgrades.items()):
            record = state.releases.get(key, {}).get(at)
            if record is None:
                continue
            answer.append({"deployment_id": deployment_id, "ecosystem": key[0],
                           "package": key[1], "version": record["text"]})
        return {"day": day, "slots": slots, "upgrades": answer}

    def criticality(self, deployment_id, day):
        return self.state.deployments[deployment_id].criticality_on(day)

    def weight(self, deployment_id, advisory_id, fix, day):
        """An open exposure's weight on `day` (spec 11)."""
        advisory = self.state.advisories[advisory_id]
        exploited = advisory["exploited_day"] is not None \
            and advisory["exploited_day"] <= day
        return (self.criticality(deployment_id, day) * advisory["severity"]
                * (10 if exploited else 1) * (5 if day > fix else 1))

    # ---- summary (spec 11) -------------------------------------------------------------

    def get_summary(self, query):
        state = self.state
        as_of = query.get("as_of")
        if as_of:
            return 200, self.summary_at(self.as_of_day(as_of[0]))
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

    def summary_at(self, day):
        """The summary as it stood at the end of `day` (stage 3, Reading the past)."""
        state = self.state
        still_open = state.open_at(day)
        criticality = {deployment_id: deployment.criticality_on(day)
                       for deployment_id, deployment in state.deployments.items()}
        overdue = exploited_open = risk = 0
        for (deployment_id, advisory_id), segment in still_open.items():
            advisory = state.advisories[advisory_id]
            if day > segment["due"]:
                overdue += 1
            exploited = advisory["exploited_day"] is not None \
                and advisory["exploited_day"] <= day
            if exploited:
                exploited_open += 1
            risk += (criticality[deployment_id] * advisory["severity"]
                     * (10 if exploited else 1) * (5 if day > segment["due"] else 1))
        return {"day": day, "open_exposures": len(still_open), "overdue": overdue,
                "exploited_open": exploited_open, "risk": risk}

    def as_of_day(self, text):
        """A day `as_of` may name: 0 to the highest accepted day, and no earlier than an
        import's floor (stage 3, Reading the past)."""
        state = self.state
        if not isinstance(text, str) or not DAY_RE.fullmatch(text):
            refuse(422, "validation_failed", "as_of must be a day")
        day = int(text)
        if day > state.accepted:
            refuse(422, "validation_failed", "as_of is after the highest accepted day")
        if state.floor is not None and day < state.floor:
            refuse(422, "validation_failed",
                   "as_of is before the latest day this service imported")
        return day


# --- HTTP --------------------------------------------------------------------------------

DASHBOARD = """<!doctype html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width, initial-scale=1">
<title>Exposure dashboard</title>
<style>
  :root { color-scheme: light; font-family: system-ui, sans-serif; }
  body { margin: 2rem; color: #17202a; }
  h1 { font-size: 1.4rem; margin: 0 0 1rem; }
  .bar { display: flex; gap: .75rem; align-items: end; flex-wrap: wrap; margin-bottom: 1rem; }
  label { display: flex; flex-direction: column; gap: .25rem; font-size: .8rem; }
  input, select, button { font: inherit; padding: .35rem .5rem; }
  button { cursor: pointer; }
  #dashboard-error { color: #a02525; font-weight: 600; margin: .5rem 0 1rem; }
  table { border-collapse: collapse; width: 100%; font-size: .9rem; }
  th, td { text-align: left; border-bottom: 1px solid #dde3ea; padding: .35rem .5rem; }
  #fleet dl { display: grid; grid-template-columns: repeat(5, minmax(0, 1fr)); gap: .5rem; }
  #fleet dt { font-size: .75rem; color: #5b6b7c; }
  #fleet dd { margin: 0 0 .75rem; font-size: 1.15rem; font-variant-numeric: tabular-nums; }
</style>
</head>
<body>
<h1>Exposure</h1>
<div class="bar">
  <label>Ops token
    <input data-testid="dashboard-token" type="password" autocomplete="off">
  </label>
  <button data-testid="dashboard-open" type="button">Open</button>
  <button data-testid="dashboard-refresh" type="button">Refresh</button>
  <label>Ecosystem
    <select data-testid="exposures-ecosystem">
      <option value="">every ecosystem</option>
      <option value="plain">plain</option>
      <option value="wren">wren</option>
      <option value="heron">heron</option>
      <option value="crane">crane</option>
    </select>
  </label>
</div>
<p data-testid="dashboard-error" id="dashboard-error" hidden></p>
<section id="fleet" hidden>
  <dl>
    <div><dt>Day</dt><dd data-testid="summary-day"></dd></div>
    <div><dt>Open exposures</dt><dd data-testid="summary-open-exposures"></dd></div>
    <div><dt>Overdue</dt><dd data-testid="summary-overdue"></dd></div>
    <div><dt>Exploited open</dt><dd data-testid="summary-exploited-open"></dd></div>
    <div><dt>Risk</dt><dd data-testid="summary-risk"></dd></div>
  </dl>
  <table>
    <thead>
      <tr><th>Deployment / advisory</th><th>Package</th><th>Version</th>
          <th>Fix by</th><th>State</th></tr>
    </thead>
    <tbody data-testid="exposures"></tbody>
  </table>
</section>
<script>
(function () {
  "use strict";
  var token = document.querySelector('[data-testid="dashboard-token"]');
  var open = document.querySelector('[data-testid="dashboard-open"]');
  var refresh = document.querySelector('[data-testid="dashboard-refresh"]');
  var filter = document.querySelector('[data-testid="exposures-ecosystem"]');
  var error = document.getElementById("dashboard-error");
  var fleet = document.getElementById("fleet");
  var rows = document.querySelector('[data-testid="exposures"]');
  var opened = false;

  function fail(message) {
    error.textContent = message;
    error.hidden = false;
    fleet.hidden = true;
    opened = false;
  }

  function cell(row, suffix, text) {
    var td = document.createElement("td");
    var span = document.createElement("span");
    span.setAttribute("data-testid", suffix);
    span.textContent = text;
    td.appendChild(span);
    row.appendChild(td);
  }

  function draw(summary, exposures) {
    var numbers = {
      "summary-day": summary.day,
      "summary-open-exposures": summary.open_exposures,
      "summary-overdue": summary.overdue,
      "summary-exploited-open": summary.exploited_open,
      "summary-risk": summary.risk
    };
    Object.keys(numbers).forEach(function (name) {
      document.querySelector('[data-testid="' + name + '"]').textContent =
        String(numbers[name]);
    });
    rows.textContent = "";
    exposures.forEach(function (exposure) {
      var id = exposure.deployment_id + "/" + exposure.advisory_id;
      var row = document.createElement("tr");
      row.setAttribute("data-testid", "exposure-" + id);
      row.setAttribute("data-state", exposure.exploited ? "exploited"
        : exposure.overdue ? "overdue" : "open");
      cell(row, "exposure-" + id + "-package",
           exposure.ecosystem + " " + exposure.package);
      cell(row, "exposure-" + id + "-version", exposure.version);
      cell(row, "exposure-" + id + "-due", String(exposure.fix_by));
      cell(row, "exposure-" + id + "-state", exposure.exploited ? "exploited"
        : exposure.overdue ? "overdue" : "open");
      rows.appendChild(row);
    });
  }

  function load() {
    var header = {Authorization: "Bearer " + token.value.trim()};
    return fetch("/summary", {headers: header})
      .then(function (response) {
        if (!response.ok) {
          throw new Error("The token is not the ops token.");
        }
        return response.json();
      })
      .then(function (summary) {
        var query = "?limit=50";
        if (filter.value) {
          query += "&ecosystem=" + encodeURIComponent(filter.value);
        }
        return fetch("/exposures" + query, {headers: header})
          .then(function (response) {
            if (!response.ok) {
              throw new Error("The token is not the ops token.");
            }
            return response.json();
          })
          .then(function (page) {
            draw(summary, page.exposures);
            error.hidden = true;
            fleet.hidden = false;
            opened = true;
          });
      })
      .catch(function (problem) {
        fail(problem.message || "The fleet could not be read.");
      });
  }

  open.addEventListener("click", load);
  refresh.addEventListener("click", function () {
    if (token.value.trim()) { load(); }
  });
  filter.addEventListener("change", function () {
    if (opened) { load(); }
  });
}());
</script>
</body>
</html>
"""


class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure/2.0"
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
            status, payload = APP.dispatch(method, parsed.path,
                                           parse_qs(parsed.query, keep_blank_values=True),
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
        if isinstance(payload, str):
            body = payload.encode("utf-8")
            kind = "text/html; charset=utf-8"
        else:
            body = b"" if payload is None else json.dumps(payload).encode("utf-8")
            kind = "application/json"
        reason = self.responses.get(status, ("",))[0]
        head = f"HTTP/1.1 {status} {reason}\r\n"
        if payload is not None:
            head += f"Content-Type: {kind}\r\n"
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
