#!/usr/bin/env python3
"""Exposure, stage 1 - the HTTP API.

Tracks what each deployment runs, which published advisories that software is exposed to,
and which upgrades to put on each day's patch plan. Standard library only; no outbound
network is needed at run time.
"""

from __future__ import annotations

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


def fix_by(opened_day, severity):
    """An exposure's fix-by day (spec 9)."""
    return opened_day + next(days for floor, days in FIX_DAYS if severity >= floor)


# --- state -------------------------------------------------------------------------------

class Deployment:
    """One deployment: its team, its settings by day, and what its latest scan reported."""

    def __init__(self, deployment_id, team_id, criticality, windows):
        self.deployment_id = deployment_id
        self.team_id = team_id
        self.settings = [(0, criticality, list(windows))]   # [(day, criticality, windows)]
        self.runs = {}                                      # package -> version text
        self.last_scan_day = None
        self.scans = []                                     # [(day, {package: version})]

    @property
    def criticality(self):
        return self.settings[-1][1]

    @property
    def windows(self):
        return self.settings[-1][2]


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


class App:
    """The whole service behind one lock: every call sees the state its predecessors left."""

    def __init__(self):
        self.lock = threading.RLock()
        self.state = State()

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
            return self.post_tokens(caller, self.json_body(raw))
        if method == "POST" and parts == ["releases"]:
            self.need(caller, (FEED,))
            return self.post_releases(self.json_body(raw))
        if method == "POST" and parts == ["advisories"]:
            self.need(caller, (FEED,))
            return self.post_advisories(self.json_body(raw))
        if method == "GET" and len(parts) == 2 and parts[0] == "advisories":
            self.need(caller, (OPS,))
            return self.get_advisory(self.path_id(parts[1]))
        if method == "POST" and len(parts) == 3 and parts[0] == "advisories" \
                and parts[2] == "exploited":
            self.need(caller, (FEED,))
            return self.post_exploited(self.path_id(parts[1]), self.json_body(raw))
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "scans":
            self.need(caller, (SCANNER,))
            return self.post_scan(self.path_id(parts[1]), self.json_body(raw))
        if method == "GET" and len(parts) == 2 and parts[0] == "deployments":
            self.need(caller, (OPS, TEAM))
            return self.get_deployment(caller, self.path_id(parts[1]))
        if method == "POST" and len(parts) == 3 and parts[0] == "deployments" \
                and parts[2] == "changes":
            self.need(caller, (OPS,))
            return self.post_changes(self.path_id(parts[1]), self.json_body(raw))
        if method == "GET" and parts == ["exposures"]:
            self.need(caller, (OPS, TEAM))
            return self.get_exposures(caller, query)
        if method == "GET" and parts == ["summary"]:
            self.need(caller, (OPS,))
            return self.get_summary()
        if method == "POST" and parts == ["plans"]:
            self.need(caller, (OPS,))
            return self.post_plans(self.json_body(raw))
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
            self.state = self.build_state(self.json_body(raw))
            return 204, None
        refuse(404, "not_found", f"no route {method} /{'/'.join(parts)}")

    def build_state(self, body):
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

    # ---- tokens (spec 5) ---------------------------------------------------------------

    def post_tokens(self, caller, body):
        body_object(body, ("token", "day"), ("role", "feed", "scanner", "team_id"))
        targets = [name for name in ("role", "feed", "scanner", "team_id")
                   if name in body]
        if len(targets) != 1:
            refuse(422, "validation_failed", "name exactly one caller")
        token = a_token(body["token"])
        day = a_day(body["day"])
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        choice = targets[0]
        if choice == "team_id":
            team_id = an_id(body["team_id"], "team_id")
            if team_id not in state.teams:
                refuse(404, "not_found", "no such team")
            answer = {"token": {"team_id": team_id, "day": day}}
        elif choice == "role":
            role = body["role"]
            if role not in (FEED, SCANNER):
                refuse(422, "validation_failed", "role must be feed or scanner")
            team_id = None
            answer = {"token": {"role": role, "day": day}}
        else:
            if body[choice] is not True:
                refuse(422, "validation_failed", f"{choice} must be true")
            role = choice
            team_id = None
            answer = {"token": {"role": role, "day": day}}
        if token in state.held:
            refuse(409, "token_taken", "a caller holds or held that token")
        # commit: the new token acts as the caller, the old one is unknown from now on
        if choice == "team_id":
            old = state.teams[team_id]
            state.teams[team_id] = token
            who = (TEAM, team_id)
        else:
            old = next((tok for tok, who in state.tokens.items() if who == (role, None)), None)
            who = (role, None)
        state.tokens.pop(old, None)
        state.tokens[token] = who
        state.held.add(token)
        state.accepted = day
        return 200, answer

    # ---- releases (spec 6) -------------------------------------------------------------

    def post_releases(self, body):
        body_object(body, ("package", "version", "day"))
        package = a_package(body["package"])
        text = body["version"]
        version = a_version(text)
        day = a_day(body["day"])
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        versions = state.releases.get(package)
        if versions is not None and text in versions:
            refuse(409, "already_released", "that version is already released")
        state.releases.setdefault(package, {})[text] = version
        state.accepted = day
        return 201, {"release": {"package": package, "version": text, "day": day}}

    # ---- advisories (spec 7) -----------------------------------------------------------

    def post_advisories(self, body):
        body_object(body, ("advisory_id", "package", "ranges", "severity", "likelihood", "day"))
        advisory_id = an_id(body["advisory_id"], "advisory_id")
        package = a_package(body["package"])
        ranges = a_ranges(body["ranges"])
        severity = an_int(body["severity"], "severity", 0, 100)
        likelihood = an_int(body["likelihood"], "likelihood", 0, 1000)
        day = a_day(body["day"])
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        if advisory_id in state.advisories:
            refuse(409, "already_exists", "that advisory id is known")
        record = {"advisory_id": advisory_id, "package": package, "ranges": ranges,
                  "severity": severity, "likelihood": likelihood,
                  "published_day": day, "exploited_day": None}
        state.advisories[advisory_id] = record
        state.by_package.setdefault(package, []).append(advisory_id)
        for deployment in state.deployments.values():
            running = deployment.runs.get(package)
            if running is not None and inside(state.releases[package][running], ranges):
                self.open_exposure(deployment, advisory_id, running, day)
        state.accepted = day
        return 201, {"advisory": public_advisory(record)}

    def get_advisory(self, advisory_id):
        record = self.state.advisories.get(advisory_id)
        if record is None:
            refuse(404, "not_found", "no such advisory")
        return 200, {"advisory": public_advisory(record)}

    def post_exploited(self, advisory_id, body):
        record = self.state.advisories.get(advisory_id)
        if record is None:
            refuse(404, "not_found", "no such advisory")
        body_object(body, ("day",))
        day = a_day(body["day"])
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        if record["exploited_day"] is not None:
            refuse(409, "already_exploited", "that advisory is already flagged")
        record["exploited_day"] = day
        state.accepted = day
        return 200, {"advisory": public_advisory(record)}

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

    def post_changes(self, deployment_id, body):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None:
            refuse(404, "not_found", "no such deployment")
        body_object(body, ("day",), ("criticality", "windows"))
        if "criticality" not in body and "windows" not in body:
            refuse(422, "validation_failed", "a change needs criticality or windows")
        day = a_day(body["day"])
        criticality = (an_int(body["criticality"], "criticality", 1, 5)
                       if "criticality" in body else deployment.criticality)
        windows = (a_windows(body["windows"]) if "windows" in body
                   else list(deployment.windows))
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        deployment.settings.append((day, criticality, windows))
        state.accepted = day
        return 200, {"deployment": self.deployment_json(deployment)}

    # ---- scans (spec 8) ----------------------------------------------------------------

    def post_scan(self, deployment_id, body):
        deployment = self.state.deployments.get(deployment_id)
        if deployment is None:
            refuse(404, "not_found", "no such deployment")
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
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        for package, text in running.items():
            if text not in state.releases.get(package, ()):
                refuse(409, "unknown_release", f"{package} {text} has not been released")
        deployment.runs = running
        deployment.last_scan_day = day
        deployment.scans.append((day, dict(running)))
        self.refresh_exposures(deployment, day)
        state.accepted = day
        return 200, {"deployment": self.deployment_json(deployment)}

    def refresh_exposures(self, deployment, day):
        """Open and close a deployment's exposures from what its latest scan reported."""
        state = self.state
        holding = {}
        for package, text in deployment.runs.items():
            versions = state.releases.get(package, {})
            version = versions.get(text)
            if version is None:
                continue
            for advisory_id in state.by_package.get(package, ()):
                if inside(version, state.advisories[advisory_id]["ranges"]):
                    holding[advisory_id] = (package, text)
        for key in [one for one in state.exposures
                    if one[0] == deployment.deployment_id and one[1] not in holding]:
            del state.exposures[key]
        for advisory_id, (_package, text) in holding.items():
            self.open_exposure(deployment, advisory_id, text, day)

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
        rows = []
        for key in sorted(state.exposures):
            deployment_id, advisory_id = key
            deployment = state.deployments.get(deployment_id)
            if deployment is None:
                continue
            if wanted is not None and deployment_id != wanted:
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
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    @staticmethod
    def query_one(query, name):
        """A query parameter's first value; an empty one counts as absent."""
        values = query.get(name)
        if not values or values[0] == "":
            return None
        return values[0]

    # ---- plans (spec 10) ---------------------------------------------------------------

    def post_plans(self, body):
        body_object(body, ("day", "slots"))
        day = a_day(body["day"])
        slots = an_int(body["slots"], "slots", 0, 1000)
        state = self.state
        if day < state.accepted:
            refuse(409, "stale_time", "day is behind the highest accepted day")
        if day in state.plans:
            refuse(409, "already_planned", "that day already has a plan")
        plan = self.make_plan(day, slots)
        state.plans[day] = plan
        state.accepted = day
        return 201, {"plan": plan}

    def make_plan(self, day, slots):
        """Rules 3 and 4 of spec 1: the upgrades that close the most weight per slot."""
        state = self.state
        groups = {}   # (deployment, package) -> [(advisory, running version)]
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            deployment = state.deployments[deployment_id]
            if day % 7 not in deployment.windows:
                continue
            groups.setdefault((deployment_id, exposure["package"]), []).append(
                (advisory_id, exposure["fix_by"]))
        candidates = []
        for (deployment_id, package), held in groups.items():
            deployment = state.deployments[deployment_id]
            running = deployment.runs.get(package)
            if running is None:
                continue
            versions = state.releases.get(package, {})
            current = versions.get(running)
            if current is None:
                continue
            held_ids = {advisory_id for advisory_id, _fix in held}
            best = None
            for text, version in versions.items():
                if version <= current:
                    continue
                closed = sum(self.weight(deployment_id, advisory_id, fix, day)
                             for advisory_id, fix in held
                             if not inside(version, state.advisories[advisory_id]["ranges"]))
                if not closed:
                    continue
                opened = sum(self.opening_weight(deployment_id, advisory_id, day)
                             for advisory_id in state.by_package.get(package, ())
                             if advisory_id not in held_ids
                             and inside(version, state.advisories[advisory_id]["ranges"]))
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
        deployment = self.state.deployments[deployment_id]
        return [criticality for when, criticality, _windows in deployment.settings
                if when <= day][-1]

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
        day = state.accepted
        overdue = exploited_open = risk = 0
        for (deployment_id, advisory_id), exposure in state.exposures.items():
            advisory = state.advisories[advisory_id]
            if day > exposure["fix_by"]:
                overdue += 1
            if advisory["exploited_day"] is not None:
                exploited_open += 1
            risk += self.weight(deployment_id, advisory_id, exposure["fix_by"], day)
        return 200, {"day": day, "open_exposures": len(state.exposures),
                     "overdue": overdue, "exploited_open": exploited_open, "risk": risk}

    def open_exposure(self, deployment, advisory_id, version, day):
        """Open (or refresh) one exposure (spec 9)."""
        key = (deployment.deployment_id, advisory_id)
        record = self.state.advisories[advisory_id]
        existing = self.state.exposures.get(key)
        if existing is not None:
            existing["version"] = version
            return
        self.state.exposures[key] = {
            "package": record["package"], "version": version, "opened_day": day,
            "fix_by": fix_by(day, record["severity"]),
        }


# --- HTTP --------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    protocol_version = "HTTP/1.1"
    server_version = "exposure/1.0"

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
        self.send_response(status)
        if payload is not None:
            self.send_header("Content-Type", "application/json")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


APP = App()


def main():
    port = int(os.environ.get("PORT", "8080"))
    server = ThreadingHTTPServer(("0.0.0.0", port), Handler)
    server.daemon_threads = True
    server.request_queue_size = 256
    server.serve_forever()


if __name__ == "__main__":
    main()
