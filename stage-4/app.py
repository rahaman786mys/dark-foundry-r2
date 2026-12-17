"""Exposure, stage 4: the HTTP service of `challenges/exposure/spec/stage-4.md`, which is
stages 1 to 3 carried forward with advisory amendments and withdrawals, exploits found late,
late scans, reads of what was known, accepted risk and a stage-3 import.

One process, a threaded HTTP server, one lock around all state. Every change is appended to
a journal on disk and fsynced before the response is sent, so a container killed without a
graceful shutdown replays to exactly the state its responses promised. Standard library only.
"""
from __future__ import annotations

import json
import os
import re
import gzip
import threading
import hashlib
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from urllib.parse import parse_qs, urlparse

import dashboard
import rules

# The marker an export carries so an import can tell a document this service produced from
# one it did not (§13). A stage-1 export is imported through its own marker (stage 2,
# Upgrades).
FORMAT = "exposure.stage-4"
SCHEMA = 1
STAGE2_FORMAT = "exposure.stage-2"
STAGE1_FORMAT = "exposure.stage-1"
STAGE3_FORMAT = "exposure.stage-3"
# This repository's own exports, oldest first.
CARRIED_STAGES = ("exposure-stage1", "exposure-stage2", "exposure-stage3")

STATUS = {
    "validation_failed": 422,
    "unauthenticated": 401,
    "forbidden": 403,
    "not_found": 404,
    "stale_time": 409,
    "already_released": 409,
    "already_exists": 409,
    "already_exploited": 409,
    "unknown_release": 409,
    "already_yanked": 409,
    "already_planned": 409,
    "token_taken": 409,
    "idempotency_key_reuse": 409,
    "withdrawn": 409,
    "before_publication": 409,
    "not_exposed": 409,
    "internal": 500,
}


class ApiError(Exception):
    """A refusal: `status` and `code` as the spec gives them (§4)."""

    def __init__(self, code: str):
        super().__init__(code)
        self.status = STATUS[code]
        self.code = code


def refuse(code: str):
    """Raise the refusal `code`."""
    raise ApiError(code)


# --- small validators: every one raises validation_failed --------------------------------

def check(ok: bool) -> None:
    """Refuse with validation_failed unless `ok`."""
    if not ok:
        refuse("validation_failed")


def one_int(value) -> int:
    """`value` as an integer (a JSON boolean is not one)."""
    check(isinstance(value, int) and not isinstance(value, bool))
    return value


def one_day(value) -> int:
    """A `day`: an integer 0 or more (§3)."""
    day = one_int(value)
    check(day >= 0)
    return day


def one_criticality(value) -> int:
    """A criticality: an integer 1 to 5 (§4)."""
    number = one_int(value)
    check(1 <= number <= 5)
    return number


def one_windows(value) -> list:
    """A non-empty list of distinct integers 0 to 6 (§4)."""
    check(isinstance(value, list) and bool(value))
    days = [one_int(day) for day in value]
    check(all(0 <= day <= 6 for day in days))
    check(len(set(days)) == len(days))
    return list(days)


def one_version(ecosystem: str, value) -> str:
    """A version of `ecosystem` (stage 2, Versions)."""
    check(rules.is_version(ecosystem, value))
    return value


def one_ecosystem(value) -> str:
    """An ecosystem, defaulted to `plain` when absent by the caller (stage 2, Ecosystems)."""
    check(rules.is_ecosystem(value))
    return value


def one_package(value) -> str:
    """A package name (§3)."""
    check(rules.is_package(value))
    return value


def one_id(value) -> str:
    """An id (§3)."""
    check(rules.is_id(value))
    return value


def one_token(value) -> str:
    """A token: a non-empty string (§4)."""
    check(isinstance(value, str) and bool(value))
    return value


def object_of(value) -> dict:
    """`value` when it is a JSON object."""
    check(isinstance(value, dict))
    return value


def strict(body: dict, names) -> dict:
    """`body` when every field in it is one of `names` (§4, strict objects)."""
    check(set(body) <= set(names))
    return body


def required(body: dict, *names) -> None:
    """Every name is present in `body`."""
    check(all(name in body for name in names))


def parse_json(raw: bytes) -> dict:
    """The JSON object in the request body; anything else is validation_failed (§4)."""
    check(bool(raw))
    try:
        body = json.loads(raw)
    except ValueError:
        refuse("validation_failed")
    return object_of(body)


# --- state --------------------------------------------------------------------------------

def empty_state() -> dict:
    """The state of a service that has never been reset."""
    return {
        "feed": "", "scanner": "", "ops": "",
        "teams": {},        # team_id -> its current token
        "tokens": {},       # token -> principal, "feed" | "scanner" | "ops" | "team:<id>"
        "spent": set(),     # every token a caller has held
        "base": None,       # the reset body the journal started from
        "deployments": {},  # id -> {team_id, criticality, windows, changes [(day,seq,c,w)]}
        "releases": {},     # (ecosystem, package) -> [version] in release order
        "released": {},     # (ecosystem, package) -> {order: version as released}
        "requires": {},     # (ecosystem, package) -> {order: [(dep name, range)]}
        "advisories": {},   # id -> {advisory_id, ..., amendments, withdrawn, amended_day}
        "by_package": {},   # (ecosystem, package) -> [advisory_id]
        "scans": {},        # id -> [{day, seq, packages: {(eco, package): version}}]
        "live": {},         # id -> {advisory_id: {"opened_day": day}} open now
        "exposures": {},    # (deployment_id, advisory_id) -> the open ones, for plans
        "dirty": True,      # the open exposure rows need rebuilding from `live`
        "acceptances": [],  # every acceptance, as it was answered
        "days": [],         # the day of each accepted request, in acceptance order
        "plans": {},        # day -> {day, slots, upgrades}
        "yanks": [],        # every yank, as it was answered
        "yanked": {},       # (ecosystem, package) -> {order of a yanked version}
        "freezes": {},      # deployment_id -> [(from, until)]
        "freeze_log": [],   # every freeze, as it was answered
        "as_of_floor": 0,   # the earliest day a read of the past may name
        "known_floor": 0,   # the earliest `known` day a read may name
        "scan_floor": 0,    # the earliest day a scan may carry (an import raises it)
        "highest": 0,       # the highest day accepted so far (§3)
        "idem": {},         # principal -> {key: {path, raw, norm, status, response}}
        "seq": 0,           # the acceptance order of the last accepted request
    }


def principal_token(state: dict, principal: str) -> str:
    """The token `principal` holds now."""
    if principal.startswith("team:"):
        return state["teams"].get(principal[5:], "")
    return state[principal]


def validate_reset(body: dict) -> dict:
    """A `POST /_test/reset` body (§4), refused with validation_failed when invalid."""
    strict(body, ("teams", "deployments", "feed_token", "scanner_token", "ops_token"))
    required(body, "teams", "deployments", "feed_token", "scanner_token", "ops_token")
    check(isinstance(body["teams"], list))
    check(isinstance(body["deployments"], list))
    teams, tokens = [], set()
    for team in body["teams"]:
        object_of(team)
        strict(team, ("team_id", "token"))
        required(team, "team_id", "token")
        team_id = one_id(team["team_id"])
        token = one_token(team["token"])
        teams.append({"team_id": team_id, "token": token})
        tokens.add(token)
    check(len({team["team_id"] for team in teams}) == len(teams))
    check(len(tokens) == len(teams))
    deployments = []
    for row in body["deployments"]:
        object_of(row)
        strict(row, ("deployment_id", "team_id", "criticality", "windows"))
        required(row, "deployment_id", "team_id", "criticality", "windows")
        deployments.append({
            "deployment_id": one_id(row["deployment_id"]),
            "team_id": one_id(row["team_id"]),
            "criticality": one_criticality(row["criticality"]),
            "windows": one_windows(row["windows"]),
        })
    check(len({row["deployment_id"] for row in deployments}) == len(deployments))
    known = {team["team_id"] for team in teams}
    check(all(row["team_id"] in known for row in deployments))
    also = [one_token(body["feed_token"]), one_token(body["scanner_token"]),
            one_token(body["ops_token"])]
    check(not (set(also) & tokens))
    check(len(set(also)) == 3)
    return {"teams": teams, "deployments": deployments, "feed_token": also[0],
            "scanner_token": also[1], "ops_token": also[2]}


def state_from_reset(body: dict) -> dict:
    """The state a validated reset body describes (§4)."""
    state = empty_state()
    state["base"] = body
    state["feed"], state["scanner"], state["ops"] = (body["feed_token"],
                                                     body["scanner_token"],
                                                     body["ops_token"])
    for role in ("feed", "scanner", "ops"):
        state["tokens"][state[role]] = role
        state["spent"].add(state[role])
    for team in body["teams"]:
        state["teams"][team["team_id"]] = team["token"]
        state["tokens"][team["token"]] = "team:" + team["team_id"]
        state["spent"].add(team["token"])
    for row in body["deployments"]:
        state["deployments"][row["deployment_id"]] = {
            "team_id": row["team_id"], "criticality": row["criticality"],
            "windows": list(row["windows"]),
            "changes": [[0, 0, row["criticality"], list(row["windows"])]]}
        state["scans"][row["deployment_id"]] = []
        state["live"][row["deployment_id"]] = {}
    return state


def advisory_view(advisory: dict) -> dict:
    """An advisory as the API shows it (§7, stage 4)."""
    return {"advisory_id": advisory["advisory_id"],
            "ecosystem": advisory["ecosystem"], "package": advisory["package"],
            "ranges": advisory["ranges"], "severity": advisory["severity"],
            "likelihood": advisory["likelihood"],
            "published_day": advisory["published_day"],
            "exploited_day": advisory["exploited_day"],
            "amended_day": advisory.get("amended_day"),
            "withdrawn_day": advisory.get("withdrawn_day")}


def deployment_view(state: dict, deployment_id: str) -> dict:
    """A deployment as the API shows it (§8)."""
    scans = state["scans"].get(deployment_id) or []
    if not scans:
        return deployment_view_of(state, deployment_id, {}, None)
    last = scans[-1]
    return deployment_view_of(state, deployment_id, last["packages"], last["day"])


def deployment_view_of(state: dict, deployment_id: str, packages: dict, day) -> dict:
    """A deployment as it reads with `packages` run since `day` (§8): its post-write view."""
    deployment = state["deployments"][deployment_id]
    return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
            "criticality": deployment["criticality"],
            "windows": list(deployment["windows"]),
            "packages": [{"ecosystem": ecosystem, "package": package, "version": version}
                         for (ecosystem, package), version in sorted(packages.items())],
            "last_scan_day": day}


def exposure_rows(state: dict) -> list:
    """Every open exposure as the API shows it, in (§9) order."""
    rows, reached = [], {}
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        advisory = state["advisories"][advisory_id]
        if deployment_id not in reached:
            reached[deployment_id] = rules.via(state, current_packages(state,
                                                                      deployment_id))
        rows.append({
            "deployment_id": deployment_id, "advisory_id": advisory_id,
            "ecosystem": exposure["ecosystem"], "package": exposure["package"],
            "version": exposure["version"],
            "opened_day": exposure["opened_day"], "fix_by": exposure["fix_by"],
            "via": reached[deployment_id].get(
                (exposure["ecosystem"], exposure["package"]), []),
            "exploited": advisory["exploited_day"] is not None,
            "overdue": state["highest"] > exposure["fix_by"]
            and exposure["accepted_until"] is None,
            "accepted_until": exposure["accepted_until"]})
    rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
    return rows


def current_packages(state: dict, deployment_id: str) -> dict:
    """What a deployment runs now: the last scan by day, then by acceptance order (§8)."""
    scans = state["scans"].get(deployment_id) or []
    return scans[-1]["packages"] if scans else {}


def advisory_at(advisory: dict, day: int, seq=None):
    """The ranges and severity an advisory has at a moment, or None (§4 stage 4).

    `seq` is the acceptance order of the moment on `day`; None means the end of the day.
    """
    pub = (advisory["published_day"], advisory["pub_seq"])
    if pub > (day, seq if seq is not None else float("inf")):
        return None
    gone = advisory.get("withdrawn")
    if gone is not None and (gone["day"], gone["seq"]) <= (day,
                                                           seq if seq is not None
                                                           else float("inf")):
        return None
    ranges, severity = (advisory.get("published_ranges", advisory["ranges"]),
                        advisory.get("published_severity", advisory["severity"]))
    for one in advisory.get("amendments", ()):
        if (one["day"], one["seq"]) <= (day, seq if seq is not None else float("inf")):
            if "ranges" in one:
                ranges = one["ranges"]
            if "severity" in one:
                severity = one["severity"]
    return ranges, severity


def covered(advisory: dict, version: str) -> bool:
    """Whether the advisory's current ranges contain `version`."""
    return rules.covers(advisory, version)


def refresh(state: dict, deployment_id: str, day: int, seq: int, packages=None,
            advisory_id=None) -> None:
    """Bring a deployment's open exposures to a moment: a scan, or an advisory's change.

    With `packages`, the scan reports them from that moment; with `advisory_id`, only that
    advisory changed. Only the moments the service is being told about move (stage 4).
    """
    live = state["live"].setdefault(deployment_id, {})
    if packages is not None:
        running = packages
        check = set(live)
        for key in running:
            check.update(state["by_package"].get(key, ()))
    else:
        running = current_packages(state, deployment_id)
        check = {advisory_id}
    for one in check:
        advisory = state["advisories"][one]
        key = (advisory["ecosystem"], advisory["package"])
        version = running.get(key)
        if version is None or advisory["published_day"] > day or \
                advisory.get("withdrawn") is not None or not covered(advisory, version):
            live.pop(one, None)
        elif one not in live:
            live[one] = {"opened_day": day}


def rebuild(state: dict, deployment_id: str) -> None:
    """Work a deployment's open exposures out again from every moment it was told about.

    A late scan changes what the deployment ran on earlier days, so its exposures are
    replayed from its first scan, with every advisory as it was at each moment (stage 4).
    """
    scans = state["scans"].get(deployment_id) or []
    live: dict = {}
    if not scans:
        state["live"][deployment_id] = live
        return
    keys = set()
    for scan in scans:
        keys |= set(scan["packages"])
    moments = [(scan["day"], scan["seq"], "scan", scan) for scan in scans]
    for key in keys:
        for advisory_id in state["by_package"].get(key, ()):
            advisory = state["advisories"][advisory_id]
            moments.append((advisory["published_day"], advisory["pub_seq"], "advisory",
                            advisory_id))
            for one in advisory.get("amendments", ()):
                moments.append((one["day"], one["seq"], "advisory", advisory_id))
            gone = advisory.get("withdrawn")
            if gone is not None:
                moments.append((gone["day"], gone["seq"], "advisory", advisory_id))
    moments.sort(key=lambda one: (one[0], one[1]))
    running: dict = {}
    for day, seq, kind, payload in moments:
        if kind == "scan":
            running = payload["packages"]
            check = set(live)
            for key in running:
                check.update(state["by_package"].get(key, ()))
        else:
            check = {payload}
        for one in sorted(check):
            advisory = state["advisories"][one]
            key = (advisory["ecosystem"], advisory["package"])
            version = running.get(key)
            then = advisory_at(advisory, day, seq)
            if version is None or then is None or \
                    not rules.inside(key[0], version, then[0]):
                live.pop(one, None)
            elif one not in live:
                live[one] = {"opened_day": day}
    state["live"][deployment_id] = live


def accepted_until(state: dict, deployment_id: str, advisory_id: str, day: int):
    """The highest `until` among the acceptances covering `day`, or None (§12 stage 4)."""
    return max((one["until"] for one in state["acceptances"]
                if one["deployment_id"] == deployment_id
                and one["advisory_id"] == advisory_id
                and one["from"] <= day <= one["until"]), default=None)


def accepted_index(state: dict, day: int) -> dict:
    """For each accepted exposure on `day`, the highest `until` covering it."""
    found = {}
    for one in state["acceptances"]:
        if one["from"] <= day <= one["until"]:
            key = (one["deployment_id"], one["advisory_id"])
            found[key] = max(found.get(key, 0), one["until"])
    return found


def rebuild_exposures(state: dict) -> None:
    """The open exposures plans and the live pages read: their fix-by at the day read."""
    day = state["highest"]
    made = {}
    covered_by = accepted_index(state, day)
    for deployment_id, live in state["live"].items():
        running = current_packages(state, deployment_id)
        for advisory_id, record in live.items():
            advisory = state["advisories"][advisory_id]
            key = (advisory["ecosystem"], advisory["package"])
            version = running.get(key)
            if version is None:
                continue
            made[(deployment_id, advisory_id)] = {
                "ecosystem": key[0], "package": key[1], "version": version,
                "opened_day": record["opened_day"],
                "fix_by": rules.fix_by(record["opened_day"], advisory["severity"]),
                "accepted_until": covered_by.get((deployment_id, advisory_id))}
    state["exposures"] = made
    state["dirty"] = False


def ensure_exposures(state: dict) -> None:
    """Build the open exposure rows a read or a plan needs, once per accepted request."""
    if state["dirty"]:
        rebuild_exposures(state)


def summary(state: dict) -> dict:
    """`GET /summary` (§11)."""
    day = state["highest"]
    risk = 0
    overdue = exploited = 0
    for (deployment_id, advisory_id), exposure in state["exposures"].items():
        advisory = state["advisories"][advisory_id]
        if advisory["exploited_day"] is not None:
            exploited += 1
        if day > exposure["fix_by"] and exposure["accepted_until"] is None:
            overdue += 1
        if exposure["accepted_until"] is None:
            risk += rules.weight(state["deployments"][deployment_id]["criticality"],
                                 advisory["severity"], advisory["exploited_day"], day,
                                 exposure["fix_by"])
    return {"day": day, "open_exposures": len(state["exposures"]), "overdue": overdue,
            "exploited_open": exploited, "risk": risk}


def criticality_at(state: dict, deployment_id: str, day: int) -> int:
    """A deployment's criticality at the end of `day` (stage 1, Changes)."""
    changes = state["deployments"][deployment_id]["changes"]
    return [change for change in changes if change[0] <= day][-1][2]


def deployment_at(state: dict, deployment_id: str, day: int) -> dict:
    """A deployment as it stood at the end of `day` (stage 3, Reading the past)."""
    deployment = state["deployments"][deployment_id]
    _, _, criticality, windows = [change for change in deployment["changes"]
                                  if change[0] <= day][-1]
    log = [scan for scan in state["scans"].get(deployment_id, ()) if scan["day"] <= day]
    last, packages = (log[-1]["day"], log[-1]["packages"]) if log else (None, {})
    return {"deployment_id": deployment_id, "team_id": deployment["team_id"],
            "criticality": criticality, "windows": list(windows),
            "packages": [{"ecosystem": ecosystem, "package": package, "version": version}
                         for (ecosystem, package), version in sorted(packages.items())],
            "last_scan_day": last}


def filtered(state: dict, cutoff, day: int) -> dict:
    """The state as it is known at the end of `day`, from the first `cutoff` requests.

    `cutoff` is the acceptance order of the first request whose day is greater than the
    `known` day a read names; None means every request the service has accepted (?10
    stage 4).
    """
    def keep(seq) -> bool:
        return cutoff is None or seq < cutoff

    scans = {}
    for deployment_id, log in state["scans"].items():
        found = [scan for scan in log if keep(scan["seq"]) and scan["day"] <= day]
        if found:
            scans[deployment_id] = found
    advisories = {}
    for advisory_id, advisory in state["advisories"].items():
        if advisory["published_day"] > day:
            continue
        amend = [one for one in advisory.get("amendments", ())
                 if keep(one["seq"]) and one["day"] <= day]
        gone = advisory.get("withdrawn")
        gone = None if gone is None or not keep(gone["seq"]) or gone["day"] > day else gone
        snap = dict(advisory, amendments=amend, withdrawn=gone)
        if cutoff is not None:
            told = advisory.get("exploited_seq")
            if told is None or told >= cutoff:
                snap["exploited_day"] = None
        advisories[advisory_id] = snap
    acceptances = [one for one in state["acceptances"]
                   if keep(one["seq"]) and one["day"] <= day]
    return {"scans": scans, "advisories": advisories, "acceptances": acceptances}


def rows_of(state: dict, view: dict, day: int) -> list:
    """The open exposure rows at the end of `day`, worked out from a filtered view."""
    by_key: dict = {}
    for advisory_id, advisory in view["advisories"].items():
        by_key.setdefault((advisory["ecosystem"], advisory["package"]), []).append(
            advisory_id)
    until_by: dict = {}
    for one in view["acceptances"]:
        # An acceptance covers only its own days (stage 4, Accepted risk): a read of an
        # earlier day must not borrow an acceptance that had not begun, and a read of a
        # later day must not keep one that has ended.
        if one["from"] <= day <= one["until"]:
            key = (one["deployment_id"], one["advisory_id"])
            until_by[key] = max(until_by.get(key, 0), one["until"])
    rows = []
    for deployment_id in sorted(view["scans"]):
        scans = view["scans"][deployment_id]
        keys = set()
        for scan in scans:
            keys |= set(scan["packages"])
        moments = [(scan["day"], scan["seq"], "scan", scan) for scan in scans]
        for key in keys:
            for advisory_id in by_key.get(key, ()):
                advisory = view["advisories"][advisory_id]
                moments.append((advisory["published_day"], advisory["pub_seq"],
                                "advisory", advisory_id))
                for one in advisory["amendments"]:
                    moments.append((one["day"], one["seq"], "advisory", advisory_id))
                gone = advisory["withdrawn"]
                if gone is not None:
                    moments.append((gone["day"], gone["seq"], "advisory", advisory_id))
        moments.sort(key=lambda one: (one[0], one[1]))
        running, held = {}, {}
        for when, seq, kind, payload in moments:
            if kind == "scan":
                running = payload["packages"]
                check = set(held)
                for key in running:
                    check.update(by_key.get(key, ()))
            else:
                check = {payload}
            for advisory_id in sorted(check):
                advisory = view["advisories"][advisory_id]
                key = (advisory["ecosystem"], advisory["package"])
                version = running.get(key)
                then = advisory_at(advisory, when, seq)
                if version is None or then is None or \
                        not rules.inside(key[0], version, then[0]):
                    held.pop(advisory_id, None)
                elif advisory_id not in held:
                    held[advisory_id] = when
        if not held:
            continue
        reached = rules.via(state, running)
        for advisory_id, opened in held.items():
            advisory = view["advisories"][advisory_id]
            key = (advisory["ecosystem"], advisory["package"])
            version = running.get(key)
            if version is None:
                continue
            severity = advisory_at(advisory, day)[1]
            due = rules.fix_by(opened, severity)
            until = until_by.get((deployment_id, advisory_id))
            rows.append({
                "deployment_id": deployment_id, "advisory_id": advisory_id,
                "ecosystem": key[0], "package": key[1], "version": version,
                "opened_day": opened, "fix_by": due,
                "via": reached.get(key, []),
                "exploited": advisory["exploited_day"] is not None
                and advisory["exploited_day"] <= day,
                "overdue": day > due and until is None,
                "accepted_until": until})
    rows.sort(key=lambda row: (row["deployment_id"], row["advisory_id"]))
    return rows


def summary_of(state: dict, day: int, rows: list) -> dict:
    """`GET /summary` as of `day`, worked out from `rows` with that day's weights."""
    risk = 0
    for row in rows:
        if row["accepted_until"] is not None:
            continue
        advisory = state["advisories"][row["advisory_id"]]
        severity = advisory_at(advisory, day)[1]
        risk += rules.weight(criticality_at(state, row["deployment_id"], day),
                             severity, day if row["exploited"] else None, day,
                             row["fix_by"])
    return {"day": day, "open_exposures": len(rows),
            "overdue": sum(row["overdue"] for row in rows),
            "exploited_open": sum(row["exploited"] for row in rows), "risk": risk}


def _cutoff(state: dict, known: int) -> int:
    """The acceptance order of the first request whose day is greater than `known`."""
    for seq, day in enumerate(state["days"], 1):
        if day > known:
            return seq
    return len(state["days"]) + 1


# --- state transfer (§13) -------------------------------------------------------------------

def state_to_export(state: dict) -> dict:
    """The document `GET /_test/export` returns; `POST /_test/import` restores from it."""
    return {
        "format": FORMAT, "schema": SCHEMA,
        "feed_token": state["feed"], "scanner_token": state["scanner"],
        "ops_token": state["ops"],
        "teams": [{"team_id": team_id, "token": token}
                  for team_id, token in sorted(state["teams"].items())],
        "spent": sorted(state["spent"]),
        "deployments": [{"deployment_id": deployment_id,
                         "team_id": deployment["team_id"],
                         "criticality": deployment["criticality"],
                         "windows": list(deployment["windows"]),
                         "changes": [list(change) for change in deployment["changes"]]}
                        for deployment_id, deployment in sorted(
                            state["deployments"].items())],
        "releases": [{"ecosystem": ecosystem, "package": package, "version": version,
                      "requires": [{"package": one["package"],
                                    "range": dict(one["range"])}
                                   for one in state["requires"].get(
                                       (ecosystem, package), {}).get(
                                           rules.order(ecosystem, version), [])]}
                     for (ecosystem, package), versions in sorted(state["releases"].items())
                     for version in versions],
        "advisories": [{"advisory_id": advisory["advisory_id"],
                        "ecosystem": advisory["ecosystem"],
                        "package": advisory["package"],
                        "ranges": advisory["ranges"], "severity": advisory["severity"],
                        "likelihood": advisory["likelihood"],
                        "published_day": advisory["published_day"],
                        "published_seq": advisory["pub_seq"],
                        "published_ranges": advisory["published_ranges"],
                        "published_severity": advisory["published_severity"],
                        "exploited_day": advisory["exploited_day"],
                        "exploited_seq": advisory.get("exploited_seq"),
                        "exploited_told_day": advisory.get("exploited_told_day"),
                        "amended_day": advisory.get("amended_day"),
                        "withdrawn_day": advisory.get("withdrawn_day"),
                        "amendments": [dict(one) for one in advisory.get("amendments", ())],
                        "withdrawn": (None if advisory.get("withdrawn") is None
                                      else dict(advisory["withdrawn"]))}
                       for _, advisory in sorted(state["advisories"].items())],
        "scans": [{"deployment_id": deployment_id, "day": scan["day"],
                   "seq": scan["seq"],
                   "packages": [{"ecosystem": ecosystem, "package": package,
                                 "version": version}
                                for (ecosystem, package), version in
                                sorted(scan["packages"].items())]}
                  for deployment_id in sorted(state["scans"])
                  for scan in state["scans"][deployment_id]],
        "acceptances": [dict(one) for one in state["acceptances"]],
        "plans": [dict(plan) for _, plan in sorted(state["plans"].items())],
        "yanks": [dict(yank) for yank in state["yanks"]],
        "freezes": [dict(freeze) for freeze in state["freeze_log"]],
        "idem": [{"principal": principal, "key": key, **entry}
                 for principal, entries in sorted(state["idem"].items())
                 for key, entry in sorted(entries.items())],
        "highest": state["highest"], "as_of_floor": state["as_of_floor"],
        "known_floor": state["known_floor"], "scan_floor": state["scan_floor"],
        "seq": state["seq"],
        "days": list(state["days"]),
    }


def _check_ranges(value, ecosystem: str) -> list:
    """A list of 1 to 10 ranges in `ecosystem`'s order (§7, §3, stage 2 Versions)."""
    check(isinstance(value, list) and 1 <= len(value) <= 10)
    ranges = []
    for one in value:
        object_of(one)
        strict(one, ("introduced", "fixed"))
        required(one, "introduced", "fixed")
        introduced, fixed = one["introduced"], one["fixed"]
        if introduced is not None:
            one_version(ecosystem, introduced)
        if fixed is not None:
            one_version(ecosystem, fixed)
        if introduced is not None and fixed is not None:
            check(rules.order(ecosystem, introduced) < rules.order(ecosystem, fixed))
        ranges.append({"introduced": introduced, "fixed": fixed})
    return ranges


def _check_requires(value, ecosystem: str, package: str) -> list:
    """A release's `requires` (stage 3, Requirements): up to ten distinct other packages."""
    check(isinstance(value, list) and len(value) <= 10)
    made, seen = [], set()
    for one in value:
        object_of(one)
        strict(one, ("package", "range"))
        required(one, "package", "range")
        dep = one_package(one["package"])
        check(dep != package and dep not in seen)
        seen.add(dep)
        wanted = object_of(one["range"])
        strict(wanted, ("introduced", "fixed"))
        required(wanted, "introduced", "fixed")
        introduced, fixed = wanted["introduced"], wanted["fixed"]
        if introduced is not None:
            one_version(ecosystem, introduced)
        if fixed is not None:
            one_version(ecosystem, fixed)
        if introduced is not None and fixed is not None:
            check(rules.order(ecosystem, introduced) < rules.order(ecosystem, fixed))
        made.append({"package": dep,
                     "range": {"introduced": introduced, "fixed": fixed}})
    return made


def _released(state: dict, ecosystem: str, package: str, text: str) -> bool:
    """Whether `text` is a released version of the package, however written."""
    return rules.order(ecosystem, text) in state["released"].get((ecosystem, package), ())


def _load_principals(state: dict, document: dict) -> None:
    """The tokens, teams and spent tokens of an export document (§13)."""
    roles = (document["feed_token"], document["scanner_token"], document["ops_token"])
    check(all(isinstance(token, str) for token in roles))
    state["feed"], state["scanner"], state["ops"] = roles
    for role in ("feed", "scanner", "ops"):
        if state[role]:
            state["tokens"][state[role]] = role
            state["spent"].add(state[role])
    check(isinstance(document["teams"], list))
    for team in document["teams"]:
        object_of(team)
        strict(team, ("team_id", "token"))
        required(team, "team_id", "token")
        team_id, token = one_id(team["team_id"]), one_token(team["token"])
        check(team_id not in state["teams"])
        state["teams"][team_id] = token
        state["tokens"][token] = "team:" + team_id
        state["spent"].add(token)
    check(isinstance(document["spent"], list))
    for token in document["spent"]:
        state["spent"].add(one_token(token))
    check(set(state["tokens"]) <= state["spent"])


def _load_deployments(state: dict, document: dict) -> None:
    """The deployments of an export document (§13)."""
    check(isinstance(document["deployments"], list))
    for row in document["deployments"]:
        object_of(row)
        strict(row, ("deployment_id", "team_id", "criticality", "windows", "changes"))
        required(row, "deployment_id", "team_id", "criticality", "windows", "changes")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id not in state["deployments"])
        windows = one_windows(row["windows"])
        check(row["team_id"] in state["teams"])
        check(isinstance(row["changes"], list))
        changes = []
        for order, change in enumerate(row["changes"], 1):
            check(isinstance(change, list) and len(change) in (3, 4))
            if len(change) == 3:
                changes.append([one_day(change[0]), order, one_criticality(change[1]),
                                one_windows(change[2])])
            else:
                changes.append([one_day(change[0]), one_int(change[1]),
                                one_criticality(change[2]), one_windows(change[3])])
        state["deployments"][deployment_id] = {
            "team_id": one_id(row["team_id"]), "criticality": one_criticality(
                row["criticality"]), "windows": windows, "changes": changes}
        state["scans"][deployment_id] = []
        state["live"][deployment_id] = {}


def _load_idem(state: dict, document: dict) -> None:
    """The completed responses of §12 an export carries (§13)."""
    check(isinstance(document["idem"], list))
    for entry in document["idem"]:
        object_of(entry)
        strict(entry, ("principal", "key", "path", "raw", "norm", "status", "response"))
        required(entry, "principal", "key", "path", "raw", "norm", "status", "response")
        principal, key = entry["principal"], entry["key"]
        check(isinstance(principal, str) and isinstance(key, str) and key)
        check(one_int(entry["status"]) in (200, 201, 204, *STATUS.values()))
        stored = state["idem"].setdefault(principal, {})
        check(key not in stored)
        stored[key] = {"path": one_id_or_text(entry["path"]),
                       "raw": one_id_or_text(entry["raw"]),
                       "norm": None if entry["norm"] is None else one_id_or_text(entry["norm"]),
                       "status": entry["status"], "response": entry["response"]}


def _finish_import(state: dict, *, as_of=False, known=False, scan=False) -> None:
    """Order an older stage's history by day, then acceptance, and rebuild its exposures.

    A stage 1, 2 or 3 export carries no acceptance order, so one is given: by day, then by
    the order the export lists the requests. The floors are each stage's own: a stage-2
    export raises `as_of` (stage 3, Upgrades), while only the stage-3 export raises the
    scan floor and `known` (stage 4, Upgrades).
    """
    events = []
    for order, (_, advisory) in enumerate(sorted(state["advisories"].items())):
        events.append((advisory["published_day"], 1, order, "pub", advisory))
    for deployment_id in sorted(state["scans"]):
        for order, scan in enumerate(state["scans"][deployment_id]):
            events.append((scan["day"], 0, order, "scan", scan))
    for deployment_id in sorted(state["deployments"]):
        for order, change in enumerate(state["deployments"][deployment_id]["changes"]):
            events.append((change[0], 2, order, "change", change))
    for order, plan in enumerate(state["plans"].values()):
        events.append((plan["day"], 2, order, "plan", None))
    events.sort(key=lambda one: (one[0], one[1], one[2]))
    days = []
    for seq, (day, _, _, kind, payload) in enumerate(events, 1):
        if kind == "scan":
            payload["seq"] = seq
        elif kind == "pub":
            payload["pub_seq"] = seq
        elif kind == "change":
            payload[1] = seq
        days.append(day)
    state["days"] = days
    state["seq"] = len(days)
    state["as_of_floor"] = state["highest"] if as_of else 0
    state["known_floor"] = state["highest"] if known else 0
    state["scan_floor"] = state["highest"] if scan else 0
    for deployment_id in state["deployments"]:
        rebuild(state, deployment_id)
    rebuild_exposures(state)


def state_from_stage1(document) -> dict:
    """A stage-1 export as stage-2 state: every package is `plain` (stage 2, Upgrades)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "exposures",
              "plans", "idem", "highest")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("package", "version"))
        required(row, "package", "version")
        package, version = one_package(row["package"]), one_version("plain", row["version"])
        key = ("plain", package)
        at = rules.order("plain", version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        advisory = _advisory_from_row(row, "plain")
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault(
            (advisory["ecosystem"], advisory["package"]), []).append(
                advisory["advisory_id"])
    check(isinstance(document["scans"], list))
    for row in document["scans"]:
        object_of(row)
        strict(row, ("deployment_id", "day", "packages"))
        required(row, "deployment_id", "day", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day = None if row["day"] is None else one_day(row["day"])
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("package", "version"))
            required(item, "package", "version")
            package, version = one_package(item["package"]), one_version("plain",
                                                                         item["version"])
            check(("plain", package) not in packages)
            check(_released(state, "plain", package, version))
            packages[("plain", package)] = version
        state["scans"][deployment_id] = {"day": day, "packages": packages}
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        object_of(row)
        strict(row, ("deployment_id", "advisory_id", "package", "version", "opened_day",
                     "fix_by"))
        required(row, "deployment_id", "advisory_id", "package", "version", "opened_day",
                 "fix_by")
        deployment_id, advisory_id = one_id(row["deployment_id"]), one_id(row["advisory_id"])
        check(deployment_id in state["deployments"] and advisory_id in state["advisories"])
        key = (deployment_id, advisory_id)
        check(key not in state["exposures"])
        state["exposures"][key] = {"ecosystem": "plain",
                                   "package": one_package(row["package"]),
                                   "version": one_version("plain", row["version"]),
                                   "opened_day": one_day(row["opened_day"]),
                                   "fix_by": one_int(row["fix_by"])}
    check(isinstance(document["plans"], list))
    for row in document["plans"]:
        object_of(row)
        strict(row, ("day", "slots", "upgrades"))
        required(row, "day", "slots", "upgrades")
        day, slots = one_day(row["day"]), one_int(row["slots"])
        check(0 <= slots <= 1000)
        check(day not in state["plans"])
        check(isinstance(row["upgrades"], list))
        upgrades = []
        for upgrade in row["upgrades"]:
            object_of(upgrade)
            strict(upgrade, ("deployment_id", "package", "version"))
            required(upgrade, "deployment_id", "package", "version")
            upgrades.append({"deployment_id": one_id(upgrade["deployment_id"]),
                             "ecosystem": "plain",
                             "package": one_package(upgrade["package"]),
                             "version": one_version("plain", upgrade["version"])})
        state["plans"][day] = {"day": day, "slots": slots, "upgrades": upgrades}
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    _finish_import(state)
    return state


def _advisory_from_row(row: dict, ecosystem: str) -> dict:
    """One advisory row of an export (§7, §13)."""
    object_of(row)
    strict(row, ("advisory_id", "package", "ranges", "severity", "likelihood",
                 "published_day", "exploited_day"))
    required(row, "advisory_id", "package", "ranges", "severity", "likelihood",
             "published_day", "exploited_day")
    severity = one_int(row["severity"])
    check(0 <= severity <= 100)
    likelihood = one_int(row["likelihood"])
    check(0 <= likelihood <= 1000)
    exploited = row["exploited_day"]
    if exploited is not None:
        exploited = one_day(exploited)
    return {"advisory_id": one_id(row["advisory_id"]), "ecosystem": ecosystem,
            "package": one_package(row["package"]),
            "ranges": _check_ranges(row["ranges"], ecosystem), "severity": severity,
            "likelihood": likelihood, "published_day": one_day(row["published_day"]),
            "exploited_day": exploited, "pub_seq": 0, "amendments": [],
            "published_ranges": _check_ranges(row["ranges"], ecosystem),
            "published_severity": severity,
            "exploited_seq": None if exploited is None else 0,
            "exploited_told_day": None,
            "withdrawn": None, "amended_day": None, "withdrawn_day": None}


def state_from_stage2(document) -> dict:
    """A stage-2 export as state; validation_failed when foreign (§13)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "exposures",
              "plans", "yanks", "freezes", "idem", "highest")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version"))
        required(row, "ecosystem", "package", "version")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        object_of(row)
        strict(row, ("advisory_id", "ecosystem", "package", "ranges", "severity",
                     "likelihood", "published_day", "exploited_day"))
        required(row, *("advisory_id", "ecosystem", "package", "ranges", "severity",
                       "likelihood", "published_day", "exploited_day"))
        ecosystem = one_ecosystem(row["ecosystem"])
        inner = {name: row[name] for name in ("advisory_id", "package", "ranges",
                                              "severity", "likelihood", "published_day",
                                              "exploited_day")}
        advisory = _advisory_from_row(inner, ecosystem)
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault((ecosystem, advisory["package"]), []).append(
            advisory["advisory_id"])
    check(isinstance(document["scans"], list))
    for row in document["scans"]:
        object_of(row)
        strict(row, ("deployment_id", "day", "packages"))
        required(row, "deployment_id", "day", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day = None if row["day"] is None else one_day(row["day"])
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("ecosystem", "package", "version"))
            required(item, "ecosystem", "package", "version")
            ecosystem = one_ecosystem(item["ecosystem"])
            package = one_package(item["package"])
            version = one_version(ecosystem, item["version"])
            key = (ecosystem, package)
            check(key not in packages)
            check(_released(state, ecosystem, package, version))
            packages[key] = version
        state["scans"][deployment_id] = ([] if day is None
                                         else [{"day": day, "seq": 0,
                                                "packages": packages}])
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        object_of(row)
        strict(row, ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                     "opened_day", "fix_by"))
        required(row, *("deployment_id", "advisory_id", "ecosystem", "package", "version",
                       "opened_day", "fix_by"))
        deployment_id, advisory_id = one_id(row["deployment_id"]), one_id(row["advisory_id"])
        check(deployment_id in state["deployments"] and advisory_id in state["advisories"])
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        check(state["advisories"][advisory_id]["ecosystem"] == ecosystem
              and state["advisories"][advisory_id]["package"] == package)
        key = (deployment_id, advisory_id)
        check(key not in state["exposures"])
        state["exposures"][key] = {"ecosystem": ecosystem, "package": package,
                                   "version": one_version(ecosystem, row["version"]),
                                   "opened_day": one_day(row["opened_day"]),
                                   "fix_by": one_int(row["fix_by"])}
    check(isinstance(document["plans"], list))
    for row in document["plans"]:
        object_of(row)
        strict(row, ("day", "slots", "upgrades"))
        required(row, "day", "slots", "upgrades")
        day, slots = one_day(row["day"]), one_int(row["slots"])
        check(0 <= slots <= 1000)
        check(day not in state["plans"])
        check(isinstance(row["upgrades"], list))
        upgrades = []
        for upgrade in row["upgrades"]:
            object_of(upgrade)
            strict(upgrade, ("deployment_id", "ecosystem", "package", "version"))
            required(upgrade, "deployment_id", "ecosystem", "package", "version")
            ecosystem = one_ecosystem(upgrade["ecosystem"])
            package = one_package(upgrade["package"])
            version = one_version(ecosystem, upgrade["version"])
            check(upgrade["deployment_id"] in state["deployments"])
            check(_released(state, ecosystem, package, version))
            upgrades.append({"deployment_id": one_id(upgrade["deployment_id"]),
                             "ecosystem": ecosystem, "package": package,
                             "version": version})
        state["plans"][day] = {"day": day, "slots": slots, "upgrades": upgrades}
    check(isinstance(document["yanks"], list))
    for row in document["yanks"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "day"))
        required(row, "ecosystem", "package", "version", "day")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        check(_released(state, ecosystem, package, version))
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["yanked"].setdefault(key, set()))
        state["yanked"][key].add(at)
        state["yanks"].append({"ecosystem": ecosystem, "package": package,
                               "version": state["released"][key][at],
                               "day": one_day(row["day"])})
    check(isinstance(document["freezes"], list))
    for row in document["freezes"]:
        object_of(row)
        strict(row, ("deployment_id", "from", "until", "day"))
        required(row, "deployment_id", "from", "until", "day")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        start, until, day = one_day(row["from"]), one_day(row["until"]), one_day(row["day"])
        check(start >= day and until >= start)
        state["freezes"].setdefault(deployment_id, []).append((start, until))
        state["freeze_log"].append({"deployment_id": deployment_id, "from": start,
                                    "until": until, "day": day})
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    _finish_import(state, as_of=True, known=True)
    return state


def _stage4_scans(state: dict, document: dict) -> None:
    """The scans an export carries, in acceptance order (?13)."""
    check(isinstance(document["scans"], list))
    for row in document["scans"]:
        object_of(row)
        strict(row, ("deployment_id", "day", "seq", "packages"))
        required(row, "deployment_id", "day", "seq", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day, seq = one_day(row["day"]), one_int(row["seq"])
        check(seq >= 1)
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("ecosystem", "package", "version"))
            required(item, "ecosystem", "package", "version")
            ecosystem = one_ecosystem(item["ecosystem"])
            package = one_package(item["package"])
            version = one_version(ecosystem, item["version"])
            check((ecosystem, package) not in packages)
            check(_released(state, ecosystem, package, version))
            packages[(ecosystem, package)] = version
        log = state["scans"].setdefault(deployment_id, [])
        check(not log or (log[-1]["day"], log[-1]["seq"]) < (day, seq))
        log.append({"day": day, "seq": seq, "packages": packages})


def _stage4_advisories(state: dict, document: dict) -> None:
    """The advisories an export carries, with their amendments and withdrawal (?13)."""
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        object_of(row)
        fields = ("advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
                  "published_day", "published_seq", "exploited_day", "amended_day",
                  "withdrawn_day", "published_ranges", "published_severity",
                  "exploited_seq", "exploited_told_day", "amendments", "withdrawn")
        strict(row, fields)
        required(row, *fields)
        ecosystem = one_ecosystem(row["ecosystem"])
        severity = one_int(row["severity"])
        check(0 <= severity <= 100)
        likelihood = one_int(row["likelihood"])
        check(0 <= likelihood <= 1000)
        exploited = row["exploited_day"]
        if exploited is not None:
            exploited = one_day(exploited)
        amendments = []
        check(isinstance(row["amendments"], list))
        for one in row["amendments"]:
            object_of(one)
            strict(one, ("day", "seq", "ranges", "severity"))
            required(one, "day", "seq")
            check("ranges" in one or "severity" in one)
            made = {"day": one_day(one["day"]), "seq": one_int(one["seq"])}
            if "ranges" in one:
                made["ranges"] = _check_ranges(one["ranges"], ecosystem)
            if "severity" in one:
                number = one_int(one["severity"])
                check(0 <= number <= 100)
                made["severity"] = number
            amendments.append(made)
        gone = row["withdrawn"]
        if gone is not None:
            object_of(gone)
            strict(gone, ("day", "seq"))
            required(gone, "day", "seq")
            gone = {"day": one_day(gone["day"]), "seq": one_int(gone["seq"])}
        advisory = {"advisory_id": one_id(row["advisory_id"]), "ecosystem": ecosystem,
                    "package": one_package(row["package"]),
                    "ranges": _check_ranges(row["ranges"], ecosystem),
                    "severity": severity, "likelihood": likelihood,
                    "published_day": one_day(row["published_day"]),
                    "pub_seq": one_int(row["published_seq"]),
                    "published_ranges": _check_ranges(row["published_ranges"], ecosystem),
                    "published_severity": one_int(row["published_severity"]),
                    "exploited_day": exploited,
                    "exploited_seq": (None if row["exploited_seq"] is None
                                      else one_int(row["exploited_seq"])),
                    "exploited_told_day": (None if row["exploited_told_day"] is None
                                           else one_day(row["exploited_told_day"])),
                    "amendments": amendments, "withdrawn": gone,
                    "amended_day": (None if row["amended_day"] is None
                                    else one_day(row["amended_day"])),
                    "withdrawn_day": (None if row["withdrawn_day"] is None
                                      else one_day(row["withdrawn_day"]))}
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault((ecosystem, advisory["package"]), []).append(
            advisory["advisory_id"])


def _stage4_acceptances(state: dict, document: dict) -> None:
    """The acceptances an export carries (?13)."""
    check(isinstance(document["acceptances"], list))
    for row in document["acceptances"]:
        object_of(row)
        fields = ("deployment_id", "advisory_id", "from", "until", "day", "seq")
        strict(row, fields)
        required(row, *fields)
        deployment_id, advisory_id = one_id(row["deployment_id"]), one_id(row["advisory_id"])
        check(deployment_id in state["deployments"] and advisory_id in state["advisories"])
        start, until = one_day(row["from"]), one_day(row["until"])
        day, seq = one_day(row["day"]), one_int(row["seq"])
        check(start == day and until >= start)
        state["acceptances"].append({"deployment_id": deployment_id,
                                     "advisory_id": advisory_id, "from": start,
                                     "until": until, "day": day, "seq": seq})


def _stage4_rest(state: dict, document: dict) -> None:
    """Plans, yanks and freezes an export carries (?13)."""
    check(isinstance(document["plans"], list))
    for row in document["plans"]:
        object_of(row)
        strict(row, ("day", "slots", "upgrades"))
        required(row, "day", "slots", "upgrades")
        day, slots = one_day(row["day"]), one_int(row["slots"])
        check(0 <= slots <= 1000)
        check(day not in state["plans"])
        check(isinstance(row["upgrades"], list))
        upgrades = []
        for upgrade in row["upgrades"]:
            object_of(upgrade)
            strict(upgrade, ("deployment_id", "ecosystem", "package", "version"))
            required(upgrade, "deployment_id", "ecosystem", "package", "version")
            ecosystem = one_ecosystem(upgrade["ecosystem"])
            package = one_package(upgrade["package"])
            version = one_version(ecosystem, upgrade["version"])
            check(upgrade["deployment_id"] in state["deployments"])
            check(_released(state, ecosystem, package, version))
            upgrades.append({"deployment_id": one_id(upgrade["deployment_id"]),
                             "ecosystem": ecosystem, "package": package,
                             "version": version})
        state["plans"][day] = {"day": day, "slots": slots, "upgrades": upgrades}
    check(isinstance(document["yanks"], list))
    for row in document["yanks"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "day"))
        required(row, "ecosystem", "package", "version", "day")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        check(_released(state, ecosystem, package, version))
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["yanked"].setdefault(key, set()))
        state["yanked"][key].add(at)
        state["yanks"].append({"ecosystem": ecosystem, "package": package,
                               "version": state["released"][key][at],
                               "day": one_day(row["day"])})
    check(isinstance(document["freezes"], list))
    for row in document["freezes"]:
        object_of(row)
        strict(row, ("deployment_id", "from", "until", "day"))
        required(row, "deployment_id", "from", "until", "day")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        start, until, day = one_day(row["from"]), one_day(row["until"]), one_day(row["day"])
        check(start >= day and until >= start)
        state["freezes"].setdefault(deployment_id, []).append((start, until))
        state["freeze_log"].append({"deployment_id": deployment_id, "from": start,
                                    "until": until, "day": day})


def state_from_stage4(document) -> dict:
    """A stage-4 export as state; validation_failed when foreign (?13)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "acceptances",
              "plans", "yanks", "freezes", "idem", "highest", "as_of_floor", "scan_floor",
              "known_floor", "seq", "days")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "requires"))
        required(row, "ecosystem", "package", "version")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
        state["requires"].setdefault(key, {})[at] = _check_requires(
            row.get("requires", []), ecosystem, package)
    _stage4_advisories(state, document)
    _stage4_scans(state, document)
    _stage4_acceptances(state, document)
    _stage4_rest(state, document)
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    state["as_of_floor"] = one_day(document["as_of_floor"])
    state["known_floor"] = one_day(document["known_floor"])
    state["scan_floor"] = one_day(document["scan_floor"])
    state["seq"] = one_int(document["seq"])
    check(isinstance(document["days"], list))
    state["days"] = [one_day(day) for day in document["days"]]
    for deployment_id in state["deployments"]:
        rebuild(state, deployment_id)
    rebuild_exposures(state)
    return state


def state_from_stage3(document) -> dict:
    """A stage-3 export as state; validation_failed when foreign (stage 4, Upgrades)."""
    object_of(document)
    check(document.get("schema") == SCHEMA)
    fields = ("format", "schema", "feed_token", "scanner_token", "ops_token", "teams",
              "spent", "deployments", "releases", "advisories", "scans", "exposures",
              "plans", "yanks", "freezes", "idem", "highest")
    strict(document, fields)
    required(document, *fields[2:])
    state = empty_state()
    _load_principals(state, document)
    _load_deployments(state, document)
    events = []
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        object_of(row)
        strict(row, ("ecosystem", "package", "version", "requires"))
        required(row, "ecosystem", "package", "version")
        ecosystem = one_ecosystem(row["ecosystem"])
        package = one_package(row["package"])
        version = one_version(ecosystem, row["version"])
        key = (ecosystem, package)
        at = rules.order(ecosystem, version)
        check(at not in state["released"].setdefault(key, {}))
        state["releases"].setdefault(key, []).append(version)
        state["released"][key][at] = version
        state["requires"].setdefault(key, {})[at] = _check_requires(
            row.get("requires", []), ecosystem, package)
    check(isinstance(document["advisories"], list))
    for order, row in enumerate(document["advisories"]):
        object_of(row)
        fields = ("advisory_id", "ecosystem", "package", "ranges", "severity",
                  "likelihood", "published_day", "exploited_day")
        strict(row, fields)
        required(row, *fields)
        ecosystem = one_ecosystem(row["ecosystem"])
        severity = one_int(row["severity"])
        check(0 <= severity <= 100)
        likelihood = one_int(row["likelihood"])
        check(0 <= likelihood <= 1000)
        exploited = row["exploited_day"]
        if exploited is not None:
            exploited = one_day(exploited)
        ranges = _check_ranges(row["ranges"], ecosystem)
        advisory = {"advisory_id": one_id(row["advisory_id"]), "ecosystem": ecosystem,
                    "package": one_package(row["package"]),
                    "ranges": ranges,
                    "severity": severity, "likelihood": likelihood,
                    "published_day": one_day(row["published_day"]), "pub_seq": 0,
                    "exploited_day": exploited,
                    "published_ranges": [dict(one) for one in ranges],
                    "published_severity": severity,
                    "exploited_seq": None if exploited is None else 0,
                    "exploited_told_day": None,
                    "amendments": [], "withdrawn": None,
                    "amended_day": None, "withdrawn_day": None}
        check(advisory["advisory_id"] not in state["advisories"])
        state["advisories"][advisory["advisory_id"]] = advisory
        state["by_package"].setdefault((ecosystem, advisory["package"]), []).append(
            advisory["advisory_id"])
        events.append((advisory["published_day"], 1, order, "pub", advisory))
    check(isinstance(document["scans"], list))
    for order, row in enumerate(document["scans"]):
        object_of(row)
        strict(row, ("deployment_id", "day", "packages"))
        required(row, "deployment_id", "day", "packages")
        deployment_id = one_id(row["deployment_id"])
        check(deployment_id in state["deployments"])
        day = one_day(row["day"])
        check(isinstance(row["packages"], list))
        packages = {}
        for item in row["packages"]:
            object_of(item)
            strict(item, ("ecosystem", "package", "version"))
            required(item, "ecosystem", "package", "version")
            ecosystem = one_ecosystem(item["ecosystem"])
            package = one_package(item["package"])
            version = one_version(ecosystem, item["version"])
            key = (ecosystem, package)
            check(key not in packages)
            check(_released(state, ecosystem, package, version))
            packages[key] = version
        log = state["scans"].setdefault(deployment_id, [])
        check(not log or log[-1]["day"] <= day)
        entry = {"day": day, "seq": 0, "packages": packages}
        log.append(entry)
        events.append((day, 0, order, "scan", entry))
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        object_of(row)
        strict(row, ("deployment_id", "advisory_id", "ecosystem", "package", "version",
                     "opened_day", "fix_by"))
        required(row, *("deployment_id", "advisory_id", "ecosystem", "package", "version",
                        "opened_day", "fix_by"))
        check(one_id(row["deployment_id"]) in state["deployments"])
        check(one_id(row["advisory_id"]) in state["advisories"])
    _stage4_rest(state, document)
    _load_idem(state, document)
    state["highest"] = one_day(document["highest"])
    for deployment_id, deployment in state["deployments"].items():
        for order, change in enumerate(deployment["changes"]):
            events.append((change[0], 2, order, "change", (deployment_id, change)))
    for order, plan in enumerate(state["plans"].values()):
        events.append((plan["day"], 2, order, "plan", None))
    events.sort(key=lambda one: (one[0], one[1], one[2]))
    days = []
    for seq, (day, _, _, kind, payload) in enumerate(events, 1):
        if kind == "scan":
            payload["seq"] = seq
        elif kind == "pub":
            payload["pub_seq"] = seq
        elif kind == "change":
            payload[1][1] = seq
        days.append(day)
    state["days"] = days
    state["seq"] = len(days)
    state["as_of_floor"] = 0
    state["known_floor"] = state["highest"]
    state["scan_floor"] = state["highest"]
    for deployment_id in state["deployments"]:
        rebuild(state, deployment_id)
    rebuild_exposures(state)
    return state


def _carried_stage1(document: dict) -> dict:
    """This repository's stage-1 export in the shape its stage-3 service writes (stage 2,
    Upgrades: every package is `plain`)."""
    names = ("service", "format", "teams", "tokens", "deployments", "releases",
             "advisories", "exposures", "plans", "accepted_day", "idempotency")
    strict(document, names)
    required(document, *names)
    deployments = []
    check(isinstance(document["deployments"], list))
    for one in document["deployments"]:
        object_of(one)
        strict(one, ("deployment_id", "team_id", "settings", "runs", "last_scan_day",
                     "scans"))
        required(one, "deployment_id", "team_id", "settings", "scans")
        check(isinstance(one["scans"], list))
        scans = []
        for scan in one["scans"]:
            check(isinstance(scan, list) and len(scan) == 2
                  and isinstance(scan[1], list))
            scans.append([scan[0], [["plain", row[0], row[1]] for row in scan[1]]])
        deployments.append({"deployment_id": one["deployment_id"],
                            "team_id": one["team_id"], "settings": one["settings"],
                            "scans": scans})
    check(isinstance(document["releases"], list))
    check(isinstance(document["advisories"], list))
    check(isinstance(document["exposures"], list))
    check(isinstance(document["plans"], list))
    return {
        "service": CARRIED_STAGES[2], "format": 1,
        "teams": document["teams"], "tokens": document["tokens"],
        "deployments": deployments,
        "releases": [["plain", row[0], row[1], row[2]]
                     for row in document["releases"]],
        "advisories": [{**row, "ecosystem": "plain"} for row in document["advisories"]],
        "exposures": [[row[0], row[1], "plain", row[2], row[3], row[4], row[5]]
                      for row in document["exposures"]],
        "plans": [{**plan, "upgrades": [{**one, "ecosystem": "plain"}
                                        for one in plan["upgrades"]]}
                  for plan in document["plans"]],
        "yanks": [], "freezes": [],
        "accepted_day": document["accepted_day"],
        "idempotency": document["idempotency"]}


def state_from_carried(document) -> dict:
    """A stage-1, stage-2 or stage-3 export as this repository's own service writes it
    (stage 4, Upgrades).

    Its document says `"service": "exposure-stage1"`, `"exposure-stage2"` or
    `"exposure-stage3"` and `"format": 1`, and its rows are lists of positions rather than
    named objects. Its advisories were never amended, withdrawn or exploited late, it holds
    no acceptances, and it records no acceptance order, so the carried state is rebuilt
    from the scans, publications, changes and plans it names, ordered by day and then by
    the order the document lists them.
    """
    object_of(document)
    carried = document.get("service") if isinstance(document, dict) else None
    if carried == "exposure-stage1":
        document = _carried_stage1(document)
        carried = "exposure-stage1"
    names = ("service", "format", "teams", "tokens", "deployments", "releases",
             "advisories", "exposures", "plans", "yanks", "freezes", "accepted_day",
             "idempotency")
    strict(document, names + ("history",))
    required(document, *names)
    check(document["service"] in CARRIED_STAGES[1:] and document["format"] == 1)
    highest = one_day(document["accepted_day"])

    roles = {"feed": [], "scanner": [], "ops": []}
    spent = []
    check(isinstance(document["tokens"], list))
    for row in document["tokens"]:
        object_of(row)
        strict(row, ("token", "kind", "team_id"))
        required(row, "token", "kind", "team_id")
        token, kind = one_token(row["token"]), row["kind"]
        if kind == "team":
            one_id(row["team_id"])
            spent.append(token)
        else:
            check(kind in roles and row["team_id"] is None)
            roles[kind].append(token)
            spent.append(token)
    check(all(len(roles[kind]) == 1 for kind in roles))
    teams = []
    check(isinstance(document["teams"], list))
    for row in document["teams"]:
        object_of(row)
        strict(row, ("team_id", "token"))
        required(row, "team_id", "token")
        teams.append({"team_id": one_id(row["team_id"]),
                      "token": one_token(row["token"])})

    deployments, scans = [], []
    check(isinstance(document["deployments"], list))
    for row in document["deployments"]:
        object_of(row)
        strict(row, ("deployment_id", "team_id", "settings", "runs", "last_scan_day",
                     "scans"))
        required(row, "deployment_id", "team_id", "settings", "scans")
        settings = row["settings"]
        check(isinstance(settings, list) and settings)
        check(isinstance(settings[0], list) and len(settings[0]) == 3)
        check(one_day(settings[0][0]) == 0)
        changes = []
        for index, one in enumerate(settings):
            check(isinstance(one, list) and len(one) == 3)
            changes.append([one_day(one[0]), index, one_criticality(one[1]),
                            one_windows(one[2])])
        deployment_id = one_id(row["deployment_id"])
        deployments.append({"deployment_id": deployment_id,
                            "team_id": one_id(row["team_id"]),
                            "criticality": one_criticality(settings[-1][1]),
                            "windows": one_windows(settings[-1][2]),
                            "changes": changes})
        check(isinstance(row["scans"], list))
        for scan in row["scans"]:
            check(isinstance(scan, list) and len(scan) == 2)
            check(isinstance(scan[1], list))
            packages = []
            for item in scan[1]:
                check(isinstance(item, list) and len(item) == 3)
                ecosystem = one_ecosystem(item[0])
                packages.append({"ecosystem": ecosystem,
                                 "package": one_package(item[1]),
                                 "version": one_version(ecosystem, item[2])})
            scans.append({"deployment_id": deployment_id, "day": one_day(scan[0]),
                          "packages": packages})

    releases = []
    check(isinstance(document["releases"], list))
    for row in document["releases"]:
        check(isinstance(row, list) and len(row) in (4, 5))
        ecosystem = one_ecosystem(row[0])
        one_day(row[3])
        releases.append({"ecosystem": ecosystem, "package": one_package(row[1]),
                         "version": one_version(ecosystem, row[2]),
                         "requires": row[4] if len(row) == 5 else []})

    advisories = []
    check(isinstance(document["advisories"], list))
    for row in document["advisories"]:
        object_of(row)
        names = ("advisory_id", "ecosystem", "package", "ranges", "severity",
                 "likelihood", "published_day", "exploited_day")
        strict(row, names)
        required(row, *names)
        advisories.append({name: row[name] for name in names})

    exposures = []
    check(isinstance(document["exposures"], list))
    for row in document["exposures"]:
        check(isinstance(row, list) and len(row) == 7)
        ecosystem = one_ecosystem(row[2])
        exposures.append({"deployment_id": one_id(row[0]),
                          "advisory_id": one_id(row[1]),
                          "ecosystem": ecosystem, "package": one_package(row[3]),
                          "version": one_version(ecosystem, row[4]),
                          "opened_day": one_day(row[5]), "fix_by": one_int(row[6])})

    check(isinstance(document["plans"], list))
    yanks = []
    for row in document["yanks"]:
        check(isinstance(row, list) and len(row) == 4)
        ecosystem = one_ecosystem(row[0])
        yanks.append({"ecosystem": ecosystem, "package": one_package(row[1]),
                      "version": one_version(ecosystem, row[2]),
                      "day": one_day(row[3])})
    freezes = []
    check(isinstance(document["freezes"], list))
    for row in document["freezes"]:
        check(isinstance(row, list) and len(row) == 4)
        freezes.append({"deployment_id": one_id(row[0]), "from": one_day(row[1]),
                        "until": one_day(row[2]), "day": one_day(row[3])})

    idem = []
    check(isinstance(document["idempotency"], list))
    for row in document["idempotency"]:
        check(isinstance(row, list) and len(row) == 6)
        principal, key, path, body, status, response = row
        check(principal in ("feed", "scanner", "ops")
              or (isinstance(principal, str) and principal.startswith("team:")))
        check(isinstance(key, str) and key and isinstance(path, str))
        text = body if isinstance(body, str) else json.dumps(
            body, sort_keys=True, separators=(",", ":"))
        digest = hashlib.sha256(text.encode()).hexdigest()
        idem.append({"principal": principal, "key": key, "path": path,
                     "raw": digest, "norm": digest, "status": status,
                     "response": response})

    state = state_from_stage3({
        "format": STAGE3_FORMAT, "schema": SCHEMA,
        "feed_token": roles["feed"][0], "scanner_token": roles["scanner"][0],
        "ops_token": roles["ops"][0], "teams": teams, "spent": spent,
        "deployments": deployments, "releases": releases, "advisories": advisories,
        "scans": scans, "exposures": exposures, "plans": document["plans"],
        "yanks": yanks, "freezes": freezes, "idem": idem, "highest": highest})
    # Each earlier stage's export carries that stage's floors and no more. A stage-2
    # export carries the stage-3 rule for `as_of` (stage 3, Upgrades) and so a `known`
    # floor too; only the stage-3 export raises the scan floor (stage 4, Upgrades).
    if carried == "exposure-stage2":
        state["as_of_floor"] = highest
        state["known_floor"] = highest
        state["scan_floor"] = 0
    elif carried == "exposure-stage1":
        state["as_of_floor"] = 0
        state["known_floor"] = 0
        state["scan_floor"] = 0
    return state


def state_from_export(document) -> dict:
    """State from a document a stage 1, stage 2 or stage 3 service produced (§13)."""
    object_of(document)
    if document.get("format") == STAGE1_FORMAT:
        return state_from_stage1(document)
    if document.get("format") == STAGE2_FORMAT:
        return state_from_stage2(document)
    if document.get("format") == STAGE3_FORMAT:
        return state_from_stage3(document)
    if document.get("service") in CARRIED_STAGES and document.get("format") == 1:
        return state_from_carried(document)
    check(document.get("format") == FORMAT)
    return state_from_stage4(document)


def one_id_or_text(value) -> str:
    """A stored text field of an idempotency record."""
    check(isinstance(value, str))
    return value



# --- the service ----------------------------------------------------------------------------

class Service:
    """All state, the journal that makes it durable, and the request handlers."""

    def __init__(self, data_dir: str, policy: str = "greedy"):
        self.lock = threading.RLock()
        self.policy = policy
        os.makedirs(data_dir, exist_ok=True)
        self.path = os.path.join(data_dir, "journal.log")
        self.state = empty_state()
        self.fh = None
        self._rows = None       # the sorted open-exposure rows of `get /exposures`
        self._summary = None     # the answer of `get /summary`
        self._views = {}         # (cutoff, day) -> the exposure rows then
        self._replay()

    # ---- journal --------------------------------------------------------------------------

    def _record(self, record: dict) -> bytes:
        return json.dumps(record, separators=(",", ":"), sort_keys=True).encode("utf-8") + b"\n"

    def _replay(self) -> None:
        """Rebuild state from the journal, dropping a torn last line (§2, §12)."""
        data = b""
        if os.path.exists(self.path):
            with open(self.path, "rb") as handle:
                data = handle.read()
        offset, good = 0, 0
        while offset < len(data):
            end = data.find(b"\n", offset)
            if end < 0:
                break
            line = data[offset:end]
            offset = end + 1
            if not line.strip():
                good = offset
                continue
            try:
                record = json.loads(line)
            except ValueError:
                break
            self.apply(record)
            good = offset
        if good != len(data):
            with open(self.path, "wb") as handle:
                handle.write(data[:good])
                handle.flush()
                os.fsync(handle.fileno())
        self.fh = open(self.path, "ab")

    def close(self) -> None:
        """Close the journal; used when the process stops serving."""
        if self.fh is not None:
            self.fh.close()
            self.fh = None

    def _write(self, record: dict) -> None:
        """Append one record and make it durable before the caller answers (§2)."""
        self.fh.write(self._record(record))
        self.fh.flush()
        os.fsync(self.fh.fileno())

    def _rewrite(self, record: dict) -> None:
        """Replace the journal with one record: a reset or an import subsumes history."""
        self.fh.close()
        with open(self.path, "wb") as handle:
            handle.write(self._record(record))
            handle.flush()
            os.fsync(handle.fileno())
        self.fh = open(self.path, "ab")

    def commit(self, record: dict) -> None:
        """Apply a state change and journal it, journal first when it subsumes history."""
        if record["t"] in ("reset", "import"):
            self.apply(record)
            self._rewrite(record)
        else:
            self._write(record)
            self.apply(record)

    def apply(self, record: dict) -> None:
        """Apply one journal record to the state: the only place state changes."""
        self._rows = None
        self._summary = None
        self._views = {}
        kind = record.get("t")
        if kind == "reset":
            self.state = state_from_reset(record["body"])
            return
        if kind == "import":
            self.state = state_from_export(record["doc"])
            return
        state = self.state
        seq = record.get("seq", state["seq"] + 1)
        day = record.get("day")
        if kind == "release":
            key = (record["ecosystem"], record["package"])
            version = record["version"]
            state["releases"].setdefault(key, []).append(version)
            state["released"].setdefault(key, {})[rules.order(
                record["ecosystem"], version)] = version
            state["requires"].setdefault(key, {})[rules.order(
                record["ecosystem"], version)] = [
                    {"package": one["package"], "range": dict(one["range"])}
                    for one in record.get("requires", [])]
        elif kind == "advisory":
            advisory = dict(record["advisory"])
            advisory["pub_seq"] = seq
            advisory.setdefault("published_ranges",
                                [dict(one) for one in advisory["ranges"]])
            advisory.setdefault("published_severity", advisory["severity"])
            advisory.setdefault("amendments", [])
            advisory.setdefault("withdrawn", None)
            advisory.setdefault("amended_day", None)
            advisory.setdefault("withdrawn_day", None)
            advisory.setdefault("exploited_seq",
                                None if advisory["exploited_day"] is None else seq)
            advisory.setdefault("exploited_told_day", advisory["published_day"])
            state["advisories"][advisory["advisory_id"]] = advisory
            state["by_package"].setdefault(
                (advisory["ecosystem"], advisory["package"]), []).append(
                    advisory["advisory_id"])
            for deployment_id in state["deployments"]:
                if (advisory["ecosystem"], advisory["package"]) in current_packages(
                        state, deployment_id):
                    refresh(state, deployment_id, day, seq,
                            advisory_id=advisory["advisory_id"])
        elif kind == "amendment":
            advisory = state["advisories"][record["advisory_id"]]
            made = {"day": day, "seq": seq}
            if record.get("ranges") is not None:
                made["ranges"] = [dict(one) for one in record["ranges"]]
                advisory["ranges"] = [dict(one) for one in record["ranges"]]
            if record.get("severity") is not None:
                made["severity"] = record["severity"]
                advisory["severity"] = record["severity"]
            advisory.setdefault("amendments", []).append(made)
            advisory["amended_day"] = day
            self._retell(state, advisory, day, seq)
        elif kind == "withdrawal":
            advisory = state["advisories"][record["advisory_id"]]
            advisory["withdrawn"] = {"day": day, "seq": seq}
            advisory["withdrawn_day"] = day
            self._retell(state, advisory, day, seq)
        elif kind == "exploited":
            advisory = state["advisories"][record["advisory_id"]]
            advisory["exploited_day"] = record["exploited_day"]
            advisory["exploited_seq"] = seq
            advisory["exploited_told_day"] = day
        elif kind == "scan":
            deployment_id = record["deployment_id"]
            packages = {(ecosystem, package): version
                        for ecosystem, package, version in record["packages"]}
            log = state["scans"].setdefault(deployment_id, [])
            late = day < state["highest"]
            log.append({"day": day, "seq": seq, "packages": packages})
            log.sort(key=lambda one: (one["day"], one["seq"]))
            if late:
                rebuild(state, deployment_id)
            else:
                refresh(state, deployment_id, day, seq, packages=packages)
        elif kind == "change":
            deployment = state["deployments"][record["deployment_id"]]
            if record["criticality"] is not None:
                deployment["criticality"] = record["criticality"]
            if record["windows"] is not None:
                deployment["windows"] = list(record["windows"])
            deployment["changes"].append([day, seq, deployment["criticality"],
                                          list(deployment["windows"])])
        elif kind == "token":
            principal, token = record["principal"], record["token"]
            old = principal_token(state, principal)
            if old:
                state["tokens"].pop(old, None)
            state["tokens"][token] = principal
            state["spent"].add(token)
            if principal.startswith("team:"):
                state["teams"][principal[5:]] = token
            else:
                state[principal] = token
        elif kind == "plan":
            state["plans"][day] = {"day": day, "slots": record["slots"],
                                   "upgrades": record["upgrades"]}
        elif kind == "yank":
            key = (record["ecosystem"], record["package"])
            state["yanked"].setdefault(key, set()).add(rules.order(
                record["ecosystem"], record["version"]))
            state["yanks"].append({"ecosystem": record["ecosystem"],
                                   "package": record["package"],
                                   "version": record["version"], "day": day})
        elif kind == "freeze":
            state["freezes"].setdefault(record["deployment_id"], []).append(
                (record["from"], record["until"]))
            state["freeze_log"].append({"deployment_id": record["deployment_id"],
                                        "from": record["from"], "until": record["until"],
                                        "day": day})
        elif kind == "acceptance":
            state["acceptances"].append({"deployment_id": record["deployment_id"],
                                         "advisory_id": record["advisory_id"],
                                         "from": day, "until": record["until"],
                                         "day": day, "seq": seq})
        elif kind != "idem":
            raise ValueError(f"unknown journal record {kind!r}")
        if kind != "idem":
            state["highest"] = max(state["highest"], day)
            state["days"].append(day)
            state["seq"] = max(state["seq"], seq)
            state["dirty"] = True
        if record.get("idem"):
            entry = record["idem"]
            state["idem"].setdefault(entry["principal"], {})[entry["key"]] = {
                "path": entry["path"], "raw": entry["raw"], "norm": entry["norm"],
                "status": entry["status"], "response": entry["response"]}

    def _retell(self, state: dict, advisory: dict, day: int, seq: int) -> None:
        """Recompute the exposure to `advisory` for every deployment that runs its package."""
        key = (advisory["ecosystem"], advisory["package"])
        for deployment_id in state["deployments"]:
            if key in current_packages(state, deployment_id) or \
                    advisory["advisory_id"] in state["live"].get(deployment_id, {}):
                refresh(state, deployment_id, day, seq,
                        advisory_id=advisory["advisory_id"])

    # ---- routing (§5) ---------------------------------------------------------------------

    ROUTES = (
        ("GET", "/health", "health", None),
        ("POST", "/_test/reset", "reset", None),
        ("GET", "/_test/export", "export", None),
        ("POST", "/_test/import", "import", None),
        ("POST", "/releases", "release", "feed"),
        ("POST", "/advisories", "advisory", "feed"),
        ("POST", "/advisories/{id}/amendments", "amendment", "feed"),
        ("POST", "/advisories/{id}/withdrawal", "withdrawal", "feed"),
        ("POST", "/advisories/{id}/exploited", "exploited", "feed"),
        ("GET", "/advisories/{id}", "get_advisory", "ops"),
        ("POST", "/deployments/{id}/scans", "scan", "scanner"),
        ("GET", "/deployments/{id}", "get_deployment", ("team", "ops")),
        ("POST", "/deployments/{id}/changes", "change", "ops"),
        ("POST", "/acceptances", "acceptance", ("team", "ops")),
        ("GET", "/exposures", "exposures", ("team", "ops")),
        ("POST", "/plans", "plan", "ops"),
        ("GET", "/summary", "summary", "ops"),
        ("POST", "/tokens", "token", "ops"),
        ("POST", "/yanks", "yank", "feed"),
        ("POST", "/freezes", "freeze", ("team", "ops")),
        ("GET", "/dashboard", "dashboard", None),
    )

    def route(self, method: str, path: str):
        """(handler name, path ids, allowed kinds) for `method path`, or None."""
        pieces = path.strip("/").split("/") if path.strip("/") else []
        for want_method, pattern, name, allowed in self.ROUTES:
            wanted = pattern.strip("/").split("/")
            if want_method != method or len(wanted) != len(pieces):
                continue
            ids = []
            for want, got in zip(wanted, pieces):
                if want == "{id}":
                    ids.append(got)
                elif want != got:
                    break
            else:
                return name, ids, allowed
        return None

    # ---- one request ----------------------------------------------------------------------

    def handle(self, method: str, path: str, query: dict, headers: dict, raw: bytes):
        """(status, payload) for one request; raises ApiError for a refusal."""
        found = self.route(method, path)
        if found is None:
            refuse("not_found")
        name, ids, allowed = found
        with self.lock:
            principal = None
            if allowed is not None:
                token = ""
                header = headers.get("Authorization") or ""
                if header.lower().startswith("bearer "):
                    token = header[7:].strip()
                principal = self.state["tokens"].get(token) if token else None
                if principal is None:
                    refuse("unauthenticated")
                kind = principal.split(":", 1)[0]
                if isinstance(allowed, str):
                    if kind != allowed:
                        refuse("forbidden")
                elif kind not in allowed:
                    refuse("forbidden")
            handler = getattr(self, "h_" + name)
            return handler(path, ids, query, headers, raw, principal)

    # ---- helpers --------------------------------------------------------------------------

    def stale(self, day: int) -> None:
        """409 stale_time when `day` is older than the highest accepted (§3)."""
        if day < self.state["highest"]:
            refuse("stale_time")

    def stale_scan(self, day: int) -> None:
        """A scan may lag the highest accepted day by up to 14 days (stage 4, Late scans)."""
        if day < self.state["highest"] - 14 or day < self.state.get("scan_floor", 0):
            refuse("stale_time")

    def known_deployment(self, deployment_id: str, principal) -> dict:
        """The deployment record, 404 when unknown and 404 when another team's (§5, §8)."""
        deployment = self.state["deployments"].get(deployment_id)
        if deployment is None:
            refuse("not_found")
        if principal is not None and principal.startswith("team:") and \
                deployment["team_id"] != principal[5:]:
            refuse("not_found")
        return deployment

    def known_advisory(self, advisory_id: str) -> dict:
        """The advisory, 404 when unknown."""
        advisory = self.state["advisories"].get(advisory_id)
        if advisory is None:
            refuse("not_found")
        return advisory

    def past_day(self, query: dict):
        """The `as_of` query parameter: a day from the floor to the highest, or None.

        Anything else is validation_failed (stage 3, Reading the past). Callers check it
        after the filters the stage names before it.
        """
        if "as_of" not in query:
            return None
        text = query["as_of"]
        check(isinstance(text, str) and re.fullmatch(r"[0-9]+", text) is not None)
        day = int(text)
        check(day <= self.state["highest"] and day >= self.state.get("as_of_floor", 0))
        return day

    def known_day(self, query: dict, day):
        """The `known` query parameter, checked after `as_of` (stage 4, Reading what was
        known)."""
        if "known" not in query:
            return None
        check(day is not None)
        text = query["known"]
        check(isinstance(text, str) and re.fullmatch(r"[0-9]+", text) is not None)
        known = int(text)
        check(day <= known <= self.state["highest"])
        check(known >= self.state.get("known_floor", 0))
        return known

    def view(self, day: int, known) -> list:
        """The open exposure rows at the end of `day`, as known at the end of `known`."""
        cutoff = None if known is None else _cutoff(self.state, known)
        marker = (cutoff, day)
        found = self._views.get(marker)
        if found is None:
            found = rows_of(self.state, filtered(self.state, cutoff, day), day)
            self._views[marker] = found
        return found

    # ---- /health and /_test (§2, §4, §13) --------------------------------------------------

    def h_health(self, path, ids, query, headers, raw, principal):
        return 200, {"status": "ok"}

    def h_reset(self, path, ids, query, headers, raw, principal):
        body = validate_reset(parse_json(raw))
        self.commit({"t": "reset", "body": body})
        return 204, None

    def h_export(self, path, ids, query, headers, raw, principal):
        return 200, state_to_export(self.state)

    def h_import(self, path, ids, query, headers, raw, principal):
        document = parse_json(raw)
        state_from_export(document)
        self.commit({"t": "import", "doc": document})
        return 204, None

    # ---- §12 retries -----------------------------------------------------------------------

    def key_of(self, headers: dict) -> str:
        """The request's Idempotency-Key, refused unless it is 1 to 200 characters (§12)."""
        key = headers.get("Idempotency-Key")
        check(isinstance(key, str) and 1 <= len(key) <= 200)
        return key

    def repeat(self, body_path: str, headers: dict, raw: bytes, principal: str):
        """The answer a repeat of this request already got, or None (§12).

        Called after the body is validated, so a used key with an invalid body is the 422 the
        body earns, not a reuse refusal (§4's first-failure order).
        """
        stored = self.state["idem"].get(principal, {}).get(self.key_of(headers))
        if stored is None:
            return None
        if stored["path"] != body_path or not _same_body(stored, raw):
            refuse("idempotency_key_reuse")
        return stored["status"], stored["response"]

    def entry(self, principal: str, headers: dict, status: int, response, raw: bytes,
              body_path: str) -> dict:
        """The idempotency record a completed request leaves behind."""
        return {"principal": principal, "key": headers.get("Idempotency-Key", ""),
                "path": body_path, "raw": _digest(raw), "norm": _norm(raw),
                "status": status, "response": response}

    def refuse_with_entry(self, error: ApiError, principal, headers, raw, body_path) -> None:
        """Journal a refusal so a retry with its key returns the same answer (§12)."""
        if principal is None:
            return
        key = headers.get("Idempotency-Key")
        if not isinstance(key, str) or not 1 <= len(key) <= 200:
            return
        if ("idempotency_key_reuse" == error.code):
            return
        # A key already answers something — for another body, or for this one under a
        # different reading of it. The first response stands; a later refusal never
        # replaces it.
        if key in self.state["idem"].get(principal, {}):
            return
        record = {"t": "idem", "idem": self.entry(
            principal, headers, error.status, {"error": {"code": error.code,
                                                         "message": error.code}}, raw, body_path)}
        record["idem"]["principal"] = principal
        self._write(record)
        self.apply(record)

    def posted(self, validate, run, principal, path, headers, raw):
        """Run a POST behind §4's order: key, body, a repeated key, stale_time, then state."""
        self.key_of(headers)
        try:
            checked = validate(raw)
            answered = self.repeat(path, headers, raw, principal)
            if answered is not None:
                return answered
            status, response, record = run(checked)
        except ApiError as error:
            self.refuse_with_entry(error, principal, headers, raw, path)
            raise
        record["idem"] = self.entry(principal, headers, status, response, raw, path)
        record["seq"] = self.state["seq"] + 1
        self.commit(record)
        return status, response

    # ---- §6 releases -----------------------------------------------------------------------

    def h_release(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("package", "version", "day", "ecosystem",
                                            "requires"))
            required(body, "package", "version", "day")
            ecosystem = ("plain" if "ecosystem" not in body
                         else one_ecosystem(body["ecosystem"]))
            package = one_package(body["package"])
            requires = _check_requires(body.get("requires", []), ecosystem, package)
            return {"ecosystem": ecosystem, "package": package,
                    "version": one_version(ecosystem, body["version"]),
                    "day": one_day(body["day"]), "requires": requires}

        def run(checked):
            ecosystem, package = checked["ecosystem"], checked["package"]
            version, day = checked["version"], checked["day"]
            self.stale(day)
            key = (ecosystem, package)
            if rules.order(ecosystem, version) in self.state["released"].get(key, {}):
                refuse("already_released")
            response = {"release": {"ecosystem": ecosystem, "package": package,
                                    "version": version, "day": day,
                                    "requires": checked["requires"]}}
            return 201, response, {"t": "release", "ecosystem": ecosystem,
                                   "package": package, "version": version, "day": day,
                                   "requires": checked["requires"]}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- stage 2, Yanked releases ----------------------------------------------------------

    def h_yank(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("ecosystem", "package", "version", "day"))
            required(body, "package", "version", "day")
            ecosystem = ("plain" if "ecosystem" not in body
                         else one_ecosystem(body["ecosystem"]))
            return {"ecosystem": ecosystem, "package": one_package(body["package"]),
                    "version": one_version(ecosystem, body["version"]),
                    "day": one_day(body["day"])}

        def run(checked):
            ecosystem, package = checked["ecosystem"], checked["package"]
            version, day = checked["version"], checked["day"]
            self.stale(day)
            key = (ecosystem, package)
            at = rules.order(ecosystem, version)
            released = self.state["released"].get(key, {})
            if at not in released:
                refuse("unknown_release")
            if at in self.state["yanked"].get(key, ()):
                refuse("already_yanked")
            named = released[at]
            response = {"yank": {"ecosystem": ecosystem, "package": package,
                                 "version": named, "day": day}}
            return 200, response, {"t": "yank", "ecosystem": ecosystem, "package": package,
                                   "version": named, "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- §7 advisories ---------------------------------------------------------------------

    def h_advisory(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("advisory_id", "package", "ranges", "severity",
                                            "likelihood", "day", "ecosystem"))
            required(body, "advisory_id", "package", "ranges", "severity", "likelihood", "day")
            ecosystem = ("plain" if "ecosystem" not in body
                         else one_ecosystem(body["ecosystem"]))
            severity = one_int(body["severity"])
            check(0 <= severity <= 100)
            likelihood = one_int(body["likelihood"])
            check(0 <= likelihood <= 1000)
            return {"advisory_id": one_id(body["advisory_id"]), "ecosystem": ecosystem,
                    "package": one_package(body["package"]),
                    "ranges": _check_ranges(body["ranges"], ecosystem), "severity": severity,
                    "likelihood": likelihood, "day": one_day(body["day"])}

        def run(checked):
            day = checked["day"]
            self.stale(day)
            if checked["advisory_id"] in self.state["advisories"]:
                refuse("already_exists")
            advisory = {name: checked[name] for name in
                        ("advisory_id", "ecosystem", "package", "ranges", "severity",
                         "likelihood")}
            advisory.update({"published_day": day, "exploited_day": None,
                             "published_ranges": [dict(one) for one in checked["ranges"]],
                             "published_severity": checked["severity"],
                             "amendments": [], "withdrawn": None,
                             "amended_day": None, "withdrawn_day": None})
            return 201, {"advisory": advisory_view(advisory)}, {
                "t": "advisory", "advisory": advisory, "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_exploited(self, path, ids, query, headers, raw, principal):
        advisory_id = ids[0]
        advisory = self.known_advisory(advisory_id)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "since"))
            required(body, "day")
            day = one_day(body["day"])
            since = None
            if "since" in body:
                since = one_int(body["since"])
                check(0 <= since <= day)
            return {"day": day, "since": since}

        def run(checked):
            day, since = checked["day"], checked["since"]
            self.stale(day)
            if advisory.get("withdrawn") is not None:
                refuse("withdrawn")
            if advisory["exploited_day"] is not None:
                refuse("already_exploited")
            if since is not None and since < advisory["published_day"]:
                refuse("before_publication")
            target = day if since is None else since
            return 200, {"advisory": advisory_view({**advisory, "exploited_day": target})}, {
                "t": "exploited", "advisory_id": advisory_id, "day": day,
                "exploited_day": target}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_amendment(self, path, ids, query, headers, raw, principal):
        advisory_id = ids[0]
        advisory = self.known_advisory(advisory_id)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "ranges", "severity"))
            required(body, "day")
            check("ranges" in body or "severity" in body)
            made = {"day": one_day(body["day"])}
            if "ranges" in body:
                made["ranges"] = _check_ranges(body["ranges"], advisory["ecosystem"])
            if "severity" in body:
                number = one_int(body["severity"])
                check(0 <= number <= 100)
                made["severity"] = number
            return made

        def run(checked):
            day = checked["day"]
            self.stale(day)
            if advisory.get("withdrawn") is not None:
                refuse("withdrawn")
            ranges, severity = checked.get("ranges"), checked.get("severity")
            after = dict(advisory)
            if ranges is not None:
                after["ranges"] = ranges
            if severity is not None:
                after["severity"] = severity
            after["amended_day"] = day
            return 200, {"advisory": advisory_view(after)}, {
                "t": "amendment", "advisory_id": advisory_id, "day": day,
                "ranges": ranges, "severity": severity}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_withdrawal(self, path, ids, query, headers, raw, principal):
        advisory_id = ids[0]
        advisory = self.known_advisory(advisory_id)

        def validate(raw):
            body = strict(parse_json(raw), ("day",))
            required(body, "day")
            return {"day": one_day(body["day"])}

        def run(checked):
            day = checked["day"]
            self.stale(day)
            if advisory.get("withdrawn") is not None:
                refuse("withdrawn")
            after = dict(advisory, withdrawn_day=day)
            return 200, {"advisory": advisory_view(after)}, {
                "t": "withdrawal", "advisory_id": advisory_id, "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_get_advisory(self, path, ids, query, headers, raw, principal):
        return 200, {"advisory": advisory_view(self.known_advisory(ids[0]))}

    # ---- §8 deployments --------------------------------------------------------------------

    def h_scan(self, path, ids, query, headers, raw, principal):
        deployment_id = ids[0]
        self.known_deployment(deployment_id, None)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "packages"))
            required(body, "day", "packages")
            check(isinstance(body["packages"], list))
            packages = []
            for item in body["packages"]:
                object_of(item)
                strict(item, ("package", "version", "ecosystem"))
                required(item, "package", "version")
                ecosystem = ("plain" if "ecosystem" not in item
                             else one_ecosystem(item["ecosystem"]))
                packages.append((ecosystem, one_package(item["package"]),
                                 one_version(ecosystem, item["version"])))
            check(len({(ecosystem, package) for ecosystem, package, _ in packages})
                  == len(packages))
            return {"day": one_day(body["day"]), "packages": packages}

        def run(checked):
            day, packages = checked["day"], checked["packages"]
            self.stale_scan(day)
            for ecosystem, package, version in packages:
                if not _released(self.state, ecosystem, package, version):
                    refuse("unknown_release")
            running = {(ecosystem, package): version
                       for ecosystem, package, version in packages}
            log = self.state["scans"].get(deployment_id, [])
            last = max([{"day": day, "seq": self.state["seq"] + 1, "packages": running}]
                       + log, key=lambda one: (one["day"], one["seq"]))
            after = deployment_view_of(self.state, deployment_id, last["packages"],
                                       last["day"])
            return 200, {"deployment": after}, {
                "t": "scan", "deployment_id": deployment_id, "day": day,
                "packages": [list(one) for one in packages]}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_get_deployment(self, path, ids, query, headers, raw, principal):
        self.known_deployment(ids[0], principal)
        day = self.past_day(query)
        if day is not None:
            return 200, {"deployment": deployment_at(self.state, ids[0], day)}
        return 200, {"deployment": deployment_view(self.state, ids[0])}

    def h_change(self, path, ids, query, headers, raw, principal):
        deployment_id = ids[0]
        self.known_deployment(deployment_id, None)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "criticality", "windows"))
            required(body, "day")
            check("criticality" in body or "windows" in body)
            return {"day": one_day(body["day"]),
                    "criticality": (None if "criticality" not in body
                                    else one_criticality(body["criticality"])),
                    "windows": None if "windows" not in body else one_windows(body["windows"])}

        def run(checked):
            day, criticality, windows = (checked["day"], checked["criticality"],
                                         checked["windows"])
            self.stale(day)
            return 200, {"deployment": _changed_view(self.state, deployment_id,
                                                     criticality, windows)}, {
                "t": "change", "deployment_id": deployment_id, "day": day,
                "criticality": criticality, "windows": windows}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- stage 2, Freezes ------------------------------------------------------------------

    def h_freeze(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("deployment_id", "from", "until", "day"))
            required(body, "deployment_id", "from", "until", "day")
            start = one_day(body["from"])
            until = one_day(body["until"])
            day = one_day(body["day"])
            check(start >= day and until >= start)
            return {"deployment_id": one_id(body["deployment_id"]), "from": start,
                    "until": until, "day": day}

        def run(checked):
            self.stale(checked["day"])
            self.known_deployment(checked["deployment_id"], principal)
            freeze = {"deployment_id": checked["deployment_id"], "from": checked["from"],
                      "until": checked["until"], "day": checked["day"]}
            return 201, {"freeze": freeze}, {"t": "freeze", **freeze}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- §9 exposures ----------------------------------------------------------------------

    def h_acceptance(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("deployment_id", "advisory_id", "until", "day"))
            required(body, "deployment_id", "advisory_id", "until", "day")
            day, until = one_day(body["day"]), one_day(body["until"])
            check(until >= day)
            return {"deployment_id": one_id(body["deployment_id"]),
                    "advisory_id": one_id(body["advisory_id"]),
                    "until": until, "day": day}

        def run(checked):
            day = checked["day"]
            self.stale(day)
            deployment_id = checked["deployment_id"]
            self.known_deployment(deployment_id, principal)
            advisory_id = checked["advisory_id"]
            if advisory_id not in self.state["live"].get(deployment_id, {}):
                refuse("not_exposed")
            acceptance = {"deployment_id": deployment_id, "advisory_id": advisory_id,
                          "from": day, "until": checked["until"]}
            return 201, {"acceptance": acceptance}, {
                "t": "acceptance", "deployment_id": deployment_id,
                "advisory_id": advisory_id, "until": checked["until"], "day": day}
        return self.posted(validate, run, principal, path, headers, raw)

    def h_exposures(self, path, ids, query, headers, raw, principal):
        ensure_exposures(self.state)
        only = query.get("deployment_id")
        if only is not None:
            if not rules.is_id(only) or only not in self.state["deployments"]:
                refuse("not_found")
            if principal.startswith("team:") and \
                    self.state["deployments"][only]["team_id"] != principal[5:]:
                refuse("not_found")
        ecosystem = query.get("ecosystem")
        if ecosystem is not None and not rules.is_ecosystem(ecosystem):
            refuse("validation_failed")
        limit = 100
        if "limit" in query:
            try:
                limit = int(query["limit"])
            except (TypeError, ValueError):
                refuse("validation_failed")
            check(1 <= limit <= 500)
        after = None
        if "after" in query:
            parts = query["after"].split("/")
            check(len(parts) == 2 and rules.is_id(parts[0]) and rules.is_id(parts[1]))
            after = (parts[0], parts[1])
        day = self.past_day(query)
        known = self.known_day(query, day)
        if day is None:
            rows = self._rows
            if rows is None:
                rows = self._rows = exposure_rows(self.state)
        else:
            rows = self.view(day, known)
        if principal.startswith("team:"):
            team_id = principal[5:]
            rows = [row for row in rows
                    if self.state["deployments"][row["deployment_id"]]["team_id"] == team_id]
        if only is not None:
            rows = [row for row in rows if row["deployment_id"] == only]
        if ecosystem is not None:
            rows = [row for row in rows if row["ecosystem"] == ecosystem]
        if after is not None:
            rows = [row for row in rows
                    if (row["deployment_id"], row["advisory_id"]) > after]
        return 200, {"exposures": rows[:limit], "has_more": len(rows) > limit}

    # ---- §10 plans -------------------------------------------------------------------------

    def h_plan(self, path, ids, query, headers, raw, principal):
        ensure_exposures(self.state)

        def validate(raw):
            body = strict(parse_json(raw), ("day", "slots"))
            required(body, "day", "slots")
            day, slots = one_day(body["day"]), one_int(body["slots"])
            check(0 <= slots <= 1000)
            return {"day": day, "slots": slots}

        def run(checked):
            day, slots = checked["day"], checked["slots"]
            self.stale(day)
            if day in self.state["plans"]:
                refuse("already_planned")
            plan = rules.baseline_upgrades if self.policy == "baseline" \
                else rules.plan_upgrades
            upgrades = plan(self.state, day, slots)
            return 201, {"plan": {"day": day, "slots": slots, "upgrades": upgrades}}, {
                "t": "plan", "day": day, "slots": slots, "upgrades": upgrades}
        return self.posted(validate, run, principal, path, headers, raw)

    # ---- §11 summary -----------------------------------------------------------------------

    def h_summary(self, path, ids, query, headers, raw, principal):
        ensure_exposures(self.state)
        day = self.past_day(query)
        known = self.known_day(query, day)
        if day is not None:
            return 200, summary_of(self.state, day, self.view(day, known))
        if self._summary is None:
            self._summary = summary(self.state)
        return 200, self._summary

    # ---- stage 2, Dashboard ----------------------------------------------------------------

    def h_dashboard(self, path, ids, query, headers, raw, principal):
        """`GET /dashboard`: a page served by this service and loading nothing off-host."""
        return 200, dashboard.page()

    # ---- §5 tokens -------------------------------------------------------------------------

    def h_token(self, path, ids, query, headers, raw, principal):
        def validate(raw):
            body = strict(parse_json(raw), ("role", "team_id", "token", "day"))
            required(body, "token", "day")
            check(("role" in body) != ("team_id" in body))
            role = None
            if "role" in body:
                check(body["role"] in ("feed", "scanner"))
                role = body["role"]
            return {"token": one_token(body["token"]), "day": one_day(body["day"]),
                    "role": role,
                    "team_id": None if "team_id" not in body else one_id(body["team_id"])}

        def run(checked):
            token, day = checked["token"], checked["day"]
            role, team_id = checked["role"], checked["team_id"]
            self.stale(day)
            if team_id is not None and team_id not in self.state["teams"]:
                refuse("not_found")
            if token in self.state["spent"]:
                refuse("token_taken")
            who = role if role is not None else "team:" + team_id
            answer = ({"role": role, "day": day} if role is not None
                      else {"team_id": team_id, "day": day})
            return 200, {"token": answer}, {"t": "token", "principal": who, "token": token,
                                            "day": day}
        return self.posted(validate, run, principal, path, headers, raw)


def _changed_view(state: dict, deployment_id: str, criticality, windows) -> dict:
    """The deployment record a change would leave: the handler's echo before the commit."""
    deployment = state["deployments"][deployment_id]
    view = deployment_view(state, deployment_id)
    view["criticality"] = deployment["criticality"] if criticality is None else criticality
    view["windows"] = list(deployment["windows"] if windows is None else windows)
    return view


def _digest(raw: bytes) -> str:
    """A stable digest of a request body."""
    return hashlib.sha256(raw or b"").hexdigest()


def _norm(raw: bytes):
    """A digest of the body's JSON normalised, or None when it is not JSON."""
    try:
        body = json.loads(raw) if raw else None
    except ValueError:
        return None
    return hashlib.sha256(json.dumps(body, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()


def _same_body(stored: dict, raw: bytes) -> bool:
    """Whether `raw` is the body `stored` answered (§12: the same body)."""
    if stored["raw"] == _digest(raw):
        return True
    norm = _norm(raw)
    return norm is not None and stored.get("norm") == norm


# --- HTTP ---------------------------------------------------------------------------------

class Handler(BaseHTTPRequestHandler):
    """Routes each request to the service and writes its answer."""

    protocol_version = "HTTP/1.1"
    server_version = "exposure/1"
    sys_version = ""
    service: Service = None  # set in main()/make_server()

    def log_message(self, *args):  # pylint: disable=arguments-differ
        pass

    def do_GET(self):  # pylint: disable=invalid-name
        self.serve("GET")

    def do_POST(self):  # pylint: disable=invalid-name
        self.serve("POST")

    def do_PUT(self):  # pylint: disable=invalid-name
        self.serve("PUT")

    def do_DELETE(self):  # pylint: disable=invalid-name
        self.serve("DELETE")

    def do_PATCH(self):  # pylint: disable=invalid-name
        self.serve("PATCH")

    def serve(self, method: str) -> None:
        """Answer one request."""
        parsed = urlparse(self.path)
        # Blank values are kept: `?after=` names an after that is not two ids, so it is 422
        # rather than an absent filter (§9).
        query = {name: values[0]
                 for name, values in parse_qs(parsed.query, keep_blank_values=True).items()}
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = 0
        raw = self.rfile.read(length) if length > 0 else b""
        try:
            status, payload = self.service.handle(method, parsed.path, query,
                                                  dict(self.headers.items()), raw)
        except ApiError as error:
            status, payload = error.status, {"error": {"code": error.code,
                                                       "message": error.code}}
        except Exception:  # pylint: disable=broad-except
            status, payload = 500, {"error": {"code": "internal", "message": "internal"}}
        if payload is None:
            body = b""
            content = None
        elif isinstance(payload, bytes):
            body = payload
            content = "text/html; charset=utf-8"
        else:
            body = json.dumps(payload, separators=(",", ":")).encode("utf-8")
            content = "application/json; charset=utf-8"
        encoded = False
        if len(body) > 4096 and "gzip" in (self.headers.get("Accept-Encoding") or ""):
            body = gzip.compress(body, 6)
            encoded = True
        self.send_response(status)
        if body:
            self.send_header("Content-Type", content)
            if encoded:
                self.send_header("Content-Encoding", "gzip")
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        if body:
            self.wfile.write(body)


class Server(ThreadingHTTPServer):
    """A threaded server deep enough for 50 requests in flight (§2)."""

    request_queue_size = 256
    daemon_threads = True
    allow_reuse_address = True


def make_server(port: int, data_dir: str, policy: str = "greedy") -> Server:
    """A server bound to `port` with the service rooted at `data_dir`."""
    service = Service(data_dir, policy)
    handler = type("BoundHandler", (Handler,), {"service": service})
    server = Server(("0.0.0.0", port), handler)
    server.service = service
    return server


def main() -> None:
    """Serve on PORT (default 8080) until killed (§2)."""
    port = int(os.environ.get("PORT", "8080"))
    data_dir = os.environ.get("DATA_DIR", "/app/data")
    server = make_server(port, data_dir, os.environ.get("PLAN_POLICY", "greedy"))
    print(f"exposure stage-4 listening on 0.0.0.0:{port}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()


