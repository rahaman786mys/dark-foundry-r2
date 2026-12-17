"""Stage 3: requirements (R1-R4), top-level packages and `via` (R5-R7), plan rules 3-4
(R8-R10), reads of the past (R11-R15), a stage-2 import (R16), the starting policy (R17),
and the export/restart the earlier stages still demand (R21)."""

from __future__ import annotations

import copy

import pytest

WREN = {"ecosystem": "wren"}


def release(fleet, package, version, requires=(), day=0):
    body = {"package": package, "version": version, "day": day, **WREN,
            "requires": [{"package": other,
                          "range": {"introduced": low, "fixed": high}}
                         for other, low, high in requires]}
    return fleet.post(fleet.feed, "/releases", body)


def advisory(fleet, package="libz", fixed="1.1.0", severity=80, day=0, ranges=None):
    return fleet.post(fleet.feed, "/advisories", {
        "advisory_id": "A1", "package": package, **WREN,
        "ranges": ranges or [{"introduced": None, "fixed": fixed}],
        "severity": severity, "likelihood": 100, "day": day})


def scan(fleet, deployment_id, day, **running):
    return fleet.post(fleet.scanner, f"/deployments/{deployment_id}/scans", {
        "day": day, "packages": [{"package": name, "version": version, **WREN}
                                 for name, version in sorted(running.items())]})


def upgrades(answer):
    return [(one["deployment_id"], one["package"], one["version"])
            for one in answer.json()["plan"]["upgrades"]]


# --- R1-R4: a release says what it requires ---------------------------------------------

def test_r1_a_release_shows_its_requirements(fleet):
    answer = release(fleet, "api", "1.0.0", [("libz", "1.0.0", "2.0.0")])
    assert answer.status_code == 201
    made = answer.json()["release"]
    assert made["requires"] == [{"package": "libz",
                                 "range": {"introduced": "1.0.0", "fixed": "2.0.0"}}]


def test_r3_a_release_without_requires_shows_an_empty_list(fleet):
    answer = fleet.post(fleet.feed, "/releases",
                        {"package": "libz", "version": "1.0.0", "day": 0})
    assert answer.status_code == 201
    assert answer.json()["release"]["requires"] == []


def test_r4_requirements_are_checked(fleet):
    assert release(fleet, "libz", "1.0.0").status_code == 201
    own = release(fleet, "api", "1.0.0", [("api", "1.0.0", "2.0.0")])
    assert own.status_code == 422, own.text
    twice = release(fleet, "api2", "1.0.0",
                    [("libz", "1.0.0", "2.0.0"), ("libz", "1.0.0", "3.0.0")])
    assert twice.status_code == 422, twice.text
    backwards = release(fleet, "api3", "1.0.0", [("ghost", "2.0.0", "1.0.0")])
    assert backwards.status_code == 422, backwards.text
    eleven = release(fleet, "api4", "1.0.0",
                     [("ghost", "1.0.0", None)] * 11)
    assert eleven.status_code == 422, eleven.text
    unknown = fleet.post(fleet.feed, "/releases", {
        "package": "api9", "version": "1.0.0", "day": 0,
        "requires": [{"package": "libz", "range": {"introduced": None, "fixed": None},
                      "extra": 1}]})
    assert unknown.status_code == 422


def test_r2_the_required_package_need_not_be_released(fleet):
    assert release(fleet, "api", "1.0.0", [("ghost", "1.0.0", None)]).status_code == 201


# --- R5-R7: top-level packages and via ---------------------------------------------------

def test_r5_to_r7_via_names_the_top_level_packages(fleet):
    for version in ("1.0.0", "1.1.0"):
        assert release(fleet, "libz", version).status_code == 201
    assert release(fleet, "api", "1.0.0", [("libz", "1.0.0", "2.0.0")]).status_code == 201
    assert release(fleet, "worker", "1.0.0", [("libz", "1.0.0", None)]).status_code == 201
    assert advisory(fleet).status_code == 201
    assert scan(fleet, "d3", 0, api="1.0.0", worker="1.0.0", libz="1.0.0").status_code == 200
    listed = fleet.ops.get("/exposures").json()["exposures"]
    assert [(one["package"], one["via"]) for one in listed] == [("libz", ["api", "worker"])]


def test_r7_a_top_level_package_reaches_itself(fleet):
    assert release(fleet, "libz", "1.0.0").status_code == 201
    assert advisory(fleet).status_code == 201
    assert scan(fleet, "d3", 0, libz="1.0.0").status_code == 200
    assert fleet.ops.get("/exposures").json()["exposures"][0]["via"] == ["libz"]


def test_r7_a_cycle_reaches_nothing_from_a_top_level(fleet):
    assert release(fleet, "api", "1.0.0", [("worker", "1.0.0", None)]).status_code == 201
    assert release(fleet, "worker", "1.0.0", [("api", "1.0.0", None)]).status_code == 201
    assert advisory(fleet, package="api", fixed="2.0.0").status_code == 201
    assert scan(fleet, "d3", 0, api="1.0.0", worker="1.0.0").status_code == 200
    listed = fleet.ops.get("/exposures").json()["exposures"]
    assert [one["via"] for one in listed] == [[]]


# --- R8-R10: plans ----------------------------------------------------------------------

def bundle(fleet, slots_day=0):
    """The spec's three-slot example: clients pinned below the fix, and a newer major."""
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert release(fleet, "libz", version).status_code == 201
    assert release(fleet, "api", "1.0.0", [("libz", "1.0.0", "1.1.0")]).status_code == 201
    assert release(fleet, "worker", "1.0.0", [("libz", "1.0.0", "1.1.0")]).status_code == 201
    assert release(fleet, "api", "2.0.0", [("libz", "1.1.0", None)]).status_code == 201
    assert release(fleet, "worker", "2.0.0", [("libz", "1.1.0", "2.0.0")]).status_code == 201
    assert advisory(fleet, fixed="1.1.0", severity=90).status_code == 201
    assert scan(fleet, "d3", slots_day, api="1.0.0", worker="1.0.0",
                libz="1.0.0").status_code == 200


def test_r8_one_upgrade_never_breaks_a_requirement(fleet):
    assert release(fleet, "libz", "1.0.0").status_code == 201
    assert release(fleet, "libz", "1.1.0").status_code == 201
    assert release(fleet, "libz", "2.0.0").status_code == 201
    assert release(fleet, "api", "1.0.0", [("libz", "1.0.0", "2.0.0")]).status_code == 201
    assert advisory(fleet, fixed="1.1.0").status_code == 201
    assert scan(fleet, "d3", 0, api="1.0.0", libz="1.0.0").status_code == 200
    assert upgrades(fleet.post(fleet.ops, "/plans", {"day": 0, "slots": 1})) == [
        ("d3", "libz", "1.1.0")]


def test_r8_r10_a_set_of_upgrades_closes_what_one_cannot(fleet):
    bundle(fleet)
    plan = fleet.post(fleet.ops, "/plans", {"day": 0, "slots": 3})
    assert plan.status_code == 201
    assert sorted(upgrades(plan)) == [("d3", "api", "2.0.0"), ("d3", "libz", "1.1.0"),
                                      ("d3", "worker", "2.0.0")]


def test_r9_two_slots_cannot_close_the_bundle(fleet):
    bundle(fleet)
    plan = fleet.post(fleet.ops, "/plans", {"day": 0, "slots": 2})
    assert plan.status_code == 201
    assert len(plan.json()["plan"]["upgrades"]) == 0


# --- R11-R15: reading the past -----------------------------------------------------------

def played(fleet):
    for version in ("1.0.0", "1.1.0"):
        assert release(fleet, "libz", version).status_code == 201
    assert advisory(fleet, fixed="1.1.0").status_code == 201
    assert scan(fleet, "d3", 0, libz="1.0.0").status_code == 200
    assert scan(fleet, "d3", 2, libz="1.1.0").status_code == 200


def test_r11_as_of_is_a_day_up_to_the_highest_accepted(fleet):
    played(fleet)
    for bad in ("-1", "x", "3", "1.5"):
        assert fleet.ops.get("/exposures", params={"as_of": bad}).status_code == 422


def test_r11_an_empty_as_of_is_refused(fleet):
    assert fleet.ops.get("/exposures", params={"as_of": ""}).status_code == 422
    assert fleet.ops.get("/summary", params={"as_of": ""}).status_code == 422
    assert fleet.ops.get("/deployments/d3", params={"as_of": ""}).status_code == 422
    # stage-1/2 behaviour for limit= and after= stays: an empty value is absent there
    assert fleet.ops.get("/exposures", params={"limit": "", "after": ""}).status_code == 200


def test_r12_exposures_read_as_they_stood(fleet):
    played(fleet)
    past = fleet.ops.get("/exposures", params={"as_of": 1}).json()["exposures"]
    assert [(one["deployment_id"], one["version"], one["via"]) for one in past] == [
        ("d3", "1.0.0", ["libz"])]
    assert fleet.ops.get("/exposures").json()["exposures"] == []


def test_r13_the_summary_of_that_day(fleet):
    played(fleet)
    summary = fleet.ops.get("/summary", params={"as_of": 1}).json()
    assert summary == {"day": 1, "open_exposures": 1, "overdue": 0,
                       "exploited_open": 0, "risk": 80}


def test_r12_exploited_and_overdue_are_that_day_s(fleet):
    for version in ("1.0.0", "2.0.0"):
        assert release(fleet, "libz", version).status_code == 201
    assert advisory(fleet, fixed="2.0.0", severity=95).status_code == 201
    assert scan(fleet, "d3", 0, libz="1.0.0").status_code == 200
    assert fleet.post(fleet.feed, "/advisories/A1/exploited", {"day": 2}).status_code == 200
    assert scan(fleet, "d3", 8, libz="1.0.0").status_code == 200
    later = fleet.ops.get("/exposures", params={"as_of": 8}).json()["exposures"][0]
    assert (later["exploited"], later["overdue"]) == (True, True)
    earlier = fleet.ops.get("/exposures", params={"as_of": 1}).json()["exposures"][0]
    assert (earlier["exploited"], earlier["overdue"]) == (False, False)


def test_r14_other_parameters_still_apply(fleet):
    played(fleet)
    assert fleet.ops.get("/exposures", params={"as_of": 1, "ecosystem": "wren"}
                         ).json()["exposures"]
    assert fleet.ops.get("/exposures", params={"as_of": 1, "ecosystem": "heron"}
                         ).json()["exposures"] == []
    assert fleet.ops.get("/exposures",
                         params={"as_of": 1, "deployment_id": "d9"}).status_code == 404
    assert [one["deployment_id"] for one in fleet.ops.get(
        "/exposures", params={"as_of": 1, "deployment_id": "d3"}).json()["exposures"]] == ["d3"]


def test_r15_a_deployment_reads_as_it_stood(fleet):
    assert release(fleet, "libz", "1.0.0").status_code == 201
    assert scan(fleet, "d3", 0, libz="1.0.0").status_code == 200
    assert fleet.post(fleet.ops, "/deployments/d3/changes",
                      {"day": 2, "criticality": 4}).status_code == 200
    past = fleet.ops.get("/deployments/d3", params={"as_of": 1}).json()["deployment"]
    assert (past["criticality"], past["last_scan_day"]) == (1, 0)
    assert [one["package"] for one in past["packages"]] == ["libz"]


def test_r15_no_scan_yet_reads_null(fleet):
    past = fleet.ops.get("/deployments/d3", params={"as_of": 0}).json()["deployment"]
    assert past["last_scan_day"] is None and past["packages"] == []


# --- R16: a stage-2 document --------------------------------------------------------------

def stage2_document():
    return {
        "service": "exposure-stage2", "format": 1,
        "teams": [{"team_id": "t1", "token": "team-token-t1"}],
        "tokens": [{"token": "team-token-t1", "kind": "team", "team_id": "t1"},
                   {"token": "feed-token", "kind": "feed", "team_id": None},
                   {"token": "scanner-token", "kind": "scanner", "team_id": None},
                   {"token": "ops-token", "kind": "ops", "team_id": None}],
        "deployments": [{"deployment_id": "d3", "team_id": "t1",
                         "settings": [[0, 1, [0, 1, 2, 3, 4, 5, 6]]],
                         "runs": [["plain", "libz", "1.0.0"]],
                         "last_scan_day": 0,
                         "scans": [[0, [["plain", "libz", "1.0.0"]]]]}],
        "releases": [["plain", "libz", "1.0.0", 0], ["plain", "libz", "1.1.0", 0]],
        "advisories": [{"advisory_id": "A1", "ecosystem": "plain", "package": "libz",
                        "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                        "severity": 80, "likelihood": 100, "published_day": 0,
                        "exploited_day": None}],
        "exposures": [["d3", "A1", "plain", "libz", "1.0.0", 0, 30]],
        "plans": [], "yanks": [], "freezes": [], "accepted_day": 2,
        "idempotency": [],
    }


def test_r16_a_stage2_import_requires_nothing(fleet, any_client):
    answer = any_client.post("/_test/import", json=stage2_document())
    assert answer.status_code == 204, answer.text
    listed = fleet.ops.get("/exposures").json()["exposures"]
    assert [(one["package"], one["via"]) for one in listed] == [("libz", ["libz"])]
    exported = any_client.get("/_test/export").json()
    assert exported["releases"][0][4] == []


def test_r16_as_of_starts_at_the_imported_day(fleet):
    assert fleet.ops.post("/_test/import", json=stage2_document()).status_code == 204
    assert fleet.ops.get("/summary", params={"as_of": 1}).status_code == 422
    assert fleet.ops.get("/summary", params={"as_of": 2}).status_code == 200


# --- R17: the starting policy -------------------------------------------------------------

def test_r17_the_policy_walks_on_and_passes_over(fleet):
    """An exposure no version closes is passed over; the next one is still planned."""
    assert release(fleet, "libz", "1.0.0").status_code == 201
    assert release(fleet, "libz", "2.0.0").status_code == 201
    assert advisory(fleet, fixed="2.0.0", severity=90).status_code == 201
    assert scan(fleet, "d3", 0, libz="1.0.0").status_code == 200
    plan = fleet.post(fleet.ops, "/plans", {"day": 0, "slots": 5})
    assert upgrades(plan) == [("d3", "libz", "2.0.0")]


def test_r18_the_policy_ranks_every_exposure_globally(fleet, act):
    """d1 has two exposures (180 and 30) and d2 one (150); two slots. The policy takes
    weight order across deployments, not one deployment to the end."""
    for package in ("liba", "libb", "libc"):
        for version in ("1.0.0", "1.1.0"):
            assert act.release(version, 0, package).status_code == 201
    for advisory_id, package, severity in (("A1", "liba", 60), ("A2", "libb", 10),
                                           ("B1", "libc", 30)):
        assert act.advise(advisory_id, 0, package=package, severity=severity,
                          ranges=[{"introduced": None, "fixed": "1.1.0"}]
                          ).status_code == 201
    assert act.scan("d1", 0, liba="1.0.0", libb="1.0.0").status_code == 200
    assert act.scan("d2", 0, libc="1.0.0").status_code == 200
    plan = act.plan(0, 2)
    assert plan.status_code == 201
    assert sorted(upgrades(plan)) == [("d1", "liba", "1.1.0"), ("d2", "libc", "1.1.0")]


# --- R21: the export and a restart keep what the stage added ------------------------------

def test_r21_an_export_restores_the_past(fleet, any_client):
    played(fleet)
    document = copy.deepcopy(any_client.get("/_test/export").json())
    before = fleet.ops.get("/exposures", params={"as_of": 1}).json()
    assert any_client.post("/_test/import", json=document).status_code == 204
    assert fleet.ops.get("/exposures", params={"as_of": 1}).json() == before


def test_r21_a_restart_keeps_requires_and_the_past(stored):
    body = {"teams": [{"team_id": "t1", "token": "team-token-t1"}],
            "deployments": [{"deployment_id": "d3", "team_id": "t1", "criticality": 1,
                             "windows": [0, 1, 2, 3, 4, 5, 6]}],
            "feed_token": "feed-token", "scanner_token": "scanner-token",
            "ops_token": "ops-token"}
    ops = stored.client("ops-token")
    feed = stored.client("feed-token")
    scanner = stored.client("scanner-token")
    assert ops.post("/_test/reset", json=body).status_code == 204
    assert stored.post(feed, "/releases", {
        "package": "libz", "version": "1.0.0", "day": 0, **WREN}, "r1").status_code == 201
    assert stored.post(feed, "/releases", {
        "package": "api", "version": "1.0.0", "day": 0, **WREN,
        "requires": [{"package": "libz",
                      "range": {"introduced": "1.0.0", "fixed": None}}]}, "r2").status_code == 201
    assert stored.post(feed, "/advisories", {
        "advisory_id": "A1", "package": "libz", **WREN,
        "ranges": [{"introduced": "1.0.0", "fixed": "2.0.0"}],
        "severity": 80, "likelihood": 1, "day": 0}, "a1").status_code == 201
    assert stored.post(scanner, "/deployments/d3/scans", {
        "day": 0, "packages": [{"package": "libz", "version": "1.0.0", **WREN},
                               {"package": "api", "version": "1.0.0", **WREN}]},
        "s1").status_code == 200
    before = ops.get("/exposures", params={"as_of": 0}).json()
    stored.stop()
    stored.start()
    ops = stored.client("ops-token")
    assert ops.get("/exposures", params={"as_of": 0}).json() == before
    exported = stored.client().get("/_test/export").json()
    assert exported["releases"][0][4] == [{"package": "libz",
                                           "range": {"introduced": "1.0.0",
                                                     "fixed": None}}]

