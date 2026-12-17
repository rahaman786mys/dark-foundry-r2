"""Stage-1 acceptance tests, one block per requirement of the ledger.

Every test names the requirement it covers; the ledger is the task's R1-R20 list.
"""

from __future__ import annotations

import conftest


def error(response, status, code):
    assert response.status_code == status, response.text
    body = response.json()
    assert body["error"]["code"] == code, body
    assert isinstance(body["error"]["message"], str)


# --- R1: runtime contract ---------------------------------------------------------------

def test_r1_health(any_client):
    response = any_client.get("/health")
    assert response.status_code == 200 and response.json()["status"] == "ok"


def test_r1_error_envelope_and_unknown_route(fleet):
    error(fleet.ops.get("/nowhere"), 404, "not_found")
    error(fleet.ops.get("/deployments/nope"), 404, "not_found")


def test_r1_token_is_checked_before_the_body(fleet):
    response = fleet.post(fleet.ops, "/releases", json={"nonsense": True})
    assert response.status_code in (401, 403), response.text
    # ops may not publish, and the token is fine: forbidden before the body
    error(fleet.post(fleet.ops, "/releases", json={"nonsense": True}), 403, "forbidden")


def test_r1_path_ids_are_checked_before_the_body(fleet):
    error(fleet.post(fleet.ops, "/deployments/nope/changes", json={"nonsense": True}),
          404, "not_found")


def test_r1_path_ids_are_checked_before_a_body_that_cannot_be_parsed(fleet, act):
    """The 404 for an unknown id must not wait for the JSON parse to succeed."""
    assert act.release("1.0.0").status_code == 201
    assert act.advise("A1").status_code == 201
    for client, path in ((fleet.scanner, "/deployments/nope/scans"),
                         (fleet.feed, "/advisories/NOPE/exploited"),
                         (fleet.ops, "/deployments/nope/changes")):
        answer = client.post(path, content=b"{bad", headers={
            "Idempotency-Key": "broken", "Content-Type": "application/json"})
        error(answer, 404, "not_found")
    # the same unparseable body on a known id is the body's failure, not the id's
    error(fleet.ops.post("/deployments/d1/changes", content=b"{bad", headers={
        "Idempotency-Key": "broken-2"}), 422, "validation_failed")


# --- R2: reset ----------------------------------------------------------------------------

def test_r2_reset_validation_keeps_the_previous_state(any_client, fleet):
    before = fleet.ops.get("/deployments/d1").json()
    bad = {"teams": [{"team_id": "t1", "token": "x"}],
           "deployments": [{"deployment_id": "d9", "team_id": "ghost", "criticality": 3,
                            "windows": [0]}],
           "feed_token": "f", "scanner_token": "s", "ops_token": "o"}
    error(any_client.post("/_test/reset", json=bad), 422, "validation_failed")
    assert fleet.ops.get("/deployments/d1").json() == before


def test_r2_reset_rejects_duplicate_tokens_and_bad_windows(any_client):
    body = conftest.fleet_body()
    body["teams"][1]["token"] = body["teams"][0]["token"]
    error(any_client.post("/_test/reset", json=body), 422, "validation_failed")
    body = conftest.fleet_body()
    body["deployments"][0]["windows"] = [1, 1]
    error(any_client.post("/_test/reset", json=body), 422, "validation_failed")
    body = conftest.fleet_body()
    body["deployments"][0]["criticality"] = 6
    error(any_client.post("/_test/reset", json=body), 422, "validation_failed")
    body = conftest.fleet_body()
    body["deployments"][0]["windows"] = []
    error(any_client.post("/_test/reset", json=body), 422, "validation_failed")
    body = conftest.fleet_body()
    body["deployments"][0]["extra"] = 1
    error(any_client.post("/_test/reset", json=body), 422, "validation_failed")


def test_r2_reset_sets_the_day_and_the_catalogue_back(any_client, fleet, act):
    assert act.release("1.2.3").status_code == 201
    assert any_client.post("/_test/reset", json=conftest.fleet_body()).status_code == 204
    # the day is back to 0: a day-0 release is accepted again
    assert act.release("4.5.6").status_code == 201


# --- R3: callers ---------------------------------------------------------------------------

def test_r3_missing_and_unknown_tokens(any_client):
    error(any_client.get("/exposures"), 401, "unauthenticated")
    error(any_client.get("/exposures", headers={"Authorization": "Bearer nope"}),
          401, "unauthenticated")
    error(any_client.get("/exposures", headers={"Authorization": "Basic xyz"}),
          401, "unauthenticated")


def test_r3_permission_table(fleet, act):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    error(fleet.scanner.post("/releases", json=body), 403, "forbidden")
    error(fleet.team["t1"].post("/releases", json=body), 403, "forbidden")
    error(fleet.feed.post("/plans", json={"day": 0, "slots": 1}), 403, "forbidden")
    assert act.release("1.0.0").status_code == 201
    error(fleet.feed.post("/deployments/d1/scans", json={"day": 0, "packages": []}),
          403, "forbidden")
    error(fleet.team["t1"].get("/summary"), 403, "forbidden")


def test_r3_another_teams_deployment_is_not_found(fleet):
    assert fleet.team["t1"].get("/deployments/d1").status_code == 200
    error(fleet.team["t2"].get("/deployments/d1"), 404, "not_found")
    error(fleet.team["t2"].get("/deployments/ghost"), 404, "not_found")


# --- R4: new tokens --------------------------------------------------------------------------

def test_r4_new_token_replaces_the_old_one(fleet):
    assert fleet.post(fleet.ops, "/tokens", json={"role": "feed", "token": "feed-2",
                                           "day": 0}).status_code == 200
    error(fleet.feed.post("/releases", json={"package": "libz", "version": "1.0.0",
                                             "day": 0}), 401, "unauthenticated")
    fresh = fleet.as_token("feed-2")
    assert fleet.post(fresh, "/releases",
                      {"package": "libz", "version": "1.0.0", "day": 0}).status_code == 201


def test_r4_team_token_answers_its_team(fleet):
    answer = fleet.post(fleet.ops, "/tokens", json={"team_id": "t1", "token": "t1-2", "day": 0})
    assert answer.status_code == 200
    assert answer.json()["token"] == {"team_id": "t1", "day": 0}
    assert "t1-2" not in answer.text.replace('"team_id"', "")
    fresh = fleet.as_token("t1-2")
    assert fresh.get("/deployments/d1").status_code == 200
    error(fleet.team["t1"].get("/deployments/d1"), 401, "unauthenticated")


def test_r4_a_token_ever_held_is_taken(fleet):
    assert fleet.post(fleet.ops, "/tokens", json={"role": "feed", "token": "feed-2",
                                           "day": 0}).status_code == 200
    error(fleet.post(fleet.ops, "/tokens", json={"team_id": "t2", "token": "feed-token",
                                          "day": 0}), 409, "token_taken")
    error(fleet.post(fleet.ops, "/tokens", json={"role": "feed", "token": "feed-2",
                                          "day": 0}), 409, "token_taken")


def test_r4_token_body_shape(fleet):
    error(fleet.post(fleet.ops, "/tokens", json={"token": "x", "day": 0}), 422, "validation_failed")
    error(fleet.post(fleet.ops, "/tokens", json={"role": "feed", "team_id": "t1", "token": "x",
                                          "day": 0}), 422, "validation_failed")
    error(fleet.post(fleet.ops, "/tokens", json={"role": "ops", "token": "x", "day": 0}),
          422, "validation_failed")
    error(fleet.post(fleet.ops, "/tokens", json={"team_id": "ghost", "token": "x", "day": 0}),
          404, "not_found")
    error(fleet.post(fleet.ops, "/tokens", json={"role": "feed", "token": "", "day": 0}),
          422, "validation_failed")


# --- R5: releases ------------------------------------------------------------------------------

def test_r5_release_shape_and_duplicates(fleet, act):
    answer = act.release("1.2.0")
    assert answer.status_code == 201
    assert answer.json() == {"release": {"ecosystem": "plain", "package": "libz",
                                         "version": "1.2.0", "day": 0,
                                         "requires": []}}
    error(act.release("1.2.0"), 409, "already_released")


def test_r5_release_validation(fleet, act):
    for bad in ({"package": "Libz", "version": "1.0.0", "day": 0},
                {"package": "libz", "version": "1.0", "day": 0},
                {"package": "libz", "version": "01.0.0", "day": 0},
                {"package": "libz", "version": "1.0.0", "day": -1},
                {"package": "libz", "version": "1.0.0", "day": 1.5},
                {"package": "libz", "version": "1.0.0", "day": True},
                {"package": "libz", "version": "1.0.0"}):
        error(act.post(fleet.feed, "/releases", bad), 422, "validation_failed")


def test_r5_versions_compare_as_numbers(fleet, act):
    assert act.release("1.9.0").status_code == 201
    assert act.release("1.10.0").status_code == 201
    assert act.release("0.0.0").status_code == 201


# --- R6: advisories -----------------------------------------------------------------------------

def test_r6_advisory_shape(fleet, act):
    answer = act.advise("A1", 0, severity=75, likelihood=120,
                        ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}])
    assert answer.status_code == 201
    assert answer.json() == {"advisory": {
        "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
        "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
        "severity": 75, "likelihood": 120, "published_day": 0, "exploited_day": None}}
    error(act.advise("A1"), 409, "already_exists")


def test_r6_advisory_validation(fleet, act):
    error(act.advise("A2", ranges=[]), 422, "validation_failed")
    error(act.advise("A2", ranges=[{"introduced": "2.0.0", "fixed": "1.0.0"}]),
          422, "validation_failed")
    error(act.advise("A2", severity=101), 422, "validation_failed")
    error(act.advise("A2", likelihood=1001), 422, "validation_failed")
    error(act.advise("A2", ranges=[{"introduced": "1.0.0", "fixed": "2.0.0",
                                    "extra": 1}]), 422, "validation_failed")
    # a package need not have a release
    assert act.advise("A2", package="never-released").status_code == 201
    # both bounds null is a whole-history range
    assert act.advise("A3", ranges=[{"introduced": None, "fixed": None}]).status_code == 201


# --- R7: exploited flag --------------------------------------------------------------------------

def test_r7_flag_and_read(fleet, act):
    assert act.advise("A1").status_code == 201
    answer = act.flag("A1", day=3)
    assert answer.status_code == 200
    assert answer.json()["advisory"]["exploited_day"] == 3
    error(act.flag("A1", day=4), 409, "already_exploited")
    error(act.flag("ghost", day=4), 404, "not_found")
    assert fleet.ops.get("/advisories/A1").json()["advisory"]["exploited_day"] == 3
    error(fleet.team["t1"].get("/advisories/A1"), 403, "forbidden")


# --- R9: deployment reads -------------------------------------------------------------------------

def test_r9_deployment_record(fleet):
    got = fleet.ops.get("/deployments/d1").json()["deployment"]
    assert got == {"deployment_id": "d1", "team_id": "t1", "criticality": 3,
                   "windows": [0], "packages": [], "last_scan_day": None}
    got = fleet.team["t2"].get("/deployments/d2").json()["deployment"]
    assert got["team_id"] == "t2" and got["windows"] == [0, 3]


# --- R10: changes ----------------------------------------------------------------------------------

def test_r10_change_applies_from_its_day(fleet, act):
    answer = act.post(fleet.ops, "/deployments/d1/changes", {"day": 4, "criticality": 5})
    assert answer.status_code == 200
    assert answer.json()["deployment"]["criticality"] == 5
    assert act.post(fleet.ops, "/deployments/d1/changes",
                    {"day": 6, "windows": [1, 2]}).status_code == 200
    got = fleet.ops.get("/deployments/d1").json()["deployment"]
    assert (got["criticality"], got["windows"]) == (5, [1, 2])


def test_r10_change_validation_and_order(fleet, act):
    error(act.post(fleet.ops, "/deployments/d1/changes", {"day": 1}), 422,
          "validation_failed")
    error(act.post(fleet.ops, "/deployments/d1/changes", {"day": 1, "windows": []}), 422,
          "validation_failed")
    error(act.post(fleet.ops, "/deployments/ghost/changes", {"day": 1, "criticality": 2}),
          404, "not_found")
    assert act.post(fleet.ops, "/deployments/d1/changes",
                    {"day": 2, "criticality": 4}).status_code == 200
    error(act.post(fleet.ops, "/deployments/d1/changes", {"day": 1, "criticality": 2}),
          409, "stale_time")
    assert fleet.ops.get("/deployments/d1").json()["deployment"]["criticality"] == 4


