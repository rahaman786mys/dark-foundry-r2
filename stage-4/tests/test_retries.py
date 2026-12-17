"""Stage-1 retries, durability and state transfer: R15 and R17."""

from __future__ import annotations

import json
import pathlib

import conftest


def error(response, status, code):
    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code, response.text


def build(running):
    """A small but non-trivial state: releases, an advisory, a scan, a plan, a flag."""
    ops = running.client("ops-token")
    feed = running.client("feed-token")
    scanner = running.client("scanner-token")
    assert ops.post("/_test/reset", json=conftest.fleet_body()).status_code == 204
    for version in ("1.0.0", "1.1.0", "2.0.0"):
        assert running.post(feed, "/releases",
                            {"package": "libz", "version": version, "day": 0},
                            f"r-{version}").status_code == 201
    assert running.post(feed, "/advisories",
                        {"advisory_id": "A1", "package": "libz",
                         "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                         "severity": 75, "likelihood": 100, "day": 0}, "a-1").status_code == 201
    assert running.post(scanner, "/deployments/d1/scans",
                        {"day": 1, "packages": [{"package": "libz", "version": "1.0.0"}]},
                        "s-1").status_code == 200
    assert running.post(feed, "/advisories/A1/exploited", {"day": 2}, "e-1").status_code == 200
    assert running.post(ops, "/plans", {"day": 3, "slots": 2}, "p-1").status_code == 201
    return ops, feed


def picture(ops):
    return {
        "deployment": ops.get("/deployments/d1").json(),
        "exposures": ops.get("/exposures").json(),
        "summary": ops.get("/summary").json(),
        "advisory": ops.get("/advisories/A1").json(),
    }


# --- R15: idempotency ------------------------------------------------------------------

def test_r15_the_header_is_required(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.advise("A1").status_code == 201
    cases = [
        (fleet.feed, "/releases", {"package": "libz", "version": "1.0.1", "day": 0}),
        (fleet.feed, "/advisories", {"advisory_id": "A2", "package": "libz",
                                     "ranges": [{"introduced": None, "fixed": None}],
                                     "severity": 10, "likelihood": 10, "day": 0}),
        (fleet.feed, "/advisories/A1/exploited", {"day": 0}),
        (fleet.scanner, "/deployments/d1/scans", {"day": 0, "packages": []}),
        (fleet.ops, "/deployments/d1/changes", {"day": 0, "criticality": 2}),
        (fleet.ops, "/tokens", {"role": "feed", "token": "feed-2", "day": 0}),
        (fleet.ops, "/plans", {"day": 0, "slots": 1}),
    ]
    for client, path, body in cases:
        error(client.post(path, json=body), 422, "validation_failed")
    error(fleet.feed.post("/releases", json={"package": "libz", "version": "1.0.2",
                                             "day": 0},
                          headers={"Idempotency-Key": "x" * 201}), 422, "validation_failed")
    error(fleet.feed.post("/releases", json={"package": "libz", "version": "1.0.2",
                                             "day": 0},
                          headers={"Idempotency-Key": ""}), 422, "validation_failed")


def test_r15_a_retry_answers_the_first_response(fleet):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = fleet.post(fleet.feed, "/releases", body, key="K1")
    second = fleet.post(fleet.feed, "/releases", body, key="K1")
    assert first.status_code == 201
    assert (second.status_code, second.json()) == (first.status_code, first.json())
    error(fleet.post(fleet.feed, "/releases", body, key="K2"), 409, "already_released")


def test_r15_a_refusal_is_replayed(fleet, act):
    assert act.release("1.0.0").status_code == 201
    scan = {"day": 0, "packages": [{"package": "libz", "version": "9.9.9"}]}
    first = fleet.post(fleet.scanner, "/deployments/d1/scans", scan, key="S1")
    error(first, 409, "unknown_release")
    assert act.release("9.9.9").status_code == 201
    again = fleet.post(fleet.scanner, "/deployments/d1/scans", scan, key="S1")
    assert again.status_code == 409 and again.json() == first.json()
    assert fleet.post(fleet.scanner, "/deployments/d1/scans", scan, key="S2").status_code == 200


def test_r15_one_key_one_request(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert fleet.post(fleet.feed, "/releases",
                      {"package": "libz", "version": "1.0.1", "day": 0}, key="K").status_code == 201
    error(fleet.post(fleet.feed, "/releases",
                     {"package": "libz", "version": "1.0.2", "day": 0}, key="K"),
          409, "idempotency_key_reuse")
    error(fleet.post(fleet.feed, "/advisories",
                     {"advisory_id": "A9", "package": "libz",
                      "ranges": [{"introduced": None, "fixed": None}],
                      "severity": 10, "likelihood": 10, "day": 0}, key="K"),
          409, "idempotency_key_reuse")


def test_r15_a_repeat_is_recognised_before_stale_time(fleet, act):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    first = fleet.post(fleet.feed, "/releases", body, key="R1")
    assert first.status_code == 201
    assert act.release("2.0.0", day=9).status_code == 201
    again = fleet.post(fleet.feed, "/releases", body, key="R1")
    assert again.status_code == 201 and again.json() == first.json()
    assert act.release("1.0.1", day=1).status_code == 409


def test_r15_keys_belong_to_the_caller(fleet, act):
    body = {"package": "libz", "version": "1.0.0", "day": 0}
    assert fleet.post(fleet.feed, "/releases", body, key="T1").status_code == 201
    assert fleet.post(fleet.ops, "/plans", {"day": 0, "slots": 1}, key="T1").status_code == 201
    assert fleet.post(fleet.ops, "/tokens",
                      {"role": "feed", "token": "feed-2", "day": 0}).status_code == 200
    fresh = fleet.as_token("feed-2")
    again = fleet.post(fresh, "/releases", body, key="T1")
    assert again.status_code == 201


# --- R15/R17: a restart -----------------------------------------------------------------

def test_restart_keeps_every_answer(stored):
    ops, _feed = build(stored)
    before = picture(ops)
    stored.stop()
    stored.start()
    ops = stored.client("ops-token")
    assert picture(ops) == before
    # the plan is still there, and the flag is still on the advisory
    assert ops.get("/summary").json()["exploited_open"] == 1


def test_restart_replays_a_key(stored):
    _ops, feed = build(stored)
    body = {"package": "libz", "version": "1.2.0", "day": 3}
    first = stored.post(feed, "/releases", body, "late")
    assert first.status_code == 201
    stored.stop()
    stored.start()
    feed = stored.client("feed-token")
    again = stored.post(feed, "/releases", body, "late")
    assert again.status_code == 201 and again.json() == first.json()
    assert stored.post(feed, "/releases", body, "other").status_code == 409


def test_a_cut_short_write_is_ignored(stored):
    _ops, _feed = build(stored)
    journal = pathlib.Path(stored.folder) / "state.log"
    with journal.open("a", encoding="utf-8") as handle:
        handle.write('{"op": "release", "package": "libz", "version": "9.0.0"')
    stored.stop()
    stored.start()
    ops = stored.client("ops-token")
    assert ops.get("/summary").json()["day"] == 3
    assert ops.get("/_test/export").status_code == 200


# --- R17: state transfer ------------------------------------------------------------------

def test_r17_an_imported_service_behaves_the_same(stored, tmp_path):
    ops, _feed = build(stored)
    document = ops.get("/_test/export")
    assert document.status_code == 200
    before = picture(ops)
    other = conftest.Running(tmp_path / "other").start()
    try:
        fresh = other.client()
        assert fresh.post("/_test/import", json=document.json()).status_code == 204
        imported = other.client("ops-token")
        assert picture(imported) == before
        # a key completed in the exporting service answers here too
        feed = other.client("feed-token")
        body = {"package": "libz", "version": "1.1.0", "day": 0}
        assert other.post(feed, "/releases", body, "r-1.1.0").status_code == 201
        assert other.post(other.client("ops-token"), "/plans",
                          {"day": 3, "slots": 2}, "p-1").status_code == 201
    finally:
        other.stop()


def test_r17_a_foreign_document_is_refused(stored):
    ops, _feed = build(stored)
    before = picture(ops)
    for bad in ({}, {"service": "other", "format": 1},
                {"service": "exposure-stage1", "format": 1}):
        error(ops.post("/_test/import", json=bad), 422, "validation_failed")
    document = ops.get("/_test/export").json()
    broken = dict(document)
    broken["exposures"] = document["exposures"] + [["d1", "A1", "libz", "1.0.0", 1, 0]]
    error(ops.post("/_test/import", json=broken), 422, "validation_failed")
    assert picture(ops) == before


def test_r17_a_plan_survives_its_package_moving_on(stored):
    """A day's plan names a package the deployment may no longer run later."""
    ops, feed = build(stored)
    scanner = stored.client("scanner-token")
    assert stored.post(scanner, "/deployments/d3/scans",
                       {"day": 4, "packages": [{"package": "libz", "version": "1.0.0"}]},
                       "s-d3").status_code == 200
    plan = stored.post(ops, "/plans", {"day": 4, "slots": 3}, "p-d3")
    assert plan.status_code == 201 and plan.json()["plan"]["upgrades"]
    assert stored.post(scanner, "/deployments/d3/scans", {"day": 5, "packages": []},
                       "s-d3b").status_code == 200
    document = ops.get("/_test/export").json()
    assert ops.post("/_test/import", json=document).status_code == 204
    assert ops.get("/_test/export").json()["plans"] == document["plans"]
