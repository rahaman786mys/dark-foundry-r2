"""Stage-1 plans and summary: R13 (rules 3 and 4) and R14 (risk and the summary)."""

from __future__ import annotations


def libz_fleet(fleet, act, deployments=("d1", "d2", "d3")):
    assert act.release("1.0.0").status_code == 201
    assert act.release("1.1.0").status_code == 201
    assert act.release("2.0.0").status_code == 201
    assert act.advise("A1", 0, severity=75,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    for deployment_id in deployments:
        assert act.scan(deployment_id, 0, libz="1.0.0").status_code == 200


def upgrades(plan):
    return {(one["deployment_id"], one["package"]): one["version"]
            for one in plan["upgrades"]}


# --- R13: plans -------------------------------------------------------------------------

def test_r13_plan_shape(fleet, act):
    libz_fleet(fleet, act)
    answer = act.plan(0, 2)
    assert answer.status_code == 201
    plan = answer.json()["plan"]
    assert (plan["day"], plan["slots"]) == (0, 2)
    assert len(plan["upgrades"]) == 2
    assert upgrades(plan) == {("d2", "libz"): "1.1.0", ("d1", "libz"): "1.1.0"}


def test_r13_one_plan_per_day(fleet, act):
    libz_fleet(fleet, act)
    assert act.plan(0, 1).status_code == 201
    assert act.plan(0, 3).status_code == 409


def test_r13_windows_gate_the_plan(fleet, act):
    libz_fleet(fleet, act)
    plan = act.plan(1, 5).json()["plan"]
    # day 1 is not in d1's [0] or d2's [0, 3]; d3 runs every day
    assert upgrades(plan) == {("d3", "libz"): "1.1.0"}
    plan = act.plan(3, 5).json()["plan"]
    assert upgrades(plan) == {("d2", "libz"): "1.1.0", ("d3", "libz"): "1.1.0"}


def test_r13_rule_four_fills_every_closable_exposure(fleet, act):
    libz_fleet(fleet, act)
    plan = act.plan(0, 10).json()["plan"]
    assert set(upgrades(plan)) == {("d1", "libz"), ("d2", "libz"), ("d3", "libz")}


def test_r13_at_most_one_upgrade_per_pair_and_slots(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.release("1.1.0").status_code == 201
    assert act.release("2.0.0").status_code == 201
    for number in range(3):
        assert act.advise(f"A{number + 1}", 0, severity=75,
                          ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    assert act.scan("d1", 0, libz="1.0.0").status_code == 200
    plan = act.plan(0, 10).json()["plan"]
    assert [(one["deployment_id"], one["package"]) for one in plan["upgrades"]] == [
        ("d1", "libz")]
    assert act.plan(1, 0).json()["plan"]["upgrades"] == []


def test_r13_plan_changes_nothing_that_runs(fleet, act):
    libz_fleet(fleet, act)
    assert act.plan(0, 3).status_code == 201
    got = fleet.ops.get("/deployments/d1").json()["deployment"]
    assert got["packages"] == [{"ecosystem": "plain", "package": "libz",
                                "version": "1.0.0"}]
    assert len(fleet.ops.get("/exposures").json()["exposures"]) == 3


def test_r13_no_upgrade_without_a_newer_release(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.advise("A1", 0, severity=75,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    assert act.scan("d1", 0, libz="1.0.0").status_code == 200
    assert act.plan(0, 5).json()["plan"]["upgrades"] == []


def test_r13_validation(fleet, act):
    assert act.post(fleet.ops, "/plans", {"day": 0}).status_code == 422
    assert act.post(fleet.ops, "/plans", {"day": 0, "slots": 1001}).status_code == 422
    assert act.post(fleet.ops, "/plans", {"day": 0, "slots": -1}).status_code == 422
    assert act.post(fleet.ops, "/plans", {"day": 0, "slots": 1, "x": 1}).status_code == 422
    assert act.plan(0, 1).status_code == 201
    assert act.plan(0, 1).status_code == 409


# --- R14: summary ------------------------------------------------------------------------

def test_r14_summary_counts_and_risk(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.advise("A1", 0, severity=75,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    assert act.scan("d1", 0, libz="1.0.0").status_code == 200
    got = fleet.ops.get("/summary").json()
    assert got == {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                   "risk": 3 * 75}
    assert act.flag("A1", 2).status_code == 200
    assert fleet.ops.get("/summary").json()["risk"] == 3 * 75 * 10
    assert fleet.ops.get("/summary").json()["exploited_open"] == 1
    assert act.post(fleet.ops, "/deployments/d1/changes",
                    {"day": 3, "criticality": 5}).status_code == 200
    assert fleet.ops.get("/summary").json()["risk"] == 5 * 75 * 10
    assert act.release("9.9.9", day=31).status_code == 201
    got = fleet.ops.get("/summary").json()
    assert got["day"] == 31 and got["overdue"] == 1
    assert got["risk"] == 5 * 75 * 10 * 5


def test_r14_summary_is_ops_only(fleet):
    assert fleet.team["t1"].get("/summary").status_code == 403
