"""Stage 3, bounded planning: a hostile requirement graph cannot run the plan long, and a
budget-exhausted search still answers with a rule-3-legal plan. R9, R19, R22."""

from __future__ import annotations

import threading
import time

import app as svc


def broken_chain(fleet, act, packages=10):
    """packages run at 1.0.0, each requires the one before in a range no release fills."""
    for number in range(packages):
        for version in ("1.0.0", "2.0.0", "3.0.0"):
            made = {"package": f"p{number}", "version": version, "day": 0}
            if number:
                made["requires"] = [{"package": f"p{number - 1}",
                                     "range": {"introduced": "9.0.0",
                                               "fixed": "9.1.0"}}]
            assert fleet.post(fleet.feed, "/releases", made).status_code == 201, made
        assert act.advise(f"A{number}", 0, package=f"p{number}", severity=90,
                          ranges=[{"introduced": None, "fixed": "3.0.0"}]
                          ).status_code == 201
    assert act.scan("d3", 0, **{f"p{number}": "1.0.0" for number in range(packages)}
                    ).status_code == 200


def snapshots(upgrades):
    """The upgrades as (deployment, ecosystem, package, version) tuples."""
    return {(one["deployment_id"], one["ecosystem"], one["package"], one["version"])
            for one in upgrades}


def test_r19_a_hostile_requirement_graph_answers_quickly(fleet, act):
    broken_chain(fleet, act)
    started = time.monotonic()
    plan = svc.APP.make_plan(1, 10, node_budget=1)
    assert time.monotonic() - started < 1.0
    # every upgrade is one the deployment could take: a released newer version it runs
    state = svc.APP.state
    for one in plan["upgrades"]:
        deployment = state.deployments[one["deployment_id"]]
        key = (one["ecosystem"], one["package"])
        assert key in deployment.runs
        assert one["version"] != deployment.runs[key]
    assert snapshots(plan["upgrades"]) == set()


def test_r9_a_spent_search_falls_back_to_filling_the_slots(fleet, act):
    broken_chain(fleet, act)
    # a leaf neither requires nor is required: moving it keeps rule 3, so the fallback can
    # spend a slot on it even though the chain itself is unsatisfiable
    for version in ("1.0.0", "2.0.0", "3.0.0"):
        assert fleet.post(fleet.feed, "/releases",
                          {"package": "leaf", "version": version, "day": 0}).status_code == 201
    assert act.advise("Aleaf", 0, package="leaf", severity=90,
                      ranges=[{"introduced": None, "fixed": "3.0.0"}]).status_code == 201
    assert act.scan("d3", 0, leaf="1.0.0",
                    **{f"p{number}": "1.0.0" for number in range(10)}).status_code == 200
    plan = svc.APP.make_plan(1, 3, node_budget=1)
    assert snapshots(plan["upgrades"]) == {("d3", "plain", "leaf", "3.0.0")}


def test_r22_health_does_not_wait_for_the_state_lock(fleet, any_client):
    ready, finish = threading.Event(), threading.Event()

    def hold():
        svc.APP.lock.acquire()
        ready.set()
        finish.wait(5)
        svc.APP.lock.release()

    holder = threading.Thread(target=hold)
    holder.start()
    assert ready.wait(5)
    try:
        started = time.monotonic()
        assert any_client.get("/health").status_code == 200
        assert time.monotonic() - started < 1.0
    finally:
        finish.set()
        holder.join(5)


def test_r9_a_deep_infeasible_chain_is_pruned_before_the_budget(fleet, act):
    """30 levels of three satisfying versions, and a root only released at 1.0.0: no set
    can close the top exposure, and the requirement prune proves it without the tree."""
    depth = 30
    assert fleet.post(fleet.feed, "/releases",
                      {"package": "p0", "version": "1.0.0", "day": 0}).status_code == 201
    for number in range(1, depth):
        for version in ("1.0.0", "2.0.0", "2.1.0", "2.2.0"):
            made = {"package": f"p{number}", "version": version, "day": 0,
                    "requires": [{"package": f"p{number - 1}",
                                  "range": {"introduced": "2.0.0",
                                            "fixed": "3.0.0"}}]}
            assert fleet.post(fleet.feed, "/releases", made).status_code == 201, made
    assert act.advise("A0", 0, package=f"p{depth - 1}", severity=90,
                      ranges=[{"introduced": None, "fixed": "2.0.0"}]).status_code == 201
    assert act.scan("d3", 0, **{f"p{number}": "1.0.0" for number in range(depth)}
                    ).status_code == 200
    started = time.monotonic()
    plan = svc.APP.make_plan(1, 1000)
    assert time.monotonic() - started < 1.0
    assert snapshots(plan["upgrades"]) == set()
