"""Stage-1 scans and exposures: R8 (scans), R11 (exposure lifecycle), R12 (the list)."""

from __future__ import annotations


def rows(client, **params):
    answer = client.get("/exposures", params=params)
    assert answer.status_code == 200, answer.text
    return answer.json()


def key(row):
    return (row["deployment_id"], row["advisory_id"])


# --- R8: scans ------------------------------------------------------------------------

def test_r8_a_scan_replaces_what_runs(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.release("2.0.0", package="libq").status_code == 201
    assert act.scan("d1", 0, libz="1.0.0").status_code == 200
    answer = act.scan("d1", 1, libq="2.0.0")
    assert answer.status_code == 200
    record = answer.json()["deployment"]
    assert record["packages"] == [{"ecosystem": "plain", "package": "libq",
                                   "version": "2.0.0"}]
    assert record["last_scan_day"] == 1


def test_r8_an_empty_scan_runs_nothing(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.scan("d1", 0, libz="1.0.0").status_code == 200
    answer = act.scan("d1", 1)
    assert answer.status_code == 200
    assert answer.json()["deployment"]["packages"] == []
    assert fleet.ops.get("/deployments/d1").json()["deployment"]["last_scan_day"] == 1


def test_r8_scan_validation(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.post(fleet.scanner, "/deployments/d1/scans",
                    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"},
                                            {"package": "libz", "version": "1.0.0"}]}
                    ).status_code == 422
    assert act.scan("d1", 0, libq="9.9.9").status_code == 409
    assert act.post(fleet.scanner, "/deployments/d1/scans",
                    {"day": 0, "packages": [{"package": "libz", "version": "1.0"}]}
                    ).status_code == 422
    assert act.post(fleet.scanner, "/deployments/d1/scans",
                    {"day": 0, "packages": [{"package": "libz", "version": "1.0.0",
                                             "extra": 1}]}).status_code == 422
    assert act.post(fleet.scanner, "/deployments/ghost/scans",
                    {"day": 0, "packages": []}).status_code == 404
    body = act.scan("d1", 0, libz="1.0.0")
    assert body.json()["deployment"]["packages"] == [
        {"ecosystem": "plain", "package": "libz", "version": "1.0.0"}]


# --- R11: exposure lifecycle ------------------------------------------------------------

def test_r11_a_scan_opens_an_exposure(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.release("1.2.0").status_code == 201
    assert act.advise("A1", 0, severity=75,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}]).status_code == 201
    assert act.scan("d1", 4, libz="1.0.0").status_code == 200
    listed = rows(fleet.ops)
    assert listed["has_more"] is False
    assert listed["exposures"] == [{
        "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain",
        "package": "libz", "version": "1.0.0", "via": ["libz"],
        "opened_day": 4, "fix_by": 34, "exploited": False, "overdue": False}]


def test_r11_fix_by_bands(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.release("2.0.0").status_code == 201
    bands = ((90, 7), (89, 30), (70, 30), (69, 90), (40, 90), (39, 180), (0, 180))
    for number, (severity, _days) in enumerate(bands):
        assert act.advise(f"A{number + 1}", 0, severity=severity,
                          ranges=[{"introduced": "1.0.0", "fixed": "2.0.0"}]).status_code == 201
    assert act.scan("d1", 3, libz="1.0.0").status_code == 200
    listed = rows(fleet.ops)["exposures"]
    assert [row["fix_by"] for row in listed] == [3 + days for _severity, days in bands]


def test_r11_a_version_change_keeps_the_exposure_and_its_day(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.release("1.0.1").status_code == 201
    assert act.release("1.2.0").status_code == 201
    assert act.advise("A1", 0, severity=75,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}]).status_code == 201
    assert act.scan("d1", 2, libz="1.0.0").status_code == 200
    assert act.scan("d1", 5, libz="1.0.1").status_code == 200
    listed = rows(fleet.ops)["exposures"]
    assert [(row["version"], row["opened_day"], row["fix_by"]) for row in listed] == [
        ("1.0.1", 2, 32)]


def test_r11_a_closed_exposure_reopens_as_a_new_one(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.release("1.2.0").status_code == 201
    assert act.advise("A1", 0, severity=75,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.2.0"}]).status_code == 201
    assert act.scan("d1", 1, libz="1.0.0").status_code == 200
    assert act.scan("d1", 2, libz="1.2.0").status_code == 200
    assert rows(fleet.ops)["exposures"] == []
    assert act.scan("d1", 6, libz="1.0.0").status_code == 200
    listed = rows(fleet.ops)["exposures"]
    assert [(row["opened_day"], row["fix_by"]) for row in listed] == [(6, 36)]


def test_r11_publication_opens_an_exposure(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.scan("d2", 2, libz="1.0.0").status_code == 200
    assert rows(fleet.ops)["exposures"] == []
    assert act.advise("A1", 5, severity=95,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    listed = rows(fleet.ops)["exposures"]
    assert [(row["deployment_id"], row["opened_day"], row["fix_by"], row["version"])
            for row in listed] == [("d2", 5, 12, "1.0.0")]


def test_r11_overdue_and_exploited(fleet, act):
    assert act.release("1.0.0").status_code == 201
    assert act.advise("A1", 0, severity=90,
                      ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    assert act.scan("d1", 0, libz="1.0.0").status_code == 200
    assert rows(fleet.ops)["exposures"][0]["fix_by"] == 7
    assert act.scan("d1", 7, libz="1.0.0").status_code == 200
    assert rows(fleet.ops)["exposures"][0]["overdue"] is False
    assert act.flag("A1", 7).status_code == 200
    assert rows(fleet.ops)["exposures"][0]["exploited"] is True
    assert act.release("9.9.9", day=8).status_code == 201
    assert rows(fleet.ops)["exposures"][0]["overdue"] is True


# --- R12: the exposure list ---------------------------------------------------------------

def many(fleet, act, advisories=4):
    assert act.release("1.0.0").status_code == 201
    for number in range(advisories):
        assert act.advise(f"A{number + 1}", 0, severity=75,
                          ranges=[{"introduced": "1.0.0", "fixed": "1.1.0"}]).status_code == 201
    for deployment_id in ("d1", "d2", "d3"):
        assert act.scan(deployment_id, 0, libz="1.0.0").status_code == 200


def test_r12_order_and_pages(fleet, act):
    many(fleet, act)
    listed = rows(fleet.ops)
    assert [key(row) for row in listed["exposures"]] == [
        ("d1", "A1"), ("d1", "A2"), ("d1", "A3"), ("d1", "A4"),
        ("d2", "A1"), ("d2", "A2"), ("d2", "A3"), ("d2", "A4"),
        ("d3", "A1"), ("d3", "A2"), ("d3", "A3"), ("d3", "A4")]
    assert listed["has_more"] is False
    first = rows(fleet.ops, limit=5)
    assert (len(first["exposures"]), first["has_more"]) == (5, True)
    second = rows(fleet.ops, limit=5, after="d2/A1")
    assert [key(row) for row in second["exposures"]] == [
        ("d2", "A2"), ("d2", "A3"), ("d2", "A4"), ("d3", "A1"), ("d3", "A2")]
    assert second["has_more"] is True
    last = rows(fleet.ops, limit=500, after="d3/A2")
    assert [key(row) for row in last["exposures"]] == [("d3", "A3"), ("d3", "A4")]
    assert last["has_more"] is False
    assert rows(fleet.ops, after="")["exposures"] == listed["exposures"]


def test_r12_teams_see_only_themselves(fleet, act):
    many(fleet, act)
    seen = rows(fleet.team["t1"])["exposures"]
    assert {row["deployment_id"] for row in seen} == {"d1", "d3"}
    seen = rows(fleet.team["t2"])["exposures"]
    assert {row["deployment_id"] for row in seen} == {"d2"}
    assert rows(fleet.ops, deployment_id="d2")["exposures"][0]["deployment_id"] == "d2"
    assert fleet.team["t2"].get("/exposures", params={"deployment_id": "d1"}).status_code == 404
    assert fleet.ops.get("/exposures", params={"deployment_id": "ghost"}).status_code == 404
    assert fleet.ops.get("/exposures", params={"deployment_id": ""}).status_code == 200


def test_r12_list_validation(fleet):
    for bad in ({"limit": 0}, {"limit": 501}, {"limit": "x"}, {"after": "one"},
                {"after": "a/b/c"}, {"after": "/"}):
        answer = fleet.ops.get("/exposures", params=bad)
        assert answer.status_code == 422, (bad, answer.text)

