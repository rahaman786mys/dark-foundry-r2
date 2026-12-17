"""Stage-2 acceptance tests, one block per requirement of the stage-2 ledger.

Every test names the requirement it covers (S2-01 ... S2-28).
"""

from __future__ import annotations


def error(response, status, code):
    assert response.status_code == status, response.text
    assert response.json()["error"]["code"] == code, response.text


def post(fleet, client, path, body):
    return fleet.post(client, path, body)


def release(fleet, ecosystem, package, version, day=0):
    return post(fleet, fleet.feed, "/releases",
                {"ecosystem": ecosystem, "package": package, "version": version, "day": day})


def advise(fleet, advisory_id, ecosystem, package, fixed, day=0):
    return post(fleet, fleet.feed, "/advisories", {
        "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
        "ranges": [{"introduced": None, "fixed": fixed}],
        "severity": 75, "likelihood": 100, "day": day})


def scan(fleet, deployment_id, day=0, *running):
    return post(fleet, fleet.scanner, f"/deployments/{deployment_id}/scans", {
        "day": day, "packages": [{"ecosystem": e, "package": p, "version": v}
                                 for e, p, v in running]})


# --- S2-01, S2-02, S2-03: a package is its ecosystem and its name -------------------------

def test_s2_01_the_same_name_is_two_packages(fleet):
    assert release(fleet, "wren", "libz", "1.0.0").status_code == 201
    assert release(fleet, "crane", "libz", "1.0-1").status_code == 201
    assert advise(fleet, "A1", "wren", "libz", "1.1.0").status_code == 201
    assert scan(fleet, "d1", 0, ("wren", "libz", "1.0.0"),
                ("crane", "libz", "1.0-1")).status_code == 200
    rows = fleet.ops.get("/exposures").json()["exposures"]
    assert [(row["ecosystem"], row["package"]) for row in rows] == [("wren", "libz")]


def test_s2_02_an_unknown_ecosystem_is_422(fleet):
    for path, body in (
            ("/releases", {"ecosystem": "pip", "package": "libz", "version": "1.0.0",
                           "day": 0}),
            ("/advisories", {"advisory_id": "A1", "ecosystem": "pip", "package": "libz",
                             "ranges": [{"introduced": None, "fixed": None}],
                             "severity": 1, "likelihood": 1, "day": 0})):
        error(post(fleet, fleet.feed, path, body), 422, "validation_failed")
    assert release(fleet, "plain", "libz", "1.0.0").status_code == 201
    error(post(fleet, fleet.scanner, "/deployments/d1/scans", {
        "day": 0, "packages": [{"ecosystem": "pip", "package": "libz",
                                "version": "1.0.0"}]}), 422, "validation_failed")


def test_s2_03_every_record_carries_its_ecosystem(fleet):
    assert release(fleet, "heron", "libz", "2.0").json()["release"]["ecosystem"] == "heron"
    assert release(fleet, "heron", "libz", "3.0").status_code == 201
    assert advise(fleet, "A1", "heron", "libz", "3.0").json()["advisory"]["ecosystem"] \
        == "heron"
    scan(fleet, "d1", 0, ("heron", "libz", "2.0"))
    got = fleet.ops.get("/deployments/d1").json()["deployment"]
    assert got["packages"] == [{"ecosystem": "heron", "package": "libz",
                                "version": "2.0"}]
    row = fleet.ops.get("/exposures").json()["exposures"][0]
    assert (row["ecosystem"], row["package"]) == ("heron", "libz")
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 1}).json()["plan"]
    assert plan["upgrades"][0]["ecosystem"] == "heron"


# --- S2-04, S2-05: order and the ecosystem filter ----------------------------------------

def test_s2_04_packages_sort_by_ecosystem_then_name(fleet):
    for ecosystem, version in (("wren", "1.0.0"), ("crane", "1.0-1"),
                               ("plain", "1.0.0"), ("heron", "1.0")):
        assert release(fleet, ecosystem, "liba" if ecosystem != "heron" else "libz",
                       version).status_code == 201
    assert scan(fleet, "d1", 0, ("wren", "liba", "1.0.0"), ("crane", "liba", "1.0-1"),
                ("plain", "liba", "1.0.0"), ("heron", "libz", "1.0")).status_code == 200
    got = fleet.ops.get("/deployments/d1").json()["deployment"]["packages"]
    assert [(one["ecosystem"], one["package"]) for one in got] == [
        ("crane", "liba"), ("heron", "libz"), ("plain", "liba"), ("wren", "liba")]


def test_s2_05_the_exposure_list_takes_an_ecosystem(fleet):
    for ecosystem, version in (("wren", "1.0.0"), ("crane", "1.0-1")):
        assert release(fleet, ecosystem, "libz", version).status_code == 201
        assert advise(fleet, f"A-{ecosystem}", ecosystem, "libz",
                      "9.0.0" if ecosystem == "wren" else "9.0-1").status_code == 201
    scan(fleet, "d1", 0, ("wren", "libz", "1.0.0"), ("crane", "libz", "1.0-1"))
    rows = fleet.ops.get("/exposures", params={"ecosystem": "crane"}).json()["exposures"]
    assert [row["ecosystem"] for row in rows] == ["crane"]
    error(fleet.ops.get("/exposures", params={"ecosystem": "pip"}),
          422, "validation_failed")


# --- S2-06 ... S2-11: versions -----------------------------------------------------------

def test_s2_06_a_version_from_another_ecosystem_is_422(fleet):
    error(release(fleet, "heron", "libz", "1.0.0.0.0.0"), 422, "validation_failed")
    error(release(fleet, "wren", "libz", "1.0"), 422, "validation_failed")
    error(release(fleet, "crane", "libz", "v1.0"), 422, "validation_failed")
    error(release(fleet, "plain", "libz", "1.0"), 422, "validation_failed")
    assert release(fleet, "wren", "libz", "1.0.0+build").status_code == 201
    error(release(fleet, "wren", "libq", "1.0.0-" + "a" * 60), 422, "validation_failed")


def test_s2_07_ranges_are_read_in_the_advisorys_ecosystem(fleet):
    assert release(fleet, "heron", "libz", "9.0").status_code == 201
    assert advise(fleet, "A1", "heron", "libz", "1!0").status_code == 201
    error(post(fleet, fleet.feed, "/advisories", {
        "advisory_id": "A2", "ecosystem": "plain", "package": "libz",
        "ranges": [{"introduced": None, "fixed": "1!0"}],
        "severity": 1, "likelihood": 1, "day": 0}), 422, "validation_failed")


def test_s2_08_the_same_version_written_two_ways(fleet):
    assert release(fleet, "heron", "libz", "2.0").status_code == 201
    error(release(fleet, "heron", "libz", "2.0.0"), 409, "already_released")
    assert scan(fleet, "d1", 0, ("heron", "libz", "2.0.0")).status_code == 200
    assert fleet.ops.get("/deployments/d1").json()["deployment"]["packages"][0][
        "version"] == "2.0.0"


def test_s2_09_spelling_is_kept_as_written(fleet):
    answer = release(fleet, "crane", "libz", "0:1.0-1")
    assert answer.json()["release"]["version"] == "0:1.0-1"
    assert advise(fleet, "A1", "crane", "libz", "9.0-1").status_code == 201
    scan(fleet, "d1", 0, ("crane", "libz", "0:1.0-1"))
    row = fleet.ops.get("/exposures").json()["exposures"][0]
    assert row["version"] == "0:1.0-1"


def test_s2_10_and_s2_11_plain_numbers(fleet):
    for bad in ("1.0.0.0", "1..0", "01.0.0", "1.0.0-rc1", "1.0000000000.0"):
        error(release(fleet, "plain", "libz", bad), 422, "validation_failed")
    assert release(fleet, "plain", "libz", "0.0.0").status_code == 201


# --- S2-12 ... S2-14: the four orders ----------------------------------------------------

def test_s2_12_wren_orders_releases(fleet):
    for version in ("1.0.0-alpha.1", "1.0.0-alpha.beta", "1.0.0", "1.0.1", "2.0.0-1"):
        assert release(fleet, "wren", "libz", version).status_code == 201
    assert advise(fleet, "A1", "wren", "libz", "1.0.0-alpha.2").status_code == 201
    scan(fleet, "d1", 0, ("wren", "libz", "1.0.0-alpha.1"))
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 5}).json()["plan"]
    assert [one["version"] for one in plan["upgrades"]] == ["1.0.0"]


def test_s2_13_heron_orders_releases(fleet):
    for version in ("1.0.dev0", "1.0a1", "1.0b1", "1.0rc1", "1.0", "1.0.post1", "1!0.1"):
        assert release(fleet, "heron", "libz", version).status_code == 201
    assert advise(fleet, "A1", "heron", "libz", "1!0.1").status_code == 201
    scan(fleet, "d1", 0, ("heron", "libz", "1.0.dev0"))
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 8}).json()["plan"]
    assert [one["version"] for one in plan["upgrades"]] == ["1!0.1"]


def test_s2_14_crane_orders_releases(fleet):
    for version in ("1.0~rc1-1", "1.0-1", "1.0-2", "1.0.1-1", "1:0.1-1"):
        assert release(fleet, "crane", "libz", version).status_code == 201
    assert advise(fleet, "A1", "crane", "libz", "1.0-1").status_code == 201
    scan(fleet, "d1", 0, ("crane", "libz", "1.0~rc1-1"))
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 8}).json()["plan"]
    assert [one["version"] for one in plan["upgrades"]] == ["1.0-1"]


# --- S2-15: slots -----------------------------------------------------------------------

def test_s2_15_upgrades_to_one_version_share_a_slot(fleet):
    assert release(fleet, "crane", "libq", "1.0-1").status_code == 201
    assert release(fleet, "crane", "libq", "1.0-2").status_code == 201
    assert advise(fleet, "A1", "crane", "libq", "1.0-2").status_code == 201
    for deployment_id in ("d1", "d2", "d3"):
        assert scan(fleet, deployment_id, 0, ("crane", "libq", "1.0-1")).status_code == 200
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 1}).json()["plan"]
    assert len(plan["upgrades"]) == 3


# --- S2-16, S2-17: yanks ----------------------------------------------------------------

def test_s2_16_a_yank_names_the_release_as_released(fleet):
    assert release(fleet, "heron", "libz", "2.0").status_code == 201
    answer = post(fleet, fleet.feed, "/yanks",
                  {"ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0})
    assert answer.status_code == 200
    assert answer.json()["yank"]["version"] == "2.0"
    error(post(fleet, fleet.feed, "/yanks",
               {"ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0}),
          409, "already_yanked")
    error(post(fleet, fleet.feed, "/yanks",
               {"ecosystem": "heron", "package": "libz", "version": "9.9", "day": 0}),
          409, "unknown_release")


def test_s2_17_a_yanked_release_is_never_planned(fleet):
    for version in ("1.0.0", "1.1.0", "1.2.0"):
        assert release(fleet, "wren", "libz", version).status_code == 201
    assert advise(fleet, "A1", "wren", "libz", "1.1.0").status_code == 201
    scan(fleet, "d1", 0, ("wren", "libz", "1.0.0"))
    post(fleet, fleet.feed, "/yanks",
         {"ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0})
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 2}).json()["plan"]
    assert [one["version"] for one in plan["upgrades"]] == ["1.2.0"]
    assert scan(fleet, "d2", 0, ("wren", "libz", "1.1.0")).status_code == 200


# --- S2-18, S2-19: freezes --------------------------------------------------------------

def test_s2_18_a_freeze_echoes_what_it_freezes(fleet):
    body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
    assert post(fleet, fleet.team["t1"], "/freezes", body).json()["freeze"] == body
    error(post(fleet, fleet.team["t2"], "/freezes",
               {"deployment_id": "d1", "from": 1, "until": 2, "day": 0}),
          404, "not_found")
    error(post(fleet, fleet.team["t1"], "/freezes",
               {"deployment_id": "ghost", "from": 1, "until": 2, "day": 0}),
          404, "not_found")
    error(post(fleet, fleet.team["t1"], "/freezes",
               {"deployment_id": "d1", "from": 2, "until": 1, "day": 0}),
          422, "validation_failed")
    error(post(fleet, fleet.feed, "/freezes", body), 403, "forbidden")


def test_s2_19_a_frozen_deployment_is_not_planned(fleet):
    assert release(fleet, "plain", "libz", "1.0.0").status_code == 201
    assert release(fleet, "plain", "libz", "1.1.0").status_code == 201
    assert advise(fleet, "A1", "plain", "libz", "1.1.0").status_code == 201
    assert scan(fleet, "d3", 0, ("plain", "libz", "1.0.0")).status_code == 200
    post(fleet, fleet.team["t1"], "/freezes",
         {"deployment_id": "d3", "from": 1, "until": 2, "day": 0})
    assert post(fleet, fleet.ops, "/plans",
                {"day": 1, "slots": 1}).json()["plan"]["upgrades"] == []
    assert post(fleet, fleet.ops, "/plans",
                {"day": 3, "slots": 1}).json()["plan"]["upgrades"]


# --- S2-20: a stage-1 export ------------------------------------------------------------

def stage1(document):
    """The same state as a stage-1 export: every package plain, no yanks or freezes."""
    return {
        "service": "exposure-stage1", "format": 1,
        "teams": document["teams"],
        "tokens": document["tokens"],
        "deployments": [
            {"deployment_id": row["deployment_id"], "team_id": row["team_id"],
             "settings": row["settings"], "last_scan_day": row["last_scan_day"],
             "runs": [[package, text] for _eco, package, text in row["runs"]],
             "scans": [[day, [[package, text] for _eco, package, text in found]]
                       for day, found in row["scans"]]}
            for row in document["deployments"]],
        "releases": [[package, text, day]
                     for _eco, package, text, day, _requires in document["releases"]],
        "advisories": [{key: value for key, value in record.items()
                        if key != "ecosystem"} for record in document["advisories"]],
        "exposures": [[deployment_id, advisory_id, package, text, opened, due]
                      for deployment_id, advisory_id, _eco, package, text, opened, due
                      in document["exposures"]],
        "plans": [{"day": plan["day"], "slots": plan["slots"],
                   "upgrades": [{"deployment_id": one["deployment_id"],
                                 "package": one["package"], "version": one["version"]}
                                for one in plan["upgrades"]]}
                  for plan in document["plans"]],
        "accepted_day": document["accepted_day"],
        "idempotency": document["idempotency"],
    }


def test_s2_20_a_stage1_document_imports_as_plain(fleet):
    assert release(fleet, "plain", "libz", "1.0.0").status_code == 201
    assert release(fleet, "plain", "libz", "1.2.0").status_code == 201
    assert advise(fleet, "A1", "plain", "libz", "1.2.0").status_code == 201
    assert scan(fleet, "d1", 0, ("plain", "libz", "1.0.0")).status_code == 200
    made = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 1})
    assert made.status_code == 201
    document = fleet.ops.get("/_test/export").json()
    assert fleet.post(fleet.ops, "/_test/import", stage1(document)).status_code == 204
    rows = fleet.ops.get("/exposures").json()["exposures"]
    assert [(row["ecosystem"], row["package"], row["version"]) for row in rows] == [
        ("plain", "libz", "1.0.0")]
    # the answer to a request completed before the export comes back exactly
    body = {"day": 0, "slots": 1}
    assert fleet.post(fleet.ops, "/plans", body, key=made.request.headers[
        "Idempotency-Key"]).json() == made.json()


# --- S2-21 ... S2-27: the dashboard -----------------------------------------------------

def test_s2_21_the_dashboard_needs_no_token_and_loads_nothing_elsewhere(fleet):
    page = fleet.ops.get("/dashboard")
    assert page.status_code == 200
    assert page.headers["content-type"].startswith("text/html")
    for name in ("dashboard-token", "dashboard-open", "dashboard-refresh",
                 "dashboard-error", "exposures-ecosystem", "exposures"):
        assert f'data-testid="{name}"' in page.text, name
    for name in ("day", "open-exposures", "overdue", "exploited-open", "risk"):
        assert f'data-testid="summary-{name}"' in page.text, name
    assert "<script src=" not in page.text and "<link" not in page.text
    assert "http://" not in page.text and "https://" not in page.text
    assert '<option value="">' in page.text
    for ecosystem in ("plain", "wren", "heron", "crane"):
        assert f'<option value="{ecosystem}">' in page.text


# --- S2-28: the starting policy ---------------------------------------------------------

def test_s2_28_the_oldest_closing_version_is_chosen(fleet):
    for version in ("1.0.0", "1.1.0", "1.2.0", "2.0.0"):
        assert release(fleet, "plain", "libz", version).status_code == 201
    assert advise(fleet, "A1", "plain", "libz", "1.1.0").status_code == 201
    scan(fleet, "d3", 0, ("plain", "libz", "1.0.0"))
    plan = post(fleet, fleet.ops, "/plans", {"day": 0, "slots": 1}).json()["plan"]
    assert [one["version"] for one in plan["upgrades"]] == ["1.1.0"]

