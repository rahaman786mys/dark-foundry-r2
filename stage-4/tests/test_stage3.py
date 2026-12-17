"""Checks derived from stage-3.md, one per requirement id it covers.

Run against a live server: `python -m unittest discover -s tests -v`.
"""
from __future__ import annotations

import json
import tempfile
import unittest

import app
import rules
from test_spec import FEED, OPS, SCANNER, Live, fleet


class Stage3Test(unittest.TestCase):
    """The stage-1 and stage-2 checks plus the stage-3 additions, on the same fleet."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.live = Live(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.live.stop()
        cls.tmp.cleanup()

    def setUp(self):
        status, _ = self.call("POST", "/_test/reset", fleet())
        self.assertEqual(status, 204)
        self.key = 0

    def call(self, method, path, body=None, token=None, key=None):
        return self.live.call(method, path, body, token, key)

    def post(self, path, body, token, key=None):
        if key is None:
            self.key += 1
            key = f"s3-{self.key}"
        return self.call("POST", path, body, token, key)

    def libz(self, day=0):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": version, "day": day},
                                       FEED)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "day": day}, FEED)[0], 201)

    def scan(self, deployment_id, packages, day=0):
        return self.post(f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": [{"package": p, "version": v}
                                                   for p, v in sorted(packages.items())]},
                         SCANNER)

    def release(self, package, version, requires=(), ecosystem="wren", day=0):
        """A release with `requires` written as (package, introduced, fixed)."""
        return self.post("/releases", {
            "ecosystem": ecosystem, "package": package, "version": version, "day": day,
            "requires": [{"package": dep,
                          "range": {"introduced": low, "fixed": high}}
                         for dep, low, high in requires]}, FEED)

    def advise(self, advisory_id, package, fixed, severity=80, day=0, ecosystem="wren"):
        return self.post("/advisories", {
            "advisory_id": advisory_id, "ecosystem": ecosystem, "package": package,
            "ranges": [{"introduced": None, "fixed": fixed}], "severity": severity,
            "likelihood": 100, "day": day}, FEED)

    def scan_wren(self, deployment_id, day, **running):
        return self.post(f"/deployments/{deployment_id}/scans", {
            "day": day, "packages": [{"ecosystem": "wren", "package": p, "version": v}
                                     for p, v in sorted(running.items())]}, SCANNER)

    # R1
    def test_R1_a_release_always_shows_requires(self):
        made = self.release("api", "2.1.0", (("libz", "1.2.0", "2.0.0"),))[1]["release"]
        self.assertEqual(made["requires"], [
            {"package": "libz", "range": {"introduced": "1.2.0", "fixed": "2.0.0"}}])
        plain = self.release("other", "1.0.0")[1]["release"]
        self.assertEqual(plain["requires"], [])

    # R2
    def test_R2_requires_validation_is_strict(self):
        too_many = [{"package": f"dep{i}", "range": {"introduced": None, "fixed": None}}
                    for i in range(11)]
        for requires in (
                too_many,
                [{"package": "api", "range": {"introduced": None, "fixed": None}}],
                [{"package": "libz", "range": {"introduced": None, "fixed": None}},
                 {"package": "libz", "range": {"introduced": None, "fixed": None}}],
                [{"package": "libz", "range": {"introduced": "2.0.0", "fixed": "1.0.0"}}],
                [{"package": "libz", "range": {"introduced": "1.0", "fixed": None}}],
                [{"package": "libz", "range": {"introduced": None}}],
                [{"package": "libz", "range": {"introduced": None, "fixed": None},
                  "extra": 1}],
        ):
            self.assertEqual(self.post("/releases", {
                "ecosystem": "wren", "package": "api", "version": "2.0.0", "day": 0,
                "requires": requires}, FEED)[0], 422, requires)
        self.assertEqual(self.release("api", "2.0.0")[0], 201)

    # R3, R5, R7
    def test_R3_requirement_edges_and_a_compatible_upgrade(self):
        for version in ("1.0.0", "1.1.0", "2.0.0"):
            self.assertEqual(self.release("libz", version)[0], 201)
        self.assertEqual(self.release("api", "1.0.0", (("libz", "1.0.0", "2.0.0"),))[0], 201)
        self.assertEqual(self.advise("A1", "libz", "1.1.0")[0], 201)
        self.assertEqual(self.scan_wren("d3", 0, api="1.0.0", libz="1.0.0")[0], 200)
        plan = self.post("/plans", {"day": 0, "slots": 1}, OPS)[1]["plan"]
        self.assertEqual(plan["day"], 0)
        self.assertEqual(plan["slots"], 1)
        self.assertEqual([(u["package"], u["ecosystem"]) for u in plan["upgrades"]],
                         [("libz", "wren")])
        self.assertTrue(rules.same("wren", plan["upgrades"][0]["version"], "1.1.0"))
        deployment = self.call("GET", "/deployments/d3", token=OPS)[1]["deployment"]
        self.assertEqual([(p["package"], p["version"]) for p in deployment["packages"]],
                         [("api", "1.0.0"), ("libz", "1.0.0")])

    # R4
    def test_R4_via_names_the_top_level_packages(self):
        for version in ("1.0.0", "1.1.0"):
            self.assertEqual(self.release("libz", version)[0], 201)
        self.assertEqual(self.release("api", "1.0.0", (("libz", "1.0.0", "2.0.0"),))[0], 201)
        self.assertEqual(self.release("ui", "1.0.0", (("api", "1.0.0", None),))[0], 201)
        self.assertEqual(self.release("cli", "1.0.0", (("libz", "1.0.0", None),))[0], 201)
        self.assertEqual(self.advise("A1", "libz", "1.1.0")[0], 201)
        self.assertEqual(self.scan_wren("d3", 0, api="1.0.0", cli="1.0.0", libz="1.0.0",
                                        ui="1.0.0")[0], 200)
        listed = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(row["package"], row["via"]) for row in listed],
                         [("libz", ["cli", "ui"])])

    # R4 (a cycle has no top-level package)
    def test_R4_a_cycle_has_no_top_level_package(self):
        self.assertEqual(self.release("alpha", "1.0.0", (("beta", None, None),))[0], 201)
        self.assertEqual(self.release("beta", "1.0.0", (("alpha", None, None),))[0], 201)
        self.assertEqual(self.advise("A1", "beta", "2.0.0")[0], 201)
        self.assertEqual(self.scan_wren("d3", 0, alpha="1.0.0", beta="1.0.0")[0], 200)
        listed = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(row["package"], row["via"]) for row in listed], [("beta", [])])

    # R6, R13
    def test_R6_a_bundle_closes_only_when_the_set_fits(self):
        for package, version, low, high in (
                ("libz", "1.0.0", None, None), ("libz", "1.1.0", None, None),
                ("libz", "2.0.0", None, None),
                ("api", "1.0.0", None, "1.1.0"), ("api", "2.0.0", "1.1.0", None),
                ("worker", "1.0.0", None, "1.1.0"),
                ("worker", "2.0.0", "1.1.0", "2.0.0")):
            requires = () if low is None and high is None else (("libz", low, high),)
            self.assertEqual(self.release(package, version, requires)[0], 201)
        self.assertEqual(self.advise("A1", "libz", "1.1.0", severity=90)[0], 201)
        self.assertEqual(self.scan_wren("d3", 0, api="1.0.0", worker="1.0.0",
                                        libz="1.0.0")[0], 200)
        plan = self.post("/plans", {"day": 0, "slots": 3}, OPS)[1]["plan"]
        self.assertEqual({(u["package"], u["version"]) for u in plan["upgrades"]},
                         {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")})
        state = self.live.server.service.state
        starting = rules.baseline_upgrades(state, 0, 3)
        self.assertEqual({(u["package"], u["version"]) for u in starting},
                         {("libz", "1.1.0"), ("api", "2.0.0"), ("worker", "2.0.0")})

    # R6: two slots cannot carry the set, so the exposure may stay open
    def test_R6_two_slots_cannot_carry_the_bundle(self):
        for package, version, low, high in (
                ("libz", "1.0.0", None, None), ("libz", "1.1.0", None, None),
                ("api", "1.0.0", None, "1.1.0"), ("api", "2.0.0", "1.1.0", None),
                ("worker", "1.0.0", None, "1.1.0"),
                ("worker", "2.0.0", "1.1.0", "2.0.0")):
            requires = () if low is None and high is None else (("libz", low, high),)
            self.assertEqual(self.release(package, version, requires)[0], 201)
        self.assertEqual(self.advise("A1", "libz", "1.1.0")[0], 201)
        self.assertEqual(self.scan_wren("d3", 0, api="1.0.0", worker="1.0.0",
                                        libz="1.0.0")[0], 200)
        plan = self.post("/plans", {"day": 0, "slots": 2}, OPS)[1]["plan"]
        self.assertEqual(plan["upgrades"], [])

    # R8
    def test_R8_as_of_is_validated_after_the_other_filters(self):
        self.libz()
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[0], 200)
        for query in ("?as_of=", "?as_of=-1", "?as_of=x", "?as_of=1.0", "?as_of=5"):
            self.assertEqual(self.call("GET", "/summary" + query, token=OPS)[0], 422,
                             query)
        self.assertEqual(self.call("GET", "/exposures?limit=0&as_of=5", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=bad&as_of=5", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?as_of=0", token=OPS)[0], 200)
        self.assertEqual(self.call("GET", "/deployments/nope?as_of=5", token=OPS)[0], 404)
        self.assertEqual(self.call("GET", "/deployments/d1?as_of=5", token=OPS)[0], 422)

    # R9, R10
    def test_R9_the_past_shows_what_was_open_then(self):
        for version in ("1.0.0", "1.1.0"):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": version, "day": 0},
                                       FEED)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 80, "likelihood": 100, "day": 0}, FEED)[0], 201)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=0)[0], 200)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 2}, FEED)[0], 200)
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"}, day=3)[0], 200)
        self.assertEqual(self.scan("d1", {"libz": "1.1.0"}, day=4)[0], 200)
        past = self.call("GET", "/exposures?as_of=1", token=OPS)[1]
        self.assertEqual([(row["deployment_id"], row["version"], row["via"],
                           row["exploited"], row["overdue"])
                          for row in past["exposures"]],
                         [("d1", "1.0.0", ["libz"], False, False)])
        later = self.call("GET", "/exposures?as_of=4", token=OPS)[1]
        self.assertEqual([row["deployment_id"] for row in later["exposures"]], ["d3"])
        summary = self.call("GET", "/summary?as_of=1", token=OPS)[1]
        self.assertEqual(summary, {"day": 1, "open_exposures": 1, "overdue": 0,
                                   "exploited_open": 0, "risk": 3 * 80})

    # R11
    def test_R11_a_deployment_can_be_read_as_it_stood(self):
        self.assertEqual(self.post("/releases",
                                   {"package": "libz", "version": "1.0.0", "day": 0},
                                   FEED)[0], 201)
        early = self.call("GET", "/deployments/d1?as_of=0", token=OPS)[1]["deployment"]
        self.assertEqual(early["last_scan_day"], None)
        self.assertEqual(early["criticality"], 3)
        self.assertEqual(early["windows"], [0, 3])
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=2)[0], 200)
        self.assertEqual(self.post("/deployments/d1/changes",
                                   {"day": 3, "criticality": 5}, OPS)[0], 200)
        middle = self.call("GET", "/deployments/d1?as_of=2", token=OPS)[1]["deployment"]
        self.assertEqual(middle["last_scan_day"], 2)
        self.assertEqual(middle["criticality"], 3)
        self.assertEqual([p["package"] for p in middle["packages"]], ["libz"])
        after = self.call("GET", "/deployments/d1?as_of=3", token=OPS)[1]["deployment"]
        self.assertEqual(after["criticality"], 5)

    # R10: the summary uses criticality as of the day read
    def test_R10_the_past_summary_uses_that_days_criticality(self):
        self.libz()
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[0], 200)
        self.assertEqual(self.post("/deployments/d1/changes",
                                   {"day": 2, "criticality": 5}, OPS)[0], 200)
        today = self.call("GET", "/summary?as_of=2", token=OPS)[1]
        self.assertEqual(today["risk"], 5 * 75)
        before = self.call("GET", "/summary?as_of=1", token=OPS)[1]
        self.assertEqual(before["risk"], 3 * 75)

    # R12
    def test_R12_a_stage_2_document_imports_and_floor_is_checked(self):
        body = {"ecosystem": "wren", "package": "libz", "version": "1.0.0", "day": 0}
        raw = json.dumps(body).encode()
        document = {
            "format": "exposure.stage-2", "schema": 1,
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
            "teams": [{"team_id": "t1", "token": "team-t1"}],
            "spent": [FEED, SCANNER, OPS, "team-t1"],
            "deployments": [{"deployment_id": "d3", "team_id": "t1", "criticality": 1,
                             "windows": [0, 1, 2, 3, 4, 5, 6],
                             "changes": [[0, 1, [0, 1, 2, 3, 4, 5, 6]]]}],
            "releases": [{"ecosystem": "wren", "package": "libz", "version": "1.0.0"}],
            "advisories": [{"advisory_id": "A1", "ecosystem": "wren", "package": "libz",
                            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                            "severity": 80, "likelihood": 100, "published_day": 2,
                            "exploited_day": None}],
            "scans": [{"deployment_id": "d3", "day": 3,
                       "packages": [{"ecosystem": "wren", "package": "libz",
                                     "version": "1.0.0"}]}],
            "exposures": [{"deployment_id": "d3", "advisory_id": "A1",
                           "ecosystem": "wren", "package": "libz", "version": "1.0.0",
                           "opened_day": 3, "fix_by": 33}],
            "plans": [], "yanks": [], "freezes": [],
            "idem": [{"principal": "feed", "key": "old", "path": "/releases",
                      "raw": app._digest(raw), "norm": app._norm(raw), "status": 201,
                      "response": {"release": {"ecosystem": "wren", "package": "libz",
                                               "version": "1.0.0", "day": 0}}}],
            "highest": 3,
        }
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        self.assertEqual(self.call("GET", "/summary?as_of=2", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/summary?as_of=3", token=OPS),
                         (200, {"day": 3, "open_exposures": 1, "overdue": 0,
                                "exploited_open": 0, "risk": 80}))
        again = self.post("/releases", body, FEED, key="old")
        self.assertEqual(again, (201, document["idem"][0]["response"]))

    # R12: a stage-3 export restores its history
    def test_R12_a_stage_3_export_keeps_the_past_readable(self):
        self.libz()
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[0], 200)
        self.assertEqual(self.scan("d1", {"libz": "1.2.0"}, day=2)[0], 200)
        document = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        past = self.call("GET", "/exposures?as_of=1", token=OPS)[1]
        self.assertEqual([(row["deployment_id"], row["version"]) for row in past["exposures"]],
                         [("d1", "1.0.0")])
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1]["exposures"], [])


if __name__ == "__main__":
    unittest.main()
