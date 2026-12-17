"""Checks derived from stage-4.md, one per requirement id it covers (R1-R15).

Run against a live server: `python -m unittest discover -s tests -v`.
"""
from __future__ import annotations

import tempfile
import unittest
import urllib.parse

import app
import rules
from test_spec import FEED, OPS, SCANNER, Live, fleet


class Stage4Test(unittest.TestCase):
    """The stage-4 additions on the small fleet."""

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
            key = f"s4-{self.key}"
        return self.call("POST", path, body, token, key)

    def libz(self, day=0):
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": version, "day": day},
                                       FEED)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50, "likelihood": 100, "day": day}, FEED)[0], 201)

    def scan(self, deployment_id, packages, day=0):
        return self.post(f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": [{"package": p, "version": v}
                                                   for p, v in sorted(packages.items())]},
                         SCANNER)

    def get(self, path, token=OPS, **params):
        if params:
            path += "?" + urllib.parse.urlencode(params)
        return self.call("GET", path, token=token)

    def listed(self, **params):
        status, body = self.get("/exposures", **params)
        self.assertEqual(status, 200, body)
        return body["exposures"]

    def test_r1_an_amendment_changes_what_the_advisory_covers_from_its_day(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"})[0], 200)
        self.assertEqual(self.scan("d1", {"libz": "1.1.0"}, day=2)[0], 200)
        status, body = self.post("/advisories/A1/amendments", {
            "day": 3, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, FEED)
        self.assertEqual(status, 200)
        self.assertEqual(body["advisory"]["ranges"], [{"introduced": None, "fixed": "1.2.0"}])
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.listed()],
                         [("d1", 3), ("d3", 0)])

    def test_r2_a_withdrawal_closes_its_exposures_and_r3_is_final(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"})[0], 200)
        status, body = self.post("/advisories/A1/withdrawal", {"day": 4}, FEED)
        self.assertEqual((status, body["advisory"]["withdrawn_day"]), (200, 4))
        self.assertEqual(self.listed(), [])
        self.assertEqual(len(self.listed(as_of=3)), 1)
        self.assertEqual(self.post("/advisories/A1/amendments",
                                   {"day": 4, "severity": 60}, FEED)[0], 409)
        self.assertEqual(self.post("/advisories/A1/withdrawal", {"day": 4}, FEED)[0], 409)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 4}, FEED)[0], 409)

    def test_r4_the_record_shows_current_values_and_both_revision_days(self):
        self.libz()
        self.assertEqual(self.post("/advisories/A1/amendments",
                                   {"day": 3, "severity": 95}, FEED)[0], 200)
        status, body = self.get("/advisories/A1")
        self.assertEqual((status, body["advisory"]["severity"],
                          body["advisory"]["amended_day"],
                          body["advisory"]["withdrawn_day"]), (200, 95, 3, None))

    def test_r5_an_exploit_flag_can_say_since_when(self):
        self.libz()
        status, body = self.post("/advisories/A1/exploited", {"day": 5, "since": 2}, FEED)
        self.assertEqual((status, body["advisory"]["exploited_day"]), (200, 2))
        status, _ = self.post("/advisories/A1/exploited", {"day": 5, "since": 2}, FEED)
        self.assertEqual(status, 409)

    def test_r5_since_outside_the_flag_day_is_refused(self):
        self.libz()
        self.assertEqual(self.post("/advisories/A1/exploited",
                                   {"day": 5, "since": 6}, FEED)[0], 422)
        self.assertEqual(self.post("/advisories/A1/exploited",
                                   {"day": 5, "since": -1}, FEED)[0], 422)
        self.assertEqual(self.post("/advisories/A1/exploited",
                                   {"day": 5, "since": None}, FEED)[0], 422)
        self.assertEqual(self.post("/advisories/A1/exploited",
                                   {"day": 5, "since": True}, FEED)[0], 422)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A2", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.0.0"}],
            "severity": 50, "likelihood": 1, "day": 3}, FEED)[0], 201)
        self.assertEqual(self.post("/advisories/A2/exploited",
                                   {"day": 5, "since": 2}, FEED)[0], 409)

    def test_r6_a_late_scan_runs_only_until_the_later_scan(self):
        self.libz()
        self.assertEqual(self.post("/releases",
                                   {"package": "libq", "version": "1.0.0", "day": 20},
                                   FEED)[0], 201)
        self.assertEqual(self.scan("d3", {"libz": "1.2.0"}, day=10)[0], 200)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=6)[0], 200)
        self.assertEqual([(e["deployment_id"], e["opened_day"]) for e in self.listed()],
                         [("d1", 6)])
        self.assertEqual([e["deployment_id"] for e in self.listed(as_of=6)], ["d1"])
        self.assertEqual([e["deployment_id"] for e in self.listed(as_of=5)], [])
        self.assertEqual(self.scan("d1", {"libz": "1.2.0"}, day=10)[0], 200)
        self.assertEqual(self.listed(), [])
        self.assertEqual([e["deployment_id"] for e in self.listed(as_of=9)], ["d1"])

    def test_r7_fix_by_follows_the_severity_at_the_day_read(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"})[0], 200)
        self.assertEqual(self.listed()[0]["fix_by"], 90)
        self.assertEqual(self.post("/advisories/A1/amendments",
                                   {"day": 3, "severity": 95}, FEED)[0], 200)
        self.assertEqual(self.listed()[0]["fix_by"], 7)
        self.assertEqual(self.listed(as_of=2)[0]["fix_by"], 90)
        # A ranges-only amendment carries the severity from the revision before it, for
        # every day from its own day on (R7).
        self.assertEqual(self.post("/advisories/A1/amendments", {
            "day": 4, "ranges": [{"introduced": None, "fixed": "1.2.0"}]}, FEED)[0], 200)
        self.assertEqual(self.listed(as_of=3, deployment_id="d3")[0]["fix_by"], 7)
        self.assertEqual(self.listed(as_of=4, deployment_id="d3")[0]["fix_by"], 7)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=5)[0], 200)
        self.assertEqual(self.listed(as_of=5, deployment_id="d3")[0]["fix_by"], 7)
        self.assertEqual(self.post("/advisories/A1/amendments",
                                   {"day": 6, "severity": 39}, FEED)[0], 200)
        self.assertEqual(self.listed(deployment_id="d3")[0]["fix_by"], 180)
        self.assertEqual(self.listed(as_of=5, deployment_id="d3")[0]["fix_by"], 7)

    def test_r8_the_past_shows_what_a_late_scan_says_now(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"}, day=0)[0], 200)
        self.assertEqual(self.post("/releases",
                                   {"package": "libq", "version": "1.0.0", "day": 5},
                                   FEED)[0], 201)
        self.assertEqual([e["deployment_id"] for e in self.listed(as_of=0)], ["d3"])
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=1)[0], 200)
        self.assertEqual([e["deployment_id"] for e in self.listed(as_of=0)], ["d3"])
        self.assertEqual([e["deployment_id"] for e in self.listed(as_of=1)], ["d1", "d3"])

    def test_r9_a_scan_may_lag_by_fourteen_days_and_no_more(self):
        self.libz()
        self.assertEqual(self.post("/releases",
                                   {"package": "libq", "version": "1.0.0", "day": 20},
                                   FEED)[0], 201)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=6)[0], 200)
        self.assertEqual(self.scan("d2", {"libz": "1.0.0"}, day=5)[0], 409)
        status, body = self.get("/deployments/d1")
        self.assertEqual(body["deployment"]["last_scan_day"], 6)
        self.assertEqual(self.scan("d1", {"libz": "1.1.0"}, day=4)[0], 409)

    def test_r10_known_reads_what_the_service_knew_then(self):
        self.libz()
        self.assertEqual(self.post("/releases",
                                   {"package": "libq", "version": "1.0.0", "day": 4},
                                   FEED)[0], 201)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=2)[0], 200)
        self.assertEqual(self.listed(known=3, as_of=2), [])
        self.assertEqual([e["deployment_id"] for e in self.listed(known=4, as_of=2)],
                         ["d1"])
        self.assertEqual(self.get("/exposures", known=4, as_of=5)[0], 422)
        self.assertEqual(self.get("/summary", known=4)[0], 422)
        self.assertEqual(self.get("/summary", known=1, as_of=2)[0], 422)

    def test_r11_and_r12_accepted_risk(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"})[0], 200)
        self.assertEqual(self.post("/acceptances", {
            "deployment_id": "d1", "advisory_id": "A1", "until": 20, "day": 5},
            "team-t1")[0], 409)
        status, body = self.post("/acceptances", {
            "deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}, "team-t1")
        self.assertEqual(status, 201)
        self.assertEqual(body["acceptance"], {"deployment_id": "d3", "advisory_id": "A1",
                                              "from": 5, "until": 20})
        again = self.post("/acceptances", {
            "deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 5}, "team-t1",
            key="s4-accepted")
        self.assertEqual(again, (status, body))
        self.assertEqual(self.listed()[0]["accepted_until"], 20)
        self.assertEqual(self.get("/summary")[1]["risk"], 0)
        self.assertGreater(self.get("/summary", as_of=4)[1]["risk"], 0)
        self.assertEqual(self.post("/acceptances", {
            "deployment_id": "d2", "advisory_id": "A1", "until": 20, "day": 5},
            "team-t1")[0], 404)
        self.assertEqual(self.post("/acceptances", {
            "deployment_id": "d3", "advisory_id": "A9", "until": 20, "day": 5},
            "team-t1")[0], 409)
        self.assertEqual(self.post("/acceptances", {
            "deployment_id": "d3", "advisory_id": "A1", "until": 4, "day": 5},
            "team-t1")[0], 422)

    def test_r12_a_plan_does_not_count_an_exposure_accepted_that_day(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"})[0], 200)
        self.assertEqual(self.post("/acceptances", {
            "deployment_id": "d3", "advisory_id": "A1", "until": 20, "day": 3},
            "team-t1")[0], 201)
        status, body = self.post("/plans", {"day": 3, "slots": 1}, OPS)
        self.assertEqual(status, 201)
        self.assertLessEqual(len(body["plan"]["upgrades"]), 1)
        self.assertEqual(self.listed()[0]["accepted_until"], 20)

    def test_r13_a_scan_that_reports_no_change_is_accepted_and_changes_nothing(self):
        self.libz()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"})[0], 200)
        before = self.listed()
        self.assertEqual(self.scan("d3", {"libz": "1.0.0"}, day=1)[0], 200)
        self.assertEqual(self.listed(), before)
        self.assertEqual(self.get("/deployments/d3")[1]["deployment"][
            "last_scan_day"], 1)

    def test_r15_the_starting_policy_leaves_accepted_exposures_off(self):
        service = app.Service(tempfile.mkdtemp(), "baseline")
        status, _ = service.handle("POST", "/_test/reset", {}, {},
                                   __import__("json").dumps(fleet()).encode())
        self.assertEqual(status, 204)
        for version in ("1.0.0", "1.1.0"):
            service.handle("POST", "/releases", {}, {"Authorization": "Bearer " + FEED,
                                                     "Idempotency-Key": "r" + version},
                           __import__("json").dumps(
                               {"package": "libz", "version": version,
                                "day": 0}).encode())
        service.handle("POST", "/advisories", {}, {"Authorization": "Bearer " + FEED,
                                                   "Idempotency-Key": "a"},
                       __import__("json").dumps(
                           {"advisory_id": "A1", "package": "libz",
                            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
                            "severity": 50, "likelihood": 1, "day": 0}).encode())
        service.handle("POST", "/deployments/d3/scans", {},
                       {"Authorization": "Bearer " + SCANNER,
                        "Idempotency-Key": "s"},
                       __import__("json").dumps(
                           {"day": 0, "packages": [{"package": "libz",
                                                    "version": "1.0.0"}]}).encode())
        app.ensure_exposures(service.state)
        self.assertEqual(len(rules.baseline_upgrades(service.state, 0, 1)), 1)
        service.handle("POST", "/acceptances", {},
                       {"Authorization": "Bearer team-t1", "Idempotency-Key": "c"},
                       __import__("json").dumps(
                           {"deployment_id": "d3", "advisory_id": "A1", "until": 9,
                            "day": 0}).encode())
        app.ensure_exposures(service.state)
        self.assertEqual(rules.baseline_upgrades(service.state, 0, 1), [])
        service.close()


if __name__ == "__main__":
    unittest.main()
