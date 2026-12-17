"""Checks derived from stage-4.md's Upgrades: this repository's own stage-2 and stage-3
exports, which its stage-3 and stage-2 service write as `exposure-stageN` documents
(R20).

Run against a live server: `python -m unittest discover -s tests -v`.
"""
from __future__ import annotations

import copy
import json
import tempfile
import unittest

from test_spec import FEED, OPS, SCANNER, Live, fleet


def carried(document, rows, stage=3, bodies=()):
    """The stage-`stage` export this repository's own service would write for `document`.

    `document` is a stage-4 export, `rows` the `GET /exposures` answer it was made from,
    and `bodies` the completed requests (`principal`, key, path, body text, status,
    response) its idempotency records name.
    """
    deployments, scans = [], []
    for one in document["deployments"]:
        deployment_id = one["deployment_id"]
        log = [scan for scan in document["scans"] if scan["deployment_id"] == deployment_id]
        scans += [[scan["day"], [[item["ecosystem"], item["package"], item["version"]]
                                 for item in scan["packages"]]] for scan in log]
        latest = scans[-1] if scans else [None, []]
        deployments.append({
            "deployment_id": deployment_id, "team_id": one["team_id"],
            "settings": [[change[0], change[2], list(change[3])]
                         for change in one["changes"]],
            "runs": latest[1], "last_scan_day": latest[0],
            "scans": [[scan["day"], [[item["ecosystem"], item["package"],
                                      item["version"]] for item in scan["packages"]]]
                      for scan in log]})
    document_out = {
        "service": f"exposure-stage{stage}", "format": 1,
        "teams": [{"team_id": team["team_id"], "token": team["token"]}
                  for team in document["teams"]],
        "tokens": ([{"token": document["feed_token"], "kind": "feed", "team_id": None},
                    {"token": document["scanner_token"], "kind": "scanner",
                     "team_id": None},
                    {"token": document["ops_token"], "kind": "ops", "team_id": None}]
                   + [{"token": team["token"], "kind": "team",
                       "team_id": team["team_id"]} for team in document["teams"]]),
        "deployments": deployments,
        "releases": [[row["ecosystem"], row["package"], row["version"], 0]
                     + ([row["requires"]] if stage == 3 else [])
                     for row in document["releases"]],
        "advisories": [{name: advisory[name] for name in (
            "advisory_id", "ecosystem", "package", "ranges", "severity", "likelihood",
            "published_day", "exploited_day")} for advisory in document["advisories"]],
        "exposures": [[row["deployment_id"], row["advisory_id"], row["ecosystem"],
                       row["package"], row["version"], row["opened_day"],
                       row["fix_by"]] for row in rows],
        "plans": copy.deepcopy(document["plans"]),
        "yanks": [[row["ecosystem"], row["package"], row["version"], row["day"]]
                  for row in document["yanks"]],
        "freezes": [[row["deployment_id"], row["from"], row["until"], row["day"]]
                    for row in document["freezes"]],
        "accepted_day": document["highest"],
        "idempotency": [[principal, key, path, text, status, response]
                        for principal, key, path, text, status, response in bodies]}
    if stage == 3:
        document_out["history"] = []
    return document_out


class CarriedTest(unittest.TestCase):
    """The carried stage-2 and stage-3 imports on the small fleet."""

    @classmethod
    def setUpClass(cls):
        cls.tmp = tempfile.TemporaryDirectory()
        cls.live = Live(cls.tmp.name)

    @classmethod
    def tearDownClass(cls):
        cls.live.stop()
        cls.tmp.cleanup()

    def call(self, method, path, body=None, token=None, key=None):
        return self.live.call(method, path, body, token, key)

    def play(self):
        """Two days of state, with one exposure of `d1` open from day 0."""
        self.assertEqual(self.call("POST", "/_test/reset", fleet())[0], 204)
        for version in ("1.0.0", "1.1.0"):
            self.assertEqual(self.call("POST", "/releases",
                                       {"package": "libz", "version": version, "day": 0},
                                       FEED, "r" + version)[0], 201)
        self.assertEqual(self.call("POST", "/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
            "likelihood": 100, "day": 0}, FEED, "a1")[0], 201)
        body = {"day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]}
        scan = self.call("POST", "/deployments/d1/scans", body, SCANNER, "s1")
        self.assertEqual(scan[0], 200)
        self.assertEqual(self.call("POST", "/deployments/d1/changes",
                                   {"day": 1, "criticality": 4}, OPS, "c1")[0], 200)
        document = self.call("GET", "/_test/export", token=OPS)[1]
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        return document, rows, ("/deployments/d1/scans", body, "s1", scan[1])

    # R20
    def test_a_carried_stage3_export_restores_every_answer(self):
        document, rows, (path, body, key, first) = self.play()
        summary = self.call("GET", "/summary", token=OPS)[1]
        deployments = {one: self.call("GET", f"/deployments/{one}", token=OPS)
                       for one in ("d1", "d2", "d3")}
        exported = carried(document, rows, stage=3,
                           bodies=[("scanner", key, path,
                                    json.dumps(body, sort_keys=True,
                                               separators=(",", ":")), 200, first)])
        self.assertEqual(self.call("POST", "/_test/reset", fleet())[0], 204)
        self.assertEqual(self.call("POST", "/_test/import", exported)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1]["exposures"], rows)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1], summary)
        for one, answer in deployments.items():
            self.assertEqual(self.call("GET", f"/deployments/{one}", token=OPS), answer)
        self.assertEqual(self.call("POST", path, body, SCANNER, key), (200, first))

    # R20
    def test_a_carried_stage3_import_holds_the_floor_it_names(self):
        document, rows, _replay = self.play()
        exported = carried(document, rows, stage=3)
        self.assertEqual(self.call("POST", "/_test/reset", fleet())[0], 204)
        self.assertEqual(self.call("POST", "/_test/import", exported)[0], 204)
        self.assertEqual(self.call("GET", "/exposures?as_of=0", token=OPS)[0], 200)
        self.assertEqual(self.call("POST", "/deployments/d9/scans",
                                   {"day": 0, "packages": []}, SCANNER, "x")[0], 404)
        self.assertEqual(self.call("POST", "/deployments/d2/scans",
                                   {"day": 0, "packages": []}, SCANNER, "x")[0], 409)
        self.assertEqual(self.call("GET", "/exposures?as_of=1&known=0", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?as_of=1&known=1", token=OPS)[0], 200)

    # R20
    def test_a_carried_stage2_export_also_holds_the_as_of_floor(self):
        document, rows, _replay = self.play()
        exported = carried(document, rows, stage=2)
        self.assertEqual(self.call("POST", "/_test/reset", fleet())[0], 204)
        self.assertEqual(self.call("POST", "/_test/import", exported)[0], 204)
        self.assertEqual(self.call("GET", "/exposures?as_of=0", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?as_of=1", token=OPS)[0], 200)
        self.assertEqual(self.call("GET", "/exposures?as_of=1&known=1", token=OPS)[0], 200)

    # R20
    def test_a_document_that_is_not_an_export_is_refused(self):
        self.assertEqual(self.call("POST", "/_test/reset", fleet())[0], 204)
        for document in ({"service": "exposure-stage3", "format": 1},
                         {"service": "exposure-stage3", "format": 2},
                         {"service": "exposure-stage4", "format": 1}):
            self.assertEqual(self.call("POST", "/_test/import", document)[0], 422)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[0], 200)


if __name__ == "__main__":
    unittest.main()
