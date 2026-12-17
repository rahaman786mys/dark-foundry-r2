"""The stage-4 review's three defects (D1-D3 at 9eea7ca), ported from its suite.

From `band-work/review/s4-9eea7ca/tests`: `test_s4_review_acceptance_end.py` (D1),
`test_s4_review_import_floors.py` (D3) and the stage-1 case of `test_s4_review_extra.py`
(D2). The stage-1 case repeats the pre-export refusal with the caller that made it: the
review's copy repeated it with the operations token, but keys are scoped to the caller
(stage 1, section 12), and the exporting stage-3 service answers 403 to the second caller
and 409 only to the first, so the review copy cannot pass against any stage.

Run against a live server: `python -m unittest discover -s tests -v`.
"""
from __future__ import annotations

import json
import os
import pathlib
import subprocess
import sys
import tempfile
import time
import urllib.error
import urllib.request
import unittest

from test_spec import FEED, OPS, SCANNER, Live, fleet, free_port

REPO = pathlib.Path(__file__).resolve().parents[2]


class Older:
    """An older stage's service in a child process, on a free port."""

    def __init__(self, folder):
        self.folder = str(folder)
        self.port = free_port()
        self.data = tempfile.mkdtemp(prefix="older-")
        self.proc = None

    def start(self):
        env = dict(os.environ, PORT=str(self.port), DATA_DIR=self.data)
        self.proc = subprocess.Popen([sys.executable, "app.py"], cwd=self.folder, env=env,
                                     stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        deadline = time.monotonic() + 30
        while time.monotonic() < deadline:
            try:
                with urllib.request.urlopen(f"http://127.0.0.1:{self.port}/health",
                                            timeout=1) as answer:
                    if answer.status == 200:
                        return
            except OSError:
                pass
            time.sleep(0.05)
        raise AssertionError("an older stage did not start")

    def stop(self):
        if self.proc is not None:
            self.proc.terminate()
            self.proc.wait(10)

    def call(self, method, path, body=None, token=None, key=None):
        data = None if body is None else json.dumps(body).encode()
        request = urllib.request.Request(f"http://127.0.0.1:{self.port}{path}",
                                         data=data, method=method)
        if data is not None:
            request.add_header("Content-Type", "application/json")
        if token is not None:
            request.add_header("Authorization", f"Bearer {token}")
        if key is not None:
            request.add_header("Idempotency-Key", key)
        try:
            with urllib.request.urlopen(request, timeout=10) as answer:
                raw = answer.read()
                return answer.status, (json.loads(raw) if raw else None)
        except urllib.error.HTTPError as error:
            raw = error.read()
            return error.code, (json.loads(raw) if raw else None)


class ReviewTest(unittest.TestCase):
    """The three defects, each on its own reset of the small fleet."""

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

    def post(self, path, body, token, key):
        return self.call("POST", path, body, token, key)

    def reset(self):
        self.assertEqual(self.call("POST", "/_test/reset", fleet())[0], 204)

    def rows(self, **params):
        query = "&".join(f"{name}={value}" for name, value in params.items())
        status, payload = self.call("GET", "/exposures?limit=500" + ("&" + query if query else ""),
                                    token=OPS)
        self.assertEqual(status, 200)
        return payload["exposures"]

    def summary(self, **params):
        query = "&".join(f"{name}={value}" for name, value in params.items())
        status, payload = self.call("GET", "/summary" + ("?" + query if query else ""),
                                    token=OPS)
        self.assertEqual(status, 200)
        return payload

    # D1, R17/R18 on a past read
    def test_r17_r18_an_as_of_day_after_the_acceptance_honours_its_end(self):
        self.reset()
        for version in ("1.0.0", "1.1.0"):
            self.assertEqual(self.post("/releases", {
                "ecosystem": "plain", "package": "libz", "version": version, "day": 0},
                FEED, "r" + version)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 90,
            "likelihood": 100, "day": 0}, FEED, "a1")[0], 201)
        self.assertEqual(self.post("/deployments/d3/scans", {
            "day": 0, "packages": [{"ecosystem": "plain", "package": "libz",
                                    "version": "1.0.0"}]}, SCANNER, "s0")[0], 200)
        self.assertEqual(self.post("/acceptances", {
            "deployment_id": "d3", "advisory_id": "A1", "until": 10, "day": 3},
            "team-t1", "ac1")[0], 201)
        self.assertEqual(self.post("/deployments/d2/changes", {"day": 20,
                                                              "criticality": 5},
                                   OPS, "c20")[0], 200)
        inside = [one for one in self.rows(as_of=10) if one["deployment_id"] == "d3"][0]
        self.assertEqual((inside["accepted_until"], inside["overdue"]), (10, False))
        after = [one for one in self.rows(as_of=11) if one["deployment_id"] == "d3"][0]
        self.assertEqual((after["accepted_until"], after["overdue"]), (None, True),
                         "day 11 is outside the acceptance, so it is not accepted")
        self.assertEqual(self.summary(as_of=11)["risk"], 1 * 90 * 5)
        self.assertEqual(self.summary(as_of=11)["overdue"], 1)
        known = [one for one in self.rows(as_of=11, known=20)
                 if one["deployment_id"] == "d3"][0]
        self.assertEqual((known["accepted_until"], known["overdue"]), (None, True))
        self.assertEqual(self.summary(as_of=11, known=20)["risk"], 1 * 90 * 5)
        now = [one for one in self.rows() if one["deployment_id"] == "d3"][0]
        self.assertIsNone(now["accepted_until"])
        self.assertEqual(self.summary()["risk"], self.summary(as_of=20)["risk"])
        self.assertEqual(self.summary()["overdue"], self.summary(as_of=20)["overdue"])

    # D2, R1: a stage-1 export imports, as it did on stages 2 and 3
    def test_r1_a_stage_one_export_imports_like_stage_three_does(self):
        older = Older(REPO / "stage-1")
        older.start()
        try:
            self.assertEqual(older.call("POST", "/_test/reset", fleet())[0], 204)
            for version in ("1.0.0", "1.1.0"):
                self.assertEqual(older.call("POST", "/releases", {
                    "package": "libz", "version": version, "day": 0}, FEED,
                    "rel-" + version)[0], 201)
            self.assertEqual(older.call("POST", "/advisories", {
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
                "likelihood": 10, "day": 0}, FEED, "adv")[0], 201)
            self.assertEqual(older.call("POST", "/deployments/d1/scans", {
                "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                SCANNER, "scan")[0], 200)
            self.assertEqual(older.call("POST", "/plans", {"day": 0, "slots": 1},
                                        OPS, "plan")[0], 201)
            refusal = {"package": "libz", "version": "1.0.0", "day": 1}
            self.assertEqual(older.call("POST", "/releases", refusal, FEED,
                                        "pre-export-refusal")[0], 409)
            document = older.call("GET", "/_test/export")[1]
        finally:
            older.stop()
        self.assertEqual(document["service"], "exposure-stage1")
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        self.assertEqual(self.summary()["open_exposures"], 1)
        self.assertEqual(self.post("/releases", refusal, FEED,
                                   "pre-export-refusal")[0], 409,
                         "the pre-export refusal repeats as it was, for its caller")

    # D3, R11: a stage-2 export keeps the ordinary late-scan window
    def test_r11_a_stage_two_import_keeps_the_fourteen_day_scan_window(self):
        older = Older(REPO / "stage-2")
        older.start()
        try:
            self.assertEqual(older.call("POST", "/_test/reset", {
                "teams": [{"team_id": "t1", "token": "team-token-t1"}],
                "deployments": [{"deployment_id": "d1", "team_id": "t1",
                                 "criticality": 3, "windows": [0]}],
                "feed_token": FEED, "scanner_token": SCANNER,
                "ops_token": OPS})[0], 204)
            self.assertEqual(older.call("POST", "/releases", {
                "package": "libz", "version": "1.0.0", "day": 0}, FEED, "r10")[0], 201)
            self.assertEqual(older.call("POST", "/advisories", {
                "advisory_id": "A1", "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.1.0"}], "severity": 50,
                "likelihood": 10, "day": 0}, FEED, "a")[0], 201)
            self.assertEqual(older.call("POST", "/deployments/d1/scans", {
                "day": 0, "packages": [{"package": "libz", "version": "1.0.0"}]},
                SCANNER, "s0")[0], 200)
            self.assertEqual(older.call("POST", "/releases", {
                "package": "libx", "version": "2.0.0", "day": 5}, FEED, "r5")[0], 201)
            document = older.call("GET", "/_test/export")[1]
        finally:
            older.stop()
        self.assertEqual(document["service"], "exposure-stage2")
        self.assertEqual(document["accepted_day"], 5)
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        self.assertEqual(self.post("/deployments/d1/scans",
                                   {"day": 2, "packages": []}, SCANNER,
                                   "late-after-stage-2-import")[0], 200,
                         "a scan 3 days behind the highest day stays inside the window")


if __name__ == "__main__":
    unittest.main()
