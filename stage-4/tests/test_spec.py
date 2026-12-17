"""Checks derived from the stage-1 specification.

Run against a live server: `python -m unittest discover -s tests -v`.
Each name gives the requirement ledger id it covers.
"""
from __future__ import annotations

import json
import os
import socket
import sys
import tempfile
import threading
import unittest
import urllib.error
import urllib.request
from concurrent.futures import ThreadPoolExecutor

sys.path.insert(0, os.path.dirname(os.path.dirname(os.path.abspath(__file__))))

import app  # noqa: E402

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def free_port() -> int:
    """A localhost port nothing is using right now."""
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        return sock.getsockname()[1]


class Live:
    """A server on a free port, restartable against the same data folder."""

    def __init__(self, data_dir: str):
        self.data_dir = data_dir
        self.server = None
        self.port = None
        self.start()

    def start(self) -> None:
        """Bind a fresh port and serve in a daemon thread."""
        self.port = free_port()
        self.server = app.make_server(self.port, self.data_dir)
        threading.Thread(target=self.server.serve_forever, daemon=True).start()

    def stop(self) -> None:
        """Stop serving."""
        self.server.shutdown()
        self.server.server_close()
        self.server.service.close()

    def call(self, method, path, body=None, token=None, key=None):
        """(status, payload) of one request."""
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
                payload = answer.read()
                return answer.status, (json.loads(payload) if payload else None)
        except urllib.error.HTTPError as error:
            payload = error.read()
            return error.code, (json.loads(payload) if payload else None)


def fleet() -> dict:
    """A small fleet: `d1` and `d3` belong to `t1`, `d2` to `t2`."""
    return {
        "teams": [{"team_id": "t1", "token": "team-t1"}, {"team_id": "t2", "token": "team-t2"}],
        "deployments": [
            {"deployment_id": "d1", "team_id": "t1", "criticality": 3, "windows": [0, 3]},
            {"deployment_id": "d2", "team_id": "t2", "criticality": 5, "windows": [0]},
            {"deployment_id": "d3", "team_id": "t1", "criticality": 1,
             "windows": [0, 1, 2, 3, 4, 5, 6]},
        ],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


class SpecTest(unittest.TestCase):
    """Every check starts from a fresh reset of the same small fleet."""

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
        """POST with a fresh key unless `key` is given."""
        if key is None:
            self.key += 1
            key = f"k{self.key}"
        return self.call("POST", path, body, token, key)

    def libz(self, day=0):
        """libz 1.0.0/1.1.0/1.2.0 released and A1 published, on `day`."""
        for version in ("1.0.0", "1.1.0", "1.2.0"):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": version, "day": day},
                                       FEED)[0], 201)
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 100, "day": day}, FEED)[0], 201)

    def scan(self, deployment_id, packages, day=0):
        """Report a scan as the scanner."""
        return self.post(f"/deployments/{deployment_id}/scans",
                         {"day": day, "packages": [{"package": p, "version": v}
                                                   for p, v in sorted(packages.items())]},
                         SCANNER)

    # R15
    def test_health_needs_no_token(self):
        self.assertEqual(self.call("GET", "/health"), (200, {"status": "ok"}))

    # R19
    def test_tokens_are_required_and_typed(self):
        self.assertEqual(self.call("GET", "/summary")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token="nope")[0], 401)
        self.assertEqual(self.call("GET", "/summary", token=FEED)[0], 403)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[0], 200)
        self.assertEqual(self.call("POST", "/releases",
                                   {"package": "libz", "version": "1.0.0", "day": 0},
                                   SCANNER, "x")[0], 403)

    # R16, R18
    def test_reset_is_strict_and_changes_nothing_when_refused(self):
        body = fleet()
        body["deployments"][0]["team_id"] = "t9"
        status, payload = self.call("POST", "/_test/reset", body)
        self.assertEqual(status, 422)
        self.assertEqual(payload["error"]["code"], "validation_failed")
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t1")[0], 200)
        broken = fleet()
        broken["extra"] = 1
        self.assertEqual(self.call("POST", "/_test/reset", broken)[0], 422)

    # R12, R16, R23
    def test_release_echoes_and_refuses(self):
        status, payload = self.post("/releases",
                                    {"package": "libz", "version": "1.2.0", "day": 0}, FEED)
        self.assertEqual((status, payload), (201, {"release": {"ecosystem": "plain", "package": "libz",
                                                               "version": "1.2.0",
                                                               "day": 0, "requires": []}}))
        self.assertEqual(self.post("/releases",
                                   {"package": "libz", "version": "1.2.0", "day": 0},
                                   FEED)[0], 409)
        for bad in ("1.2", "01.2.0", "1.2.0.0", "1.2.-1", " 1.2.0", 3):
            self.assertEqual(self.post("/releases",
                                       {"package": "libz", "version": bad, "day": 0},
                                       FEED)[0], 422, bad)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 0, "x": 1}, FEED)[0], 422)

    # R13, R24
    def test_advisory_validation_and_echo(self):
        self.libz()
        status, payload = self.call("GET", "/advisories/A1", token=OPS)
        self.assertEqual(status, 200)
        self.assertEqual(payload["advisory"]["published_day"], 0)
        self.assertIsNone(payload["advisory"]["exploited_day"])
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": None}],
            "severity": 0, "likelihood": 0, "day": 0}, FEED)[0], 409)
        for bad in ({"severity": 101}, {"likelihood": 1001},
                    {"ranges": []}, {"ranges": [{"introduced": "2.0.0",
                                                 "fixed": "1.0.0"}]},
                    {"ranges": [{"introduced": "1.0.0"}]}):
            body = {"advisory_id": "A2", "package": "libz",
                    "ranges": [{"introduced": "1.0.0", "fixed": "1.2.0"}],
                    "severity": 50, "likelihood": 100, "day": 0, **bad}
            self.assertEqual(self.post("/advisories", body, FEED)[0], 422, bad)

    # R6, R29, R31
    def test_a_scan_opens_an_exposure_with_fix_by_for_severity(self):
        self.libz()
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[0], 200)
        rows = self.call("GET", "/exposures", token=OPS)[1]
        self.assertEqual(rows["has_more"], False)
        self.assertEqual(rows["exposures"], [{
            "deployment_id": "d1", "advisory_id": "A1", "ecosystem": "plain", "package": "libz",
            "version": "1.0.0", "opened_day": 0, "fix_by": 30, "via": ["libz"],
            "exploited": False,
            "overdue": False, "accepted_until": None}])
        self.assertEqual(self.scan("d1", {"libz": "1.2.0"}, day=1)[0], 200)
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1]["exposures"], [])
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"}, day=2)[0], 200)
        reopened = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual(reopened["opened_day"], 2)
        self.assertEqual(reopened["fix_by"], 32)

    # R26, R27: the 200 body of a scan is the record the scan just wrote
    def test_a_scan_answers_with_its_own_result(self):
        self.libz()
        status, payload = self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(status, 200)
        self.assertEqual(payload["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])
        self.assertEqual(payload["deployment"]["last_scan_day"], 0)
        _, payload = self.scan("d1", {}, day=1)
        self.assertEqual((payload["deployment"]["packages"],
                          payload["deployment"]["last_scan_day"]), ([], 1))
        body = {"day": 2, "packages": [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}]}
        first = self.post("/deployments/d1/scans", body, SCANNER, key="scan-again")
        self.assertEqual(first[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.1.0"}])
        self.assertEqual(first[1]["deployment"]["last_scan_day"], 2)
        self.assertEqual(self.post("/deployments/d1/scans", body, SCANNER, key="scan-again"),
                         first)

    # R6, R9: publication opens, flag does not move fix_by
    def test_publication_opens_and_flag_keeps_fix_by(self):
        for version in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.2.0"}],
            "severity": 95, "likelihood": 100, "day": 5}, FEED)[0], 201)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["opened_day"], row["fix_by"]), (5, 12))
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 6}, FEED)[0], 200)
        self.assertEqual(self.post("/advisories/A1/exploited", {"day": 7}, FEED)[0], 409)
        row = self.call("GET", "/exposures", token=OPS)[1]["exposures"][0]
        self.assertEqual((row["fix_by"], row["exploited"]), (12, True))

    # R7, R33, R34
    def test_a_plan_upgrades_a_windowed_deployment_once(self):
        self.libz()
        self.scan("d1", {"libz": "1.0.0"})
        status, payload = self.post("/plans", {"day": 0, "slots": 3}, OPS)
        self.assertEqual(status, 201)
        self.assertEqual(payload["plan"], {"day": 0, "slots": 3, "upgrades": [
            {"deployment_id": "d1", "ecosystem": "plain", "package": "libz", "version": "1.2.0"}]})
        self.assertEqual(self.post("/plans", {"day": 0, "slots": 3}, OPS)[0], 409)
        self.assertEqual(self.scan("d1", {"libz": "1.0.0"})[1]["deployment"]["packages"],
                         [{"ecosystem": "plain", "package": "libz", "version": "1.0.0"}])

    # R7, R8: windows, slots and one per deployment+package
    def test_plan_respects_windows_and_slots(self):
        self.libz()
        self.scan("d2", {"libz": "1.0.0"})          # d2 windows [0]
        status, payload = self.post("/plans", {"day": 1, "slots": 5}, OPS)
        self.assertEqual(status, 201)
        self.assertEqual(payload["plan"]["upgrades"], [])   # day 1: d2 is closed
        self.scan("d2", {"libz": "1.0.0"}, day=7)   # day 7: d2 open again
        status, payload = self.post("/plans", {"day": 7, "slots": 0}, OPS)
        self.assertEqual(payload["plan"]["upgrades"], [])
        self.scan("d3", {"libz": "1.0.0"}, day=8)
        status, payload = self.post("/plans", {"day": 8, "slots": 1}, OPS)
        self.assertEqual(len(payload["plan"]["upgrades"]), 1)
        self.assertEqual(payload["plan"]["upgrades"][0]["deployment_id"], "d3")

    # R32
    def test_exposures_page_order_and_filters(self):
        for version in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
        for advisory_id in ("A2", "A1"):
            self.post("/advisories", {
                "advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                "severity": 50, "likelihood": 100, "day": 0}, FEED)
        self.scan("d1", {"libz": "1.0.0"})
        self.scan("d2", {"libz": "1.0.0"})
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(row["deployment_id"], row["advisory_id"]) for row in rows],
                         [("d1", "A1"), ("d1", "A2"), ("d2", "A1"), ("d2", "A2")])
        page = self.call("GET", "/exposures?limit=2", token=OPS)[1]
        self.assertEqual(len(page["exposures"]), 2)
        self.assertTrue(page["has_more"])
        page = self.call("GET", "/exposures?limit=2&after=d1/A2", token=OPS)[1]
        self.assertEqual([row["deployment_id"] for row in page["exposures"]],
                         ["d2", "d2"])
        self.assertEqual(self.call("GET", "/exposures?limit=0", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?limit=501", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=nope", token=OPS)[0],
                         404)
        self.assertEqual(len(self.call("GET", "/exposures?deployment_id=d1",
                                       token=OPS)[1]["exposures"]), 2)

    # R21
    def test_a_team_sees_only_its_own_deployments(self):
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t1")[0], 200)
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t2")[0], 404)
        self.assertEqual(self.call("GET", "/exposures?deployment_id=d1",
                                   token="team-t2")[0], 404)

    # R28
    def test_a_change_applies_from_its_day(self):
        status, payload = self.post("/deployments/d1/changes",
                                    {"day": 2, "criticality": 5, "windows": [1, 2]}, OPS)
        self.assertEqual(status, 200)
        self.assertEqual(payload["deployment"]["criticality"], 5)
        self.assertEqual(payload["deployment"]["windows"], [1, 2])
        self.assertEqual(self.call("GET", "/deployments/d1",
                                   token="team-t1")[1]["deployment"]["criticality"], 5)
        self.assertEqual(self.post("/deployments/d1/changes", {"day": 3}, OPS)[0], 422)

    # R10
    def test_stale_time_and_highest_day(self):
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 5}, FEED)[0], 201)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.1.0",
                                                 "day": 4}, FEED)[0], 409)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 4}, FEED)[0], 409)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["day"], 5)

    # R22
    def test_a_new_token_replaces_the_old_one_and_cannot_be_reused(self):
        status, payload = self.post("/tokens", {"role": "feed", "token": "feed-2", "day": 0},
                                    OPS)
        self.assertEqual((status, payload), (200, {"token": {"role": "feed", "day": 0}}))
        self.assertEqual(self.call("GET", "/summary", token=FEED)[0], 401)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 0}, "feed-2")[0], 201)
        self.assertEqual(self.post("/tokens", {"team_id": "t1", "token": "team-t1", "day": 0},
                                   OPS)[0], 409)
        status, payload = self.post("/tokens", {"team_id": "t1", "token": "team-1b",
                                                "day": 0}, OPS)
        self.assertEqual((status, payload), (200, {"token": {"team_id": "t1", "day": 0}}))
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-t1")[0], 401)
        self.assertEqual(self.call("GET", "/deployments/d1", token="team-1b")[0], 200)
        self.assertEqual(self.post("/tokens", {"team_id": "nope", "token": "x", "day": 0},
                                   OPS)[0], 404)
        self.assertEqual(self.post("/tokens", {"role": "ops", "token": "x", "day": 0},
                                   OPS)[0], 422)
        self.assertEqual(self.post("/tokens", {"role": "feed", "team_id": "t1",
                                               "token": "x", "day": 0}, OPS)[0], 422)

    # R36, R37
    def test_retries_return_the_first_answer_including_refusals(self):
        self.assertEqual(self.call("POST", "/releases",
                                   {"package": "libz", "version": "1.0.0", "day": 0},
                                   FEED)[0], 422)          # no key
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="same")
        self.assertEqual(first, (201, {"release": {"ecosystem": "plain", "package": "libz", "version": "1.0.0",
                                                   "day": 0, "requires": []}}))
        self.assertEqual(self.post("/releases", body, FEED, key="same"), first)
        self.assertEqual(self.post("/releases", {**body, "version": "1.1.0"}, FEED,
                                   key="same")[0], 409)
        self.assertEqual(self.post("/releases", body, FEED, key="same")[1], first[1])
        refused = self.post("/releases", {"package": "libz", "version": "1.0.0",
                                          "day": 0}, FEED, key="twice")
        self.assertEqual(refused[0], 409)
        self.assertEqual(self.post("/releases", {"package": "libz", "version": "1.0.0",
                                                 "day": 0}, FEED, key="twice"), refused)
        self.assertEqual(self.post("/releases", body, FEED, key="x" * 201)[0], 422)

    # R37: keys belong to the caller, not to its token
    def test_keys_survive_a_new_token_and_stay_with_their_caller(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="carry")
        self.assertEqual(first[0], 201)
        self.assertEqual(self.post("/tokens", {"role": "feed", "token": "feed-new",
                                               "day": 0}, OPS)[0], 200)
        self.assertEqual(self.post("/releases", body, "feed-new", key="carry"), first)
        fresh = self.post("/deployments/d1/scans", {"day": 0, "packages": []},
                          SCANNER, key="carry")
        self.assertEqual(fresh[0], 200)

    # R17 with R16, R36, R37: the body is checked before a repeated key
    def test_an_invalid_body_is_refused_before_a_used_key(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="r1")
        self.assertEqual(first[0], 201)
        missing_field = {"package": "libz", "version": "1.1.0"}           # no day
        self.assertEqual(self.post("/releases", missing_field, FEED, key="r1")[0], 422)
        bad_version = {"package": "libz", "version": "1.1", "day": 0}
        self.assertEqual(self.post("/releases", bad_version, FEED, key="r1")[0], 422)
        unknown_field = {"package": "libz", "version": "1.1.0", "day": 0, "x": 1}
        self.assertEqual(self.post("/releases", unknown_field, FEED, key="r1")[0], 422)
        self.assertEqual(self.post("/releases", {**body, "version": "1.1.0"},
                                   FEED, key="r1")[0], 409)                 # valid, different
        self.assertEqual(self.post("/releases", body, FEED, key="r1"), first)
        # a refusal consumes its key: a valid but different body is then a reuse
        refused = self.post("/releases", {**body, "version": "1.0.0"}, FEED, key="taken")
        self.assertEqual(refused[0], 409)
        self.assertEqual(self.post("/releases", {**body, "version": "1.2.0"},
                                   FEED, key="taken")[0], 409)
        self.assertEqual(self.post("/releases", {**body, "version": "1.0.0"},
                                   FEED, key="taken"), refused)

    # R32: a present but empty `after` is provided and invalid, not absent
    def test_an_empty_after_is_refused(self):
        self.assertEqual(self.call("GET", "/exposures?after=", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1", token=OPS)[0], 422)
        self.assertEqual(self.call("GET", "/exposures?after=d1/A1", token=OPS)[0], 200)
        self.assertEqual(self.call("GET", "/exposures?after=d1/A1/x", token=OPS)[0], 422)

    # R38, R39: a service that has never been reset can still hand its state over
    def test_export_before_a_reset_can_be_imported(self):
        with tempfile.TemporaryDirectory() as folder:
            fresh = Live(folder)
            try:
                document = fresh.call("GET", "/_test/export")[1]
                self.assertEqual(fresh.call("POST", "/_test/import", document)[0], 204)
                self.assertEqual(fresh.call("GET", "/_test/export")[1], document)
            finally:
                fresh.stop()

    # R34, R35
    def test_summary_weights_exploited_and_overdue(self):
        for version in ("1.0.0", "1.2.0"):
            self.post("/releases", {"package": "libz", "version": version, "day": 0}, FEED)
        self.post("/advisories", {"advisory_id": "A1", "package": "libz",
                                  "ranges": [{"introduced": None, "fixed": "1.2.0"}],
                                  "severity": 90, "likelihood": 100, "day": 0}, FEED)
        self.scan("d1", {"libz": "1.0.0"})
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1],
                         {"day": 0, "open_exposures": 1, "overdue": 0, "exploited_open": 0,
                          "risk": 3 * 90})
        self.post("/advisories/A1/exploited", {"day": 0}, FEED)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["risk"], 3 * 90 * 10)
        self.scan("d1", {"libz": "1.0.0"}, day=8)     # fix_by 7 -> overdue
        summary = self.call("GET", "/summary", token=OPS)[1]
        self.assertEqual((summary["overdue"], summary["risk"]), (1, 3 * 90 * 10 * 5))

    # R38, R39
    def test_export_and_import_round_trip(self):
        self.libz()
        self.scan("d1", {"libz": "1.0.0"})
        self.post("/plans", {"day": 0, "slots": 1}, OPS)
        document = self.call("GET", "/_test/export")[1]
        self.assertEqual(self.call("POST", "/_test/import", {"format": "other"})[0], 422)
        before = self.call("GET", "/exposures", token=OPS)[1]
        self.assertEqual(self.call("POST", "/_test/import", document)[0], 204)
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1], before)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["day"], 0)
        self.assertEqual(self.post("/plans", {"day": 0, "slots": 1}, OPS)[0], 409)

    # R4, R12
    def test_state_survives_a_hard_restart(self):
        self.libz()
        self.scan("d1", {"libz": "1.0.0"})
        body = {"package": "libq", "version": "2.0.0", "day": 0}
        first = self.post("/releases", body, FEED, key="before-restart")
        self.assertEqual(first[0], 201)
        before = self.call("GET", "/exposures", token=OPS)[1]
        self.live.stop()
        self.live.start()
        self.assertEqual(self.call("GET", "/exposures", token=OPS)[1], before)
        self.assertEqual(self.post("/releases", body, FEED, key="before-restart"), first)
        self.assertEqual(self.call("GET", "/summary", token=OPS)[1]["open_exposures"], 1)

    # R3
    def test_fifty_concurrent_scans_stay_consistent(self):
        self.libz()
        with ThreadPoolExecutor(max_workers=50) as pool:
            statuses = list(pool.map(
                lambda index: self.post(f"/deployments/d{index % 3 + 1}/scans",
                                        {"day": 0, "packages": [
                                            {"package": "libz", "version": "1.0.0"}]},
                                        SCANNER)[0], range(50)))
        self.assertTrue(all(status == 200 for status in statuses), statuses)
        rows = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([row["deployment_id"] for row in rows], ["d1", "d2", "d3"])


if __name__ == "__main__":
    unittest.main()

class Stage2SpecTest(unittest.TestCase):
    """Stage-2 requirements, each check naming the ledger id it covers."""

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
            key = f"k{self.key}"
        return self.call("POST", path, body, token, key)

    def release(self, ecosystem, package, *versions, day=0):
        for version in versions:
            self.assertEqual(self.post("/releases", {
                "ecosystem": ecosystem, "package": package, "version": version,
                "day": day}, FEED)[0], 201)

    def scan(self, deployment_id, *packages, day=0):
        return self.post(f"/deployments/{deployment_id}/scans", {
            "day": day, "packages": [{"ecosystem": e, "package": p, "version": v}
                                     for e, p, v in packages]}, SCANNER)

    # E1, E2
    def test_E1_a_package_is_its_ecosystem_and_name(self):
        self.release("wren", "libz", "1.0.0", "1.1.0")
        self.release("crane", "libz", "1.0-1", "1.0-2")
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50, "likelihood": 10, "day": 0}, FEED)[0], 201)
        self.assertEqual(self.scan("d1", ("wren", "libz", "1.0.0"),
                                   ("crane", "libz", "1.0-1"))[0], 200)
        listed = self.call("GET", "/exposures", token=OPS)[1]["exposures"]
        self.assertEqual([(row["ecosystem"], row["advisory_id"]) for row in listed],
                         [("wren", "A1")])

    # E2
    def test_E2_an_absent_ecosystem_is_plain(self):
        self.assertEqual(self.post("/releases", {
            "package": "libz", "version": "1.0.0", "day": 0}, FEED)[0], 201)
        listed = self.call("GET", "/deployments/d1", token=OPS)[1]
        self.assertEqual(self.scan("d1", ("plain", "libz", "1.0.0"))[0], 200)
        packages = self.call("GET", "/deployments/d1", token=OPS)[1]["deployment"]["packages"]
        self.assertEqual(packages, [{"ecosystem": "plain", "package": "libz",
                                     "version": "1.0.0"}])

    # E3
    def test_E3_an_unknown_ecosystem_is_validation_failed(self):
        for path, body, token in (
                ("/releases", {"ecosystem": "pip", "package": "libz", "version": "1.0.0",
                               "day": 0}, FEED),
                ("/advisories", {"advisory_id": "A1", "ecosystem": "pip", "package": "libz",
                                 "ranges": [{"introduced": None, "fixed": None}],
                                 "severity": 1, "likelihood": 1, "day": 0}, FEED),
                ("/deployments/d1/scans", {"day": 0, "packages": [
                    {"ecosystem": "pip", "package": "libz", "version": "1.0.0"}]}, SCANNER),
                ("/yanks", {"ecosystem": "pip", "package": "libz", "version": "1.0.0",
                            "day": 0}, FEED)):
            self.assertEqual(self.post(path, body, token)[0], 422, path)

    # V1
    def test_V1_plain_compares_component_by_component(self):
        self.assertLess(app.rules.order("plain", "1.9.0"), app.rules.order("plain", "1.10.0"))

    # V2
    def test_V2_wren_pre_release_and_build_metadata(self):
        self.assertLess(app.rules.order("wren", "1.0.0-rc.2"),
                        app.rules.order("wren", "1.0.0"))
        self.assertEqual(app.rules.order("wren", "1.0.0+exp.7"),
                         app.rules.order("wren", "1.0.0"))
        self.assertLess(app.rules.order("wren", "1.0.0-alpha"),
                        app.rules.order("wren", "1.0.0-alpha.1"))

    # V3
    def test_V3_heron_epoch_release_and_suffix(self):
        self.assertLess(app.rules.order("heron", "9.0"), app.rules.order("heron", "1!0.1"))
        self.assertLess(app.rules.order("heron", "2.0.dev0"), app.rules.order("heron", "2.0a1"))
        self.assertLess(app.rules.order("heron", "2.0rc1"), app.rules.order("heron", "2.0"))
        self.assertLess(app.rules.order("heron", "2.0"), app.rules.order("heron", "2.0.post1"))
        self.assertEqual(app.rules.order("heron", "2.0"), app.rules.order("heron", "2.0.0"))

    # V4
    def test_V4_crane_epoch_runs_and_tilde(self):
        self.assertLess(app.rules.order("crane", "1.0~rc1-1"),
                        app.rules.order("crane", "1.0-1"))
        self.assertLess(app.rules.order("crane", "1.9-1"), app.rules.order("crane", "1.10-1"))
        self.assertLess(app.rules.order("crane", "1.0"), app.rules.order("crane", "1:0.1-1"))

    # V5
    def test_V5_version_text_of_another_ecosystem_is_422(self):
        self.assertEqual(self.post("/releases", {
            "ecosystem": "plain", "package": "libz", "version": "1.0", "day": 0},
            FEED)[0], 422)
        self.assertEqual(self.post("/releases", {
            "ecosystem": "heron", "package": "libz", "version": "1.0.0-rc.1", "day": 0},
            FEED)[0], 422)
        self.assertEqual(self.post("/releases", {
            "ecosystem": "crane", "package": "libz", "version": "1234567890.0", "day": 0},
            FEED)[0], 422)

    # V6
    def test_V6_one_version_written_two_ways_is_already_released(self):
        self.release("heron", "libz", "2.0")
        self.assertEqual(self.post("/releases", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0},
            FEED)[0], 409)
        self.assertEqual(self.scan("d1", ("heron", "libz", "2.0.0"))[0], 200)

    # V7
    def test_V7_a_version_longer_than_64_characters_is_422(self):
        self.assertEqual(self.post("/releases", {
            "ecosystem": "wren", "package": "libz",
            "version": "1.0.0-" + "a" * 60, "day": 0}, FEED)[0], 422)

    # P1
    def test_P1_upgrades_to_one_version_share_a_slot(self):
        self.release("crane", "libq", "1.0-1", "1.0-2")
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "ecosystem": "crane", "package": "libq",
            "ranges": [{"introduced": None, "fixed": "1.0-2"}],
            "severity": 50, "likelihood": 10, "day": 0}, FEED)[0], 201)
        for deployment_id in ("d1", "d2", "d3"):
            self.assertEqual(self.scan(deployment_id, ("crane", "libq", "1.0-1"))[0], 200)
        plan = self.post("/plans", {"day": 0, "slots": 2}, OPS)[1]["plan"]
        self.assertEqual(sorted(u["deployment_id"] for u in plan["upgrades"]),
                         ["d1", "d2", "d3"])
        self.assertEqual(app.rules.cost(plan["upgrades"]), 1)

    # P2
    def test_P2_at_most_one_upgrade_per_deployment_and_package(self):
        self.release("wren", "libz", "1.0.0", "1.1.0")
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50, "likelihood": 10, "day": 0}, FEED)[0], 201)
        self.assertEqual(self.scan("d1", ("wren", "libz", "1.0.0"))[0], 200)
        plan = self.post("/plans", {"day": 0, "slots": 1000}, OPS)[1]["plan"]
        self.assertEqual(len({(u["deployment_id"], u["ecosystem"], u["package"])
                              for u in plan["upgrades"]}), len(plan["upgrades"]))

    # Y1
    def test_Y1_a_yank_names_the_release_as_released(self):
        self.release("heron", "libz", "2.0")
        status, body = self.post("/yanks", {
            "ecosystem": "heron", "package": "libz", "version": "2.0.0", "day": 0}, FEED)
        self.assertEqual(status, 200)
        self.assertEqual(body, {"yank": {"ecosystem": "heron", "package": "libz",
                                         "version": "2.0", "day": 0}})

    # Y2
    def test_Y2_unknown_and_already_yanked(self):
        self.release("heron", "libz", "2.0")
        self.assertEqual(self.post("/yanks", {
            "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
            FEED)[0], 200)
        self.assertEqual(self.post("/yanks", {
            "ecosystem": "heron", "package": "libz", "version": "2.0", "day": 0},
            FEED)[0], 409)
        self.assertEqual(self.post("/yanks", {
            "ecosystem": "heron", "package": "libz", "version": "2.1", "day": 0},
            FEED)[0], 409)

    # Y3
    def test_Y3_a_yanked_release_is_never_planned_but_a_scan_may_report_it(self):
        self.release("wren", "libz", "1.0.0", "1.1.0", "1.2.0")
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "ecosystem": "wren", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.1.0"}],
            "severity": 50, "likelihood": 10, "day": 0}, FEED)[0], 201)
        self.assertEqual(self.scan("d3", ("wren", "libz", "1.0.0"))[0], 200)
        self.assertEqual(self.post("/yanks", {
            "ecosystem": "wren", "package": "libz", "version": "1.1.0", "day": 0},
            FEED)[0], 200)
        self.assertEqual(self.scan("d2", ("wren", "libz", "1.1.0"))[0], 200)
        plan = self.post("/plans", {"day": 0, "slots": 2}, OPS)[1]["plan"]
        self.assertEqual([(u["deployment_id"], u["version"]) for u in plan["upgrades"]],
                         [("d3", "1.2.0")])

    # F1
    def test_F1_a_freeze_echoes_and_a_team_may_only_freeze_its_own(self):
        body = {"deployment_id": "d1", "from": 1, "until": 3, "day": 0}
        self.assertEqual(self.post("/freezes", body, "team-t1"),
                         (201, {"freeze": body}))
        self.assertEqual(self.post("/freezes", body, "team-t2")[0], 404)
        self.assertEqual(self.post("/freezes", body, OPS)[0], 201)

    # F2
    def test_F2_freeze_bounds_are_validation_failed(self):
        for body in ({"deployment_id": "d1", "from": 0, "until": 3, "day": 1},
                     {"deployment_id": "d1", "from": 3, "until": 2, "day": 1},
                     {"deployment_id": "d1", "from": 1, "day": 1},
                     {"deployment_id": "d1", "from": -1, "until": 3, "day": 0}):
            self.assertEqual(self.post("/freezes", body, OPS)[0], 422, body)
        self.assertEqual(self.post("/freezes", {
            "deployment_id": "dz", "from": 0, "until": 1, "day": 0}, OPS)[0], 404)

    # F3
    def test_F3_a_frozen_day_has_no_upgrade(self):
        self.release("plain", "libz", "1.0.0", "1.2.0")
        self.assertEqual(self.post("/advisories", {
            "advisory_id": "A1", "package": "libz",
            "ranges": [{"introduced": None, "fixed": "1.2.0"}],
            "severity": 75, "likelihood": 10, "day": 0}, FEED)[0], 201)
        self.assertEqual(self.scan("d1", ("plain", "libz", "1.0.0"))[0], 200)
        self.assertEqual(self.post("/freezes", {
            "deployment_id": "d1", "from": 0, "until": 0, "day": 0}, OPS)[0], 201)
        plan = self.post("/plans", {"day": 0, "slots": 5}, OPS)[1]["plan"]
        self.assertNotIn("d1", [u["deployment_id"] for u in plan["upgrades"]])

    # I1, I2
    def test_I1_a_stage_1_export_is_imported_as_plain(self):
        body = {"package": "libz", "version": "1.0.0", "day": 0}
        digest = _digest(body)
        document = {
            "format": "exposure.stage-1", "schema": 1,
            "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
            "teams": [], "spent": [FEED, SCANNER, OPS],
            "deployments": [], "releases": [], "advisories": [], "scans": [],
            "exposures": [], "plans": [], "highest": 0,
            "idem": [{"principal": "feed", "key": "from-stage-1", "path": "/releases",
                      "raw": digest, "norm": _norm(body), "status": 201,
                      "response": {"release": {"package": "libz", "version": "1.0.0",
                                               "day": 0}}}],
        }
        self.assertEqual(self.call("POST", "/_test/import", document), (204, None))
        # a response completed before the export is repeated exactly as it was
        self.assertEqual(self.call("POST", "/releases", body, FEED, "from-stage-1")[0], 201)
        listed = self.call("GET", "/exposures", token=OPS)[1]
        self.assertEqual(listed["exposures"], [])
        # the quarter continues: a plain release still works from here
        self.assertEqual(self.post("/releases", {
            "package": "libz", "version": "1.0.1", "day": 0}, FEED)[0], 201)

    # D1
    def test_D1_the_dashboard_answers_as_html(self):
        request = urllib.request.Request(f"http://127.0.0.1:{self.live.port}/dashboard")
        with urllib.request.urlopen(request, timeout=5) as answer:
            self.assertEqual(answer.status, 200)
            self.assertIn("text/html", answer.headers["Content-Type"])
            page = answer.read()
        self.assertIn(b'data-testid="dashboard-token"', page)
        self.assertIn(b'data-testid="exposures-ecosystem"', page)


def _digest(body: dict) -> str:
    """The digest `app` stores for a raw request body."""
    import hashlib
    return hashlib.sha256(json.dumps(body).encode()).hexdigest()


def _norm(body: dict) -> str:
    """The normalised digest `app` stores for a request body."""
    import hashlib
    return hashlib.sha256(json.dumps(body, sort_keys=True,
                                     separators=(",", ":")).encode()).hexdigest()
