"""Fixtures: the service in this process, the small fleet, and one client per caller."""

from __future__ import annotations

import pathlib
import sys
import threading
from http.server import ThreadingHTTPServer

import httpx
import pytest

sys.path.insert(0, str(pathlib.Path(__file__).resolve().parents[1]))
import app as svc  # noqa: E402  pylint: disable=wrong-import-position

FEED, SCANNER, OPS = "feed-token", "scanner-token", "ops-token"


def fleet_body(deployments=3, teams=2):
    windows = ([0], [0, 3], [0, 1, 2, 3, 4, 5, 6])
    criticality = (3, 5, 1)
    team_ids = [f"t{i + 1}" for i in range(teams)]
    return {
        "teams": [{"team_id": t, "token": f"team-token-{t}"} for t in team_ids],
        "deployments": [{"deployment_id": f"d{i + 1}", "team_id": team_ids[i % teams],
                         "criticality": criticality[i % 3],
                         "windows": list(windows[i % 3])} for i in range(deployments)],
        "feed_token": FEED, "scanner_token": SCANNER, "ops_token": OPS,
    }


@pytest.fixture
def base_url():
    server = ThreadingHTTPServer(("127.0.0.1", 0), svc.Handler)
    server.daemon_threads = True
    thread = threading.Thread(target=server.serve_forever, daemon=True)
    svc.APP = svc.App()
    thread.start()
    try:
        yield f"http://127.0.0.1:{server.server_address[1]}"
    finally:
        server.shutdown()
        server.server_close()


class Callers:
    """One client per caller of the small fleet."""

    def __init__(self, base_url):
        self.clients = []
        self.feed = self._client(base_url, FEED)
        self.scanner = self._client(base_url, SCANNER)
        self.ops = self._client(base_url, OPS)
        self.team = {f"t{n}": self._client(base_url, f"team-token-t{n}") for n in (1, 2)}

    def _client(self, base_url, token):
        client = httpx.Client(base_url=base_url, timeout=10,
                              headers={"Authorization": f"Bearer {token}"})
        self.clients.append(client)
        return client

    def as_token(self, token):
        return self._client(str(self.feed.base_url), token)

    def close(self):
        for client in self.clients:
            client.close()


@pytest.fixture
def any_client(base_url):
    client = httpx.Client(base_url=base_url, timeout=10)
    yield client
    client.close()


@pytest.fixture
def fleet(base_url):
    """The small fleet, reset, with a client per caller."""
    body = fleet_body()
    calls = Callers(base_url)
    refused = calls.ops.post("/_test/reset", json=body)
    assert refused.status_code == 204, refused.text
    yield calls
    calls.close()


@pytest.fixture
def act(fleet):
    """One call per kind of request, each with a fresh idempotency key."""
    counter = {"n": 0}

    def key():
        counter["n"] += 1
        return f"key-{counter['n']}"

    def post(client, path, body):
        return client.post(path, json=body, headers={"Idempotency-Key": key()})

    def advise(advisory_id="A1", day=0, **changes):
        body = {"advisory_id": advisory_id, "package": "libz",
                "ranges": [{"introduced": "1.0.0", "fixed": "1.1.0"}],
                "severity": 50, "likelihood": 100, "day": day}
        return post(fleet.feed, "/advisories", {**body, **changes})

    def scan(deployment_id, day=0, **running):
        packages = [{"package": p, "version": v} for p, v in sorted(running.items())]
        return post(fleet.scanner, f"/deployments/{deployment_id}/scans",
                    {"day": day, "packages": packages})

    def release(version, day=0, package="libz"):
        return post(fleet.feed, "/releases", {"package": package, "version": version,
                                              "day": day})

    class Act:  # pylint: disable=too-few-public-methods
        pass

    made = Act()
    made.release, made.advise, made.scan = release, advise, scan
    made.flag = lambda advisory_id="A1", day=0: post(
        fleet.feed, f"/advisories/{advisory_id}/exploited", {"day": day})
    made.plan = lambda day=0, slots=1: post(fleet.ops, "/plans", {"day": day,
                                                                  "slots": slots})
    made.post = post
    return made
