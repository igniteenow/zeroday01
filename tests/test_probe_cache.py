"""Probe cache: duplicate GETs coalesce; writes/timing/auth never do."""

from __future__ import annotations

import threading
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest

from zeroday.http_client import HttpClient


@pytest.fixture()
def server():
    counts = {"GET": 0, "POST": 0}
    state = {"value": "one"}

    class H(BaseHTTPRequestHandler):
        def log_message(self, *a):
            pass

        def _reply(self, body):
            data = body.encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/plain")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def do_GET(self):
            counts["GET"] += 1
            if self.path.startswith("/echo-auth"):
                self._reply(self.headers.get("Authorization", "none"))
            else:
                self._reply(state["value"])

        def do_POST(self):
            counts["POST"] += 1
            state["value"] = "two"
            self._reply("ok")

    httpd = ThreadingHTTPServer(("127.0.0.1", 0), H)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{httpd.server_address[1]}", counts
    httpd.shutdown()


def test_duplicate_get_served_from_cache(server):
    base, counts = server
    c = HttpClient(base, rate_limit=0)
    assert c.get(base + "/x").text == "one"
    assert c.get(base + "/x").text == "one"
    assert counts["GET"] == 1
    assert c.probe_cache.stats["hits"] == 1
    # Transcript still records both logical requests.
    assert len(c.transcript) == 2


def test_write_invalidates_cache(server):
    base, counts = server
    c = HttpClient(base, rate_limit=0)
    assert c.get(base + "/x").text == "one"
    c.post(base + "/x", json={})
    assert c.get(base + "/x").text == "two"
    assert counts["GET"] == 2


def test_identity_never_shares_cache(server):
    base, counts = server
    c = HttpClient(base, rate_limit=0)
    a = c.get(base + "/echo-auth", headers={"Authorization": "Bearer A"})
    b = c.get(base + "/echo-auth", headers={"Authorization": "Bearer B"})
    assert (a.text, b.text) == ("Bearer A", "Bearer B")
    assert counts["GET"] == 2


def test_timing_payload_never_cached(server):
    base, counts = server
    c = HttpClient(base, rate_limit=0)
    url = base + "/x?q=1%20AND%20SLEEP(2)"
    c.get(url)
    c.get(url)
    assert counts["GET"] == 2


def test_clone_shares_cache(server):
    base, counts = server
    c = HttpClient(base, rate_limit=0)
    c.get(base + "/x")
    twin = c.clone()
    assert twin.get(base + "/x").text == "one"
    assert counts["GET"] == 1
