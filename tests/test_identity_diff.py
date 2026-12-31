"""Phase 3: identity-diff / authz matrix.

BOLA/IDOR confirms ONLY on cross-identity exposure of another
identity's private data (owner marker / owner hint), or anon access to
auth-required data. Public identical responses and 401/403 for
non-owners are never findings. Credentials come from env refs and
never appear in output.
"""
import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from zeroday.identities import (Identity, MatrixRequest, identities_text,
                                load_identities, requests_from_endpoints,
                                requests_from_report, run_authz_matrix)
from zeroday.livefeed import format_plain

ROOT = Path(__file__).resolve().parent.parent

DEMO_ENV = {
    "ZERODAY_ID_USERA_COOKIE": "session=usera-demo-session",
    "ZERODAY_ID_USERA_MARKER": "alice@example.test",
    "ZERODAY_ID_USERB_COOKIE": "session=userb-demo-session",
    "ZERODAY_ID_USERB_MARKER": "bob@example.test",
    "ZERODAY_ID_ADMIN_COOKIE": "session=admin-demo-session",
    "ZERODAY_ID_ADMIN_MARKER": "admin@example.test",
}
SECRETS = ("usera-demo-session", "userb-demo-session",
           "admin-demo-session")


def _serve_demo(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture(scope="module")
def authz():
    httpd, base = _serve_demo("authz_app")
    yield base
    httpd.shutdown()


@pytest.fixture(scope="module")
def benign():
    httpd, base = _serve_demo("benign_app")
    yield base
    httpd.shutdown()


def _identities():
    return load_identities(environ=dict(DEMO_ENV))


def _matrix(base, paths, **kw):
    events = []
    result = run_authz_matrix(
        base, requests_from_endpoints(base, paths), _identities(),
        on_event=events.append, **kw)
    return result, events


# ------------------------------------------------------------------ config

def test_load_identities_from_env_refs_never_serializes_secrets():
    rows = _identities()
    assert [i.name for i in rows] == ["anon", "userA", "userB", "admin"]
    assert [i.role for i in rows] == ["anon", "user", "user", "admin"]
    assert all(i.configured for i in rows)
    blob = json.dumps([i.as_dict() for i in rows]) + repr(rows) \
        + identities_text(rows)
    for secret in SECRETS:
        assert secret not in blob
    assert "ZERODAY_ID_USERA_COOKIE" in blob  # env var NAME is shown


def test_load_identities_config_refs_and_custom_names(tmp_path):
    cfg = tmp_path / "config.json"
    cfg.write_text(json.dumps({"identities": {
        "qa": {"cookie_env": "MY_QA_COOKIE", "role": "user",
               "markers": ["qa@example.test"]}}}), encoding="utf-8")
    rows = load_identities(
        environ={"MY_QA_COOKIE": "session=qa-secret-value",
                 "ZERODAY_ID_USERA_AUTHORIZATION": "tok-abc-123456"},
        config_path=str(cfg))
    by_name = {i.name: i for i in rows}
    assert by_name["qa"].configured
    assert by_name["qa"].markers == ("qa@example.test",)
    # Bare authorization token is sent as Bearer.
    assert by_name["userA"].headers["Authorization"] == "Bearer tok-abc-123456"
    assert "qa-secret-value" not in json.dumps(
        [i.as_dict() for i in rows])


def test_unconfigured_identities_reported_not_replayed(authz):
    rows = load_identities(environ={})
    assert [i.configured for i in rows] == [True, False, False, False]
    result = run_authz_matrix(
        authz, requests_from_endpoints(authz, ["/api/users/1"]), rows)
    assert result.error and "no authenticated identity" in result.error
    assert result.findings == []


# ------------------------------------------------------------------- matrix

def test_idor_confirmed_public_and_protected_not_flagged(authz):
    result, events = _matrix(authz, ["/api/users/1", "/api/users/2",
                                     "/api/public", "/api/admin/stats"])
    assert result.error == ""
    rows = {r.request.url.rsplit("/", 2)[-2] + "/" +
            r.request.url.rsplit("/", 1)[-1]: r for r in result.rows}
    assert rows["users/1"].verdict == "confirmed"
    assert rows["users/1"].responses["userB"].verdict == "exposed"
    assert rows["users/1"].responses["anon"].verdict == "denied"
    assert rows["users/1"].responses["userA"].verdict == "owner"
    assert rows["users/1"].responses["admin"].verdict == "allowed"
    assert rows["users/2"].verdict == "correct"     # properly protected
    assert rows["api/public"].verdict == "public"    # identical for all
    assert rows["admin/stats"].verdict == "correct"
    assert result.confirmed == 1
    finding = result.findings[0]
    assert "IDOR/BOLA" in finding.title and "userB" in finding.title
    assert finding.classification == "confirmed"
    assert finding.quote_verified
    assert "alice@example.test" in finding.evidence_quote
    assert finding.baseline_evidence is not None       # owner's response
    assert finding.negative_control_evidence is not None  # anon 401
    # Feed lines per identity result.
    feed = [format_plain(e) for e in events]
    assert any("identity userB" in line and "200" in line for line in feed)
    assert any("identity anon" in line and "401" in line for line in feed)
    # Secrets nowhere: feed, render, JSON, finding dict.
    blob = "\n".join(feed) + result.render() \
        + json.dumps(result.as_dict())
    for secret in SECRETS:
        assert secret not in blob


def test_anon_access_to_auth_required_data_confirmed(authz):
    result, _events = _matrix(authz, ["/api/private/notes/1"])
    assert result.confirmed == 1
    row = result.rows[0]
    assert row.verdict == "confirmed"
    assert row.responses["anon"].verdict == "exposed"
    assert row.responses["userB"].verdict == "denied"
    assert "anonymous" in result.findings[0].title


def test_benign_fixture_zero_confirmed(benign):
    result, _events = _matrix(benign, ["/", "/api/users/1", "/admin"])
    assert result.confirmed == 0
    assert result.findings == []


def test_scope_gate_refuses_out_of_scope_requests(authz):
    req = MatrixRequest(method="GET", url="http://169.254.169.254/latest/")
    result = run_authz_matrix(authz, [req], _identities())
    assert result.findings == []
    assert result.rows[0].verdict == "skipped"
    assert all(r.verdict == "skipped"
               for r in result.rows[0].responses.values())


def test_non_loopback_needs_approval():
    req = MatrixRequest(method="GET", url="https://example.com/api/users/1")
    result = run_authz_matrix("https://example.com", [req], _identities())
    assert result.error and "approval" in result.error
    assert result.rows == []


def test_ambiguous_identical_sensitive_is_lead_never_confirmed():
    """Two users, same sensitive body, anon denied, but NO owner marker:
    a lead with instructions, never a confirmed finding."""
    class FakeResp:
        status_code = 200
        text = json.dumps({"email": "someone@example.test", "balance": 5})
        headers = {}

    class FakeClient:
        def __init__(self, ident):
            self.ident = ident

        def request(self, method, url, **kw):
            resp = FakeResp()
            if self.ident.role == "anon":
                resp.status_code = 401
                resp.text = '{"error": "unauthorized"}'
            return resp

    identities = [Identity("anon", "anon"),
                  Identity("userA", "user", {"Cookie": "session=a-secret"}),
                  Identity("userB", "user", {"Cookie": "session=b-secret"})]
    req = MatrixRequest(method="GET", url="http://127.0.0.1:9/api/users/1")
    result = run_authz_matrix("http://127.0.0.1:9", [req], identities,
                              client_factory=FakeClient)
    assert result.confirmed == 0 and result.findings == []
    assert result.rows[0].verdict == "lead"
    assert "MARKER" in result.rows[0].reason


def test_requests_from_report_keeps_payloads_strips_credentials():
    report = {
        "target": "http://127.0.0.1:5003",
        "findings": [{
            "stable_id": "ZD-abc123",
            "endpoint": "http://127.0.0.1:5003/api/users/1",
            "evidence": {
                "method": "GET",
                "url": "http://127.0.0.1:5003/api/users/1",
                "request_headers": {"Cookie": "[redacted]",
                                    "Accept": "application/json"},
                "request_body": None,
            }}],
        "info": {"endpoints": ["/api/public", "/api/users/1"],
                 "surface": [{"path": "/api/users/2", "method": "GET"}]},
    }
    reqs = requests_from_report(report)
    urls = [r.url for r in reqs]
    assert urls == ["http://127.0.0.1:5003/api/users/1",
                    "http://127.0.0.1:5003/api/public",
                    "http://127.0.0.1:5003/api/users/2"]
    assert "Cookie" not in reqs[0].headers


# ------------------------------------------------------------------ CLI/chat

def test_cli_identities_and_authz_matrix(authz, monkeypatch, capsys):
    for k, v in DEMO_ENV.items():
        monkeypatch.setenv(k, v)
    from zeroday.cli import main
    assert main(["identities"]) == 0
    out = capsys.readouterr().out
    assert "userA" in out and "ZERODAY_ID_USERA_COOKIE" in out
    for secret in SECRETS:
        assert secret not in out
    rc = main(["authz-matrix", authz, "--endpoint", "/api/users/1",
               "--endpoint", "/api/public"])
    out = capsys.readouterr().out
    assert rc == 1                      # confirmed finding present
    assert "identity userB" in out and "IDOR/BOLA" in out
    for secret in SECRETS:
        assert secret not in out
    rc = main(["authz-matrix", authz, "--endpoint", "/api/users/2",
               "--endpoint", "/api/public"])
    assert rc == 0                      # protected + public: clean


def test_cli_authz_matrix_from_report(authz, tmp_path, monkeypatch, capsys):
    for k, v in DEMO_ENV.items():
        monkeypatch.setenv(k, v)
    report = tmp_path / "zeroday-test.json"
    report.write_text(json.dumps({
        "target": authz, "findings": [],
        "info": {"endpoints": ["/api/users/1"]}}), encoding="utf-8")
    from zeroday.cli import main
    assert main(["authz-matrix", str(report), "--json"]) == 1
    data = json.loads(capsys.readouterr().out)
    assert data["confirmed"] == 1
    assert data["rows"][0]["verdict"] == "confirmed"


def test_chat_identity_diff_and_identities(authz, monkeypatch):
    for k, v in DEMO_ENV.items():
        monkeypatch.setenv(k, v)
    from zeroday.agent_chat import AgentChat, parse_intent
    assert parse_intent("identity diff").name == "identity_diff"
    assert parse_intent("authz matrix").name == "identity_diff"
    assert parse_intent("identities").name == "identities"
    chat = AgentChat(session_dir=False, target=authz)
    events = []
    result = chat.handle(f"identity diff {authz}/api/users/1",
                         on_event=events.append)
    assert result.intent == "identity_diff" and result.ok
    assert "IDOR/BOLA" in result.text
    assert any("identity userB" in str(e.get("text", "")) for e in events)
    for secret in SECRETS:
        assert secret not in result.text
    listed = chat.handle("identities")
    assert listed.intent == "identities" and "userA" in listed.text
