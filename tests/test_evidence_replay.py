"""Phase 1: evidence-bound findings + replay.

Quote checked verbatim, secrets redacted, stable IDs, bundle capture from
the wire transcript, replay verdicts against the vulnerable demo
(still-reproducible) and the benign fixture (fixed).
"""
import importlib.util
import json
import threading
from http.server import ThreadingHTTPServer
from pathlib import Path

import pytest

from zeroday.findings import (Evidence, Finding, attach_evidence_bundle,
                              build_poc, enforce_quote, verify_quote)
from zeroday.http_client import HttpClient
from zeroday.replay import replay_finding, resolve_finding
from zeroday.report import to_json
from zeroday.validation import calibrate

ROOT = Path(__file__).resolve().parent.parent


def _serve(name):
    spec = importlib.util.spec_from_file_location(
        name, ROOT / "demo" / f"{name}.py")
    mod = importlib.util.module_from_spec(spec)
    spec.loader.exec_module(mod)
    httpd = ThreadingHTTPServer(("127.0.0.1", 0), mod.Handler)
    threading.Thread(target=httpd.serve_forever, daemon=True).start()
    return httpd, f"http://127.0.0.1:{httpd.server_address[1]}"


@pytest.fixture(scope="module")
def vuln():
    httpd, base = _serve("app")
    yield base
    httpd.shutdown()


@pytest.fixture(scope="module")
def benign():
    httpd, base = _serve("benign_app")
    yield base
    httpd.shutdown()


def _finding(url, body="root:x:0:0:root:/root:/bin/bash", **kw):
    return Finding(title=kw.pop("title", "Path traversal (confirmed)"),
                   severity="critical", category="path-traversal",
                   endpoint=url, description="d", remediation="r",
                   evidence=Evidence(method="GET", url=url, status=200,
                                     response_body=body),
                   confidence="confirmed", **kw)


# --------------------------------------------------------------------- quote

def test_quote_derived_and_verified_verbatim():
    f = _finding("http://127.0.0.1/files?path=../etc/passwd")
    assert enforce_quote(f)
    assert f.quote_verified and "root:x:0:0:" in f.evidence_quote
    assert verify_quote(f)
    assert not verify_quote(f, "invented quote not in body")


def test_quote_mismatch_downgrades_and_gate_makes_lead():
    f = _finding("http://127.0.0.1/files?path=x")
    f.evidence_quote = "this text was never in the response"
    assert not enforce_quote(f)
    assert "quote-mismatch" in f.tags
    assert f.confidence == "suspected"
    calibrate(f)
    assert f.classification == "lead" and f.severity == "medium"


def test_empty_body_quote_is_not_a_mismatch():
    f = _finding("http://127.0.0.1/redirect?url=https://evil.example.com/",
                 body="")
    f.evidence.response_headers = {"Location": "https://evil.example.com/"}
    assert not enforce_quote(f)  # no quote to check (header proof)
    assert "quote-mismatch" not in f.tags
    assert f.confidence == "confirmed"


# ----------------------------------------------------------------- redaction

SECRET = "supersecretvalue123"


def test_secrets_redacted_everywhere_serialized():
    f = Finding(
        title="Auth bypass (confirmed)", severity="high", category="auth",
        endpoint=f"http://127.0.0.1/admin?api_key={SECRET}",
        description=f"used Authorization: Bearer {SECRET}",
        remediation="r", confidence="confirmed",
        evidence=Evidence(
            method="POST", url=f"http://127.0.0.1/admin?api_key={SECRET}",
            request_headers={"Authorization": f"Bearer {SECRET}",
                             "Cookie": f"session={SECRET}",
                             "X-Api-Key": SECRET},
            request_body=json.dumps({"user": "a", "password": SECRET}),
            status=200,
            response_headers={"Set-Cookie": f"token={SECRET}"},
            response_body=f'{{"api_key": "{SECRET}", "ok": true}}'))
    f.poc = build_poc(f.evidence, f.endpoint)
    blob = json.dumps(f.as_dict()) + f.poc + to_json([f], {}, "http://127.0.0.1")
    assert SECRET not in blob
    assert "[redacted]" in blob


# ----------------------------------------------------------------- stable id

def test_stable_id_deterministic_and_roundtrips():
    a = _finding("http://127.0.0.1/files?path=../etc/passwd")
    b = _finding("http://127.0.0.1/files?path=../etc/passwd",
                 title="Path traversal")  # gate strips "(confirmed)"
    assert a.stable_id == b.stable_id and a.stable_id.startswith("ZD-")
    c = _finding("http://127.0.0.1/other?path=../etc/passwd")
    assert c.stable_id != a.stable_id
    back = Finding.from_dict(json.loads(json.dumps(a.as_dict())))
    assert back.stable_id == a.stable_id
    assert back.evidence_bundle()["payload"].url == a.evidence.url


def test_old_report_finding_without_bundle_still_loads():
    old = {"id": 7, "title": "Old", "severity": "high", "category": "xss",
           "endpoint": "http://127.0.0.1/echo", "confidence": "confirmed",
           "description": "d", "remediation": "r",
           "evidence": {"method": "GET", "url": "http://127.0.0.1/echo",
                        "status": 200, "response_body": "hi there world"}}
    f = Finding.from_dict(old)
    assert f.stable_id.startswith("ZD-") and f.id == 7
    assert f.baseline_evidence is None


def test_resolve_by_stable_numeric_and_position():
    rows = [_finding("http://127.0.0.1/a"), _finding("http://127.0.0.1/b")]
    assert resolve_finding(rows, rows[1].stable_id)[0] is rows[1]
    assert resolve_finding(rows, str(rows[0].id))[0] is rows[0]
    assert resolve_finding(rows, "2")[0] is rows[1]
    assert resolve_finding(rows, "ZD-nope-nope")[0] is None


# ------------------------------------------------------- central wire capture

def test_bundle_captured_from_transcript(vuln):
    client = HttpClient(vuln, rate_limit=0)
    client.get(f"{vuln}/search?q=hello")                    # baseline
    client.get(f"{vuln}/search?q=zd-benign-control")        # negative control
    payload_url = f"{vuln}/search?q=%27"
    resp = client.get(payload_url)                          # payload
    assert resp is not None and "unrecognized token" in resp.text
    # Module-style minimal evidence: capture must fill the rest from wire.
    f = Finding(title="SQL injection (error-based, confirmed)",
                severity="critical", category="sql-injection",
                endpoint=payload_url, description="d", remediation="r",
                evidence=Evidence(method="GET", url=payload_url),
                confidence="confirmed")
    attach_evidence_bundle(f, client.transcript)
    bundle = f.evidence_bundle()
    assert bundle["payload"].status == 500
    assert "unrecognized token" in bundle["payload"].response_body
    assert bundle["baseline"] is not None
    assert "q=hello" in bundle["baseline"].url
    assert bundle["negative_control"] is not None
    assert "zd-benign-control" in bundle["negative_control"].url
    assert f.quote_verified and "unrecognized token" in f.evidence_quote
    data = f.as_dict()
    assert data["evidence_bundle"]["baseline"]["role"] == "baseline"
    assert data["stable_id"] == f.stable_id


def test_http_client_records_exact_body_and_params(vuln):
    client = HttpClient(vuln, rate_limit=0)
    client.post(f"{vuln}/login", json={"user": "a", "password": "x"},
                params={"next": "/home"})
    rec = client.transcript[-1]
    assert rec.request_body and json.loads(rec.request_body)["user"] == "a"
    assert "next=%2Fhome" in rec.url


# -------------------------------------------------------------------- replay

def _sqli_finding(vuln):
    client = HttpClient(vuln, rate_limit=0)
    client.get(f"{vuln}/search?q=zd-benign-control")
    url = f"{vuln}/search?q=%27"
    resp = client.get(url)
    f = Finding(title="SQL injection (error-based, confirmed)",
                severity="critical", category="sql-injection", endpoint=url,
                description="d", remediation="r", confidence="confirmed",
                evidence=Evidence(method="GET", url=url,
                                  status=resp.status_code,
                                  response_body=resp.text))
    attach_evidence_bundle(f, client.transcript)
    return f


def test_replay_still_reproducible_on_vuln_demo(vuln):
    f = _sqli_finding(vuln)
    events = []
    result = replay_finding(f, report_target=vuln, on_event=events.append)
    assert result.verdict == "still-reproducible"
    assert result.quote_present and result.new_status == 500
    assert any("verdict" in e["text"] for e in events)


def test_replay_fixed_on_benign_fixture(vuln, benign):
    f = _sqli_finding(vuln)
    result = replay_finding(f, target_base=benign)
    assert result.verdict == "fixed"
    assert result.quote_present is False and result.new_status == 200


def test_replay_non_loopback_needs_approval():
    f = _finding("https://203.0.113.10/files?path=../etc/passwd")
    result = replay_finding(f, approved=False)
    assert result.verdict == "error" and "approval" in result.error


def test_replay_scope_gate_refuses_out_of_scope():
    f = _finding("https://203.0.113.10/files?path=../etc/passwd")
    result = replay_finding(f, report_target="http://127.0.0.1:5001",
                            approved=True)
    assert result.verdict == "error" and "scope" in result.error


def test_cli_replay_exit_codes(vuln, benign, tmp_path):
    from zeroday.cli import main
    f = _sqli_finding(vuln)
    report = tmp_path / "zeroday-test.json"
    report.write_text(to_json([f], {}, vuln), encoding="utf-8")
    assert main(["replay", f.stable_id, "--report", str(report)]) == 0
    assert main(["replay", "1", "--report", str(report),
                 "--target", benign]) == 1
    assert main(["replay", "ZD-000000000000",
                 "--report", str(report)]) == 2


def test_chat_replay_finding_n(vuln):
    from types import SimpleNamespace
    from zeroday.agent_chat import AgentChat
    f = _sqli_finding(vuln)
    chat = AgentChat(session_dir=False, target=vuln)
    chat._agent = SimpleNamespace(findings=[f], target=vuln)
    events = []
    result = chat.handle("replay finding 1", on_event=events.append)
    assert result.intent == "replay"
    assert "still-reproducible" in result.text
    assert any(e.get("type") == "replay" for e in events)
