"""Regression tests: XSS depth + demo-recall modules.

Pure-helper tests for the proof standards (timing sandwich, boolean pairs,
field-to-sink taint, CSP, executable context, race candidate ordering, JWT
oracle/weak-secret) plus live checks that the formerly-missed demo classes
confirm on demo/app.py and nothing confirms on demo/benign_app.py.
"""

from __future__ import annotations

import socket
import subprocess
import sys
import time
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent


# ---------------------------------------------------------------- pure logic

def test_timing_sandwich_requires_fast_control():
    from zeroday.attacks.modern import _neutralize_sleep, _timing_proof
    assert _timing_proof(0.1, [2.1, 2.0], [0.2])
    assert not _timing_proof(0.1, [2.1, 2.0], [2.0])   # control slow = load
    assert not _timing_proof(0.1, [2.1], [0.2])          # single sample
    assert not _timing_proof(0.1, [0.5, 0.6], [0.2])     # delta too small
    assert _neutralize_sleep("' AND SLEEP(3)-- -") == "' AND SLEEX(3)-- -"
    assert "pg_sleep" not in _neutralize_sleep("'; SELECT pg_sleep(3)--")


def test_boolean_proof_needs_consistent_groups():
    from zeroday.attacks.modern import _boolean_proof
    assert _boolean_proof(["rows", "rows"], ["none", "none"])
    assert not _boolean_proof(["rows", "other"], ["none", "none"])
    assert not _boolean_proof(["same", "same"], ["same", "same"])


def test_race_candidates_tier_order_and_word_boundary():
    from zeroday.attacks.advanced import _race_candidates

    class Ctx:
        surface = [
            {"path": "/order", "method": "GET", "params": ["price"]},
            {"path": "/api/v1/users", "method": "GET", "params": []},
            {"path": "/coupon", "method": "GET", "params": []},
            {"path": "/redeem", "method": "POST", "params": ["code"]},
        ]
        endpoints = ["/coupon", "/order", "/api/v1/users/1"]

    cands = _race_candidates(Ctx())
    paths = [c[1] for c in cands]
    assert paths[0] in ("/coupon", "/redeem")          # single-use first
    assert "/api/v1/users" not in paths                # "use" != "users"
    assert paths.count("/coupon") == 1                 # deduped
    redeem = next(c for c in cands if c[1] == "/redeem")
    assert redeem[0] == "POST" and redeem[3] == {"code": "1"}


def test_jwt_weak_secret_offline_crack():
    from zeroday.attacks.access import _crack_weak_secret, _jwt_sign
    tok = _jwt_sign({"alg": "HS256", "typ": "JWT"}, {"role": "user"}, "secret")
    assert _crack_weak_secret(tok) == "secret"
    strong = _jwt_sign({"alg": "HS256", "typ": "JWT"}, {"role": "user"},
                       "a-very-long-random-signing-key-0123456789")
    assert _crack_weak_secret(strong) is None


def test_js_sink_evidence_field_and_source():
    from zeroday.attacks.browser import csp_allows_inline, js_sink_evidence
    bundles = [("http://x/main.js",
                "el.innerHTML = user.lastLoginIp; " + "x" * 5000 +
                "location.hash")]
    ev = js_sink_evidence(bundles, field="lastLoginIp")
    assert ev and ev["sink"] == "innerHTML"
    assert js_sink_evidence(bundles, field="email") is None
    # source far from sink: no proximity, no evidence
    assert js_sink_evidence(bundles) is None
    near = [("http://x/a.js", "q=location.search; el.innerHTML=q")]
    assert js_sink_evidence(near)["source"] == "location.search"
    assert csp_allows_inline("")
    assert csp_allows_inline("script-src 'unsafe-inline'")
    assert not csp_allows_inline("default-src 'self'; script-src 'self'")


def test_executable_context_excludes_comments_and_textarea():
    from zeroday.attacks.depth import _executable_context
    payload = "<script>canary</script>"
    assert _executable_context(f"<div>{payload}</div>", payload)
    assert not _executable_context(f"<!-- {payload} -->", payload)
    assert not _executable_context(f"<textarea>{payload}</textarea>", payload)


def test_benchmark_mapping_xss_titles():
    from zeroday.benchmark import _match_findings
    findings = [
        {"title": "DOM/reflected XSS — payload executed (confirmed)",
         "confidence": "confirmed"},
        {"title": "Reflected XSS — raw payload in API response",
         "confidence": "suspected", "tags": ["reflected-xss"]},
        {"title": "Client-side XSS protection bypass — registration field",
         "confidence": "confirmed"},
        {"title": "HTTP-header XSS — stored client-IP rendered via HTML sink",
         "confidence": "confirmed"},
    ]
    matched = _match_findings(findings)
    assert "localXssChallenge" in matched
    assert "reflectedXssChallenge" in matched
    assert "persistedXssUserChallenge" in matched
    assert "httpHeaderXssChallenge" in matched


# ---------------------------------------------------------------- live demo

def _serve(app: str):
    sock = socket.socket()
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]
    sock.close()
    proc = subprocess.Popen([sys.executable, str(ROOT / app), str(port)],
                            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
    time.sleep(0.6)
    return proc, f"http://127.0.0.1:{port}"


def _run_module(base, name, surface):
    from zeroday.attack import AttackContext, get_module
    import zeroday.attacks  # noqa: F401  (registration)
    from zeroday.http_client import HttpClient
    from zeroday.validation import calibrate
    client = HttpClient(base)
    client.rate_limit = 0
    ctx = AttackContext(client=client, surface=surface,
                        endpoints=[s["path"] for s in surface], info={})
    return [calibrate(f) for f in get_module(name).run(ctx)]


_SURFACE = [{"path": p, "method": m, "params": pr} for p, m, pr in [
    ("/search", "GET", ["q"]), ("/lookup", "GET", ["q"]),
    ("/coupon", "GET", []), ("/admin", "GET", []),
    ("/api/protected", "GET", []), ("/pickle", "POST", ["data"]),
    ("/", "GET", [])]]


@pytest.fixture(scope="module")
def demo():
    proc, base = _serve("demo/app.py")
    yield base
    proc.terminate()


@pytest.fixture(scope="module")
def benign():
    proc, base = _serve("demo/benign_app.py")
    yield base
    proc.terminate()


def test_demo_race_confirms_first(demo):
    # Race first: the coupon is single-use state other probes can exhaust.
    out = _run_module(demo, "race_condition", _SURFACE)
    assert any(f.confidence == "confirmed" and "/coupon" in f.endpoint
               for f in out)


@pytest.mark.parametrize("module,needle", [
    ("jwt", "alg=none"),
    ("jwt", "weak HMAC"),
    ("deserialization", "deserialization via"),
    ("host_header", "Host-header XSS"),
    ("admin_access", "admin panel"),
    ("blind_sqli", "Blind SQL injection"),
])
def test_demo_missed_classes_now_confirm(demo, module, needle):
    surface = [s for s in _SURFACE if s["path"] in
               ("/lookup", "/api/protected", "/pickle", "/admin", "/")]
    out = _run_module(demo, module, surface)
    assert any(f.confidence == "confirmed" and needle in f.title
               for f in out), [(f.confidence, f.title) for f in out]


@pytest.mark.parametrize("module", [
    "jwt", "deserialization", "host_header", "admin_access",
    "race_condition", "reflected_xss_html", "header_xss", "dom_xss",
    "api_xss",
])
def test_benign_no_confirmed(benign, module):
    out = _run_module(benign, module, _SURFACE)
    assert [f for f in out if f.confidence == "confirmed"] == []
