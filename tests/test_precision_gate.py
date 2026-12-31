"""Precision gate regression tests.

Born from a real hunt that reported, against a major search engine:
CRITICAL XXE (an HTML tag's text matched a hostname regex), HIGH missing
CSP, MEDIUM missing HSTS/XCTO — all "confirmed". Never again.
"""
from types import SimpleNamespace

from zeroday.findings import Evidence, Finding
from zeroday.livefeed import format_plain, tally_text
from zeroday.validation import calibrate, counts


def _f(title, severity="high", confidence="confirmed", body="", tags=None):
    return Finding(title=title, severity=severity, category="test",
                   endpoint="http://target/", description="d", remediation="r",
                   evidence=Evidence(method="GET", url="http://target/",
                                     status=200, response_body=body),
                   confidence=confidence, tags=tags or [])


def test_default_confidence_is_suspected():
    f = Finding(title="x", severity="low", category="c", endpoint="/",
                description="d", remediation="r",
                evidence=Evidence(method="GET", url="/"))
    assert f.confidence == "suspected"


def test_missing_headers_are_info_hardening_never_vulns():
    for title in ("Content-Security-Policy (CSP) missing",
                  "HTTP Strict-Transport-Security (HSTS) missing",
                  "X-Content-Type-Options missing (MIME sniffing enabled)",
                  "Referrer-Policy missing"):
        f = calibrate(_f(title, severity="high", tags=["security-headers"]))
        assert f.classification == "hardening"
        assert f.severity == "info"
        assert f.confidence == "hardening"


def test_fingerprint_and_redirect_are_hardening():
    f = calibrate(_f("Fingerprint via response headers", "info"))
    assert f.classification == "hardening"
    f = calibrate(_f("Redirect to sensitive path `/support/logs`", "low"))
    assert f.classification == "hardening" and f.severity == "info"


def test_ssrf_surface_is_info_lead():
    f = calibrate(_f("SSRF surface (URL-accepting parameter)", "medium",
                     confidence="suspected"))
    assert f.classification == "lead" and f.severity == "info"


def test_lead_never_critical_or_high_and_loses_confirmed_claim():
    f = calibrate(_f("Upload type bypass — active content accepted (confirmed)",
                     "critical"))
    assert f.classification == "lead"
    assert f.severity in ("medium", "low", "info")
    assert "confirmed" not in f.title.lower()
    assert f.confidence == "suspected"


def test_sensitive_path_bare_200_is_lead_marker_is_confirmed():
    bare = calibrate(_f("Exposed server access logs", "high",
                        body="<html><title>Sign in</title></html>"))
    assert bare.classification == "lead" and bare.severity == "medium"
    real = calibrate(_f("Exposed server access logs", "high",
                        body='1.2.3.4 - - "GET / HTTP/1.1" 200 123'))
    assert real.classification == "confirmed"


def test_unknown_critical_claim_without_proof_is_capped_lead():
    f = calibrate(_f("Something scary happened", "critical", body="hello"))
    assert f.classification == "lead" and f.severity == "medium"


def test_real_proof_stays_confirmed():
    f = calibrate(_f("XXE file disclosure via XML upload (confirmed)",
                     "critical", body="root:x:0:0:root:/root:/bin/bash"))
    assert f.classification == "confirmed" and f.severity == "critical"


def test_counts_separate_classes():
    rows = [_f("SQL injection (error-based, confirmed)", "critical"),
            _f("SSRF surface (URL-accepting parameter)", "medium",
               confidence="suspected"),
            _f("Content-Security-Policy (CSP) missing", "high",
               tags=["security-headers"])]
    assert counts(rows) == {"confirmed": 1, "leads": 1, "hardening": 1}


def test_feed_language_found_only_for_confirmed():
    lead = format_plain({"type": "finding", "severity": "medium",
                         "title": "SSRF surface", "endpoint": "http://t/",
                         "classification": "lead", "confidence": "suspected"})
    assert "LEAD (unverified)" in lead and "FOUND" not in lead
    hard = format_plain({"type": "finding", "severity": "info",
                         "title": "CSP missing", "endpoint": "http://t/",
                         "classification": "hardening",
                         "confidence": "hardening"})
    assert "HARDENING" in hard and "FOUND" not in hard
    conf = format_plain({"type": "finding", "severity": "critical",
                         "title": "XXE", "endpoint": "http://t/",
                         "classification": "confirmed",
                         "confidence": "confirmed"})
    assert "CRITICAL FOUND" in conf


def test_tally_separates():
    rows = [SimpleNamespace(severity="critical", confidence="confirmed",
                            classification="confirmed"),
            SimpleNamespace(severity="info", confidence="suspected",
                            classification="lead"),
            SimpleNamespace(severity="info", confidence="hardening",
                            classification="hardening")]
    t = tally_text(rows)
    assert "1 confirmed vuln(s)" in t
    assert "1 lead(s) unverified" in t
    assert "1 hardening" in t


# --- XXE module: Google-like HTML must not confirm ---------------------------

class _Resp:
    def __init__(self, text, status=200):
        self.text = text
        self.status_code = status
        self.headers = {"Content-Type": "text/html"}


class _GoogleLikeClient:
    base_url = "http://target"
    def post(self, url, files=None, data=None, headers=None):
        # Ordinary HTML page for everything — the old hostname regex
        # matched ">Google<" and called it CRITICAL XXE.
        return _Resp("<html><head><title>Google</title></head>"
                     "<body><h1>Search</h1></body></html>")
    def get(self, url, headers=None):
        return _Resp("<html><title>Google</title></html>")


def _ctx(client):
    from zeroday.attack import AttackContext
    return AttackContext(client=client, surface=[], endpoints=[],
                         info={}, target="http://target")


def test_xxe_upload_google_like_html_no_finding():
    from zeroday.attacks.depth import XXEUpload
    assert XXEUpload.run(_ctx(_GoogleLikeClient())) == []


def test_xxe_plain_google_like_html_no_finding():
    from zeroday.attacks.injection import XXE
    assert XXE.run(_ctx(_GoogleLikeClient())) == []


class _VulnXXEClient:
    base_url = "http://target"
    def post(self, url, files=None, data=None, headers=None):
        payload = ""
        if files:
            payload = list(files.values())[0][1]
        elif data:
            payload = data
        if "file:///etc/passwd" in payload:
            return _Resp("<r>root:x:0:0:root:/root:/bin/bash</r>")
        return _Resp("<r>zd-benign-control</r>")
    def get(self, url, headers=None):
        return _Resp("<html>ok</html>")


def test_xxe_upload_real_disclosure_still_confirmed():
    from zeroday.attacks.depth import XXEUpload
    out = XXEUpload.run(_ctx(_VulnXXEClient()))
    assert len(out) == 1
    assert calibrate(out[0]).classification == "confirmed"


class _MarkerFurnitureClient(_VulnXXEClient):
    def post(self, url, files=None, data=None, headers=None):
        return _Resp("<r>root:x:0:0: docs example</r>")


def test_xxe_marker_in_controls_is_not_proof():
    from zeroday.attacks.depth import XXEUpload
    assert XXEUpload.run(_ctx(_MarkerFurnitureClient())) == []
