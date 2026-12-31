"""Tests for zeroday.tool_adapters — no network, no real tools.

shutil.which and subprocess.run are monkeypatched to simulate each tool
with canned outputs.
"""

from __future__ import annotations

import json
import subprocess

import pytest

from zeroday import tool_adapters as ta


# ---------------------------------------------------------------------------
# canned outputs
# ---------------------------------------------------------------------------

DALFOX_STDOUT = "\n".join([
    json.dumps({
        "type": "V",
        "param": "q",
        "poc": "http://target/search?q=%3Cscript%3Ealert(1)%3C/script%3E",
        "cwe": "CWE-79",
    }),
    json.dumps({
        "type": "V",
        "param": "id",
        "poc": "http://target/item?id=1%22%3E%3Csvg/onload=alert(1)%3E",
        "cwe": "CWE-79",
    }),
])

SQLMAP_STDOUT = """\
[*] starting @ 10:00:00
Parameter: id (GET)
    Type: boolean-based blind
    Title: AND boolean-based blind - WHERE or HAVING clause
    Payload: id=1 AND 1=1

    Type: time-based blind
    Title: MySQL >= 5.0.12 time-based blind
    Payload: id=1 AND SLEEP(5)

Parameter: q (POST)
    Type: error-based
    Title: MySQL error-based
    Payload: q=test' AND GTID_SUBSET(...)
[+] done
"""

KATANA_STDOUT = "\n".join([
    json.dumps({"request": {"endpoint": "http://target/about"}}),
    json.dumps({"request": {"endpoint": "http://target/login"}}),
    json.dumps({"url": "http://target/api/v1"}),
])

NUCLEI_STDOUT = "\n".join([
    json.dumps({
        "templateID": "CVE-2021-44228",
        "info": {
            "name": "Apache Log4j RCE",
            "severity": "critical",
            "classification": {"cve-id": ["CVE-2021-44228"]},
        },
        "matched-at": "http://target/api",
    }),
    json.dumps({
        "templateID": "tech-detect",
        "info": {"name": "Technology Detection", "severity": "medium"},
        "matched-at": "http://target/",
    }),
])

FFUF_JSON = {
    "results": [
        {"url": "http://target/admin", "status": 301},
        {"url": "http://target/backup", "status": 200},
    ]
}

NMAP_XML = """<?xml version="1.0"?>
<nmaprun>
  <host>
    <ports>
      <port protocol="tcp" portid="22">
        <state state="open"/>
        <service name="ssh" product="OpenSSH" version="8.9p1"/>
      </port>
      <port protocol="tcp" portid="80">
        <state state="open"/>
        <service name="http" product="nginx" version="1.18.0"/>
      </port>
      <port protocol="tcp" portid="445">
        <state state="closed"/>
        <service name="microsoft-ds"/>
      </port>
    </ports>
  </host>
</nmaprun>
"""


# ---------------------------------------------------------------------------
# fakes
# ---------------------------------------------------------------------------

class FakeProc:
    def __init__(self, stdout="", stderr="", returncode=0):
        self.stdout = stdout
        self.stderr = stderr
        self.returncode = returncode


@pytest.fixture
def tools_present(monkeypatch):
    """Every binary appears installed."""
    monkeypatch.setattr(ta.shutil, "which", lambda b: f"/usr/bin/{b}")
    return monkeypatch


def fake_run_factory(stdout="", stderr="", returncode=0):
    def fake_run(argv, capture_output=True, text=True, timeout=None, **kwargs):
        return FakeProc(stdout, stderr, returncode)
    return fake_run


# ---------------------------------------------------------------------------
# registry / availability
# ---------------------------------------------------------------------------

def test_registry_has_all_tools():
    assert set(ta.ADAPTERS) == {"dalfox", "sqlmap", "katana", "nuclei", "ffuf", "nmap"}


def test_available_adapters(monkeypatch):
    monkeypatch.setattr(ta.shutil, "which",
                        lambda b: "/usr/bin/nmap" if b == "nmap" else None)
    assert ta.available_adapters() == ["nmap"]


def test_available_adapters_none(monkeypatch):
    monkeypatch.setattr(ta.shutil, "which", lambda b: None)
    assert ta.available_adapters() == []


# ---------------------------------------------------------------------------
# missing binary / timeout / failure → []
# ---------------------------------------------------------------------------

def test_missing_binary_returns_empty(monkeypatch, tmp_path):
    monkeypatch.setattr(ta.shutil, "which", lambda b: None)
    adapter = ta.ADAPTERS["nuclei"]
    assert ta.run_adapter(adapter, "http://target", str(tmp_path)) == []


def test_timeout_returns_empty(tools_present, tmp_path):
    def boom(argv, capture_output=True, text=True, timeout=None):
        raise subprocess.TimeoutExpired(argv, timeout or 0)
    tools_present.setattr(ta.subprocess, "run", boom)
    adapter = ta.ADAPTERS["nuclei"]
    assert ta.run_adapter(adapter, "http://target", str(tmp_path)) == []


def test_nonzero_exit_empty_output_returns_empty(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory("", "", returncode=2))
    adapter = ta.ADAPTERS["dalfox"]
    assert ta.run_adapter(adapter, "http://target", str(tmp_path)) == []


# ---------------------------------------------------------------------------
# dalfox
# ---------------------------------------------------------------------------

def test_dalfox_parse(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory(DALFOX_STDOUT))
    adapter = ta.ADAPTERS["dalfox"]
    cmd = adapter.build_cmd("http://target", str(tmp_path))
    assert cmd[:2] == ["dalfox", "url"]
    assert "http://target" in cmd
    findings = ta.run_adapter(adapter, "http://target", str(tmp_path))
    assert len(findings) == 2
    f = findings[0]
    assert f["tool"] == "dalfox"
    assert f["attack"] == "xss"
    assert f["severity"] == "high"
    assert f["evidence"].startswith("http://target/search")
    assert "q" in f["title"]


# ---------------------------------------------------------------------------
# sqlmap
# ---------------------------------------------------------------------------

def test_sqlmap_parse(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory(SQLMAP_STDOUT))
    adapter = ta.ADAPTERS["sqlmap"]
    cmd = adapter.build_cmd("http://target", str(tmp_path))
    assert "--batch" in cmd and "--forms" in cmd
    assert "--level=2" in cmd and "--risk=1" in cmd
    findings = ta.run_adapter(adapter, "http://target", str(tmp_path))
    assert len(findings) == 2
    f = findings[0]
    assert f["tool"] == "sqlmap"
    assert f["attack"] == "sqli"
    assert "id" in f["parameter"]
    assert "boolean-based blind" in f["evidence"]
    assert "time-based blind" in f["evidence"]
    assert f["payload"].startswith("id=1 AND SLEEP(5)")
    assert findings[1]["parameter"].startswith("q")


# ---------------------------------------------------------------------------
# katana
# ---------------------------------------------------------------------------

def test_katana_parse(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory(KATANA_STDOUT))
    adapter = ta.ADAPTERS["katana"]
    cmd = adapter.build_cmd("http://target", str(tmp_path))
    assert "-json" in cmd and "-depth" in cmd
    obs = ta.run_adapter(adapter, "http://target", str(tmp_path))
    urls = [o["url"] for o in obs]
    assert urls == [
        "http://target/about",
        "http://target/login",
        "http://target/api/v1",
    ]
    assert all(o["type"] == "url" and o["tool"] == "katana" for o in obs)


def test_katana_plaintext_fallback():
    out = "http://target/a\nhttp://target/b\n"
    obs = ta.ADAPTERS["katana"].parse(out, "", "/tmp")
    assert [o["url"] for o in obs] == ["http://target/a", "http://target/b"]


# ---------------------------------------------------------------------------
# nuclei
# ---------------------------------------------------------------------------

def test_nuclei_parse(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory(NUCLEI_STDOUT))
    adapter = ta.ADAPTERS["nuclei"]
    cmd = adapter.build_cmd("http://target", str(tmp_path))
    assert "-jsonl" in cmd and "medium,high,critical" in cmd
    findings = ta.run_adapter(adapter, "http://target", str(tmp_path))
    assert len(findings) == 2
    f = findings[0]
    assert f["tool"] == "nuclei"
    assert f["severity"] == "critical"
    assert f["title"] == "Apache Log4j RCE"
    assert f["evidence"] == "http://target/api"
    assert f["cve"] == "CVE-2021-44228"
    assert "cve" not in findings[1]
    assert findings[1]["severity"] == "medium"


# ---------------------------------------------------------------------------
# ffuf
# ---------------------------------------------------------------------------

def test_ffuf_parse_from_output_file(tools_present, tmp_path):
    (tmp_path / "ffuf.json").write_text(json.dumps(FFUF_JSON))

    def fake_run(argv, capture_output=True, text=True, timeout=None, **kwargs):
        assert "-o" in argv
        assert any(a.endswith("ffuf.json") for a in argv)
        assert any(a.endswith("/FUZZ") for a in argv)
        return FakeProc("", "", 0)

    tools_present.setattr(ta.subprocess, "run", fake_run)
    adapter = ta.ADAPTERS["ffuf"]
    obs = ta.run_adapter(adapter, "http://target", str(tmp_path))
    assert obs == [
        {"type": "endpoint", "url": "http://target/admin", "status": 301, "tool": "ffuf"},
        {"type": "endpoint", "url": "http://target/backup", "status": 200, "tool": "ffuf"},
    ]


def test_ffuf_parse_from_stdout(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory(json.dumps(FFUF_JSON)))
    adapter = ta.ADAPTERS["ffuf"]
    obs = ta.run_adapter(adapter, "http://target", str(tmp_path))
    assert len(obs) == 2
    assert obs[0]["type"] == "endpoint"


# ---------------------------------------------------------------------------
# nmap
# ---------------------------------------------------------------------------

def test_nmap_parse(tools_present, tmp_path):
    tools_present.setattr(ta.subprocess, "run", fake_run_factory(NMAP_XML))
    adapter = ta.ADAPTERS["nmap"]
    cmd = adapter.build_cmd("http://target:8080/path", str(tmp_path))
    assert cmd[:3] == ["nmap", "-sV", "--top-ports"]
    assert cmd[-1] == "target"  # host extracted from URL
    assert "-oX" in cmd and "-" in cmd
    obs = ta.run_adapter(adapter, "http://target:8080/path", str(tmp_path))
    assert len(obs) == 2  # closed port 445 filtered out
    by_port = {o["port"]: o for o in obs}
    assert by_port[22]["service"] == "ssh"
    assert by_port[22]["version"] == "OpenSSH 8.9p1"
    assert by_port[80]["service"] == "http"
    assert by_port[80]["version"] == "nginx 1.18.0"
    assert all(o["type"] == "service" and o["tool"] == "nmap" for o in obs)


# ---------------------------------------------------------------------------
# robustness
# ---------------------------------------------------------------------------

def test_parse_never_raises_on_garbage():
    for adapter in ta.ADAPTERS.values():
        assert adapter.parse("\x00not json {{[", "garbage", "/tmp") == []


def test_run_adapter_nonzero_exit_with_output_still_parses(tools_present, tmp_path):
    # some tools exit nonzero on partial completion but still emit results
    tools_present.setattr(ta.subprocess, "run",
                          fake_run_factory(DALFOX_STDOUT, returncode=1))
    adapter = ta.ADAPTERS["dalfox"]
    assert len(ta.run_adapter(adapter, "http://target", str(tmp_path))) == 2
