"""Phase 12: published benchmarks harness (fast subset).

The real `zeroday benchmark` runs full demo hunts (minutes); these tests
inject fake hunts to prove the harness logic: FP rate, recall vs the
planted list (confirmed + class + endpoint only), speed ratio, cost
modes, Juice Shop opt-in/documentation, CI gate, and MD/JSON rendering.
"""
import json

from zeroday.benchmark_run import (PLANTED, main, render_markdown,
                                   run_benchmark, score_recall)


def _f(title, endpoint, classification="confirmed"):
    return {"title": title, "endpoint": endpoint,
            "classification": classification, "severity": "high",
            "category": "test", "description": "", "remediation": "",
            "confidence": classification, "tags": []}


VULN_FINDINGS = [
    _f("SQL injection (error-based, confirmed)",
       "http://127.0.0.1/search?q='"),
    _f("Reflected XSS (confirmed)", "http://127.0.0.1/echo?name=x"),
    _f("Server-side template injection (confirmed)",
       "http://127.0.0.1/template?name=x"),
    # Wrong endpoint attribution must NOT count as blind SQLi recall.
    _f("Blind SQL injection (time-based, confirmed)",
       "http://127.0.0.1/exec?cmd=sleep"),
    # A lead must not count toward recall.
    _f("JWT alg=none accepted (suspected)",
       "http://127.0.0.1/api/protected", "lead"),
    _f("Missing CSP header", "http://127.0.0.1/", "hardening"),
]

BENIGN_FINDINGS = [
    _f("Missing CSP header", "http://127.0.0.1/", "hardening"),
    _f("Possible reflection", "http://127.0.0.1/search", "lead"),
]


def _fake_hunt(benign=None, vuln=None):
    def hunt(kind, workers):
        if kind == "benign":
            return {"findings": benign if benign is not None
                    else BENIGN_FINDINGS,
                    "seconds": 10.0, "requests": 500, "tokens": 0}
        seconds = 80.0 if workers == 1 else 40.0
        return {"findings": vuln if vuln is not None else VULN_FINDINGS,
                "seconds": seconds, "requests": 2000, "tokens": 0}
    return hunt


def test_recall_counts_confirmed_class_and_endpoint_only():
    recall = score_recall(VULN_FINDINGS)
    found = {e["id"] for e in recall["found_list"]}
    assert {"sqli-error", "reflected-xss", "ssti"} <= found
    missed = {e["id"] for e in recall["missed_list"]}
    assert "sqli-blind" in missed      # found on /exec, planted /lookup
    assert "jwt-alg-none" in missed    # lead only
    assert recall["planted"] == len(PLANTED)
    assert recall["found"] + len(recall["missed_list"]) == len(PLANTED)
    assert 0 < recall["recall_pct"] < 100


def test_run_benchmark_fp_speed_cost_and_rendering():
    results = run_benchmark(workers=4, hunt_fn=_fake_hunt(),
                            on_event=lambda m: None)
    assert results["benign"]["confirmed"] == 0
    assert results["benign"]["false_positive_rate_pct"] == 0.0
    assert results["ci_gate"] == {"benign_confirmed": 0, "pass": True}
    assert results["speed"]["serial_seconds"] == 80.0
    assert results["speed"]["parallel_seconds"] == 40.0
    assert results["speed"]["speedup_x"] == 2.0
    assert results["cost"]["llm_cost_usd"] == 0.0
    assert results["cost"]["llm_tokens"] == 0
    assert results["juice_shop"]["ran"] is False
    assert "--juice-url" in results["juice_shop"]["howto"]
    assert results["commit"] and results["environment"]["python"]

    md = render_markdown(results)
    for needle in ("# zeroday benchmarks", "False positives",
                   "0**", "Recall:", "Speedup: 2.0x", "$0",
                   "Juice Shop", "docker run", "CI gate",
                   "❌ missed", "✅"):
        assert needle in md, needle
    json.dumps(results)  # JSON-serializable as committed


def test_benign_false_positive_fails_ci_gate():
    dirty = BENIGN_FINDINGS + [
        _f("XXE file disclosure (confirmed)", "http://127.0.0.1/xml")]
    results = run_benchmark(benign_only=True,
                            hunt_fn=_fake_hunt(benign=dirty),
                            on_event=lambda m: None)
    assert results["benign"]["confirmed"] == 1
    assert results["benign"]["false_positive_rate_pct"] > 0
    assert results["ci_gate"]["pass"] is False
    assert "XXE" in render_markdown(results)


def test_skip_speed_and_juice_opt_in():
    def hunt(kind, workers):
        if kind == "juice":
            return {"findings": VULN_FINDINGS, "seconds": 5.0,
                    "requests": 100, "tokens": 0}
        return _fake_hunt()(kind, workers)

    results = run_benchmark(skip_speed=True,
                            juice_url="http://127.0.0.1:9",
                            hunt_fn=hunt, on_event=lambda m: None)
    assert results["speed"]["skipped"] is True
    juice = results["juice_shop"]
    assert juice["confirmed"] == 4
    # No challenges file + unreachable scoreboard -> honest n/a note.
    assert juice.get("app_confirmed_solved") is None
    assert "n/a" in juice["note"]


def test_juice_challenges_scoring(tmp_path):
    challenges = tmp_path / "challenges.yml"
    challenges.write_text(
        "- name: 'Login Admin'\n  key: loginAdminChallenge\n"
        "  category: 'Injection'\n"
        "- name: 'DOM XSS'\n  key: localXssChallenge\n"
        "  category: 'XSS'\n", encoding="utf-8")

    def hunt(kind, workers):
        if kind == "juice":
            return {"findings": [
                _f("DOM XSS in search", "http://127.0.0.1/#/search")],
                "seconds": 5.0, "requests": 100, "tokens": 0}
        return _fake_hunt()(kind, workers)

    results = run_benchmark(
        benign_only=False, skip_speed=True,
        juice_url="http://127.0.0.1:9",
        juice_challenges=str(challenges), hunt_fn=hunt,
        on_event=lambda m: None)
    card = results["juice_shop"]["scorecard"]
    assert card["total"] == 2 and card["solved"] == 1
    assert "Challenges solved" in render_markdown(results)


def test_benchmark_cli_gate_and_outputs(tmp_path, monkeypatch):
    import zeroday.benchmark_run as bench
    monkeypatch.setattr(bench, "_hunt",
                        lambda target, workers, use_llm=False:
                        {"findings": BENIGN_FINDINGS, "seconds": 1.0,
                         "requests": 10, "tokens": 0})
    # _serve_demo would start a real server; stub the fixture serving.
    monkeypatch.setattr(bench, "_serve_demo",
                        lambda name: (_DummyServer(),
                                      "http://127.0.0.1:9"))
    md = tmp_path / "BENCHMARKS.md"
    js = tmp_path / "benchmarks.json"
    rc = main(["--benign-only", "--ci-gate",
               "--out-md", str(md), "--out-json", str(js)])
    assert rc == 0
    assert "False positives" in md.read_text()
    data = json.loads(js.read_text())
    assert data["ci_gate"]["pass"] is True

    # Non-loopback juice without --yes is refused before any hunt.
    assert main(["--juice-url", "http://example.com:3000"]) == 2


class _DummyServer:
    def shutdown(self):
        pass
