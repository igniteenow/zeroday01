"""Phase 4 calm feed: Ahmi's flood photo must be impossible.

Baseline (parent-measured demo hunt): 589 live events, 101 finding
events pre-dedupe, 33/69 findings lead/hardening each its own chat
line, skill-trigger spam, dozens of 'Redirect to sensitive path'.
"""
import asyncio

from zeroday.livefeed import CalmFeed, format_plain, llm_narrator


def _demo_shaped_stream():
    ev = [{"type": "phase", "key": "recon", "label": "Recon"}]
    ev += [{"type": "skill", "name": f"s{i}",
            "text": f"🧩 skill used: s{i} (trigger: x)"} for i in range(20)]
    ev += [{"type": "decision", "text": f"internal decision {i}"}
           for i in range(40)]
    ev += [{"type": "planner", "text": f"planner intent {i}"}
           for i in range(30)]
    ev.append({"type": "phase", "key": "enum", "label": "Enumerate"})
    # The flood: 38 sensitive-path redirects, each its own finding.
    ev += [{"type": "finding", "severity": "info",
            "title": f"Redirect to sensitive path `/.env{i}`",
            "endpoint": f"http://127.0.0.1/.env{i}",
            "classification": "hardening", "confidence": "hardening"}
           for i in range(38)]
    ev += [{"type": "finding", "severity": "info",
            "title": f"Content-Security-Policy (CSP) missing on /p{i}",
            "endpoint": f"http://127.0.0.1/p{i}",
            "classification": "hardening", "confidence": "hardening"}
           for i in range(12)]
    ev.append({"type": "phase", "key": "attack", "label": "Attack"})
    for i in range(46):
        ev.append({"type": "module", "name": f"mod{i}", "state": "running",
                   "index": i + 1, "total": 46})
        ev.append({"type": "module", "name": f"mod{i}",
                   "state": "completed", "index": i + 1, "total": 46,
                   "duration_s": 0.5, "detail": "no findings"})
    ev += [{"type": "finding", "severity": "high",
            "title": f"SQL injection in q{i}", "endpoint": f"/search{i}",
            "classification": "confirmed", "confidence": "confirmed",
            "stable_id": f"ZD-{i}"} for i in range(5)]
    # Duplicate confirmed re-emission must dedupe.
    ev.append({"type": "finding", "severity": "high",
               "title": "SQL injection in q0", "endpoint": "/search0",
               "classification": "confirmed", "confidence": "confirmed",
               "stable_id": "ZD-0"})
    ev.append({"type": "tally", "text": "5 confirmed vuln(s) so far"})
    return ev


def test_demo_stream_chat_is_bounded_and_grouped():
    feed = CalmFeed()
    chat = []
    for e in _demo_shaped_stream():
        chat += feed.process(e)
    chat += feed.flush()
    lines = [format_plain(e) for e in chat]
    raw = feed.counts()["raw"]
    assert raw > 200
    # Bounded: an order of magnitude below raw, no per-lead lines.
    assert len(lines) < 25, lines
    assert not any("LEAD (unverified)" in ln for ln in lines)
    assert not any(ln.startswith("⚪ HARDENING") for ln in lines)
    assert any("38 sensitive-path redirects grouped" in ln
               and "none exposed" in ln for ln in lines)
    assert any("12 missing Content-Security-Policy grouped" in ln
               for ln in lines)
    # Confirmed prominent, deduped (5, not 6).
    assert sum("FOUND" in ln for ln in lines) == 5
    # Module/skill/decision internals collapsed to summaries.
    assert any("46 check(s) ran" in ln for ln in lines)
    # Hermes compact skill lines, collapsed past 3.
    assert any(ln.startswith("Skill s0") for ln in lines)
    assert any("more loaded" in ln for ln in lines)
    assert any("planning decision(s)" in ln for ln in lines)
    assert not any("skill used" in ln for ln in lines)
    assert not any("Running mod" in ln for ln in lines)
    # Plain-English narration present.
    assert any("Mapping the attack surface" in ln for ln in lines)
    assert any("Attacking now" in ln for ln in lines)
    # Activity keeps everything.
    assert len(feed.activity) == raw


def test_spinner_is_one_collapsed_line():
    feed = CalmFeed()
    assert feed.process({"type": "module", "name": "sqli",
                         "state": "running"}) == []
    assert "sqli" in feed.current_activity()
    assert feed.process({"type": "module", "name": "sqli",
                         "state": "completed", "duration_s": 1.0}) == []
    assert feed.current_activity() == ""


def test_decision_say_vs_internal():
    feed = CalmFeed()
    assert feed.process({"type": "decision",
                         "text": "skill x boosting y"}) == []
    out = feed.process({"type": "decision",
                        "text": "pivoting on 3 lead(s): sqli"})
    assert out and "pivoting" in format_plain(out[0])


def test_llm_narrator_fake_and_fail_closed():
    class Fake:
        enabled = True

        def complete(self, system, user, **kw):
            assert "confirmed" in user
            return "Now I attack the login form first.\nextra junk"

    narrator = llm_narrator(Fake())
    feed = CalmFeed(narrator=narrator)
    out = feed.process({"type": "phase", "key": "attack", "label": "A"})
    assert [format_plain(e) for e in out] == \
        ["Now I attack the login form first."]

    class Broken:
        enabled = True

        def complete(self, *a, **kw):
            raise RuntimeError("down")

    feed = CalmFeed(narrator=llm_narrator(Broken()))
    out = feed.process({"type": "phase", "key": "attack", "label": "A"})
    assert "Attacking now" in format_plain(out[0])  # template fallback
    assert llm_narrator(None) is None


def test_print_event_is_calm(capsys):
    from zeroday.livefeed import print_event, reset_print_feed
    reset_print_feed()
    for e in _demo_shaped_stream():
        print_event(e)
    lines = capsys.readouterr().out.strip().splitlines()
    assert len(lines) < 25
    assert any("38 sensitive-path redirects grouped" in ln for ln in lines)


def test_enumeration_groups_sensitive_redirects_at_source():
    """One grouped hardening finding max, however many paths redirect."""
    from zeroday.enumeration import enumerate_endpoints

    class Resp:
        def __init__(self, status, text="", ctype="text/html"):
            self.status_code = status
            self.text = text
            self.headers = {"Content-Type": ctype, "Location": "/login"}

    class Client:
        base_url = "http://127.0.0.1:9"

        def get(self, url):
            if url.endswith("/"):
                return Resp(200, "<html><title>App</title></html>")
            return Resp(302)  # everything redirects (login wall)

    findings, endpoints, surface = enumerate_endpoints(Client())
    redirects = [f for f in findings
                 if "Redirect to sensitive path" in f.title]
    assert len(redirects) == 1
    assert "grouped" in redirects[0].title
    assert redirects[0].confidence == "hardening"


def test_tui_chat_calm_activity_complete():
    from zeroday.tui import Deck

    async def go():
        app = Deck()
        app._chat_llm = type("B", (), {"enabled": False})()
        async with app.run_test(size=(160, 45)) as pilot:
            await pilot.pause()
            for e in _demo_shaped_stream():
                app._feed(e)
            app._flush_calm()
            await pilot.pause()
            rows = [getattr(w, "_raw", "") for w in
                    app._transcript().query(".feed-row")]
            assert len(rows) < 25, rows
            assert any("38 sensitive-path redirects grouped" in r
                       for r in rows)
            assert sum("FOUND" in r for r in rows) == 5
    asyncio.run(go())
