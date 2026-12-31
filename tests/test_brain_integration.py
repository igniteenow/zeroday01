"""Brain wired into hunt/chat: not cosmetic."""
from zeroday.agent import PentestAgent
from zeroday.agent_chat import parse_intent
from brain_lab import serve


def test_brain_phase_drives_real_surface():
    base, shutdown = serve("shop")
    try:
        agent = PentestAgent(base, rate_limit=0, timeout=5,
                             enable_browser=False, use_toolchain=False,
                             enable_graph=False, enable_planner=False)
        agent.info["surface"] = [
            {"method": "GET", "path": "/", "params": []}]
        agent.info["endpoints"] = ["/"]
        result = agent.brain_phase()
        assert result is not None
        assert agent.info["brain"]["findings_added"] >= 1
        assert any(f.confidence == "confirmed" for f in agent.findings)
        assert result.transcript  # narration exists
    finally:
        shutdown()


def test_brain_manual_approval_denies_state_changing():
    base, shutdown = serve("shop")
    try:
        agent = PentestAgent(base, rate_limit=0, timeout=5,
                             enable_browser=False, use_toolchain=False,
                             enable_graph=False, enable_planner=False,
                             brain_approval=lambda action: False)
        agent.info["surface"] = [{"method": "GET", "path": "/",
                                  "params": []}]
        result = agent.brain_phase()
        assert result is not None
        # price/coupon/workflow tampering is state-changing: denied,
        # so no confirmed business-logic findings from the brain.
        assert not [f for f in agent.findings
                    if f.confidence == "confirmed"]
    finally:
        shutdown()


def test_chat_brain_phrase_is_hunt():
    intent = parse_intent("think like a human on http://127.0.0.1:5001")
    assert intent.name == "hunt"
    assert intent.args.get("brain") is True
