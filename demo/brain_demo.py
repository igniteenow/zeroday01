"""Brain demo: watch zeroday think against four vulnerable labs.

Spins up the brain-lab fixtures (business logic, TOCTOU race, tiny+tiny
chain, WAF bypass), runs the HackerBrain against each, and prints the
thinking transcript: curiosity → hypothesis → poke → chain → proof.

    python demo/brain_demo.py           # narrated run, exit 0 if all proven
"""

from __future__ import annotations

import os
import sys

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))
sys.path.insert(0, os.path.join(os.path.dirname(__file__), "..", "tests"))

from brain_lab import SURFACES, serve  # noqa: E402
from zeroday.brain import HackerBrain  # noqa: E402
from zeroday.http_client import HttpClient  # noqa: E402

EXPECT = {
    "shop": {"price-manipulation", "workflow-skip", "coupon-reuse"},
    "race": {"race-condition"},
    "chain": {"data-read", "admin-access"},
    "waf": {"sqli"},
}


def run(name: str) -> bool:
    base, shutdown = serve(name)
    print(f"\n{'=' * 72}\n  LAB: {name.upper():10s}  {base}\n{'=' * 72}")
    try:
        # Explicit opt-in: the labs are local fixtures, so state-changing
        # pokes (coupon reuse, race, register flow) are approved here.
        # Against a real target this defaults to deny / approval callback.
        brain = HackerBrain(HttpClient(base, rate_limit=0, timeout=5.0),
                            allow_state_changing=True)
        result = brain.hunt(SURFACES[name])
    finally:
        shutdown()
    for line in result.transcript:
        print(" ", line)
    proven = {f.category for f in result.findings
              if f.confidence == "confirmed"}
    missing = EXPECT[name] - proven
    print(f"  → proven: {sorted(proven) or 'nothing'}")
    if missing:
        print(f"  ✗ MISSING: {sorted(missing)}")
        return False
    print("  ✓ all expected impact proven")
    return True


def main() -> int:
    ok = all([run(name) for name in ("shop", "race", "chain", "waf")])
    print(f"\n{'=' * 72}\n  {'✓ brain proven on all four bug classes' if ok else '✗ gaps remain'}\n{'=' * 72}")
    return 0 if ok else 1


if __name__ == "__main__":
    raise SystemExit(main())
