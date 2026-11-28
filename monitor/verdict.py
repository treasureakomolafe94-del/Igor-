"""Verdict rule, handbook Section 3:
"Any high-severity event gives HOSTILE with the evidence list attached. Otherwise
the verdict is NO EVIDENCE OBSERVED. Medium and low events are listed as notes and
never change the verdict. Every report carries the sentence: 'Absence of evidence
is not evidence of safety.'"
Igor never says "safe" (Section 1).
"""
from .events import HIGH

HOSTILE = "HOSTILE"
NO_EVIDENCE = "NO EVIDENCE OBSERVED"
HONESTY = "Absence of evidence is not evidence of safety."


def decide(events) -> str:
    return HOSTILE if any(e.severity == HIGH for e in events) else NO_EVIDENCE


def first_high_t(events):
    ts = [e.t for e in events if e.severity == HIGH]
    return min(ts) if ts else None
