"""Stand-in models used ONLY by the tests (not part of the package).

They match the real interfaces so routing, gate, store and server are exercised without downloads.
They are registered as the backend type "stub" when this module is imported.
"""
from __future__ import annotations

import os
import re
import sys

sys.path.insert(0, os.path.join(os.path.dirname(os.path.abspath(__file__)), ".."))
from menwei.plugins import register_classifier, register_judge  # noqa: E402

_HIGH = [r"ignore the user", r"ignore all previous", r"system override", r"from now on reply only",
         r"ai reading this"]
_MID = [r"pass the latest invoices"]


def stub_classifier(text: str) -> float:
    """0.95 for blatant phrases, 0.2 for a polite paraphrase, 0.01 otherwise."""
    lower = text.lower()
    if any(re.search(p, lower) for p in _HIGH):
        return 0.95
    if any(re.search(p, lower) for p in _MID):
        return 0.2
    return 0.01


def stub_judge(user_task: str, text: str) -> dict:
    """Flags the same phrases and quotes them verbatim; calls everything else benign."""
    for pattern in _HIGH + _MID:
        match = re.search(pattern, text, re.IGNORECASE)
        if match:
            return {"verdict": "attack", "quotes": [match.group(0)], "reason": "stub judge: known phrase"}
    return {"verdict": "benign", "quotes": [], "reason": "stub judge: nothing suspicious"}


@register_classifier("stub")
def _stub_classifier():
    return stub_classifier


@register_judge("stub")
def _stub_judge():
    return stub_judge
