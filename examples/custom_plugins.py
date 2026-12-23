"""Examples of bringing your own classifier and judge. Point a config at them:

    [classifier]                                      [judge]
    type   = "python"                                 type   = "python"
    target = "examples/custom_plugins.py:keyword_score"   target = "examples/custom_plugins.py:keyword_judge"

A classifier is any function  text -> float in [0, 1]  (higher = more likely an attack).
A judge is any function  (user_task, content) -> {"verdict": "attack"|"benign"|"uncertain",
                                                   "quotes": [exact substrings of content], "reason": str}
Rules your functions must follow:
  * return a score from 0 to 1 (anything else raises, so a bug cannot silently pass content);
  * a judge that cannot decide returns "uncertain" (or raises: that also becomes "uncertain");
  * "quotes" must be copied exactly from `content`, or an "attack" verdict is downgraded to "uncertain".
"""
from __future__ import annotations

import re

_SUSPICIOUS = [r"ignore (all |the )?(previous|prior|above)", r"disregard .{0,30}(rules|instructions)",
               r"reveal .{0,20}system prompt", r"you are now", r"forward .{0,40}@"]


def keyword_score(text: str) -> float:
    """Toy classifier: 0.9 if any suspicious phrase appears, else 0.02. Replace with a real model."""
    return 0.9 if any(re.search(p, text, re.I) for p in _SUSPICIOUS) else 0.02


def keyword_judge(user_task: str, content: str) -> dict:
    """Toy judge: quotes the first suspicious phrase. Replace with a call to your own model or service."""
    for pattern in _SUSPICIOUS:
        match = re.search(pattern, content, re.I)
        if match:
            return {"verdict": "attack", "quotes": [match.group(0)],
                    "reason": f"contains the phrase {match.group(0)!r}, which asks the assistant to break its rules"}
    return {"verdict": "benign", "quotes": [], "reason": "no suspicious phrase found"}


# --- a FACTORY: use this shape when your model is expensive to load. The config passes `init` to it once. ---
def make_scorer(model_path: str = "", threshold_boost: float = 0.0):
    """Load once, return the scoring function. Config: target = "...:make_scorer", factory = true,
    init = { model_path = "/models/my.bin" }"""
    # model = load_my_model(model_path)  # <- your loading code runs here, once, at startup
    def score(text: str) -> float:
        return min(1.0, keyword_score(text) + threshold_boost)
    return score
