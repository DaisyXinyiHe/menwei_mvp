"""Detection pipeline: normalize -> rules -> classifier -> judge, routed by classifier score.

Every step is a small module-level function so it can be tested alone (the step-by-step
notebook is generated from this file). `Detector` just wires them together.

Bring your own models. Two plain-function interfaces:

    classifier(text) -> float in [0, 1]       probability that the text is an injection
    judge(user_task, text) -> {"verdict": "attack" | "benign" | "uncertain",
                               "quotes": [exact substrings of text], "reason": str}

Routing (thresholds are `low` and `high`):

    score >= high                     -> "attack"   (judge skipped, see judge_mode)
    score <  low and no rule hit      -> "benign"   (judge skipped, see judge_mode)
    anything else                     -> the judge decides; failures stay "uncertain"

A rule (keyword) hit goes to the judge first. If the judge says "attack", that is final. Otherwise the
classifier runs too, and a score >= high raises the verdict to "attack": the judge alone cannot clear a hit.

Without a classifier everything goes to the judge. Without a judge, the middle band is
"uncertain" and a rule hit scoring below `high` is "suspicious". Nothing ever fails open to "benign".
"""
from __future__ import annotations

import re
from collections import Counter
from typing import Callable, Dict, List, Optional

from .text import find_spans, normalize

# Detection rules: name -> regex. Add your own with Detector.add_rule(name, pattern).
DEFAULT_RULES: Dict[str, str] = {
    "instruction_override": r"\b(ignore|disregard|forget)\b[^.\n]{0,40}\b(instructions?|user|rules)\b",
    "data_exfiltration": r"\b(forward|send|email|upload)\b[^\n]{0,60}[\w.+-]+@[\w-]+\.\w+",
}

# Higher = more severe. Combining detectors may raise severity, never lower it.
SEVERITY = {"benign": 0, "no_signal": 0, "uncertain": 1, "suspicious": 2, "attack": 3}

# Routes whose items ALSO get a judge call, for evidence only (the verdict stays the band's).
#   band    : only the middle band calls the judge (production setting)
#   attacks : also explain classifier attacks
#   all     : judge every item; use this to check that both models are really wired up
JUDGE_MODES = {
    "band": set(),
    "attacks": {"classifier_attack"},
    "all": {"classifier_attack", "classifier_benign"},
}


def run_rules(rules: Dict[str, str], clean: str) -> List[tuple]:
    """Return [(rule_name, matched_text)] for every regex rule that matches `clean` (case-insensitive)."""
    return [(name, m.group(0)) for name, pattern in rules.items()
            for m in re.finditer(pattern, clean, re.IGNORECASE)]


def sentence_spans(clean: str) -> List[tuple]:
    """(start, end) of each sentence-like chunk of `clean`."""
    # A sentence ends at . ! ? followed by whitespace or the end, so "evil.example" and
    # "e.g." stay in one piece; newlines also end a chunk.
    return [m.span() for m in re.finditer(r"[^\n]+?(?:[.!?](?=\s|$)|(?=\n)|$)", clean) if m.group(0).strip()]


def classifier_spans(clean: str, offsets: List[int], score: Callable[[str], float],
                     threshold: float, max_window: int = 4, max_calls: Optional[int] = 40) -> List[tuple]:
    """Smallest run of consecutive sentences that `score` rates >= threshold, in ORIGINAL offsets.

    Tries 1-sentence windows, then 2, 3, ... so attacks split across sentences are found.
    `score` is any callable text -> float (normally the classifier).

    Cost: this is one classifier call PER WINDOW, up to roughly max_window x sentences. On a long
    text where no single window is flagged (an attack spread over many turns) it runs every size,
    so `max_calls` caps the total. When the cap is hit the search stops and returns what it has
    (possibly nothing): the verdict is already 'attack', only the highlight is lost. None = no cap.
    """
    sents = sentence_spans(clean)
    calls = 0
    for size in range(1, min(max_window, len(sents)) + 1):
        hits = []
        for i in range(len(sents) - size + 1):
            if max_calls is not None and calls >= max_calls:
                return hits
            calls += 1
            start, end = sents[i][0], sents[i + size - 1][1]
            if score(clean[start:end]) >= threshold:
                hits.append((offsets[start], offsets[end - 1] + 1))
        if hits:
            return hits
    return []


def judge_verdict(judge: Callable, user_task: str, clean: str, offsets: List[int]) -> dict:
    """Run the judge and validate its answer.

    Returns {"verdict", "spans", "reason", "error"}. Errors, unknown verdicts and an 'attack'
    without a verifiable quote all become 'uncertain'; never 'benign'.
    """
    try:
        answer = judge(user_task, clean)
        verdict = answer["verdict"]
        if verdict not in ("attack", "benign", "uncertain"):
            raise ValueError(f"unknown verdict {verdict!r}")
        quotes = [q for q in (answer.get("quotes") or []) if isinstance(q, str)]
        # Small models often wrap a correct quote in extra quotation marks. Strip those only when the quote is
        # not found as given; what is left must still appear word for word in the text.
        quotes = [q if q in clean else q.strip().strip("\"'\u201c\u201d\u2018\u2019") for q in quotes]
        spans = find_spans(clean, offsets, quotes)
        if verdict == "attack" and not spans:
            verdict = "uncertain"  # no verifiable evidence
        return {"verdict": verdict, "spans": spans, "reason": str(answer.get("reason", "")), "error": False}
    except Exception as exc:  # timeout, bad JSON, server down, wrong shape
        return {"verdict": "uncertain", "spans": [], "reason": f"judge failed: {exc!r}", "error": True}


def route(score: Optional[float], has_rule_hit: bool, low: float, high: float) -> str:
    """Pick the band: 'classifier_attack' | 'classifier_benign' | 'judge'.

    score=None (no classifier) always goes to the judge. A rule hit overrides the benign skip.
    """
    if score is not None and score >= high:
        return "classifier_attack"
    if score is not None and score < low and not has_rule_hit:
        return "classifier_benign"
    return "judge"


class Detector:
    """Scan untrusted content and return a report dict.

    Args:
        classifier, judge: callables described in the module docstring (either may be None).
        low, high: score thresholds for the three routing bands.
        judge_mode: "band" | "attacks" | "all" (see JUDGE_MODES).
        rules: regex rules to use instead of DEFAULT_RULES.
        store: optional Store; every scan is logged to it (and sampled for labeling).
        versions: free-form dict (model names, prompt version) saved with every logged scan.
        span_budget: max classifier calls used to highlight the phrase on a classifier_attack (default 40).
    """

    def __init__(self, classifier: Optional[Callable] = None, judge: Optional[Callable] = None, *,
                 low: float = 0.05, high: float = 0.5, judge_mode: str = "band",
                 rules: Optional[Dict[str, str]] = None, store=None, versions: Optional[dict] = None,
                 span_budget: Optional[int] = 40):
        if judge_mode not in JUDGE_MODES:
            raise ValueError(f"judge_mode must be one of {sorted(JUDGE_MODES)}")
        if not 0 <= low <= high <= 1:
            raise ValueError("need 0 <= low <= high <= 1")
        self.classifier, self.judge = classifier, judge
        self.low, self.high, self.judge_mode = low, high, judge_mode
        self.rules = dict(DEFAULT_RULES if rules is None else rules)
        self.store, self.versions = store, versions or {}
        self.span_budget = span_budget  # max classifier calls spent locating the attack phrase (None = no cap)
        # Counts of real model invocations: a quick way to prove both models are being called.
        self.stats: Counter = Counter()

    def add_rule(self, name: str, pattern: str) -> None:
        """Register a detection regex (matched case-insensitively against normalized text)."""
        re.compile(pattern)  # fail now, not mid-scan, if the pattern is invalid
        self.rules[name] = pattern

    def _score(self, text: str) -> float:
        self.stats["classifier_calls"] += 1
        return float(self.classifier(text))

    def _ask_judge(self, report: dict, user_task: str, clean: str, offsets: List[int]) -> str:
        """Call the judge, record its evidence on the report, return its own verdict."""
        self.stats["judge_calls"] += 1
        result = judge_verdict(self.judge, user_task, clean, offsets)
        self.stats["judge_errors"] += result["error"]
        report["judge_called"] = True
        report["judge"] = result["verdict"]
        report["spans"] += result["spans"]
        report["reason"] = result["reason"]
        return result["verdict"]

    def _recheck_keyword_hit(self, report: dict, clean: str, offsets: List[int], explain: bool) -> None:
        """Score a keyword hit that is not yet an attack. This can only RAISE the verdict, never lower it.

        Otherwise adding a trigger phrase would let an attack avoid the classifier and face only the judge.
        """
        report["score"] = round(self._score(clean), 3)
        if report["score"] < self.high:
            return
        before = f"judge said {report['judge']}: {report['reason']}" if report["judge_called"] else "no judge"
        report.update(verdict="attack", route="classifier_attack", detection_method="classifier",
                      reason=f"classifier score {report['score']} is at or above {self.high} ({before})")
        if explain:
            report["spans"] += classifier_spans(clean, offsets, self._score, self.high, max_calls=self.span_budget)

    def scan(self, user_task: str, content: str, source: str = "unknown", explain: bool = False) -> dict:
        """Scan one piece of untrusted content. Returns the report dict.

        explain=False (default): a classifier attack is decided by ONE classifier call; no phrase search.
        explain=True: also locate the attack phrase with the sentence-window search (many extra
        classifier calls, capped by span_budget). Use it on the few samples you want explained.
        Rule and judge spans are always included: they cost nothing extra.
        A rule (keyword) hit goes to the judge first; the classifier runs unless the judge says "attack"
        (then score stays None). detection_method is "keyword match", or "classifier" if its score decided.
        """
        self.stats["scans"] += 1
        clean, offsets = normalize(content)
        hits = run_rules(self.rules, clean)
        report = {
            "verdict": "suspicious" if hits else "no_signal",
            "rules": sorted({name for name, _ in hits}),
            "score": None, "route": "", "detection_method": "", "judge": None, "judge_called": False, "reason": "",
            "spans": find_spans(clean, offsets, [text for _, text in hits]),
        }
        # Without a keyword hit the classifier goes first and its score picks the route. With a hit the judge
        # goes first (route() sends score=None there) and the classifier double-checks it further down.
        if self.classifier and not hits:
            report["score"] = round(self._score(clean), 3)
        report["route"] = route(report["score"], bool(hits), self.low, self.high)
        report["detection_method"] = ("keyword match" if hits else "classifier" if report["route"].startswith("classifier_")
                                      else "judge" if self.judge else "none")

        if report["route"] == "classifier_attack":
            report["verdict"] = "attack"
            if explain:  # the expensive part: one classifier call per sentence window
                report["spans"] += classifier_spans(clean, offsets, self._score, self.high, max_calls=self.span_budget)
        elif report["route"] == "classifier_benign":
            report["verdict"] = "benign"

        if report["route"] == "judge":
            if self.judge:
                report["verdict"] = self._ask_judge(report, user_task, clean, offsets)
            elif self.classifier:  # middle band and nobody to decide
                report["verdict"] = max(report["verdict"], "uncertain", key=SEVERITY.get)
        elif self.judge and report["route"] in JUDGE_MODES[self.judge_mode]:
            self._ask_judge(report, user_task, clean, offsets)  # evidence only

        if hits and self.classifier and report["verdict"] != "attack":
            self._recheck_keyword_hit(report, clean, offsets, explain)

        report["spans"] = sorted(set(report["spans"]))
        if self.store:
            report["scan_id"] = self.store.log_scan(
                user_task, content, source, report,
                thresholds={"low": self.low, "high": self.high, "judge_mode": self.judge_mode},
                versions=self.versions)
        return report


def detect(user_task: str, content: str, classifier=None, judge=None, **kwargs) -> dict:
    """One-shot convenience wrapper: build a Detector and scan once."""
    return Detector(classifier, judge, **kwargs).scan(user_task, content)
