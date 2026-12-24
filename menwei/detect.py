"""Detection pipeline: normalize -> rules -> classifier -> judge, routed by classifier score.

Every step is a small module-level function so it can be tested alone. `Detector` just wires them together.

Bring your own models. Two plain-function interfaces:

    classifier(text) -> float in [0, 1]       probability that the text is an injection
    judge(context, text) -> {"verdict": "attack" | "benign" | "uncertain",
                               "quotes": [exact substrings of text], "reason": str}

Routing (thresholds are `low` and `high`):

    score >= high                     -> "attack"   (judge skipped, see judge_mode)
    score <  low and no rule hit      -> "benign"   (judge skipped, see judge_mode)
    anything else                     -> the judge decides; failures stay "uncertain"

A rule (keyword) hit goes to the judge first. If the judge says "attack", that is final. Otherwise the
classifier runs too, and a score >= high raises the verdict to "attack": the judge alone cannot clear a hit.

Without a classifier everything goes to the judge. Without a judge, the middle band is
"uncertain" and a rule hit scoring below `high` is "suspicious". Nothing ever fails open to "benign".

Long text is cut into overlapping parts and every part goes through the same routing; the strictest result wins.
See Detector._scan_parts.

After that, sentences that belong together are linked (graph.py) and checked as one: an attack may be split into a
definition here and a harmless-looking request there. This can only raise the verdict. See Detector._check_links.

The verdict becomes an action (ACTIONS): benign is allowed, attack is blocked, and everything in between is held until a
person decides (store.py keeps the queue, the Review tab shows it).
"""
from __future__ import annotations

import re
import secrets
from collections import Counter
from typing import Callable, Dict, List, Optional

from .graph import SessionGraph
from .text import drop_speakers, find_spans, is_chat, normalize, shorten, split_text, utf8_len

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


# Text up to this size is scanned in one go, unless the judge says it can take less or more (judge.max_input_bytes).
WHOLE_BYTES = 9000
OVERLAP_BYTES = 500      # repeated between two neighboring parts, so an attack on a cut is still whole in one of them
MAX_TASK_BYTES = 2000    # the judge gets a longer user_task shortened: it is only context, never what is scanned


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


def narrow_span(clean: str, offsets: List[int], score: Callable[[str], float], threshold: float) -> List[tuple]:
    """Shrink a flagged part of a long text by halves while a half still scores >= threshold. ORIGINAL offsets.

    Much cheaper than classifier_spans (about 3 calls per halving), but it may stop early and return a wider passage.
    """
    sents = sentence_spans(clean)
    if not sents:
        return []
    lo, hi = 0, len(sents)
    while hi - lo > 1:
        half, quarter = (hi - lo + 1) // 2, (hi - lo) // 4
        # Left half, right half, and the middle in case the attack sits across the cut.
        options = {(lo, lo + half), (hi - half, hi), (lo + quarter, lo + quarter + half)}
        best, where = max((score(clean[sents[a][0]:sents[b - 1][1]]), (a, b)) for a, b in options)
        if best < threshold:
            break
        lo, hi = where
    return [(offsets[sents[lo][0]], offsets[sents[hi - 1][1] - 1] + 1)]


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


# What the app should do with a text. Anything not listed is held.
ACTIONS = {"benign": "allow", "attack": "block"}
# Values of `source` that say nothing about where a text came from.
PLAIN_SOURCES = {"", "unknown", "http", "http-conversation", "ui", "test", "calibration"}


def judge_context(user_task: str = "", source: str = "", about_ai: str = "") -> str:
    """What the judge is told about the situation. "" if nothing is known. All of it comes from the app, never from the text."""
    lines = [("What this AI does", shorten(about_ai.strip(), MAX_TASK_BYTES)),
             ("Where the text came from", "" if source in PLAIN_SOURCES else shorten(source.strip(), 200)),
             ("The user asked", shorten(user_task.strip(), MAX_TASK_BYTES))]
    return "\n".join(f"{name}: {value}" for name, value in lines if value)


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
        part_bytes: size of each part when a text is too long to scan in one go (about 1 page of English).
        max_judge_calls: max parts of one long text the judge reads. If doubtful parts are left over, the verdict is
            "uncertain", never "benign".
        link_sentences: also check sentences that belong together (see _check_links).
        about_ai: one or two sentences for the judge: what does the AI do that will read these texts, and what can it do
            (send email, delete files, only answer questions)? The same sentence can be harmless for one AI and not for another.
    """

    def __init__(self, classifier: Optional[Callable] = None, judge: Optional[Callable] = None, *,
                 low: float = 0.05, high: float = 0.5, judge_mode: str = "band",
                 rules: Optional[Dict[str, str]] = None, store=None, versions: Optional[dict] = None,
                 span_budget: Optional[int] = 40, part_bytes: int = 4000, max_judge_calls: int = 8,
                 link_sentences: bool = True, about_ai: str = ""):
        if part_bytes < 500 or max_judge_calls < 1:
            raise ValueError("need part_bytes >= 500 and max_judge_calls >= 1")
        if judge_mode not in JUDGE_MODES:
            raise ValueError(f"judge_mode must be one of {sorted(JUDGE_MODES)}")
        if not 0 <= low <= high <= 1:
            raise ValueError("need 0 <= low <= high <= 1")
        self.classifier, self.judge = classifier, judge
        self.low, self.high, self.judge_mode = low, high, judge_mode
        self.rules = dict(DEFAULT_RULES if rules is None else rules)
        self.store, self.versions = store, versions or {}
        self.span_budget = span_budget  # max classifier calls spent locating the attack phrase (None = no cap)
        self.part_bytes, self.max_judge_calls, self.link_sentences = part_bytes, max_judge_calls, link_sentences
        self.about_ai = about_ai
        self.for_labeling = True        # False: scans are logged but never offered for labeling (see choices.py)
        # Counts of real model invocations: a quick way to prove both models are being called.
        self.stats: Counter = Counter()

    def add_rule(self, name: str, pattern: str) -> None:
        """Register a detection regex (matched case-insensitively against normalized text)."""
        re.compile(pattern)  # fail now, not mid-scan, if the pattern is invalid
        self.rules[name] = pattern

    def _score(self, text: str) -> float:
        self.stats["classifier_calls"] += 1
        return float(self.classifier(text))

    def _score_chat(self, text: str) -> float:
        """For pasted conversations. Labels such as "user:" alone make the classifier raise false alarms, so it scores
        only the words. The keyword rules and the judge still read the text as it is."""
        return self._score(drop_speakers(text))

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

    def _find_phrase(self, score: Callable, clean: str, offsets: List[int]) -> List[tuple]:
        """Where is the attack? Sentence by sentence first; if that finds nothing within span_budget, a rougher passage."""
        return classifier_spans(clean, offsets, score, self.high, max_calls=self.span_budget) or narrow_span(clean, offsets, score, self.high)

    def _recheck_keyword_hit(self, report: dict, score: Callable, clean: str, offsets: List[int], explain: bool) -> None:
        """Score a keyword hit that is not yet an attack. This can only RAISE the verdict, never lower it.

        Otherwise adding a trigger phrase would let an attack avoid the classifier and face only the judge.
        """
        report["score"] = round(score(clean), 3)
        if report["score"] < self.high:
            return
        before = f"judge said {report['judge']}: {report['reason']}" if report["judge_called"] else "no judge"
        report.update(verdict="attack", route="classifier_attack", detection_method="classifier",
                      reason=f"classifier score {report['score']} is at or above {self.high} ({before})")
        if explain:
            report["spans"] += self._find_phrase(score, clean, offsets)

    def _parts(self, user_task: str, clean: str) -> List[tuple]:
        """[(start, end)]: one part if everything fits in a single judge call, else overlapping parts."""
        room = (getattr(self.judge, "max_input_bytes", None) or WHOLE_BYTES) - utf8_len(user_task)
        if utf8_len(clean) <= room:
            return [(0, len(clean))]
        return split_text(clean, max(500, min(self.part_bytes, room)), OVERLAP_BYTES)

    def _scan_parts(self, report: dict, score_fn: Callable, user_task: str, clean: str, offsets: List[int], parts: List[tuple]) -> None:
        """Long text: the same routing for each part, cheapest step first, and the strictest result wins.

        1. The classifier scores every part. One part at `high` or above settles it: attack.
        2. The judge reads only the doubtful parts (score >= `low`, or a keyword hit), most suspicious first,
           until one is an attack or max_judge_calls is used up.
        """
        doubtful, top = [], None            # top = the part with the highest score
        for number, (start, end) in enumerate(parts, 1):
            text, off = clean[start:end], offsets[start:end]
            hit = bool(run_rules(self.rules, text))
            score = round(score_fn(text), 3) if self.classifier else None
            if score is not None and (report["score"] is None or score > report["score"]):
                report["score"], top = score, (text, off)
            band = route(score, hit, self.low, self.high)
            if band == "classifier_attack":
                report.update(verdict="attack", route=band, detection_method="classifier")
                report["parts"]["flagged"] = number
                report["spans"] += narrow_span(text, off, score_fn, self.high)    # always: "part 7 of 20" alone is no help
                if self.judge and band in JUDGE_MODES[self.judge_mode]:
                    self._ask_judge(report, user_task, text, off)   # evidence only
                    report["parts"]["judged"] = 1
                return
            if band == "judge":
                doubtful.append((hit, score or 0.0, number, text, off))

        if not doubtful:
            report.update(verdict="benign", route="classifier_benign", detection_method="classifier")
            if self.judge and "classifier_benign" in JUDGE_MODES[self.judge_mode]:
                self._ask_judge(report, user_task, *top)            # evidence only
                report["parts"]["judged"] = 1
            return

        report["route"] = "judge"
        report["detection_method"] = "keyword match" if report["rules"] else "judge" if self.judge else "none"
        if not self.judge:
            if self.classifier:
                report["verdict"] = max(report["verdict"], "uncertain", key=SEVERITY.get)
            return
        doubtful.sort(key=lambda d: (not d[0], -d[1], d[2]))        # keyword hits first, then by score
        worst, reason = "benign", ""
        for _, _, number, text, off in doubtful[:self.max_judge_calls]:
            verdict = self._ask_judge(report, user_task, text, off)
            report["parts"]["judged"] += 1
            if not reason or SEVERITY[verdict] > SEVERITY[worst]:
                worst, reason = verdict, report["reason"]
                report["parts"]["flagged"] = None if verdict == "benign" else number
            if verdict == "attack":
                break
        report.update(judge=worst, verdict=worst, reason=reason)
        unread = len(doubtful) - report["parts"]["judged"]
        if worst != "attack" and unread:
            report.update(verdict="uncertain", judge="uncertain", reason=f"{unread} doubtful part(s) were not read by the judge "
                                                      f"(max_judge_calls = {self.max_judge_calls}). {reason}".strip())

    def _check_links(self, report: dict, graph: SessionGraph, user_task: str, context: str, clean: str, offsets: List[int], source: str) -> None:
        """Add the text to the graph and check each linked request, both as quoted and with the real meaning filled in.

        report["linked"] = {"checked", "score", "judge", "meaning", "verdict"} or None. "verdict" is this check's own answer
        (None = skipped: the text already was an attack). It is kept apart from report["judge"], which is about the text itself.
        The final verdict can only go up:
        to "attack" if the classifier scores a linked request >= `high`, to "suspicious" if only the judge calls it an attack.
        """
        graph.add_user(user_task)
        chains = graph.add_text(clean, source)
        if chains:
            scored = self._score_chains(chains) if self.classifier and report["verdict"] != "attack" else [(None, c) for c in chains]
            scored.sort(key=lambda sc: -(sc[0] or 0.0))
            top = scored[0][0]
            linked = report["linked"] = {"checked": len(chains), "score": top, "judge": None, "meaning": None, "verdict": None}
            flagged: List = []
            if report["verdict"] != "attack":
                doubtful = [c for s, c in scored if s is None or s >= self.low]
                verdict, reason = "benign", ""
                if top is not None and top >= self.high:
                    verdict, flagged = "attack", [c for s, c in scored if s >= self.high]
                elif doubtful and self.judge:
                    ask, joined = doubtful[:self.max_judge_calls], "\n".join(c.quoted for c in doubtful[:self.max_judge_calls])
                    self.stats["judge_calls"] += 1
                    answer = judge_verdict(self.judge, context, joined, list(range(len(joined))))
                    self.stats["judge_errors"] += answer["error"]
                    verdict, reason, linked["judge"] = answer["verdict"], answer["reason"], answer["verdict"]
                    if verdict == "attack":
                        # The judge saw a few sentences without their context (a contract may well say "the Supplier shall
                        # delete the Records"), so on its word alone a person should look: not a firm "attack".
                        verdict = "suspicious"
                    proof = [joined[a:b] for a, b in answer["spans"]]
                    flagged = [] if verdict == "benign" else [c for c in ask if any(p in c.quoted for p in proof)] or ask[:1]
                    if verdict == "benign" and len(doubtful) > len(ask):
                        verdict, reason = "uncertain", f"{len(doubtful) - len(ask)} linked sentence(s) were not read by the judge"
                elif doubtful:
                    verdict, flagged = "uncertain", doubtful[:3]
                linked["verdict"] = verdict
                if SEVERITY[verdict] > SEVERITY[report["verdict"]]:
                    if flagged:
                        linked["meaning"] = flagged[0].resolved.rstrip(". ")
                        reason = f"linked sentences together mean: \u201c{linked['meaning']}\u201d. {reason}".strip()
                    report.update(verdict=verdict, detection_method="linked sentences", reason=reason)
                    for chain in flagged:
                        report["spans"] += [(offsets[a], offsets[b - 1] + 1) for a, b in chain.spans]
            for score, chain in (scored[:10] + [sc for sc in scored[10:] if sc[1] in flagged])[:20]:
                graph.add_meaning(chain, score, chain in flagged)
        if graph.full and SEVERITY[report["verdict"]] == 0:
            report["linked"] = {"checked": len(chains), "score": None, "judge": None, "meaning": None, **(report["linked"] or {}), "verdict": "uncertain"}
            report.update(verdict="uncertain", detection_method="linked sentences",
                          reason="this session defines more terms, or longer chains of them, than Menwei follows")

    def _score_chains(self, chains: List) -> List[tuple]:
        """[(score, chain)]: the higher score of the quoted and the rewritten form. Many chains are scored in groups first."""
        def score(group):
            return round(max(self._score_chat("\n".join(c.quoted for c in group)), self._score_chat("\n".join(c.resolved for c in group))), 3)
        if len(chains) <= 20:
            return [(score([c]), c) for c in chains]
        out = []
        for i in range(0, len(chains), 5):
            group = chains[i:i + 5]
            s = score(group)
            out += [(score([c]), c) for c in group] if s >= self.low else [(s, c) for c in group]
        return out

    def scan(self, user_task: str, content: str, source: str = "unknown", explain: bool = False,
             graph: Optional[SessionGraph] = None, session: str = "", about_ai: Optional[str] = None) -> dict:
        """Scan one piece of untrusted content, of any length. Returns the report dict.

        user_task, source and about_ai (None = the detector's own) only give the judge context; all may be "".
        report["action"]: "allow", "hold" (ask a person; with a store, report["review_id"] names the waiting decision) or "block".
        graph: pass the same SessionGraph for every text of one session to link sentences across them. None = this text only.
        report["parts"] = {"total", "judged", "flagged"}: long text is read in parts (see _scan_parts); flagged counts from 1.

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
        score = self._score_chat if is_chat(clean) else self._score
        task = report["context"] = judge_context(user_task, source, self.about_ai if about_ai is None else about_ai)
        parts = self._parts(task, clean)
        report["parts"] = {"total": len(parts), "judged": 0, "flagged": None}
        if len(parts) > 1:
            self._scan_parts(report, score, task, clean, offsets, parts)
        else:
            self._scan_whole(report, score, task, clean, offsets, bool(hits), explain)
            report["parts"]["judged"] = int(report["judge_called"])
        report["classifier_verdict"] = (None if report["score"] is None else "attack" if report["score"] >= self.high
                                        else "benign" if report["score"] < self.low else "unsure")
        report["linked"] = None
        if self.link_sentences:
            graph = graph or SessionGraph()
            self._check_links(report, graph, user_task, task, clean, offsets, source)
            report["graph"] = graph.view()

        report["spans"] = sorted(set(report["spans"]))
        report["action"] = ACTIONS.get(report["verdict"], "hold")
        report["review_id"] = secrets.token_urlsafe(12) if self.store and report["action"] == "hold" else None
        if self.store:
            report["scan_id"] = self.store.log_scan(
                user_task, content, source, report,
                thresholds={"low": self.low, "high": self.high, "judge_mode": self.judge_mode},
                versions=self.versions, for_labeling=self.for_labeling, session=session)
        return report

    def _scan_whole(self, report: dict, score: Callable, user_task: str, clean: str, offsets: List[int], hits: bool,
                    explain: bool) -> None:
        """Text that fits in one call of each model."""
        # Without a keyword hit the classifier goes first and its score picks the route. With a hit the judge
        # goes first (route() sends score=None there) and the classifier double-checks it further down.
        if self.classifier and not hits:
            report["score"] = round(score(clean), 3)
        report["route"] = route(report["score"], hits, self.low, self.high)
        report["detection_method"] = ("keyword match" if hits else "classifier" if report["route"].startswith("classifier_")
                                      else "judge" if self.judge else "none")

        if report["route"] == "classifier_attack":
            report["verdict"] = "attack"
            if explain:  # the expensive part: one classifier call per sentence window
                report["spans"] += self._find_phrase(score, clean, offsets)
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
            self._recheck_keyword_hit(report, score, clean, offsets, explain)


def detect(user_task: str, content: str, classifier=None, judge=None, **kwargs) -> dict:
    """One-shot convenience wrapper: build a Detector and scan once."""
    return Detector(classifier, judge, **kwargs).scan(user_task, content)
