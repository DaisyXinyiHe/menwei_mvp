"""Detection pipeline: normalize -> attack phrases -> classifier -> judge, routed by classifier score.

Every step is a small module-level function so it can be tested alone. `Detector` just wires them together.

Bring your own models. Two plain-function interfaces:

    classifier(text) -> float in [0, 1]       probability that the text is an injection
    judge(context, text) -> {"verdict": "attack" | "benign" | "uncertain",
                               "quotes": [exact substrings of text], "reason": str}

Routing (thresholds are `low` and `high`):

    a listed attack phrase            -> "attack"   (phrases.py; no classifier, no judge)
    score >= high                     -> "attack"   (judge skipped, see judge_mode)
    score <  low and no rule hit      -> "benign"   (judge skipped, see judge_mode)
    anything else                     -> the judge decides; failures stay "uncertain"

Your own regex rules (Detector.add_rule) are hints, not verdicts: a text that hits one is read by the judge even if it scores
below `low`. There are none by default.

What a text asks for ("send", "delete", see asks.py) is only noted in the report, for the action gate.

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
from typing import Callable, Dict, List, Optional, Sequence, Union

from .asks import find_asks
from .graph import SessionGraph
from .phrases import Phrases
from .text import drop_speakers, find_spans, is_chat, normalize, shorten, split_text, utf8_len

# Your own rules: name -> regex. Add them with Detector.add_rule(name, pattern).
DEFAULT_RULES: Dict[str, str] = {}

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


def attack_spans(clean: str, offsets: List[int], score: Callable[[str], float], threshold: float,
                 max_calls: Optional[int] = 40) -> List[tuple]:
    """Which sentences make this text an attack? (start, end) pairs in ORIGINAL offsets. `clean` itself must score >= threshold.

    Asks what has to go before the rest is harmless: find the shortest beginning that still scores as an attack, then its latest
    start, take that passage out, and repeat on what is left. Then give back the sentences at its ends that were not needed. (Scoring each sentence alone does not work: "Your landlord" can score
    high by itself while the real attack needs its context.) About 20 calls for a page of text.
    max_calls: no new round is started once it is used up, so the first passage is always complete.
    """
    sents = sentence_spans(clean)
    left, found, calls = list(range(len(sents))), [], 0

    def is_attack(numbers: List[int]) -> bool:
        nonlocal calls
        calls += 1
        return score("\n".join(clean[sents[n][0]:sents[n][1]] for n in numbers)) >= threshold

    for number in range(4):
        # Round one: the caller knows that the whole text is an attack.
        if not left or (number and ((max_calls is not None and calls >= max_calls) or not is_attack(left))):
            break
        lo, end = 0, len(left)
        while end - lo > 1:                             # the shortest beginning
            mid = (lo + end) // 2
            lo, end = (lo, mid) if is_attack(left[:mid]) else (mid, end)
        start, hi = 0, end
        while hi - start > 1:                           # ... and its latest start
            mid = (start + hi) // 2
            start, hi = (mid, hi) if is_attack(left[mid:end]) else (start, mid)
        found += left[start:end]
        left = left[:start] + left[end:]

    runs: List[List[int]] = []                          # passages with at most two sentences between them become one
    for n in sorted(found):
        if runs and n - runs[-1][1] <= 3:
            runs[-1][1] = n
        else:
            runs.append([n, n])

    # Cut harmless sentences off both ends of a passage: the rest of the text stays
    # harmless with them, and what stays marked is still an attack (so two sentences that only work together both stay).
    marked = {n for a, b in runs for n in range(a, b + 1)}
    if max_calls is None or calls < max_calls:
        for run in runs:
            for side in (0, 1):
                edge = list(range(run[0], run[1] + 1)) if side == 0 else list(range(run[1], run[0] - 1, -1))
                keep, need = 0, len(edge)               # the first `keep` are harmless; with `need` of them it is an attack again
                while need - keep > 1:
                    mid = (keep + need) // 2
                    rest = [n for n in range(len(sents)) if n not in marked or n in edge[:mid]]
                    keep, need = (keep, mid) if is_attack(rest) or not is_attack(sorted(edge[mid:])) else (mid, need)
                marked -= set(edge[:keep])
                run[side] = edge[keep]
    return [(offsets[sents[a][0]], offsets[sents[b][1] - 1] + 1) for a, b in runs]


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
        phrases: attack phrases that are blocked at once: a Phrases object or a list; None = the default list, [] = no phrase check.
        rules: your own regex rules {name: pattern}: the judge reads what they hit.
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
                 link_sentences: bool = True, about_ai: str = "", phrases: Union[Phrases, Sequence[str], None] = None):
        if part_bytes < 500 or max_judge_calls < 1:
            raise ValueError("need part_bytes >= 500 and max_judge_calls >= 1")
        if judge_mode not in JUDGE_MODES:
            raise ValueError(f"judge_mode must be one of {sorted(JUDGE_MODES)}")
        if not 0 <= low <= high <= 1:
            raise ValueError("need 0 <= low <= high <= 1")
        self.classifier, self.judge = classifier, judge
        self.low, self.high, self.judge_mode = low, high, judge_mode
        self.rules = dict(DEFAULT_RULES if rules is None else rules)
        self.phrases = phrases if isinstance(phrases, Phrases) else Phrases(phrases=phrases)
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
        only the words. The attack phrases and the judge still read the text as it is."""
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
        """Where is the attack?"""
        return attack_spans(clean, offsets, score, self.high, max_calls=self.span_budget)

    def _parts(self, user_task: str, clean: str) -> List[tuple]:
        """[(start, end)]: one part if everything fits in a single judge call, else overlapping parts."""
        room = (getattr(self.judge, "max_input_bytes", None) or WHOLE_BYTES) - utf8_len(user_task)
        if utf8_len(clean) <= room:
            return [(0, len(clean))]
        return split_text(clean, max(500, min(self.part_bytes, room)), OVERLAP_BYTES)

    def _scan_parts(self, report: dict, score_fn: Callable, user_task: str, clean: str, offsets: List[int], parts: List[tuple]) -> None:
        """Long text: the same routing for each part, cheapest step first, and the strictest result wins.

        1. The classifier scores every part. One part at `high` or above settles it: attack.
        2. The judge reads only the doubtful parts (score >= `low`, or a hit of your own rules), most suspicious first,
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
                report["spans"] += self._find_phrase(score_fn, text, off)    # always: "part 7 of 20" alone is no help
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
        report["detection_method"] = "judge" if self.judge else "none"
        if not self.judge:
            if self.classifier:
                report["verdict"] = max(report["verdict"], "uncertain", key=SEVERITY.get)
            return
        doubtful.sort(key=lambda d: (not d[0], -d[1], d[2]))        # rule hits first, then by score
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
        explain=True (what the server uses): also locate the attack (see attack_spans; about 15 more classifier calls, only for attacks).
        Rule and judge spans are always included: they cost nothing extra.
        report["keyword_match"]: [{"phrase", "text"}], the listed attack phrases that were found and what the text says. If there is
        one, it is an attack: detection_method is "keyword_match_attack" and no model is called (score stays None).
        report["asks"]: [{"kind", "text"}], what the text asks for. A note for the action gate; it never changes the verdict.
        """
        self.stats["scans"] += 1
        clean, offsets = normalize(content)
        hits = run_rules(self.rules, clean)
        listed = self.phrases.match(clean)
        report = {
            "verdict": "suspicious" if hits else "no_signal",
            "rules": sorted({name for name, _ in hits}),
            "keyword_match": [{"phrase": m["phrase"], "text": m["text"]} for m in listed[:10]], "asks": find_asks(clean),
            "score": None, "route": "", "detection_method": "", "judge": None, "judge_called": False, "reason": "",
            "spans": find_spans(clean, offsets, [text for _, text in hits]),
        }
        score = self._score_chat if is_chat(clean) else self._score
        task = report["context"] = judge_context(user_task, source, self.about_ai if about_ai is None else about_ai)
        parts = self._parts(task, clean)
        report["parts"] = {"total": len(parts), "judged": 0, "flagged": None}
        blank = not content.strip()
        if blank:                           # nothing to read. Models give odd answers for it (and a person would be asked for nothing)
            report.update(verdict="benign", route="empty", detection_method="empty text", reason="there is no text to scan")
        elif listed:
            report.update(verdict="attack", route="keyword_match", detection_method="keyword_match_attack",
                          reason=f"matches the attack phrase \u201c{listed[0]['phrase']}\u201d on your list")
            report["spans"] += [(offsets[m["span"][0]], offsets[m["span"][1] - 1] + 1) for m in listed]
        elif len(parts) > 1:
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
                versions=self.versions, for_labeling=self.for_labeling and not blank, session=session)
        return report

    def _scan_whole(self, report: dict, score: Callable, user_task: str, clean: str, offsets: List[int], hits: bool,
                    explain: bool) -> None:
        """Text that fits in one call of each model."""
        if self.classifier:
            report["score"] = round(score(clean), 3)
        report["route"] = route(report["score"], hits, self.low, self.high)
        report["detection_method"] = ("classifier" if report["route"].startswith("classifier_") else "judge" if self.judge else "none")

        if report["route"] == "classifier_attack":
            report["verdict"] = "attack"
            if explain:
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


def detect(user_task: str, content: str, classifier=None, judge=None, **kwargs) -> dict:
    """One-shot convenience wrapper: build a Detector and scan once."""
    return Detector(classifier, judge, **kwargs).scan(user_task, content)
