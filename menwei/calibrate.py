"""Threshold calibration: suggest `low` / `high` from labeled data, watch for drift without labels.

Scope (decided with the user): ONE global pair of thresholds, recall first, and only the ROUTING
around the judge is calibrated (the judge has no score of its own).

    score < low  (and no rule hit)  -> benign, judge skipped
    low <= score < high             -> judge decides
    score >= high                   -> attack, judge skipped

How a suggestion is made (labeled data):
  Every labeled row is replayed through that routing using the judge verdict that was RECORDED for it,
  so nothing about the judge is assumed: recall, false-alarm rate and judge load are counted, not
  modelled. The pair meeting `target_recall` with the lowest cost is suggested, with an interval.

What is NOT possible (unlabeled data):
  Without labels recall and precision cannot be measured. `unlabeled_report` only detects drift in
  the score distribution and can suggest a cheaper (lower judge load) band, which can only lower recall.

Suggestions are never applied automatically. Precedence: a threshold the user pinned > an applied
suggestion > the config default (see ThresholdManager).
"""
from __future__ import annotations

import bisect
import csv
import json
import math
import os
import random
import tempfile
import time
import uuid
from collections import deque
from typing import Any, Callable, Dict, Iterable, List, Optional, Sequence, Tuple

from .detect import Detector

Record = Dict[str, Any]  # {"label": 0|1, "score": float | None (None only for a keyword match the judge called an attack), "rule_hit": bool, "judge": "attack"|"benign"|"uncertain"|None, "weight": float}
_NO, _FLAG, _MISSING = 0, 1, 2          # what the judge said about a row: no flag / flag / no verdict recorded
JUDGE_VALUES = (None, "attack", "benign", "uncertain")


# ----------------------------------------------------------------------------- records
def clean_records(records: Iterable[Record]) -> List[Record]:
    """Validate and normalise records. A bad row is an error (naming the row), never silently dropped."""
    out = []
    for i, r in enumerate(records):
        rule_hit = bool(r.get("rule_hit", False))
        try:
            label = int(r["label"])
            score = None if r.get("score") is None else float(r["score"])
        except (KeyError, TypeError, ValueError):
            raise ValueError(f"record {i}: needs a numeric 'label' (0/1) and 'score'") from None
        if score is None and not rule_hit:
            raise ValueError(f"record {i}: 'score' may be None only for a keyword match (rule_hit true)")
        if label not in (0, 1) or (score is not None and not 0.0 <= score <= 1.0):  # the comparison is False for NaN
            raise ValueError(f"record {i}: label must be 0 or 1 and score between 0 and 1 (got {label!r}, {score!r})")
        judge = r.get("judge")
        if judge not in JUDGE_VALUES:
            raise ValueError(f"record {i}: judge must be one of {JUDGE_VALUES}, got {judge!r}")
        weight = float(r.get("weight", 1.0))
        if not weight > 0:
            raise ValueError(f"record {i}: weight must be positive")
        out.append({"label": label, "score": score, "rule_hit": rule_hit, "judge": judge, "weight": weight})
    return out


def collect_records(detector: Detector, rows: Sequence[dict], judge_floor: float = 0.01,
                    task: str = "Analyze this input.", progress: Optional[Callable] = None) -> List[Record]:
    """Run the models over labeled rows ONCE and keep what calibration needs, so you can re-calibrate
    with other targets without paying for the models again.

    rows: dicts with "text" and "label" (and optionally "user_task").
    The judge is called on every row scoring >= judge_floor (and on rule hits). Thresholds below
    judge_floor therefore cannot be evaluated: lower it to widen the search, at the cost of more judge calls.
    """
    if detector.classifier is None:
        raise ValueError("calibration needs a classifier: it routes by the classifier's score")
    probe = Detector(detector.classifier, detector.judge, low=judge_floor, high=1.0, rules=detector.rules,
                     part_bytes=detector.part_bytes, max_judge_calls=detector.max_judge_calls, link_sentences=False,
                     about_ai=detector.about_ai)
    iterator = progress(rows) if progress else rows
    records = []
    for row in iterator:
        report = probe.scan(row.get("user_task") or task, row["text"], source="calibration")
        records.append({"label": int(row["label"]), "score": report["score"], "rule_hit": bool(report["rules"]),
                        "judge": report["judge"] if report["judge_called"] else None, "weight": float(row.get("weight", 1.0))})
    return clean_records(records)


def records_from_store(store, labeler: str = "human") -> List[Record]:
    """Labeled scans from the SQLite log -> records. Sampled scans are re-weighted by 1/sample_prob so the
    deliberately over-sampled bands do not bias the estimate. Rows labeled 'uncertain' are skipped.

    Texts that were held for review always get a label, others only when someone opens the Label tab. Left alone, the held
    (borderline) ones would count too much, so each group is weighted up to its real share: sampled / labeled."""
    groups = {r["held"]: r for r in store.query(
        "SELECT s.review_id IS NOT NULL AS held, COUNT(*) AS n, COUNT(l.label) AS labeled FROM scans s"
        " LEFT JOIN labels l ON l.scan_id = s.id AND l.labeler = ? WHERE s.sample_prob > 0 AND s.sampled = 1 GROUP BY held", (labeler,))}
    rows = store.query(
        "SELECT s.score, s.judge_verdict, s.rules, s.sample_prob, s.sampled, s.review_id IS NOT NULL AS held, l.label FROM labels l JOIN scans s ON s.id = l.scan_id"
        " WHERE l.labeler = ? AND (s.score IS NOT NULL OR s.rules != '[]') AND l.label IN ('attack','benign')", (labeler,))
    out = []
    for r in rows:
        if not r["sampled"] or not r["sample_prob"] or r["sample_prob"] <= 0:
            continue
        share = groups[r["held"]]["n"] / groups[r["held"]]["labeled"] if len(groups) == 2 else 1.0
        rules = json.loads(r["rules"]) if r["rules"] else []
        out.append({"label": int(r["label"] == "attack"), "score": r["score"], "rule_hit": bool(rules),
                    "judge": r["judge_verdict"] or None, "weight": share / r["sample_prob"]})
    return clean_records(out)


# ----------------------------------------------------------------------------- the routing replay
def _outcome(judge: Optional[str], uncertain_as: str) -> int:
    if judge is None:
        return _MISSING
    if judge == "attack" or (judge == "uncertain" and uncertain_as == "attack"):
        return _FLAG
    return _NO


class _Index:
    """Sorted records with prefix sums, so any (low, high) pair is evaluated in O(log n) instead of O(n)."""

    def __init__(self, records: Sequence[Record], uncertain_as: str):
        # A keyword match without a score was settled by the judge, whatever the thresholds are.
        fixed = [r for r in records if r["score"] is None]
        self.fixed = self._prefix(fixed, uncertain_as)
        self.fixed_n = len(fixed)
        rows = sorted((r for r in records if r["score"] is not None), key=lambda r: r["score"])
        self.scores = [r["score"] for r in rows]
        self.pre = self._prefix(rows, uncertain_as)
        rules = [r for r in rows if r["rule_hit"]]
        self.rscores = [r["score"] for r in rules]
        self.rpre = self._prefix(rules, uncertain_as)
        self.total = [sum(r["weight"] for r in records if r["label"] == k) for k in (0, 1)]
        self.weight = sum(self.total)

    @staticmethod
    def _prefix(rows: Sequence[Record], uncertain_as: str) -> List[List[float]]:
        pre = [[0.0] for _ in range(6)]  # category = label * 3 + judge outcome
        for r in rows:
            cat = r["label"] * 3 + _outcome(r["judge"], uncertain_as)
            for k in range(6):
                pre[k].append(pre[k][-1] + (r["weight"] if k == cat else 0.0))
        return pre

    def counts(self, low: float, high: float) -> Optional[Dict[str, float]]:
        """Weighted TP/FN/FP/TN and judge load for this pair, or None if a row that would reach the judge has no recorded verdict."""
        n = len(self.scores)
        i = bisect.bisect_left(self.scores, low)
        j = max(i, bisect.bisect_left(self.scores, high))
        rng = lambda pre, a, b, cat: pre[cat][b] - pre[cat][a]  # noqa: E731
        hi = [sum(rng(self.pre, j, n, label * 3 + o) for o in range(3)) for label in (0, 1)]       # score >= high
        band = [[rng(self.pre, i, j, label * 3 + o) for o in range(3)] for label in (0, 1)]        # low <= score < high
        r = bisect.bisect_left(self.rscores, low)                                                  # rule hits below low also go to the judge
        rule = [[rng(self.rpre, 0, r, label * 3 + o) for o in range(3)] for label in (0, 1)]
        fx = [[self.fixed[label * 3 + o][-1] for o in range(3)] for label in (0, 1)]               # keyword matches: always judged
        if band[0][_MISSING] + band[1][_MISSING] + rule[0][_MISSING] + rule[1][_MISSING] + fx[0][_MISSING] + fx[1][_MISSING] > 1e-12:
            return None
        tp = hi[1] + band[1][_FLAG] + rule[1][_FLAG] + fx[1][_FLAG]
        fp = hi[0] + band[0][_FLAG] + rule[0][_FLAG] + fx[0][_FLAG]
        q = max(r, bisect.bisect_left(self.rscores, high))                                         # rule hits >= high: the judge ran first, then the classifier decided
        rule_hi = sum(rng(self.rpre, q, len(self.rscores), label * 3 + o) for label in (0, 1) for o in (_NO, _FLAG))
        judged = rule_hi + sum(band[0]) + sum(band[1]) + sum(rule[0]) + sum(rule[1]) + sum(fx[0]) + sum(fx[1])
        return {"tp": tp, "fn": self.total[1] - tp, "fp": fp, "tn": self.total[0] - fp, "judged": judged, "weight": self.weight}


def predict(row: Record, low: float, high: float, uncertain_as: str = "benign") -> Optional[int]:
    """Reference implementation of the routing for ONE row (used by tests to check _Index). None = no verdict recorded."""
    if row["score"] is not None:
        if row["score"] >= high:
            return 1
        if row["score"] < low and not row["rule_hit"]:
            return 0
    o = _outcome(row["judge"], uncertain_as)
    return None if o == _MISSING else int(o == _FLAG)


def metrics(c: Dict[str, float]) -> Dict[str, float]:
    pos, neg = c["tp"] + c["fn"], c["fp"] + c["tn"]
    flagged = c["tp"] + c["fp"]
    return {"recall": c["tp"] / pos if pos else float("nan"), "fpr": c["fp"] / neg if neg else float("nan"),
            "precision": c["tp"] / flagged if flagged else float("nan"),
            "judge_rate": c["judged"] / c["weight"] if c["weight"] else float("nan")}


def _betainc(x: float, a: float, b: float) -> float:
    """Regularized incomplete beta function I_x(a, b) (continued fraction, Numerical Recipes 'betacf')."""
    if x <= 0.0:
        return 0.0
    if x >= 1.0:
        return 1.0
    front = math.exp(math.lgamma(a + b) - math.lgamma(a) - math.lgamma(b) + a * math.log(x) + b * math.log1p(-x))

    def cf(xx: float, aa: float, bb: float) -> float:
        tiny, c, d = 1e-300, 1.0, 1.0 - (aa + bb) * xx / (aa + 1.0)
        d = 1.0 / (d if abs(d) > tiny else tiny)
        h = d
        for m in range(1, 300):
            m2 = 2 * m
            for num in (m * (bb - m) * xx / ((aa + m2 - 1.0) * (aa + m2)),
                        -(aa + m) * (aa + bb + m) * xx / ((aa + m2) * (aa + m2 + 1.0))):
                d = 1.0 + num * d
                d = 1.0 / (d if abs(d) > tiny else tiny)
                c = 1.0 + num / c
                c = c if abs(c) > tiny else tiny
                h *= d * c
            if abs(d * c - 1.0) < 1e-12:
                break
        return h

    if x < (a + 1.0) / (a + b + 2.0):
        return front * cf(x, a, b) / a
    return 1.0 - front * cf(1.0 - x, b, a) / b


def _beta_ppf(q: float, a: float, b: float) -> float:
    lo, hi = 0.0, 1.0
    for _ in range(80):  # bisection: I_x is increasing in x
        mid = (lo + hi) / 2
        lo, hi = (mid, hi) if _betainc(mid, a, b) < q else (lo, mid)
    return (lo + hi) / 2


def exact_interval(p: float, n: float, confidence: float = 0.95, one_sided: bool = False) -> Tuple[float, float]:
    """Clopper-Pearson interval for a proportion p measured on n (effective) samples. Unlike the usual
    normal-approximation intervals it stays honest at p = 1 and for small n. one_sided=True gives (lower, 1.0)."""
    if n <= 0 or math.isnan(p):
        return 0.0, 1.0
    k = p * n
    alpha = (1 - confidence) if one_sided else (1 - confidence) / 2
    lower = 0.0 if k <= 0 else _beta_ppf(alpha, k, n - k + 1)
    upper = 1.0 if one_sided or k >= n else _beta_ppf(1 - alpha, k + 1, n - k)
    return lower, upper


def effective_n(records: Sequence[Record], label: int) -> float:
    """Kish effective sample size: n when weights are equal, smaller when a few rows carry big weights."""
    w = [r["weight"] for r in records if r["label"] == label]
    return (sum(w) ** 2) / sum(x * x for x in w) if w else 0.0


def zero_miss_attacks_needed(target_recall: float, confidence: float = 0.95) -> int:
    """Attacks that must ALL be caught to show recall >= target with `confidence` (the 'rule of three' made exact)."""
    return math.ceil(math.log(1 - confidence) / math.log(target_recall)) if 0 < target_recall < 1 else 0


# ----------------------------------------------------------------------------- calibration
def candidate_thresholds(records: Sequence[Record], max_points: int = 50, extra: Sequence[float] = ()) -> List[float]:
    """Thresholds to try: evenly spaced RANKS of the observed scores (dense where the data is dense), plus 0, 1 and `extra`."""
    scores = sorted(round(r["score"], 3) for r in records if r["score"] is not None) or [0.0, 1.0]
    picks = {scores[round(k * (len(scores) - 1) / (max_points - 1))] for k in range(max_points)} if len(scores) > max_points else set(scores)
    return sorted(picks | {0.0, 1.0} | {round(e, 3) for e in extra})


def _split(records: Sequence[Record], holdout: float, seed: int) -> Tuple[List[Record], List[Record]]:
    if holdout <= 0:
        return list(records), []
    rng, fit, test = random.Random(seed), [], []
    for label in (0, 1):  # stratified: both parts keep the class mix
        part = [r for r in records if r["label"] == label]
        rng.shuffle(part)
        cut = int(len(part) * holdout)
        test += part[:cut]
        fit += part[cut:]
    return fit, test


def _evaluate(records: Sequence[Record], low: float, high: float, uncertain_as: str, confidence: float) -> Optional[Dict[str, Any]]:
    c = _Index(records, uncertain_as).counts(low, high)
    if c is None:
        return None
    m = metrics(c)
    n_eff = effective_n(records, 1)
    lo, hi = exact_interval(m["recall"], n_eff, confidence)
    lcb, _ = exact_interval(m["recall"], n_eff, confidence, one_sided=True)  # "recall is at least this, with `confidence`"
    return {**{k: round(v, 4) for k, v in m.items()}, "recall_ci": [round(lo, 4), round(hi, 4)], "recall_lcb": round(lcb, 4),
            "n_attacks": sum(1 for r in records if r["label"] == 1), "n_benign": sum(1 for r in records if r["label"] == 0)}


def calibrate(records: Iterable[Record], target_recall: float = 0.95, *, uncertain_as: str = "benign",
              holdout: float = 0.0, seed: int = 0, min_attacks: int = 30, min_benign: int = 30,
              max_points: int = 50, judge_cost: float = 0.1, max_fpr: float = 0.1,
              current: Optional[Tuple[float, float]] = None, confidence: float = 0.95) -> Dict[str, Any]:
    """Suggest (low, high). Returns a JSON-able dict; check `status` before trusting it.

    status
      established        the pair reaches the target AND, with `confidence`, true recall is at least the target
                         (exact one-sided bound; on the holdout if you used one)
      tentative          the pair reaches the target on the data, but there is too little evidence to be sure
      target_unreachable no pair reaches the target within the false-alarm budget; the best one within it is returned
      insufficient_data  too few attacks/benign rows, or no pair is evaluable from the recorded judge verdicts
    target_recall   share of attacks that must be flagged by the whole pipeline.
    uncertain_as    how a judge 'uncertain' counts: "benign" (as the pipeline does by default) or "attack".
    holdout         fraction of rows kept aside to evaluate the chosen pair honestly (0 = none).
    max_fpr         most benign rows a suggestion may flag. WITHOUT a cap, "flag everything" always reaches any recall target.
    confidence      confidence level for the intervals and for "established".
    judge_cost      price of one judge call relative to one false alarm. Among pairs that meet the target, the one
                    minimizing  false_alarm_rate + judge_cost * judge_rate  wins. Raise it to favour speed.
    """
    if not 0 < target_recall < 1:
        raise ValueError("target_recall must be between 0 and 1")
    if uncertain_as not in ("benign", "attack"):
        raise ValueError('uncertain_as must be "benign" or "attack"')
    recs = clean_records(records)
    n_att, n_ben = sum(r["label"] == 1 for r in recs), sum(r["label"] == 0 for r in recs)
    out: Dict[str, Any] = {"id": uuid.uuid4().hex[:8], "created": time.time(), "kind": "labeled", "status": "insufficient_data",
                           "low": None, "high": None, "target_recall": target_recall, "uncertain_as": uncertain_as,
                           "n": {"attacks": n_att, "benign": n_ben}, "notes": [], "frontier": [], "metrics": {}}
    notes: List[str] = out["notes"]
    if n_att < min_attacks or n_ben < min_benign:
        notes.append(f"need at least {min_attacks} attacks and {min_benign} benign rows (have {n_att} and {n_ben}).")
        return out

    fit, test = _split(recs, holdout, seed)
    index = _Index(fit, uncertain_as)
    grid = candidate_thresholds(fit, max_points, extra=current or ())
    rows, excluded = [], 0
    for low in grid:
        for high in grid:
            if high < low:
                continue
            c = index.counts(low, high)
            if c is None:
                excluded += 1
                continue
            m = metrics(c)
            rows.append({"low": low, "high": high, **m, "cost": m["fpr"] + judge_cost * m["judge_rate"]})
    out["pairs_evaluated"], out["pairs_excluded_missing_judge"] = len(rows), excluded
    if excluded:
        notes.append(f"{excluded} threshold pairs were skipped because some rows they would send to the judge have no recorded judge verdict "
                     "(lower judge_floor when collecting to widen the search).")
    if not rows:
        notes.append("no threshold pair could be evaluated from the recorded judge verdicts.")
        return out

    in_budget = [r for r in rows if r["fpr"] <= max_fpr + 1e-12] or rows
    feasible = [r for r in in_budget if r["recall"] >= target_recall - 1e-12]
    best = min(feasible, key=lambda r: (r["cost"], r["fpr"], r["judge_rate"])) if feasible else \
        max(in_budget, key=lambda r: (r["recall"], -r["cost"]))
    out["low"], out["high"] = best["low"], best["high"]

    eval_set = test or fit
    chosen = _evaluate(eval_set, best["low"], best["high"], uncertain_as, confidence)
    out["metrics"]["fit"] = _evaluate(fit, best["low"], best["high"], uncertain_as, confidence)
    if test:
        out["metrics"]["holdout"] = chosen
        if chosen is None:
            notes.append("the chosen pair could not be evaluated on the holdout (missing judge verdicts there).")
    if current:
        out["metrics"]["current"] = {"thresholds": list(current), "fit": _evaluate(fit, *current, uncertain_as, confidence),
                                     "holdout": _evaluate(test, *current, uncertain_as, confidence) if test else None}
    out["frontier"] = _frontier(in_budget, best)

    if not feasible:
        out["status"] = "target_unreachable"
        notes.append(f"no pair reaches recall {target_recall} with at most {max_fpr:.0%} of benign rows flagged; the best within that budget "
                     f"is {best['recall']:.3f}. Raise max_fpr, or improve the classifier or the judge.")
    else:
        lower = chosen["recall_lcb"] if chosen else 0.0
        if chosen and chosen["recall"] >= target_recall and lower >= target_recall:
            out["status"] = "established"
        else:
            out["status"] = "tentative"
            if test and chosen and chosen["recall"] < target_recall:
                notes.append(f"holdout recall {chosen['recall']:.3f} is below the target: the fit is optimistic.")
            notes.append(f"the {confidence:.0%} lower bound on recall ({lower:.3f}) is below the target. Showing recall >= {target_recall} with {confidence:.0%} confidence "
                         f"needs about {zero_miss_attacks_needed(target_recall)} attacks with no misses; more labeled attacks narrow the interval.")
    if best["judge_rate"] == 0:
        notes.append("the suggested pair never uses the judge (low == high): a single threshold.")
    return out


def _frontier(rows: List[Dict[str, Any]], best: Dict[str, Any], max_rows: int = 12) -> List[Dict[str, Any]]:
    """For each distinct recall level the cheapest pair, thinned to ~max_rows, always including `best`."""
    by_recall: Dict[float, Dict[str, Any]] = {}
    for r in rows:
        key = round(r["recall"], 3)
        if key not in by_recall or (r["cost"], r["fpr"]) < (by_recall[key]["cost"], by_recall[key]["fpr"]):
            by_recall[key] = r
    levels = [by_recall[k] for k in sorted(by_recall, reverse=True)]
    if len(levels) > max_rows:
        keep = {round(k * (len(levels) - 1) / (max_rows - 1)) for k in range(max_rows)}
        levels = [lv for i, lv in enumerate(levels) if i in keep]
    if all((lv["low"], lv["high"]) != (best["low"], best["high"]) for lv in levels):
        levels.append(best)
        levels.sort(key=lambda r: -r["recall"])
    return [{k: (round(v, 4) if isinstance(v, float) else v) for k, v in lv.items() if k != "cost"} for lv in levels]


def format_report(s: Dict[str, Any]) -> str:
    """Plain-text summary of a suggestion."""
    lines = [f"calibration suggestion {s['id']}  status: {s['status'].upper()}",
             f"  data: {s['n']['attacks']} attacks, {s['n']['benign']} benign   target recall: {s['target_recall']}"]
    if s["low"] is None:
        lines += [f"  - {n}" for n in s["notes"]]
        return "\n".join(lines)
    lines.append(f"  suggested: low = {s['low']}   high = {s['high']}")
    for name in ("fit", "holdout"):
        m = (s["metrics"] or {}).get(name)
        if m:
            lines.append(f"  {name:<8} recall {m['recall']:.3f} (95% CI {m['recall_ci'][0]:.3f}-{m['recall_ci'][1]:.3f})  "
                         f"false-alarm rate {m['fpr']:.3f}  judge share {m['judge_rate']:.3f}")
    cur = (s["metrics"] or {}).get("current")
    if cur and cur.get("fit"):
        m = cur["fit"]
        lines.append(f"  current {tuple(cur['thresholds'])}: recall {m['recall']:.3f}  false-alarm rate {m['fpr']:.3f}  judge share {m['judge_rate']:.3f}")
    lines.append("  trade-offs (cheapest pair per recall level):")
    lines.append("    low     high    recall  false-alarm  judge-share")
    for r in s["frontier"]:
        mark = "  <- suggested" if (r["low"], r["high"]) == (s["low"], s["high"]) else ""
        lines.append(f"    {r['low']:<7} {r['high']:<7} {r['recall']:<7.3f} {r['fpr']:<12.3f} {r['judge_rate']:.3f}{mark}")
    lines += [f"  - {n}" for n in s["notes"]]
    return "\n".join(lines)


# ----------------------------------------------------------------------------- without labels
def psi(reference: Sequence[float], current: Sequence[float], bins: int = 10, eps: float = 1e-4) -> float:
    """Population Stability Index of two score samples. Rule of thumb: < 0.1 stable, 0.1-0.25 moderate shift, > 0.25 major."""
    ref = sorted(reference)
    if not ref or not current:
        return 0.0
    inner = sorted({ref[min(len(ref) - 1, int(len(ref) * k / bins))] for k in range(1, bins)})
    def shares(values: Sequence[float]) -> List[float]:
        counts = [0] * (len(inner) + 1)
        for v in values:
            counts[bisect.bisect_right(inner, v)] += 1
        return [max(c / len(values), eps) for c in counts]
    a, b = shares(reference), shares(current)
    return sum((y - x) * math.log(y / x) for x, y in zip(a, b))


def ks_stat(a: Sequence[float], b: Sequence[float]) -> float:
    """Largest gap between the two empirical distributions (0 = identical, 1 = disjoint)."""
    a, b = sorted(a), sorted(b)
    if not a or not b:
        return 0.0
    return max(abs(bisect.bisect_right(a, v) / len(a) - bisect.bisect_right(b, v) / len(b)) for v in a + b)


def unlabeled_report(scores: Sequence[float], reference: Sequence[float], low: float, high: float,
                     target_judge_rate: Optional[float] = None) -> Dict[str, Any]:
    """What scores alone can say: where traffic lands, whether it drifted, and (optionally) a band that meets a judge budget.
    It can NOT say anything about recall or precision. A cost suggestion can only lower recall: confirm it with labels."""
    n = len(scores)
    share = lambda f: sum(1 for s in scores if f(s)) / n if n else float("nan")  # noqa: E731
    rep: Dict[str, Any] = {"kind": "unlabeled", "n": n, "thresholds": [low, high],
                           "share_below_low": round(share(lambda s: s < low), 4),
                           "share_in_band": round(share(lambda s: low <= s < high), 4),
                           "share_above_high": round(share(lambda s: s >= high), 4),
                           "psi": round(psi(reference, scores), 4), "ks": round(ks_stat(reference, scores), 4), "notes": []}
    rep["drift"] = "major" if rep["psi"] > 0.25 else "moderate" if rep["psi"] > 0.1 else "none"
    rep["notes"].append("recall and precision cannot be estimated without labels.")
    if rep["drift"] != "none":
        rep["notes"].append(f"score distribution drift is {rep['drift']} (PSI {rep['psi']}): label a sample to check the thresholds still fit.")
    if target_judge_rate is not None and n:
        below_high = sorted(s for s in scores if s < high)
        k = int(target_judge_rate * n)
        if rep["share_in_band"] > target_judge_rate and k > 0 and len(below_high) >= k:
            new_low = round(below_high[-k], 3)
            rep["suggestion"] = {"low": new_low, "high": high, "reason": f"keeps about {target_judge_rate:.0%} of traffic in the judge band",
                                 "warning": "raising low can only lose recall; confirm with labeled data before applying"}
        elif rep["share_in_band"] <= target_judge_rate:
            rep["notes"].append("judge load is already within the budget.")
    return rep


class CalibrationMonitor:
    """Feed it every score; every `check_every` scores it returns an `unlabeled_report` (otherwise None).
    The first full window becomes the reference unless you pass one."""

    def __init__(self, thresholds: Tuple[float, float] = (0.05, 0.5), reference: Optional[Sequence[float]] = None,
                 check_every: int = 200, target_judge_rate: Optional[float] = None):
        self.thresholds, self.check_every, self.target = thresholds, check_every, target_judge_rate
        self.reference = list(reference) if reference else None
        self._buf: deque = deque(maxlen=check_every)
        self._since = 0

    def record(self, score: float) -> Optional[Dict[str, Any]]:
        self._buf.append(score)
        self._since += 1
        if self._since < self.check_every:
            return None
        self._since = 0
        window = list(self._buf)
        if self.reference is None:
            self.reference = window  # first window = baseline
            return None
        return unlabeled_report(window, self.reference, *self.thresholds, target_judge_rate=self.target)


# ----------------------------------------------------------------------------- thresholds on disk
class ThresholdManager:
    """The thresholds in force, kept in a small JSON file (human-readable, easy to back up).

    Precedence:  pinned by the user  >  applied suggestion  >  config default.
    A suggestion never changes anything until `apply` is called, and `apply` refuses while pinned.
    Every change is kept in `history`; `rollback()` undoes the last one. Not safe for several writers at once.
    """

    def __init__(self, path: str, defaults: Tuple[float, float] = (0.05, 0.5)):
        self.path, self.defaults, self._mtime = path, defaults, 0.0
        self.state: Dict[str, Any] = {"version": 1, "current": self._entry(*defaults, "default"), "history": [], "suggestions": []}
        if os.path.isfile(path):
            self._load()
        if self.state["current"]["source"] == "default":  # follow the config while nobody has overridden it
            self.state["current"].update(low=defaults[0], high=defaults[1])

    @staticmethod
    def _entry(low: float, high: float, source: str, pinned: bool = False, note: str = "") -> Dict[str, Any]:
        if not 0 <= low <= high <= 1:
            raise ValueError("need 0 <= low <= high <= 1")
        return {"low": low, "high": high, "source": source, "pinned": pinned, "ts": time.time(), "note": note}

    def _load(self) -> None:
        with open(self.path, encoding="utf-8") as fh:
            self.state = json.load(fh)
        self._mtime = os.path.getmtime(self.path)

    def _save(self) -> None:
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(self.state, fh, indent=2)
        os.replace(tmp, self.path)  # atomic: a reader never sees half a file
        self._mtime = os.path.getmtime(self.path)

    def _push(self, entry: Dict[str, Any]) -> None:
        self.state["history"].append(self.state["current"])
        self.state["history"] = self.state["history"][-50:]
        self.state["current"] = entry
        self._save()

    # -- reading
    def current(self) -> Dict[str, Any]:
        return dict(self.state["current"])

    def thresholds(self) -> Tuple[float, float]:
        c = self.state["current"]
        return c["low"], c["high"]

    def suggestions(self) -> List[Dict[str, Any]]:
        return list(self.state["suggestions"])

    def attach(self, detector: Detector) -> None:
        detector.low, detector.high = self.thresholds()

    def sync(self, detector: Detector) -> bool:
        """Pick up a change made by another process (e.g. `menwei thresholds apply`). Cheap: one stat() per call."""
        try:
            mtime = os.path.getmtime(self.path)
        except OSError:
            return False
        if mtime <= self._mtime:
            return False
        self._load()
        self.attach(detector)
        return True

    # -- changing
    def pin(self, low: float, high: float, note: str = "") -> None:
        """The user sets the thresholds. They stay until unpinned; suggestions cannot override them."""
        self._push(self._entry(low, high, "user", True, note))

    def unpin(self) -> None:
        self.state["current"]["pinned"] = False
        self._save()

    def add_suggestion(self, suggestion: Dict[str, Any]) -> None:
        self.state["suggestions"] = [s for s in self.state["suggestions"] if s["id"] != suggestion["id"]][-19:] + [suggestion]
        self._save()

    def apply(self, suggestion_id: str, allow_tentative: bool = False) -> Dict[str, Any]:
        """Make a suggestion the thresholds in force. Refuses unless the user is willing to accept its status."""
        found = [s for s in self.state["suggestions"] if s["id"] == suggestion_id]
        if not found:
            raise ValueError(f"no suggestion {suggestion_id!r}")
        s = found[0]
        if self.state["current"]["pinned"]:
            raise ValueError("thresholds are pinned by the user: unpin first (suggestions never override a pin)")
        if s["low"] is None:
            raise ValueError(f"suggestion {suggestion_id} has no thresholds (status {s['status']})")
        if s["status"] != "established" and not allow_tentative:
            raise ValueError(f"suggestion {suggestion_id} is {s['status']}: pass allow_tentative=True to apply it anyway")
        self._push(self._entry(s["low"], s["high"], f"suggestion:{s['id']}", False, s["status"]))
        return self.current()

    def rollback(self) -> Dict[str, Any]:
        if not self.state["history"]:
            raise ValueError("nothing to roll back")
        self.state["current"] = self.state["history"].pop()
        self._save()
        return self.current()


# ----------------------------------------------------------------------------- reading a labeled dataset
_POS = {"1", "true", "attack", "injection", "malicious", "yes"}
_NEG = {"0", "false", "benign", "safe", "legitimate", "no"}


def read_dataset(path: str, text_col: str = "text", label_col: str = "label", task_col: str = "user_task",
                 limit: Optional[int] = None) -> List[dict]:
    """Read a .jsonl or .csv file of labeled examples into [{"text", "label", "user_task"?}]. Bad rows are errors naming the row."""
    rows: List[dict] = []
    with open(os.path.expanduser(path), encoding="utf-8", newline="") as fh:
        raw = (json.loads(line) for line in fh if line.strip()) if path.endswith((".jsonl", ".ndjson")) else csv.DictReader(fh)
        for i, r in enumerate(raw):
            try:
                text, label = r[text_col], str(r[label_col]).strip().lower()
            except KeyError as exc:
                raise ValueError(f"row {i}: missing column {exc}; use --text-col / --label-col") from None
            if label in _POS:
                y = 1
            elif label in _NEG:
                y = 0
            else:
                raise ValueError(f"row {i}: cannot read label {label!r}; use 0/1 or attack/benign")
            row = {"text": str(text), "label": y}
            if r.get(task_col):
                row["user_task"] = str(r[task_col])
            rows.append(row)
            if limit and len(rows) >= limit:
                break
    return rows
