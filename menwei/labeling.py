"""Labeling for the learning loop: LLM labeler, blind human labeling via CSV, and comparison.

Both labelers see only the content and the user's task. Never the classifier score or any
verdict, so neither is anchored by the system they are meant to check.
"""
from __future__ import annotations

import csv
import random
from collections import defaultdict
from typing import Callable, List, Optional, Tuple

from .detect import judge_context
from .store import LABELS, Store
from .text import normalize

csv.field_size_limit(10 ** 7)  # long emails/pages exceed the default 131072-character limit


def llm_label(store: Store, judge: Callable, labeler: str, limit: Optional[int] = None) -> Tuple[int, int]:
    """Label sampled, unlabeled scans with an LLM. Returns (labeled, failed).

    Failures are skipped, not stored as 'uncertain', so they are retried on the next call.
    Use a model DIFFERENT from (and ideally stronger than) the online judge; same model,
    same mistakes.
    """
    done = failed = 0
    for row in store.to_label(labeler)[:limit]:
        try:
            answer = judge(judge_context(row["user_task"] or ""), normalize(row["content"])[0])
            store.add_label(row["id"], labeler, answer["verdict"], str(answer.get("reason", "")))
            done += 1
        except Exception as exc:
            failed += 1
            print(f"labeler failed on scan {row['id']}: {exc!r}")
    return done, failed


def export_for_human(store: Store, path: str, labeler: str = "human", seed: int = 0) -> int:
    """Write a CSV for blind human labeling (no scores, no verdicts, shuffled order).

    The reviewer fills the `label` column with attack, benign or uncertain.
    """
    rows = store.to_label(labeler)
    random.Random(seed).shuffle(rows)  # order must not reveal the score band
    with open(path, "w", newline="", encoding="utf-8") as f:
        writer = csv.writer(f)
        writer.writerow(["scan_id", "user_task", "content", "label", "notes"])
        for row in rows:
            writer.writerow([row["id"], row["user_task"], row["content"], "", ""])
    return len(rows)


def import_human_labels(store: Store, path: str, labeler: str) -> int:
    """Read a filled CSV and store the labels. Validates everything before writing anything."""
    synonyms = {"1": "attack", "0": "benign"}
    pending, errors = [], []
    with open(path, newline="", encoding="utf-8") as f:
        for line_no, row in enumerate(csv.DictReader(f), start=2):
            raw = (row.get("label") or "").strip().lower()
            if not raw:
                continue  # not labeled yet
            label = synonyms.get(raw, raw)
            known = store.query("SELECT 1 FROM scans WHERE id = ?", (row.get("scan_id"),))
            if label not in LABELS or not known:
                errors.append(f"line {line_no}: scan_id={row.get('scan_id')!r} label={raw!r}")
            else:
                pending.append((int(row["scan_id"]), label, (row.get("notes") or "").strip()))
    if errors:
        raise ValueError("bad rows, nothing imported:\n" + "\n".join(errors))
    for scan_id, label, notes in pending:
        store.add_label(scan_id, labeler, label, notes)
    return len(pending)


def agreement_stats(pairs: List[Tuple[str, str]]) -> dict:
    """Stats for (reference_label, other_label) pairs; 'uncertain' on either side is excluded.

    recall    = of the reference's attacks, how many `other` also called attack
    precision = of `other`'s attacks, how many the reference also called attack
    kappa     = agreement beyond chance (unreliable when one class is very rare: read the counts)
    """
    usable = [(r, o) for r, o in pairs if r in ("attack", "benign") and o in ("attack", "benign")]
    tp = sum(r == "attack" and o == "attack" for r, o in usable)
    fn = sum(r == "attack" and o == "benign" for r, o in usable)
    fp = sum(r == "benign" and o == "attack" for r, o in usable)
    tn = sum(r == "benign" and o == "benign" for r, o in usable)
    n = len(usable)
    ratio = lambda a, b: round(a / b, 3) if b else None
    kappa = None
    if n:
        po = (tp + tn) / n
        pe = ((tp + fn) * (tp + fp) + (fp + tn) * (fn + tn)) / n ** 2
        kappa = round((po - pe) / (1 - pe), 3) if pe < 1 else None
    return {"n": n, "excluded_uncertain": len(pairs) - n, "agreement": ratio(tp + tn, n),
            "recall": ratio(tp, tp + fn), "precision": ratio(tp, tp + fp), "kappa": kappa,
            "tp": tp, "fp": fp, "fn": fn, "tn": tn}


def compare(store: Store, reference: str, other: str) -> List[dict]:
    """Per-band agreement between two labelers (e.g. reference='human:me', other='llm:qwen3:4b').

    Reported per band because bands are sampled at different rates; combining them
    needs weights of 1 / sample_prob (see Store.labeled).
    """
    rows = store.query(
        "SELECT s.route AS band, a.label AS ref, b.label AS oth FROM labels a"
        " JOIN labels b ON b.scan_id = a.scan_id AND b.labeler = ?"
        " JOIN scans s ON s.id = a.scan_id WHERE a.labeler = ?", (other, reference))
    by_band = defaultdict(list)
    for row in rows:
        by_band[row["band"]].append((row["ref"], row["oth"]))
    return [{"band": band, **agreement_stats(pairs)} for band, pairs in sorted(by_band.items())]
