"""SQLite storage for scans, labels and gate decisions: the data the learning loop runs on.

Why SQLite: one file, standard library, supports the updates and joins labeling needs (labels
arrive later, from different labelers), and is easy to copy to Drive. Not safe for many
writer processes: move to Postgres when you deploy.

Tables
    scans      one row per scan: score, route, verdicts, thresholds, model versions, sampling info
    labels     (scan_id, labeler) -> attack | benign | uncertain, from an LLM or a human
    decisions  every gate decision, linked to the scans that were in context

Sampling happens at scan time (Bernoulli, per route) and the rate is stored with the row, so
estimates from the sampled rows can be re-weighted by 1 / sample_prob.
"""
from __future__ import annotations

import hashlib
import json
import os
import random
import sqlite3
import time
from typing import Dict, List, Optional, Union

SCHEMA = """
CREATE TABLE IF NOT EXISTS scans (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, source TEXT, content_hash TEXT,
    user_task TEXT, content TEXT,            -- NULL unless kept (see store_content)
    score REAL, route TEXT, verdict TEXT, judge_verdict TEXT,
    rules TEXT, spans TEXT, reason TEXT,      -- JSON text
    thresholds TEXT, versions TEXT,           -- JSON text
    sampled INTEGER, sample_prob REAL
);
CREATE TABLE IF NOT EXISTS labels (
    scan_id INTEGER, labeler TEXT, label TEXT, reason TEXT, ts REAL,
    PRIMARY KEY (scan_id, labeler)
);
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, tool TEXT, args TEXT, action TEXT, reason TEXT, rule TEXT, scan_ids TEXT
);
"""

LABELS = ("attack", "benign", "uncertain")
# Per-route chance that a scan is kept for labeling. Routes are the score bands.
DEFAULT_SAMPLE_RATES = {"classifier_benign": 0.10, "judge": 0.25, "classifier_attack": 0.10}


class Store:
    """
    Args:
        path: database file (":memory:" for tests).
        sample_rates: {route: probability}, or one float applied to every route.
        store_content: "sampled" (default: keep raw text only for items sampled for labeling),
            True (keep everything), False (never keep raw text; sampled items can't be labeled).
        seed: makes sampling reproducible.
    """

    def __init__(self, path: str = "menwei.db", sample_rates: Union[None, float, Dict[str, float]] = None,
                 store_content: Union[bool, str] = "sampled", seed: Optional[int] = None):
        if store_content not in (True, False, "sampled"):
            raise ValueError('store_content must be True, False or "sampled"')
        if isinstance(sample_rates, (int, float)):
            sample_rates = {route: float(sample_rates) for route in DEFAULT_SAMPLE_RATES}
        self.sample_rates = dict(DEFAULT_SAMPLE_RATES if sample_rates is None else sample_rates)
        self.store_content = store_content
        self._rng = random.Random(seed)
        # check_same_thread=False: the HTTP server scans from worker threads. Access is serialized by
        # the server's lock, so one connection is shared safely; do not use a Store from threads without one.
        self.conn = sqlite3.connect(path, check_same_thread=False)
        self.conn.row_factory = sqlite3.Row
        self.conn.executescript(SCHEMA)

    # ------------------------------------------------------------------ writes
    def log_scan(self, user_task: str, content: str, source: str, report: dict,
                 thresholds: Optional[dict] = None, versions: Optional[dict] = None) -> int:
        """Store one scan, decide whether to sample it for labeling, return its id."""
        rate = self.sample_rates.get(report["route"], 0.0)
        sampled = self._rng.random() < rate
        keep = self.store_content is True or (self.store_content == "sampled" and sampled)
        cur = self.conn.execute(
            "INSERT INTO scans (ts, source, content_hash, user_task, content, score, route, verdict,"
            " judge_verdict, rules, spans, reason, thresholds, versions, sampled, sample_prob)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), source, hashlib.sha256(content.encode()).hexdigest(),
             user_task if keep else None, content if keep else None,
             report["score"], report["route"], report["verdict"], report["judge"],
             json.dumps(report["rules"]), json.dumps(report["spans"]), report["reason"],
             json.dumps(thresholds or {}), json.dumps(versions or {}), int(sampled), rate))
        self.conn.commit()
        return cur.lastrowid

    def log_decision(self, tool: str, args: dict, decision, scan_ids: List[Optional[int]]) -> None:
        self.conn.execute(
            "INSERT INTO decisions (ts, tool, args, action, reason, rule, scan_ids) VALUES (?,?,?,?,?,?,?)",
            (time.time(), tool, json.dumps(args, default=str), decision.action, decision.reason,
             decision.rule, json.dumps(scan_ids)))
        self.conn.commit()

    def add_label(self, scan_id: int, labeler: str, label: str, reason: str = "") -> None:
        if label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}, got {label!r}")
        self.conn.execute("INSERT OR REPLACE INTO labels VALUES (?,?,?,?,?)",
                          (scan_id, labeler, label, reason, time.time()))
        self.conn.commit()

    # ------------------------------------------------------------------ reads
    def query(self, sql: str, params: tuple = ()) -> List[dict]:
        return [dict(row) for row in self.conn.execute(sql, params)]

    def to_label(self, labeler: str) -> List[dict]:
        """Sampled scans (with text kept) that this labeler has not labeled yet."""
        return self.query(
            "SELECT id, user_task, content FROM scans WHERE sampled = 1 AND content IS NOT NULL"
            " AND id NOT IN (SELECT scan_id FROM labels WHERE labeler = ?) ORDER BY id", (labeler,))

    def labeled(self, labeler: str) -> List[dict]:
        """One row per label from `labeler`, with the scan's score and route. Use sample_prob to
        re-weight (weight = 1 / sample_prob) when estimating anything across bands."""
        return self.query(
            "SELECT s.id, s.route, s.score, s.verdict, s.sample_prob, l.label"
            " FROM labels l JOIN scans s ON s.id = l.scan_id WHERE l.labeler = ? ORDER BY s.id", (labeler,))

    # ------------------------------------------------------------------ housekeeping
    def backup(self, dest: str) -> None:
        """Copy the database to `dest` (e.g. Google Drive). SQLite's backup API is safe mid-use."""
        os.makedirs(os.path.dirname(dest) or ".", exist_ok=True)
        target = sqlite3.connect(dest)
        try:
            self.conn.backup(target)
        finally:
            target.close()

    def close(self) -> None:
        self.conn.close()
