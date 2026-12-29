"""SQLite storage for scans, labels and gate decisions: the data the learning loop runs on.

Why SQLite: one file, standard library, supports the updates and joins labeling needs (labels
arrive later, from different labelers), and is easy to copy to Drive. Not safe for many
writer processes: move to Postgres when you deploy.

Tables
    scans      one row per scan: score, route, verdicts, thresholds, model versions, sampling info
    labels     (scan_id, labeler) -> attack | benign | uncertain, from an LLM or a human
    scans.review   a scan that was not clearly benign or an attack waits here until a person decides. That decision is
                   also saved as a label, so it joins the data that thresholds are calibrated on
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
CREATE TABLE IF NOT EXISTS dismissed (key TEXT PRIMARY KEY, ts REAL);      -- rule recommendations the person does not want to see again
CREATE TABLE IF NOT EXISTS decisions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    ts REAL, tool TEXT, args TEXT, action TEXT, reason TEXT, rule TEXT, scan_ids TEXT
);
"""

# Columns added after the first release: older database files get them on opening.
NEW_COLUMNS = {"method": "TEXT", "judge_called": "INTEGER", "linked": "TEXT", "graph": "TEXT", "session": "TEXT", "parts": "TEXT", "context": "TEXT",
               "review_id": "TEXT", "review": "TEXT", "reviewed_at": "REAL", "keyword": "TEXT", "asks": "TEXT"}      # review: NULL = never held | pending | approved | rejected

NEW_DECISION_COLUMNS = {"session": "TEXT", "user_task": "TEXT", "review_id": "TEXT", "review": "TEXT", "reviewed_at": "REAL"}

LABELS = ("attack", "benign", "uncertain")
# Per-route chance that a scan is kept for labeling. Routes are the score bands.
DEFAULT_SAMPLE_RATES = {"classifier_benign": 0.10, "judge": 0.25, "classifier_attack": 0.10, "keyword_match": 0.10}


class Store:
    """
    Args:
        path: database file (":memory:" for tests).
        sample_rates: {route: probability}, or one float applied to every route.
        store_content: "sampled" (default: keep raw text only for items sampled for labeling),
            True (keep everything), False (never keep raw text; sampled items can't be labeled).
            Texts held for review are kept too, unless this is False.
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
        for table, columns in (("scans", NEW_COLUMNS), ("decisions", NEW_DECISION_COLUMNS)):
            have = {row["name"] for row in self.conn.execute(f"PRAGMA table_info({table})")}
            for name, kind in columns.items():
                if name not in have:
                    self.conn.execute(f"ALTER TABLE {table} ADD COLUMN {name} {kind}")
        self.conn.commit()

    # ------------------------------------------------------------------ writes
    def log_scan(self, user_task: str, content: str, source: str, report: dict,
                 thresholds: Optional[dict] = None, versions: Optional[dict] = None, for_labeling: bool = True,
                 session: str = "") -> int:
        """Store one scan, decide whether to sample it for labeling, return its id. session: a short tag that groups scans."""
        rate = self.sample_rates.get(report["route"], 0.0) if for_labeling else 0.0
        sampled = self._rng.random() < rate
        keep = self.store_content is True or (self.store_content == "sampled" and (sampled or bool(report.get("review_id"))))
        cur = self.conn.execute(
            "INSERT INTO scans (ts, source, content_hash, user_task, content, score, route, verdict,"
            " judge_verdict, rules, spans, reason, thresholds, versions, sampled, sample_prob,"
            " method, judge_called, linked, graph, session, parts, context, review_id, review, keyword, asks)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), source, hashlib.sha256(content.encode("utf-8", "surrogatepass")).hexdigest(),
             user_task if keep else None, content if keep else None,
             report["score"], report["route"], report["verdict"], report["judge"],
             json.dumps(report["rules"]), json.dumps(report["spans"]), report["reason"],
             json.dumps(thresholds or {}), json.dumps(versions or {}), int(sampled), rate,
             report.get("detection_method", ""), int(bool(report.get("judge_called"))),
             # Both quote the scanned text, so they follow the same rule as the text itself.
             json.dumps(report.get("linked")) if keep else None, json.dumps(report.get("graph")) if keep else None, session,
             json.dumps(report.get("parts")), report.get("context") if keep else None,
             report.get("review_id"), "pending" if report.get("review_id") else None,
             json.dumps([m if keep else {"phrase": m["phrase"]} for m in report.get("keyword_match") or []]),
             json.dumps([a if keep else {"kind": a["kind"]} for a in report.get("asks") or []])))      # the gate needs the kind in any case
        self.conn.commit()
        return cur.lastrowid

    def log_decision(self, tool: str, args: dict, decision, scan_ids: List[Optional[int]],
                     user_task: str = "", session: str = "", review_id: Optional[str] = None) -> int:
        """Store one gate decision. review_id: it waits for a person. Arguments quote private data, so store_content = False drops them."""
        keep = self.store_content is not False
        cur = self.conn.execute(
            "INSERT INTO decisions (ts, tool, args, action, reason, rule, scan_ids, user_task, session, review_id, review)"
            " VALUES (?,?,?,?,?,?,?,?,?,?,?)",
            (time.time(), tool, json.dumps(args, default=str, ensure_ascii=False) if keep else None, decision.action, decision.reason,
             decision.rule, json.dumps(scan_ids), user_task if keep else None, session, review_id, "pending" if review_id else None))
        self.conn.commit()
        return cur.lastrowid

    def add_label(self, scan_id: int, labeler: str, label: str, reason: str = "") -> None:
        if label not in LABELS:
            raise ValueError(f"label must be one of {LABELS}, got {label!r}")
        self.conn.execute("INSERT OR REPLACE INTO labels VALUES (?,?,?,?,?)",
                          (scan_id, labeler, label, reason, time.time()))
        self.conn.commit()

    def decide(self, scan_id: int, labeler: str, label: str) -> None:
        """A person's answer for a held text: "benign" lets it through, "attack" keeps it out. Final: the app may act on it at once."""
        if label not in ("attack", "benign"):
            raise ValueError("a held text needs 'attack' or 'benign'")
        cur = self.conn.execute("UPDATE scans SET review = ?, reviewed_at = ? WHERE id = ? AND review = 'pending'",
                                ("approved" if label == "benign" else "rejected", time.time(), scan_id))
        if not cur.rowcount:
            raise LookupError("that text is not waiting for a decision")
        self.add_label(scan_id, labeler, label, "decided in review")      # also commits

    def decide_action(self, decision_id: int, allow: bool) -> None:
        """A person's answer for an action on hold. Final, and only for this one request."""
        cur = self.conn.execute("UPDATE decisions SET review = ?, reviewed_at = ? WHERE id = ? AND review = 'pending'",
                                ("approved" if allow else "rejected", time.time(), decision_id))
        self.conn.commit()
        if not cur.rowcount:
            raise LookupError("that action is not waiting for a decision")

    # ------------------------------------------------------------------ reads
    def session_reports(self, session: str) -> List[dict]:
        """The texts scanned in one session, for the gate: [{"scan_id", "verdict", "asks"}]. A person's answer beats Menwei's own verdict."""
        rows = self.query("SELECT s.id, s.verdict, s.review, s.asks, (SELECT label FROM labels l WHERE l.scan_id = s.id AND l.labeler LIKE 'human%'"
                          " ORDER BY l.ts DESC LIMIT 1) AS label FROM scans s WHERE s.session = ? AND s.session != ''", (session,))
        return [{"scan_id": r["id"], "verdict": r["label"] or ("benign" if r["review"] == "approved" else r["verdict"]),
                 "asks": sorted({a["kind"] for a in json.loads(r["asks"] or "[]")})} for r in rows]

    def actions(self, limit: int = 50, pending: bool = False) -> List[dict]:
        """Gate decisions, newest first. pending=True: only those waiting for a person, longest waiting first, with the texts the AI had read."""
        rows = self.query("SELECT id, ts, tool, args, action, reason, rule, scan_ids, user_task, session, review FROM decisions"
                          + (" WHERE review = 'pending' ORDER BY id" if pending else " ORDER BY id DESC") + " LIMIT ?", (limit,))
        for r in rows:
            r["args"], ids = json.loads(r["args"] or "null"), [i for i in json.loads(r.pop("scan_ids") or "[]") if isinstance(i, int)][-20:]
            if pending:
                r["texts"] = self.query("SELECT s.id, substr(s.content, 1, 300) AS preview, s.verdict, s.score, s.judge_verdict, s.method, s.asks, l.label FROM scans s LEFT JOIN labels l"
                                        " ON l.scan_id = s.id AND l.labeler = 'human:ui' WHERE s.id IN (" + ",".join("?" * len(ids)) + ") ORDER BY s.id DESC", tuple(ids))
                for t in r["texts"]:
                    t["asks"] = json.loads(t["asks"] or "[]")
        return rows

    def review_status(self, review_id: str) -> Optional[dict]:
        """For the app that is waiting: {"status", "action"}, or None if there is no such review."""
        rows = self.query("SELECT review FROM scans WHERE review_id = ? UNION ALL SELECT review FROM decisions WHERE review_id = ?", (review_id, review_id))
        return {"status": rows[0]["review"], "action": {"approved": "allow", "rejected": "block"}.get(rows[0]["review"], "hold")} if rows else None

    def pending_count(self) -> int:
        """Texts and actions waiting for a person."""
        return sum(self.query(f"SELECT COUNT(*) AS n FROM {t} WHERE review = 'pending'")[0]["n"] for t in ("scans", "decisions"))

    def query(self, sql: str, params: tuple = ()) -> List[dict]:
        return [dict(row) for row in self.conn.execute(sql, params)]

    def to_label(self, labeler: str) -> List[dict]:
        """Sampled scans (with text kept) that this labeler has not labeled yet. Held texts wait in the review queue instead."""
        return self.query(
            "SELECT id, user_task, content FROM scans WHERE sampled = 1 AND content IS NOT NULL AND review IS NOT 'pending'"
            " AND id NOT IN (SELECT scan_id FROM labels WHERE labeler = ?) ORDER BY id", (labeler,))

    def activity(self, limit: int = 50, before: Optional[int] = None, verdict: Optional[str] = None, pending: bool = False) -> List[dict]:
        """The log, newest first, with the start of each text. before: only scans with a smaller id (next page).
        pending=True: only texts waiting for a decision, longest waiting first."""
        rows = self.query(
            "SELECT s.id, s.ts, s.source, substr(s.content, 1, 160) AS preview, length(s.content) AS length, s.verdict, s.method, s.route, s.score,"
            " s.judge_called, s.judge_verdict, s.reason, s.rules, s.thresholds, s.versions, s.session, s.linked, s.parts, s.context, s.review, s.keyword, s.asks,"
            " (SELECT json_group_object(labeler, label) FROM labels l WHERE l.scan_id = s.id) AS labels"
            " FROM scans s WHERE s.id < ? AND (? IS NULL OR s.verdict = ?)" + (" AND s.review = 'pending' ORDER BY s.id" if pending else " ORDER BY s.id DESC") + " LIMIT ?",
            (before if before is not None else 2 ** 62, verdict, verdict, limit))
        for r in rows:
            for key in ("rules", "thresholds", "versions", "labels", "linked", "parts", "keyword", "asks"):
                r[key] = json.loads(r[key] or "null")
            if r["judge_called"] is None:                # logged before this column existed
                r["judge_called"] = int(r["judge_verdict"] is not None)
            t = r["thresholds"] or {}
            r["classifier_verdict"] = (None if r["score"] is None else "attack" if r["score"] >= t.get("high", 0.5)
                                       else "benign" if r["score"] < t.get("low", 0.05) else "unsure")
        return rows

    def details(self, scan_id: int) -> Optional[dict]:
        """The full text, highlights and graph of one logged scan."""
        rows = self.query("SELECT id, user_task, content, spans, linked, graph FROM scans WHERE id = ?", (scan_id,))
        return {**rows[0], **{k: json.loads(rows[0][k] or "null") for k in ("spans", "linked", "graph")}} if rows else None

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
