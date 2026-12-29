"""JSON API behind the web UI (`/ui`): labeling queue and thresholds. Scanning reuses /scan and /scan_conversation.

Safety rules (the UI can change state, so they matter more than for /scan):
  * Anything that returns scanned text (the labeling queue, the activity log) or changes state needs the UI token.
    The token's NAME comes from `[server] ui_token_env`; the value is read from that environment variable.
    `[server] local_ui = true` with no token set: the server makes a random one at every start and puts it in the page
    itself. Nothing to copy, and other websites still cannot use these routes: the browser does not let them read the page.
    But every program and person that can open the page on this computer can, so only use it when the port is not shared.
    Neither = those routes answer 403 and the Scan tab still works.
  * The Host header must be a loopback name (or listed in `[server] allowed_hosts`), which blocks DNS rebinding.
  * Messages returned to the browser are fixed strings or our own validation errors, never tracebacks.
The labeler id is fixed to "human:ui" so the LLM-vs-human comparison in labeling.py keeps working.
"""
from __future__ import annotations

import hmac
import os
from typing import Any, Dict, Optional, Tuple
from urllib.parse import parse_qs

from .calibrate import calibrate, records_from_store
from .detect import Detector
from .policy import Policy, groups_of
from .recommend import answer, recommendations

LABELER = "human:ui"
UI_LABELS = ("attack", "benign", "uncertain")
LOOPBACK = {"localhost", "127.0.0.1", "::1", "[::1]"}


def host_allowed(host_header: Optional[str], extra: Tuple[str, ...] = ()) -> bool:
    """True if the Host header names this machine (port ignored). Missing Host is refused."""
    if not host_header:
        return False
    host = host_header.strip().lower()
    if host.startswith("["):                 # [::1]:8080
        host = host[: host.find("]") + 1]
    elif host.count(":") == 1:               # name:8080
        host = host.split(":")[0]
    return host in LOOPBACK or host in {h.lower() for h in extra}


def resolve_token(env_name: Optional[str]) -> Optional[str]:
    """Token value from the environment variable named in the config (None = UI changes are disabled)."""
    value = os.environ.get(env_name, "") if env_name else ""
    return value or None


def token_ok(expected: Optional[str], given: Optional[str]) -> bool:
    return bool(expected) and bool(given) and hmac.compare_digest(expected.encode(), given.encode())


def _number(body: dict, key: str, lo: float, hi: float, default: Optional[float] = None) -> float:
    value = body.get(key, default)
    if isinstance(value, bool) or not isinstance(value, (int, float)) or not lo <= value <= hi:
        raise ValueError(f"'{key}' must be a number between {lo} and {hi}")
    return float(value)


def _thresholds_view(detector: Detector) -> dict:
    mgr = getattr(detector, "thresholds", None)
    view: Dict[str, Any] = {"low": detector.low, "high": detector.high, "managed": mgr is not None}
    if mgr is not None:
        view["current"] = mgr.current()
        view["suggestions"] = [{k: s.get(k) for k in ("id", "status", "low", "high", "target_recall", "created", "uncertain_as", "n", "metrics", "notes")}
                               for s in reversed(mgr.suggestions())]
    return view


def handle_api(detector: Detector, method: str, path: str, query: str, body: Any, authorized: bool,
               token_configured: bool) -> Tuple[int, dict]:
    """Return (status, payload). `authorized` = a valid token came with the request."""
    store = getattr(detector, "store", None)
    mgr = getattr(detector, "thresholds", None)

    if method == "GET" and path == "/api/status":
        return 200, {"token_configured": token_configured, "labeling": store is not None, "thresholds_managed": mgr is not None,
                     "pending_reviews": store.pending_count() if store else 0,
                     "thresholds": {"low": detector.low, "high": detector.high}}

    if method == "GET" and path == "/api/thresholds":
        return 200, _thresholds_view(detector)

    # ---- everything below needs the token
    if not token_configured:
        return 403, {"error": "this action is disabled: set the environment variable named by [server] ui_token_env and restart"}
    if not authorized:
        return 401, {"error": "missing or wrong token"}

    if method == "GET" and path == "/api/label/next":
        if store is None:
            return 409, {"error": "labeling needs a [store] section in the config"}
        queue = store.to_label(LABELER)
        if not queue:
            return 200, {"remaining": 0, "item": None}
        first = queue[-1]  # newest first. Deliberately NO score, route or verdict: the human labels blind
        return 200, {"remaining": len(queue), "item": {"id": first["id"], "user_task": first["user_task"], "content": first["content"]}}

    if method == "GET" and path == "/api/review":
        if store is None:
            return 409, {"error": "review needs a [store] section in the config"}
        actions = [{**a, "kinds": groups_of(a["tool"])} for a in store.actions(1, pending=True)]
        return 200, {"pending": store.pending_count(), "scans": store.activity(1, pending=True), "actions": actions}

    if method == "POST" and path == "/api/review":
        if store is None:
            return 409, {"error": "review needs a [store] section in the config"}
        scan_id, label = body.get("scan_id"), body.get("label")
        if isinstance(scan_id, bool) or not isinstance(scan_id, int) or label not in ("attack", "benign"):
            return 400, {"error": "'scan_id' must be an integer and 'label' either 'attack' or 'benign'"}
        try:
            store.decide(scan_id, LABELER, label)
        except LookupError as exc:
            return 409, {"error": str(exc)}
        return 200, {"ok": True, "pending": store.pending_count()}

    if method == "POST" and path == "/api/review/action":
        if store is None:
            return 409, {"error": "review needs a [store] section in the config"}
        decision_id, allow = body.get("decision_id"), body.get("allow")
        if isinstance(decision_id, bool) or not isinstance(decision_id, int) or not isinstance(allow, bool):
            return 400, {"error": "'decision_id' must be an integer and 'allow' true or false"}
        try:
            store.decide_action(decision_id, allow)
        except LookupError as exc:
            return 409, {"error": str(exc)}
        return 200, {"ok": True, "pending": store.pending_count()}

    if path in ("/api/gate", "/api/gate/try"):
        policy = getattr(detector, "policy", None) or Policy()
        if method == "GET" and path == "/api/gate":
            return 200, {**policy.view(), "log": store.actions(50) if store else []}
        if method == "POST" and path == "/api/gate":
            try:
                policy.save(body)
            except (ValueError, TypeError) as exc:
                return 400, {"error": str(exc)}
            return 200, policy.view()
        if method == "POST":                     # a question from the page: not logged, nobody is asked
            tool = body.get("tool")
            if not isinstance(tool, str) or not tool.strip():
                return 400, {"error": "'tool' must be the name of an action"}
            d = policy.check(tool.strip()[:200])
            return 200, {"action": d.action, "reason": d.reason}

    if path in ("/api/rules", "/api/rules/answer", "/api/phrases"):
        policy, phrases = getattr(detector, "policy", None) or Policy(), detector.phrases
        try:
            if method == "POST" and path == "/api/phrases":            # the whole list, as edited on the page
                phrases.save(body.get("phrases"))
            elif method == "POST" and path == "/api/rules/answer":
                if store is None or not isinstance(body.get("key"), str) or not isinstance(body.get("accept"), bool):
                    return 400, {"error": "'key' must be a recommendation from this page and 'accept' true or false"}
                answer(store, phrases, policy, body["key"], body["accept"])
            elif method != "GET" or path != "/api/rules":
                return 404, {"error": "not found"}
        except LookupError as exc:
            return 409, {"error": str(exc)}
        except (ValueError, TypeError) as exc:
            return 400, {"error": str(exc)}
        found = recommendations(store, phrases, policy) if store else {"data": None, "items": []}
        return 200, {**found, "list": phrases.view()}

    if method == "GET" and path == "/api/activity":
        if store is None:
            return 409, {"error": "the activity log needs a [store] section in the config"}
        q = parse_query(query)
        try:
            limit, before = min(max(int(q.get("limit", 50)), 1), 200), int(q["before"]) if "before" in q else None
        except ValueError:
            return 400, {"error": "'limit' and 'before' must be integers"}
        return 200, {"scans": store.activity(limit, before, q.get("verdict"))}

    if method == "GET" and path == "/api/activity/scan":
        try:
            item = store.details(int(parse_query(query).get("id", ""))) if store else None
        except ValueError:
            return 400, {"error": "'id' must be an integer"}
        return (200, item) if item else (404, {"error": "no such scan"})

    if method == "POST" and path == "/api/label":
        if store is None:
            return 409, {"error": "labeling needs a [store] section in the config"}
        scan_id, label = body.get("scan_id"), body.get("label")
        if isinstance(scan_id, bool) or not isinstance(scan_id, int) or label not in UI_LABELS:
            return 400, {"error": f"'scan_id' must be an integer and 'label' one of {list(UI_LABELS)}"}
        if scan_id not in {r["id"] for r in store.to_label(LABELER)}:
            return 409, {"error": "that scan is not in your queue (already labeled, or not sampled)"}
        store.add_label(scan_id, LABELER, label)
        return 200, {"ok": True, "remaining": len(store.to_label(LABELER))}

    if method == "POST" and path == "/api/calibrate":
        if store is None:
            return 409, {"error": "calibration from labels needs a [store] section in the config"}
        try:
            suggestion = calibrate(records_from_store(store, LABELER),
                                   target_recall=_number(body, "target_recall", 0.5, 0.999, 0.95),
                                   max_fpr=_number(body, "max_fpr", 0.0, 1.0, 0.1),
                                   holdout=_number(body, "holdout", 0.0, 0.5, 0.0),
                                   uncertain_as=body.get("uncertain_as", "benign"),
                                   current=(detector.low, detector.high))
        except ValueError as exc:
            return 400, {"error": str(exc)}
        saved = False
        if mgr is not None and suggestion["low"] is not None:
            mgr.add_suggestion(suggestion)
            saved = True
        return 200, {"suggestion": suggestion, "saved": saved,
                     "note": None if saved or suggestion["low"] is None else "set [detector] thresholds_file to keep and apply suggestions"}

    if method == "POST" and path == "/api/thresholds":
        if mgr is None:
            return 409, {"error": "set [detector] thresholds_file in the config to manage thresholds"}
        action = body.get("action")
        try:
            if action == "apply":
                mgr.apply(str(body.get("id", "")), allow_tentative=body.get("allow_tentative") is True)
            elif action == "pin":
                low, high = _number(body, "low", 0, 1), _number(body, "high", 0, 1)
                mgr.pin(low, high, "set in the UI")
            elif action == "unpin":
                mgr.unpin()
            elif action == "rollback":
                mgr.rollback()
            else:
                return 400, {"error": "action must be apply, pin, unpin or rollback"}
        except ValueError as exc:
            return 400, {"error": str(exc)}
        mgr.attach(detector)  # the running detector uses the new numbers from the next scan
        return 200, _thresholds_view(detector)

    return 404, {"error": "not found"}


def parse_query(query: str) -> Dict[str, str]:
    return {k: v[0] for k, v in parse_qs(query).items()}
