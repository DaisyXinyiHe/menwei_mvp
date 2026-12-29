"""A small HTTP server around a Detector (standard library only).

    GET  /health             -> {"status": "ok"}                 (never waits for a scan)
    GET  /info               -> which models and thresholds are loaded
    GET  /ui                 -> the web UI (scan, label, thresholds); see ui.py for its token and Host rules
    GET  /api/models         -> the models a scan can pick
    GET  /api/activity       -> the log of scans, newest first (needs the UI token, like labeling)
    POST /scan               {"content": str, "user_task"?: str, "source"?: str, "explain"?: bool, "judge"?: str, "classifier"?: str,
                              "session_id"?: str, "about_ai"?: str}
                             content = any text of any length; judge / classifier = a name from /api/models
                             session_id = same id, same conversation: sentences are linked across its scans (graph.py)
                             The answer's "action" says what to do: allow, block, or hold = wait until a person decides
    POST /action             {"tool": str, "args"?: object, "user_task"?: str, "session_id"?: str}
                             ask BEFORE the AI does something: allow, block, or hold = wait until a person decides (policy.py)
                             session_id = the one used for /scan, so the gate knows which texts the AI has read
    GET  /review?id=<review_id>   -> {"status": pending|approved|rejected, "action": hold|allow|block}   for the app that waits (texts and actions)
    POST /end_session        {"session_id": str}         forget it now (otherwise after 30 idle minutes)
    POST /scan_conversation  {"turns": [{"role","content"}...], "system_prompt"?: str, "explain"?: bool}

Both POST routes return the Detector's report plus "timings_ms" (time spent in each model).

Operating rules:
  * One scan at a time (a lock): models are not assumed thread-safe, and CPU inference would not
    run faster in parallel anyway. /health and /info stay responsive during a scan.
  * Fail closed: any non-200 means "NOT scanned". The caller must hold or block, never allow.
  * No authentication. Bind to 127.0.0.1 (the default) or put it behind your own gateway.
  * Scanned text is never written to the server log.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple
from urllib.parse import urlsplit

from .conversation import render_conversation, turn_at
from .detect import Detector
from .graph import Sessions
from .plugins import ConfigError
from .policy import Policy
from .ui import handle_api, host_allowed, parse_query, resolve_token, token_ok
from .ui_page import PAGE


def _timings_since(detector: Detector, start: Dict[str, int]) -> Dict[str, float]:
    log = getattr(detector, "timings", {})
    return {name: round(float(sum(vals[start.get(name, 0):])), 1) for name, vals in log.items()}


def _scan(detector: Detector, task: str, content: str, source: str, explain: bool,
          judge: Optional[str] = None, classifier: Optional[str] = None, session_id: Optional[str] = None,
          about_ai: Optional[str] = None) -> dict:
    """Run one scan under the lock and attach per-model timings."""
    lock = getattr(detector, "lock", None)
    if lock is not None:
        lock.acquire()
    try:
        start = {name: len(vals) for name, vals in getattr(detector, "timings", {}).items()}
        manager = getattr(detector, "thresholds", None)
        if manager is not None:
            manager.sync(detector)  # picks up `menwei thresholds apply/pin` made while the server runs (one stat() call)
        choices = getattr(detector, "choices", None)
        if choices is None and (judge or classifier):
            raise ConfigError("this server was started without a model list")
        used = choices.detector_for(judge, classifier) if choices else detector
        graph = tag = None
        if session_id:
            if not hasattr(detector, "sessions"):
                detector.sessions = Sessions()  # type: ignore[attr-defined]
            graph, tag = detector.sessions.get(session_id), _session_tag(session_id)
        report = used.scan(task, content, source=source, explain=explain, graph=graph, session=tag or "", about_ai=about_ai)
        report["models"] = dict(used.versions)
        report["timings_ms"] = _timings_since(detector, start)
        return report
    finally:
        if lock is not None:
            lock.release()


def _session_tag(session_id: Optional[str]) -> str:
    """What is stored instead of the id itself, which is a secret of the app."""
    return hashlib.sha256(session_id.encode()).hexdigest()[:8] if session_id else ""


def _action(detector: Detector, tool: str, args: dict, user_task: str, session_id: Optional[str]) -> dict:
    """Ask the gate about one action and log the answer."""
    lock, store = getattr(detector, "lock", None), getattr(detector, "store", None)
    if lock is not None:
        lock.acquire()
    try:
        tag = _session_tag(session_id)
        reports = store.session_reports(tag) if store and tag else []
        d = (getattr(detector, "policy", None) or Policy()).check(tool, args, user_task, reports)
        review_id = secrets.token_urlsafe(12) if store and d.action == "hold" else None
        if store:
            store.log_decision(tool, args, d, [r["scan_id"] for r in reports], user_task, tag, review_id)
        return {"action": d.action, "reason": d.reason, "rule": d.rule, "review_id": review_id}
    finally:
        if lock is not None:
            lock.release()


def info(detector: Detector) -> dict:
    """Non-secret description of what is loaded (the config holds env-var NAMES, never keys)."""
    cfg = getattr(detector, "config", {})
    return {"classifier": cfg.get("classifier", {"type": "none"}), "judge": cfg.get("judge", {"type": "none"}),
            "detector": {"low": detector.low, "high": detector.high, "judge_mode": detector.judge_mode,
                         "span_budget": detector.span_budget,
                         "thresholds_source": detector.thresholds.current()["source"] if getattr(detector, "thresholds", None) else "config"}}


def handle_post(detector: Detector, path: str, body: Any) -> Tuple[int, dict]:
    """Validate a decoded JSON body and run the scan. Returns (status, payload)."""
    if not isinstance(body, dict):
        return 400, {"error": "body must be a JSON object"}
    session_id = body.get("session_id")
    if path in ("/scan", "/action") and session_id is not None and not (
            isinstance(session_id, str) and 8 <= len(session_id) <= 200 and session_id.isascii()):
        return 400, {"error": "'session_id' must be 8 to 200 plain characters, made by your app and hard to guess"}

    if path == "/action":
        tool, args, task = body.get("tool"), body.get("args", {}), body.get("user_task", "")
        if not isinstance(tool, str) or not tool.strip() or len(tool) > 200 or not isinstance(args, dict) or not isinstance(task, str):
            return 400, {"error": "NOT checked: 'tool' must be the action's name (up to 200 characters), 'args' an object and 'user_task' a string"}
        return 200, _action(detector, tool.strip(), args, task, session_id)

    explain = body.get("explain", True)       # a rejected text should always show WHY: highlight the attack
    if not isinstance(explain, bool):
        return 400, {"error": "'explain' must be true or false"}

    if path == "/scan":
        task, content, source = body.get("user_task", ""), body.get("content"), body.get("source", "http")
        if not isinstance(task, str) or not isinstance(content, str) or not isinstance(source, str):
            return 400, {"error": "'content' must be a string, and so must 'user_task' and 'source' if you send them"}
        judge, classifier = body.get("judge"), body.get("classifier")
        if not all(m is None or isinstance(m, str) for m in (judge, classifier)):
            return 400, {"error": "'judge' and 'classifier' must be names from /api/models"}
        about_ai = body.get("about_ai")
        if about_ai is not None and not isinstance(about_ai, str):
            return 400, {"error": "'about_ai' must be a string: what your AI does and what it can do"}
        try:
            return 200, _scan(detector, task, content, source, explain, judge, classifier, session_id, about_ai)
        except ConfigError as exc:          # an unknown name, or a picked model with wrong settings
            return 400, {"error": f"NOT scanned: {exc}"}

    if path == "/end_session":
        sessions = getattr(detector, "sessions", None)
        return 200, {"ended": bool(sessions) and isinstance(body.get("session_id"), str) and sessions.end(body["session_id"])}

    if path == "/scan_conversation":
        turns, system_prompt = body.get("turns"), body.get("system_prompt")
        if system_prompt is not None and not isinstance(system_prompt, str):
            return 400, {"error": "'system_prompt' must be a string"}
        if not isinstance(turns, list) or not turns or not all(
                isinstance(t, dict) and isinstance(t.get("role"), str) and isinstance(t.get("content"), str)
                for t in turns):
            return 400, {"error": "'turns' must be a non-empty list of {\"role\": str, \"content\": str}"}
        text, starts = render_conversation(turns, system_prompt)
        report = _scan(detector, "", text, "http-conversation", explain)
        report["n_turns"] = len(starts)
        if body.get("return_text") is True:       # the UI needs the rendered transcript to place the highlight
            report["rendered_text"] = text
        report["flagged_turn"] = turn_at(starts, report["spans"][0][0]) if report["spans"] else None
        return 200, report

    return 404, {"error": "not found"}


def make_server(detector: Detector, host: str = "127.0.0.1", port: int = 8080,
                max_body_bytes: int = 1_000_000) -> ThreadingHTTPServer:
    """Build (but do not start) the server. port=0 picks a free port: read server.server_port."""
    scfg = getattr(detector, "config", {}).get("server", {})
    ui_token = resolve_token(scfg.get("ui_token_env"))
    page_key = ""
    if ui_token is None and scfg.get("local_ui") is True:       # see ui.py: a fresh key at each start, inside the page
        ui_token = page_key = secrets.token_urlsafe(32)
    extra_hosts = tuple(scfg.get("allowed_hosts", ()))

    class Handler(BaseHTTPRequestHandler):
        server_version = "Menwei"

        def _send(self, status: int, payload: dict) -> None:
            data = json.dumps(payload).encode()
            self.send_response(status)
            self.send_header("Content-Type", "application/json")
            self.send_header("Content-Length", str(len(data)))
            self.end_headers()
            self.wfile.write(data)

        def _send_page(self) -> None:
            nonce = secrets.token_urlsafe(16)
            data = PAGE.replace("__NONCE__", nonce).replace("__PAGE_KEY__", page_key).encode()
            self.send_response(200)
            self.send_header("Content-Type", "text/html; charset=utf-8")
            self.send_header("Content-Length", str(len(data)))
            self.send_header("Cache-Control", "no-store")
            self.send_header("X-Content-Type-Options", "nosniff")
            self.send_header("Referrer-Policy", "no-referrer")
            # Only this page's own nonce-tagged script and style may run; nothing can be loaded from elsewhere.
            self.send_header("Content-Security-Policy", f"default-src 'none'; script-src 'nonce-{nonce}'; style-src 'nonce-{nonce}'; "
                             "connect-src 'self'; base-uri 'none'; form-action 'none'; frame-ancestors 'none'")
            self.end_headers()
            self.wfile.write(data)

        def _api(self, method: str, path: str, query: str, body: Any) -> None:
            if not host_allowed(self.headers.get("Host"), extra_hosts):
                return self._send(403, {"error": "this Host is not allowed (add it to [server] allowed_hosts)"})
            authorized = token_ok(ui_token, self.headers.get("X-Menwei-Token"))
            lock = getattr(detector, "lock", None)
            if lock is not None:
                lock.acquire()
            try:
                status, payload = handle_api(detector, method, path, query, body, authorized, ui_token is not None)
            except Exception:  # noqa: BLE001
                traceback.print_exc(file=sys.stderr)
                status, payload = 500, {"error": "internal error"}
            finally:
                if lock is not None:
                    lock.release()
            self._send(status, payload)

        def _review(self, review_id: str) -> None:
            store, lock = getattr(detector, "store", None), getattr(detector, "lock", None)
            if lock is not None:
                lock.acquire()
            try:
                found = store.review_status(review_id) if store else None
            finally:
                if lock is not None:
                    lock.release()
            self._send(200 if found else 404, found or {"error": "no such review: keep holding the text", "action": "hold"})

        def do_GET(self) -> None:  # noqa: N802 (http.server naming)
            path, _, query = self.path.partition("?")
            if path == "/health":
                self._send(200, {"status": "ok"})
            elif path == "/info":
                self._send(200, info(detector))
            elif path == "/ui":
                if not host_allowed(self.headers.get("Host"), extra_hosts):
                    return self._send(403, {"error": "this Host is not allowed (add it to [server] allowed_hosts)"})
                self._send_page()
            elif path == "/api/models":     # no lock: it must answer while a scan is running
                if not host_allowed(self.headers.get("Host"), extra_hosts):
                    return self._send(403, {"error": "this Host is not allowed (add it to [server] allowed_hosts)"})
                choices = getattr(detector, "choices", None)
                self._send(200, choices.listing() if choices else {})
            elif path == "/review":         # no key: the random review_id is only known to the app that sent the text
                self._review(parse_query(query).get("id", ""))
            elif path.startswith("/api/"):
                self._api("GET", path, query, None)
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.partition("?")[0]
            origin = self.headers.get("Origin")          # sent by browsers only: another website must not fill the log
            if origin and not host_allowed(urlsplit(origin).netloc, extra_hosts):
                self.close_connection = True
                return self._send(403, {"error": "NOT scanned: requests from other websites are refused"})
            if path not in ("/scan", "/action", "/scan_conversation", "/end_session") and not path.startswith("/api/"):
                return self._send(404, {"error": "not found"})
            try:
                length = int(self.headers.get("Content-Length", ""))
            except ValueError:
                return self._send(411, {"error": "Content-Length header required"})
            if length < 0 or length > max_body_bytes:
                self.close_connection = True  # do not read an oversized body
                return self._send(413, {"error": f"body larger than {max_body_bytes} bytes"})
            try:
                body = json.loads(self.rfile.read(length))
            except (json.JSONDecodeError, UnicodeDecodeError):
                return self._send(400, {"error": "body is not valid JSON"})
            if path.startswith("/api/"):
                return self._api("POST", path, "", body if isinstance(body, dict) else {})
            try:
                status, payload = handle_post(detector, path, body)
            except Exception:  # noqa: BLE001  never leak internals; the traceback goes to the server log only
                traceback.print_exc(file=sys.stderr)
                return self._send(500, {"error": "internal error: NOT scanned or checked. Do not go ahead"})
            self._send(status, payload)

        def log_message(self, fmt: str, *args: Any) -> None:  # request line + status only, never bodies
            if len(args) > 1 and str(args[1]) == "200" and str(args[0]).startswith(("GET /api/status", "GET /review")):
                return                       # asked every few seconds: would drown the log
            sys.stderr.write("menwei: %s - %s\n" % (self.address_string(), fmt % args))

    return ThreadingHTTPServer((host, port), Handler)
