"""A small HTTP server around a Detector (standard library only).

    GET  /health             -> {"status": "ok"}                 (never waits for a scan)
    GET  /info               -> which models and thresholds are loaded
    GET  /ui                 -> the web UI (scan, label, thresholds); see ui.py for its token and Host rules
    POST /scan               {"user_task": str, "content": str, "source"?: str, "explain"?: bool}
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

import json
import secrets
import sys
import traceback
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from typing import Any, Dict, Optional, Tuple

from .conversation import CONVERSATION_TASK, render_conversation, turn_at
from .detect import Detector
from .ui import handle_api, host_allowed, parse_query, resolve_token, token_ok
from .ui_page import PAGE


def _timings_since(detector: Detector, start: Dict[str, int]) -> Dict[str, float]:
    log = getattr(detector, "timings", {})
    return {name: round(float(sum(vals[start.get(name, 0):])), 1) for name, vals in log.items()}


def _scan(detector: Detector, task: str, content: str, source: str, explain: bool) -> dict:
    """Run one scan under the lock and attach per-model timings."""
    lock = getattr(detector, "lock", None)
    if lock is not None:
        lock.acquire()
    try:
        start = {name: len(vals) for name, vals in getattr(detector, "timings", {}).items()}
        manager = getattr(detector, "thresholds", None)
        if manager is not None:
            manager.sync(detector)  # picks up `menwei thresholds apply/pin` made while the server runs (one stat() call)
        report = detector.scan(task, content, source=source, explain=explain)
        report["timings_ms"] = _timings_since(detector, start)
        return report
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
    explain = body.get("explain", False)
    if not isinstance(explain, bool):
        return 400, {"error": "'explain' must be true or false"}

    if path == "/scan":
        task, content, source = body.get("user_task"), body.get("content"), body.get("source", "http")
        if not isinstance(task, str) or not isinstance(content, str) or not isinstance(source, str):
            return 400, {"error": "'user_task' and 'content' must be strings"}
        return 200, _scan(detector, task, content, source, explain)

    if path == "/scan_conversation":
        turns, system_prompt = body.get("turns"), body.get("system_prompt")
        if system_prompt is not None and not isinstance(system_prompt, str):
            return 400, {"error": "'system_prompt' must be a string"}
        if not isinstance(turns, list) or not turns or not all(
                isinstance(t, dict) and isinstance(t.get("role"), str) and isinstance(t.get("content"), str)
                for t in turns):
            return 400, {"error": "'turns' must be a non-empty list of {\"role\": str, \"content\": str}"}
        text, starts = render_conversation(turns, system_prompt)
        report = _scan(detector, CONVERSATION_TASK, text, "http-conversation", explain)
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
            data = PAGE.replace("__NONCE__", nonce).encode()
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
            elif path.startswith("/api/"):
                self._api("GET", path, query, None)
            else:
                self._send(404, {"error": "not found"})

        def do_POST(self) -> None:  # noqa: N802
            path = self.path.partition("?")[0]
            if path not in ("/scan", "/scan_conversation") and not path.startswith("/api/"):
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
                return self._send(500, {"error": "internal error: the content was NOT scanned"})
            self._send(status, payload)

        def log_message(self, fmt: str, *args: Any) -> None:  # request line + status only, never bodies
            sys.stderr.write("menwei: %s - %s\n" % (self.address_string(), fmt % args))

    return ThreadingHTTPServer((host, port), Handler)
