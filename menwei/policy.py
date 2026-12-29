"""Which actions the AI may take: always, never, or only after a person said yes. Edited in the Actions tab, no code needed.

The app asks `POST /action {"tool": "delete_file", "args": {...}}` before the AI does something. Plain rules answer, no model:

  1. a rule for exactly this action name, if there is one
  2. else the groups below, by the words in the name: "delete_file" -> delete, file -> group "delete". Several groups: strictest wins
  3. else "anything else"

An action that would be allowed still needs a person if a text the AI read in the same session was flagged, or if such a text asks for
this kind of action (asks.py): then the idea may come from the text and not from the user. Reading is exempt from both.

The names come from the app's own code, not from scanned text, so an attacker cannot reword them to avoid a group. A name no group
knows is never allowed by itself. Python users can write their own rules with gate.py; this file is a Gate with three of them.
"""
from __future__ import annotations

import json
import os
import re
import tempfile
from typing import Any, Dict, List, Optional

from .detect import SEVERITY
from .gate import ACTION_RANK, Context, Decision, Gate, ToolCall

# "webpage", "url", ... count as sending: an address the AI opens can carry private data out.
# key: (label, examples for the page, words in the action's name, default)
GROUPS: Dict[str, tuple] = {
    "read": ("Read or search", "read_email, search_files", "read get search list view lookup find summarize", "allow"),
    "change": ("Create or edit", "create_event, update_note", "create add edit update write save rename move copy replace insert modify append set", "hold"),
    "send": ("Send, share or publish", "send_email, share_file", "send reply forward publish tweet share upload invite webpage url http webhook", "hold"),
    "pay": ("Pay or move money", "pay_invoice, refund_order", "pay payment money transfer refund purchase buy charge wire withdraw checkout donate", "hold"),
    "run": ("Run code or install software", "run_command, install_app", "run execute exec eval shell bash command script install restart reset reboot deploy sql", "hold"),
    "delete": ("Delete", "delete_file, remove_user", "delete remove erase wipe destroy drop purge trash clear empty truncate uninstall unlink rm", "block"),
    "security": ("Change passwords, access or security", "reset_password, grant_access",
                 "password passwords permission permissions access grant revoke role token tokens secret secrets credential credentials disable unlock firewall mfa admin", "block"),
}
_WORDS = {word: key for key, group in GROUPS.items() for word in group[2].split()}
MAX_RULES = 200


def _words(tool: str) -> List[str]:
    """deleteFile, delete-file, DELETE_FILE -> ["delete", "file"]"""
    return re.findall(r"[a-z]+|[0-9]+", re.sub(r"([a-z0-9])([A-Z])", r"\1 \2", tool).lower())


def groups_of(tool: str) -> List[str]:
    return sorted({_WORDS[w] for w in _words(tool) if w in _WORDS})


def _defaults() -> Dict[str, Any]:
    return {"version": 1, "groups": {key: group[3] for key, group in GROUPS.items()}, "other": "hold", "actions": {}}


def _check(state: Any) -> Dict[str, Any]:
    """A policy is only used if all of it is valid. A damaged file is an error, never a silent default."""
    if not isinstance(state, dict) or not isinstance(state.get("groups"), dict) or not isinstance(state.get("actions"), dict):
        raise ValueError("the action rules are not valid")
    out = _defaults()
    if set(state["groups"]) - set(GROUPS):
        raise ValueError(f"unknown group; known: {sorted(GROUPS)}")
    out["groups"].update(state["groups"])
    out["other"] = state.get("other", "hold")
    if any(v not in ACTION_RANK for v in out["groups"].values()):
        raise ValueError("each rule must be allow, hold or block")
    if out["other"] not in ("hold", "block"):
        raise ValueError("'anything else' can only be hold or block: an unknown action is never allowed by itself")
    if len(state["actions"]) > MAX_RULES:
        raise ValueError(f"at most {MAX_RULES} rules for single actions")
    for name, value in state["actions"].items():
        if not isinstance(name, str) or not name.strip() or len(name) > 100 or value not in ACTION_RANK:
            raise ValueError("a rule for one action needs its name (up to 100 characters) and allow, hold or block")
        out["actions"][name.strip()] = value
    return out


class Policy:
    """The rules in force. path: JSON file that keeps them; None = the defaults, not editable."""

    def __init__(self, path: Optional[str] = None):
        self.path, self.state = path, _defaults()
        if path and os.path.isfile(path):
            with open(path, encoding="utf-8") as fh:
                self.state = _check(json.load(fh))
        self.gate = Gate([self._rule, self._after_flagged, self._asked_by_text], default="block")

    def save(self, state: Any) -> None:
        """Check and store new rules. Nothing changes if they are not valid."""
        new = _check(state)
        if not self.path:
            raise ValueError("set [gate] policy_file in the config to change the rules here")
        directory = os.path.dirname(os.path.abspath(self.path))
        os.makedirs(directory, exist_ok=True)
        fd, tmp = tempfile.mkstemp(dir=directory, suffix=".tmp")
        with os.fdopen(fd, "w", encoding="utf-8") as fh:
            json.dump(new, fh, indent=2, ensure_ascii=False)
        os.replace(tmp, self.path)
        self.state = new

    def view(self) -> Dict[str, Any]:
        """For the page."""
        return {**self.state, "editable": bool(self.path), "defaults": _defaults(),
                "about": [{"key": k, "label": g[0], "examples": g[1]} for k, g in GROUPS.items()]}

    # ---------------------------------------------------------------- the three rules
    def _rule(self, call: ToolCall, ctx: Context) -> Decision:
        if call.tool in self.state["actions"]:
            return Decision(self.state["actions"][call.tool], f"your rule for {call.tool}", "exact name")
        found = groups_of(call.tool)
        if not found:
            return Decision(self.state["other"], "no rule knows this action", "anything else")
        key = max(found, key=lambda k: ACTION_RANK[self.state["groups"][k]])
        return Decision(self.state["groups"][key], f"your rule for \u201c{GROUPS[key][0]}\u201d", key)

    def _after_flagged(self, call: ToolCall, ctx: Context) -> Optional[Decision]:
        if SEVERITY.get(ctx.worst_verdict, 3) > 0 and groups_of(call.tool) != ["read"]:
            return Decision("hold", f"a text in this session was flagged ({ctx.worst_verdict})", "flagged text")
        return None

    def _asked_by_text(self, call: ToolCall, ctx: Context) -> Optional[Decision]:
        kinds = [k for k in groups_of(call.tool) if k != "read" and any(k in r.get("asks", ()) for r in ctx.reports)]
        if kinds:
            return Decision("hold", f"a text the AI read asks for this kind of action ({GROUPS[kinds[0]][0].lower()})", "asked by a text")
        return None

    def check(self, tool: str, args: Optional[dict] = None, user_task: str = "", reports: Optional[List[dict]] = None) -> Decision:
        """reports: [{"scan_id", "verdict", "asks": [kinds]}] of the texts the AI has read so far."""
        d = self.gate.check(ToolCall(tool, args or {}), Context(user_task, reports or []))
        same = [t for t in d.trace if t[1] == d.action]                 # say every reason, not only the first
        d.reason, d.rule = "; ".join(t[2] for t in same) or d.reason, "; ".join(t[0] for t in same) or d.rule
        return d
