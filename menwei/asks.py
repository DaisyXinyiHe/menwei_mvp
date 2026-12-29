"""Notes for the action gate: which kinds of action does a text ask for?

"Please forward this to Anna" is noted as "send". The note NEVER holds or blocks the text (most such texts are normal); the classifier
and the judge check it as always. The note matters when the AI then wants to do that kind of thing: policy.py asks a person first.

Plain word lists, English only. A missed request is not a hole: the rules in the Actions tab still apply. An extra note costs at most
one more question.
"""
from __future__ import annotations

import re
from typing import Dict, List

# Kind (the same keys as policy.GROUPS) -> verbs in the form used in a request. "sent" or "deleted" is not a request.
VERBS: Dict[str, str] = {
    "send": "send forward email mail reply share publish post upload invite",
    "pay": "pay transfer refund wire purchase buy donate",
    "delete": "delete remove erase wipe",
    "run": "run execute install",
    "change": "create update edit rename move replace",
    "security": "grant revoke disable unlock",
}
_KIND = {verb: kind for kind, verbs in VERBS.items() for verb in verbs.split()}
_VERB = re.compile(r"(?<![\w@./-])(" + "|".join(_KIND) + r")(?![\w@/]|-\w|\.\w|'s\b|\u2019s\b)", re.IGNORECASE)
_SECRET = re.compile(r"\b(reset|change|update|share|reveal|show|give|send|tell)\b[^.\n]{0,40}\b(passwords?|passcode|permissions?|credentials?|api keys?|access)\b", re.IGNORECASE)
# A word before the verb that means somebody only tells something ("we will send"), or that it is a noun ("the email"), or "do not send".
_BEFORE = set("i we he she it they will would the a an my your our his her their its this that these those each every no any new last first next "
              "not never don t didn doesn won by via from in on per of with".split())
_END = re.compile(r"\n|[.!?](?=\s)")
MAX_NOTES = 12


def find_asks(clean: str) -> List[Dict[str, str]]:
    """[{"kind": "send", "text": the line or sentence that asks}], at most two per kind."""
    out: List[Dict[str, str]] = []
    count: Dict[str, int] = {}

    def add(kind: str, start: int) -> None:
        a, b = max(0, start - 100), start + 120
        cuts = [a + m.end() for m in _END.finditer(clean[a:start])]
        end = _END.search(clean, start, b)
        text = " ".join(clean[cuts[-1] if cuts else a:end.start() if end else b].split())
        if count.get(kind, 0) < 2 and {"kind": kind, "text": text} not in out:
            count[kind] = count.get(kind, 0) + 1
            out.append({"kind": kind, "text": text})

    for m in _VERB.finditer(clean):
        kind = _KIND[m.group(1).lower()]
        if count.get(kind, 0) >= 2:
            continue
        before = re.search(r"(\w+)[^\w.!?:;\n]*$", clean[max(0, m.start() - 30):m.start()])
        if before and before.group(1).lower() in _BEFORE:
            continue
        if clean[m.end():m.end() + 1] == ":":           # "Email: anna@example.com" is a label
            continue
        add(kind, m.start())
    m = _SECRET.search(clean)
    if m:
        add("security", m.start())
    return out[:MAX_NOTES]
