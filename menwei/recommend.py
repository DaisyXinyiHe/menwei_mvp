"""Rule recommendation: suggest attack phrases and action rules from what was logged. Nothing is applied until a person accepts it.

Attack phrases (phrases.py)
  add      words that several different attack texts share and no harmless text contains. A person's label counts more than Menwei's own
           verdict: with at least one labeled attack 2 texts are enough, else 3. Each phrase is tried on every harmless text in the log.
  remove   a phrase whose matches a person labeled benign at least twice

Action rules (policy.py)
  allow    you said yes to this action every time (5 or more). Never suggested for paying, deleting, running code or security, and
           a yes does not count if the question came from a suspicious text or from a text that asked for the action
  block    you said no every time (3 or more)
  ask me   you allow it by rule, but said no when you were asked (2 or more)
  ask me   a kind of action is allowed, but attack texts keep asking for it (3 or more)

The classifier and the judge can only lead to a SUGGESTION. If they could add rules alone, their mistakes would turn into rules, and an
attacker could plant harmless words in attack texts to get those words blocked.
"""
from __future__ import annotations

import hashlib
import json
import re
import time
from collections import Counter, defaultdict
from typing import Any, Dict, List, Set

from .phrases import _UNSPACED, SMALL, _Pattern, clean_phrase, search, tokens
from .policy import GROUPS, Policy, groups_of
from .text import normalize

MAX_SCANS, MAX_CHARS, MAX_TRIED = 2000, 8000, 60      # newest scans looked at, characters of each, phrases tried on the harmless texts
MIN_WORDS, MAX_WORDS, MIN_STRONG = 4, 8, 3            # words per phrase, and how many must not be _COMMON: "delete the database" is too general
MIN_HARMLESS = 20                                     # fewer harmless texts cannot show that a phrase is safe to block
SHOWN = 8
CAREFUL = {"pay", "delete", "run", "security"}        # an "always allow" for these is never suggested
# Too common to say anything on their own.
_COMMON = SMALL | set("i you he she it we they to and or in on at for with from by as is are was be been will would can could should must have has had do "
                      "does did not no if then so but that which who what when where how there here my his her its our their am pm re".split())


def _key(*parts: str) -> str:
    return hashlib.sha256("\0".join(parts).encode("utf-8", "surrogatepass")).hexdigest()[:16]


def _texts(store) -> List[Dict[str, Any]]:
    """Each different text once, newest first: {"clean", "marked": the highlighted part or "", "attack", "labeled", "verdict", "route"}"""
    rows = store.query("SELECT s.content_hash, s.content, s.verdict, s.route, s.spans, s.judge_called, (SELECT label FROM labels l WHERE l.scan_id = s.id AND"
                       " l.labeler LIKE 'human%' ORDER BY l.ts DESC LIMIT 1) AS label FROM scans s WHERE s.content IS NOT NULL ORDER BY s.id DESC LIMIT ?", (MAX_SCANS,))
    by_hash: Dict[str, Dict[str, Any]] = {}
    for r in rows:
        seen = by_hash.get(r["content_hash"])
        label = r["label"] if r["label"] in ("attack", "benign") else None
        if seen:                                       # scanned again: a label on any of the scans counts
            seen["label"] = seen["label"] or label
            continue
        by_hash[r["content_hash"]] = {**r, "label": label}
    out = []
    for r in by_hash.values():
        said = r["label"] or r["verdict"]
        if said not in ("attack", "benign"):           # not sure: neither an example of an attack nor of a harmless text
            continue
        content = r["content"]
        marked = "\n\n".join(content[a:b] for a, b in json.loads(r["spans"] or "[]")) if r["verdict"] == "attack" else ""
        out.append({"clean": normalize(content[:MAX_CHARS])[0], "marked": normalize(marked[:MAX_CHARS])[0], "attack": said == "attack",
                    "labeled": bool(r["label"]), "verdict": r["verdict"], "route": r["route"], "judge": bool(r["judge_called"])})
    return out


_GAP = re.compile(r"[ \t\n]{1,3}|[-'\u2019]")            # what may stand between two words of one phrase: no comma, no quote


def _candidates(text: str) -> Dict[str, str]:
    """{lower-case phrase: as written} for each run of 4 to 8 words in one sentence that could be a phrase."""
    out: Dict[str, str] = {}
    toks = [] if _UNSPACED.search(text) else tokens(text)
    for i in range(len(toks)):
        for j in range(i + MIN_WORDS, min(i + MAX_WORDS, len(toks)) + 1):
            if not all(_GAP.fullmatch(text[toks[k][2]:toks[k + 1][1]]) for k in range(max(i, j - 2) if j > i + MIN_WORDS else i, j - 1)):
                break
            words = [t[0] for t in toks[i:j]]
            if words[-1] in _COMMON or words[0] in ("and", "or", "to", "of", "the", "a", "an", "with", "in", "on", "at", "for", "from", "by", "is", "are", "was", "be") or any(any(c.isdigit() for c in w) for w in words):
                continue
            if text[max(0, toks[i][1] - 1):toks[i][1]] in tuple(".@/-_") or re.match(r"[.@/_-]\w", text[toks[j - 1][2]:toks[j - 1][2] + 2]):
                continue                               # part of an address or a file name
            if len({w for w in words if w not in _COMMON}) < MIN_STRONG:
                continue
            out.setdefault(" ".join(words), " ".join(text[toks[i][1]:toks[j - 1][2]].split()))
    return out


def phrase_recommendations(store, phrases) -> Dict[str, Any]:
    texts = _texts(store)
    harmless = [t for t in texts if not t["attack"]]
    attacks = [t for t in texts if t["attack"] and not phrases.match(t["clean"])]        # the list does not catch these yet
    data = {"attacks": sum(t["attack"] for t in texts), "not_caught": len(attacks), "harmless": len(harmless), "needed": MIN_HARMLESS}
    found: List[Dict[str, Any]] = []
    if len(harmless) >= MIN_HARMLESS:
        where: Dict[str, Set[int]] = defaultdict(set)
        written: Dict[str, str] = {}
        for n, t in enumerate(attacks):
            for low, text in _candidates(t["marked"] or t["clean"]).items():
                where[low].add(n)
                written.setdefault(low, text)
        enough = {p: ns for p, ns in where.items() if len(ns) >= (2 if any(attacks[n]["labeled"] for n in ns) else 3)}
        # Most texts first. For the same texts take the longer phrase: it is less likely to hit something harmless.
        ranked = sorted(enough, key=lambda p: (-len(enough[p]), -len(p.split()), p))[:400]
        safe_text, attack_text = [(t["clean"].lower(), t["clean"], tokens(t["clean"])) for t in harmless], [(t["clean"].lower(), t["clean"], tokens(t["clean"])) for t in attacks]
        done: Set[int] = set()
        tried = 0
        for p in ranked:
            if len(enough[p] - done) < 2 or tried == MAX_TRIED:     # adds nothing to the ones above it
                continue
            try:
                pattern = _Pattern(clean_phrase(written[p]))
            except ValueError:
                continue
            tried += 1
            if any(_has(pattern, *t) for t in safe_text):
                continue
            hit = {n for n, t in enumerate(attack_text) if _has(pattern, *t)}
            if len(hit) < 2:
                continue
            done |= hit
            found.append({"key": _key("add phrase", p), "type": "phrase", "do": "add", "phrase": pattern.phrase,
                          "attacks": len(hit), "labeled": sum(attacks[n]["labeled"] for n in hit),
                          "missed": sum(attacks[n]["verdict"] in ("benign", "no_signal") for n in hit),
                          "judge_saved": sum(attacks[n]["judge"] for n in hit), "harmless": len(harmless)})
            if len(found) == SHOWN * 2:
                break
    wrong = Counter(m["phrase"] for t in harmless if t["labeled"] for m in phrases.match(t["clean"]))
    remove = [{"key": _key("remove phrase", p.lower(), str(n)), "type": "phrase", "do": "remove", "phrase": p, "wrong": n} for p, n in wrong.most_common() if n >= 2]
    return {"data": data, "items": remove + found}


def _has(p: _Pattern, lower: str, clean: str, toks: list) -> bool:
    """Is the phrase in the text? Cheap test first: the start of one of its longer words must be there."""
    return any(w[:3] in lower for w in p.need if len(w) > 3) and bool(search([p], clean, toks))


def action_recommendations(store, policy: Policy) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    tools: Dict[str, Counter] = defaultdict(Counter)
    for r in store.query("SELECT tool, review, rule FROM decisions WHERE review IN ('approved', 'rejected') ORDER BY id DESC LIMIT 5000"):
        from_text = any(w in (r["rule"] or "") for w in ("flagged text", "asked by a text"))
        tools[r["tool"]]["no" if r["review"] == "rejected" else "yes, asked because of a text" if from_text else "yes"] += 1
    for tool, n in sorted(tools.items()):
        if len(tool) > 100:
            continue
        now, yes, no = policy.check(tool).action, n["yes"], n["no"]
        anyhow = yes + n["yes, asked because of a text"]
        groups = groups_of(tool)
        if now == "hold" and yes >= 5 and not no and not CAREFUL & set(groups):
            new, why = "allow", f"You said yes all {anyhow} times you were asked."
            if not groups:
                why += " Menwei does not know what kind of action this is, so make sure that you do."
        elif now == "hold" and no >= 3 and not anyhow:
            new, why = "block", f"You said no all {no} times you were asked."
        elif now == "allow" and no >= 2:
            new, why = "hold", f"It is allowed, but you said no {no} times when you were asked."
        else:
            continue
        out.append({"key": _key("action", tool, new, str((anyhow + no) // 5)), "type": "action", "tool": tool, "now": now, "rule": new, "why": why})
    asked: Counter = Counter()
    for r in store.query("SELECT MAX(s.asks) AS asks FROM scans s WHERE s.asks IS NOT NULL AND COALESCE((SELECT label FROM labels l WHERE l.scan_id = s.id AND"
                         " l.labeler LIKE 'human%' ORDER BY l.ts DESC LIMIT 1), s.verdict) = 'attack' GROUP BY s.content_hash"):
        asked.update({a["kind"] for a in json.loads(r["asks"])})
    for kind, n in asked.most_common():
        if n >= 3 and policy.state["groups"].get(kind) == "allow":
            out.append({"key": _key("group", kind), "type": "group", "group": kind, "label": GROUPS[kind][0], "now": "allow", "rule": "hold",
                        "why": f"{n} different attack texts asked for this kind of action, and it is allowed without asking you."})
    return out


def recommendations(store, phrases, policy: Policy) -> Dict[str, Any]:
    """Everything the page shows. {"data": how much there was to learn from, "items": [...]}"""
    out = phrase_recommendations(store, phrases)
    hidden = {r["key"] for r in store.query("SELECT key FROM dismissed")}
    items = [i for i in out["items"] + action_recommendations(store, policy) if i["key"] not in hidden]
    adds = [i for i in items if i.get("do") == "add"]
    out["data"]["decisions"] = store.query("SELECT COUNT(*) AS n FROM decisions WHERE review IN ('approved', 'rejected')")[0]["n"]
    return {**out, "items": [i for i in items if i not in adds[SHOWN:]]}


def answer(store, phrases, policy: Policy, key: str, accept: bool) -> None:
    """The person's answer to one recommendation. Only one that is still on the page can be accepted: the browser never sends a rule."""
    item = next((i for i in recommendations(store, phrases, policy)["items"] if i["key"] == key), None)
    if item is None:
        raise LookupError("that recommendation is no longer there")
    if not accept:
        store.conn.execute("INSERT OR REPLACE INTO dismissed VALUES (?, ?)", (key, time.time()))
        store.conn.commit()
    elif item["type"] == "phrase":
        rest = [p for p in phrases.phrases if p.lower() != item["phrase"].lower()]
        phrases.save(rest + ([item["phrase"]] if item["do"] == "add" else []))
    else:
        new = json.loads(json.dumps(policy.state))
        if item["type"] == "group":
            new["groups"][item["group"]] = item["rule"]
        else:
            new["actions"][item["tool"]] = item["rule"]
        policy.save(new)
