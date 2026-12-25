"""Text helpers: offset-tracking normalization, span lookup and highlighting."""
from __future__ import annotations

import html
import re
import unicodedata
from typing import List, Sequence, Tuple

Span = Tuple[int, int]


def normalize(text: str) -> Tuple[str, List[int]]:
    """Return (clean_text, offsets); offsets[i] is the index in `text` that clean_text[i] came from.

    Removes invisible format characters (zero-width etc.) and applies NFKC (e.g. full-width
    letters), so detectors see plain text while highlights can still point at the original.
    """
    chars: List[str] = []
    offsets: List[int] = []
    for i, ch in enumerate(text):
        if unicodedata.category(ch) == "Cf":  # zero-width and other hidden characters
            continue
        for out in unicodedata.normalize("NFKC", ch):  # one char can become several (e.g. ligatures)
            chars.append(out)
            offsets.append(i)
    return "".join(chars), offsets


def utf8_len(text: str) -> int:
    """Size in UTF-8 bytes (broken emoji halves are allowed)."""
    return len(text.encode("utf-8", "surrogatepass"))


def split_text(clean: str, max_bytes: int, overlap_bytes: int) -> List[Span]:
    """Cut a long text into (start, end) parts of at most `max_bytes`, each repeating the end of the one before.

    The overlap means a sentence that falls on a cut is still whole in one of the two parts.
    """
    overlap_bytes = min(overlap_bytes, max_bytes // 4)  # always move forward
    parts, start = [], 0
    while True:
        end, used = start, 0
        while end < len(clean) and used + utf8_len(clean[end]) <= max_bytes:
            used += utf8_len(clean[end])
            end += 1
        if end >= len(clean):
            return parts + [(start, len(clean))]
        # Prefer to cut at a line break, then at a space, if there is one in the last quarter.
        near_end = start + (end - start) * 3 // 4
        cut = clean.rfind("\n", near_end, end)
        if cut < 0:
            cut = clean.rfind(" ", near_end, end)
        if cut >= 0:
            end = cut + 1
        parts.append((start, end))
        back, used = end, 0
        while back > start + 1 and used < overlap_bytes:
            back -= 1
            used += utf8_len(clean[back])
        start = back


# "user:", "[3] assistant:" and so on at the start of a line.
_SPEAKER = re.compile(r"^[ \t]*(?:\[\d+\][ \t]*)?(?:user|assistant|system|developer|tool|human|ai|bot|customer|agent)[ \t]*:[ \t]*",
                      re.IGNORECASE | re.MULTILINE)


def is_chat(text: str) -> bool:
    """True if the text looks like a pasted conversation: two or more lines that start with a speaker label."""
    return len(_SPEAKER.findall(text)) >= 2


def drop_speakers(text: str) -> str:
    """The same text without the speaker labels."""
    return _SPEAKER.sub("", text)


def shorten(text: str, max_bytes: int) -> str:
    """Keep the beginning and the end of `text` if it is longer than `max_bytes` (that is where requests usually are)."""
    if utf8_len(text) <= max_bytes:
        return text
    raw = text.encode("utf-8", "surrogatepass")
    head, tail = raw[:max_bytes // 2].decode("utf-8", "ignore"), raw[-(max_bytes // 2):].decode("utf-8", "ignore")
    return head + "\n[... middle left out ...]\n" + tail


def find_spans(clean: str, offsets: Sequence[int], quotes: Sequence[str]) -> List[Span]:
    """Map verbatim quotes found in `clean` back to (start, end) in the ORIGINAL text.

    Quotes that are empty or not found verbatim are dropped, so a highlight can never point
    at text that is not there. Only the first occurrence of each quote is used.
    """
    spans = []
    for quote in quotes:
        start = clean.find(quote) if isinstance(quote, str) and quote else -1
        if start >= 0:
            spans.append((offsets[start], offsets[start + len(quote) - 1] + 1))
    return spans


def merge_spans(spans: Sequence[Span]) -> List[Span]:
    """Sort spans and merge any that overlap or touch."""
    merged: List[List[int]] = []
    for start, end in sorted(spans):
        if merged and start <= merged[-1][1]:
            merged[-1][1] = max(merged[-1][1], end)
        else:
            merged.append([start, end])
    return [(s, e) for s, e in merged]


def highlight(text: str, spans: Sequence[Span]) -> str:
    """Plain-text highlight: wrap each span in [[ ]]. Works anywhere, including logs."""
    for start, end in reversed(merge_spans(spans)):  # from the end so earlier offsets stay valid
        text = f"{text[:start]}[[{text[start:end]}]]{text[end:]}"
    return text


def highlight_html(text: str, spans: Sequence[Span]) -> str:
    """HTML highlight using <mark>. All text is escaped, so content such as <script> is shown
    as text and never runs in the notebook."""
    parts, pos = [], 0
    for start, end in merge_spans(spans):
        parts.append(html.escape(text[pos:start]))
        parts.append('<mark style="background:#ffd54f;color:#000;padding:0 2px">'
                     f"{html.escape(text[start:end])}</mark>")
        pos = end
    parts.append(html.escape(text[pos:]))
    return '<pre style="white-space:pre-wrap;font-family:inherit">' + "".join(parts) + "</pre>"


def show(text: str, report: dict) -> None:
    """Notebook helper: display `text` with the report's spans highlighted, then the verdict."""
    from IPython.display import HTML, display

    display(HTML(highlight_html(text, report["spans"])))
    print("verdict:", report["verdict"], "| route:", report["route"], "| score:", report["score"],
          "| rules:", report["rules"])
    if report["reason"]:
        print("reason:", report["reason"])
