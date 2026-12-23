"""Text helpers: offset-tracking normalization, span lookup and highlighting."""
from __future__ import annotations

import html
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
