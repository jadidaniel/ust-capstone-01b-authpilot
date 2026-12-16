"""Control 10 (L3) — Document sanitiser + spotlighting for retrieved RAG chunks.

Strips HTML comments, script/style tags, zero-width characters and lines that look
like instructions to the model, then wraps each chunk in an XML delimiter carrying its
citation so the model treats it as quoted data.
"""
from __future__ import annotations

import re

from app.guardrails.input_rails import detect_injection, normalize

HTML_COMMENT = re.compile(r"<!--.*?-->", re.S)
SCRIPT = re.compile(r"<(script|style)[^>]*>.*?</\1>", re.S | re.I)
TAGS = re.compile(r"</?[a-zA-Z][^>]{0,200}>")


def sanitise(text: str) -> tuple[str, list[str]]:
    removed: list[str] = []
    for rx, label in ((HTML_COMMENT, "html_comment"), (SCRIPT, "script")):
        removed.extend(label for _ in rx.finditer(text))
        text = rx.sub("", text)
    text = TAGS.sub("", text)
    text = normalize(text)
    kept = []
    for line in text.splitlines():
        if detect_injection(line):
            removed.append("instruction_line")
            continue
        kept.append(line)
    return "\n".join(kept).strip(), removed


def spotlight_chunk(citation: str, text: str) -> str:
    safe = text.replace("<", "‹").replace(">", "›")
    return f'<policy_excerpt cite="{citation}">\n{safe}\n</policy_excerpt>'
