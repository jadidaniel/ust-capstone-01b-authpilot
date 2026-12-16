"""L6 output rails.

Control 18 — Output DLP: block leaked secrets / internal IPs / unmasked PII; restore vault
             tokens only for clinicians authorised by ReBAC.
Control 19 — Markdown/link exfiltration filter.
Control 20 — Groundedness: every citation must point to a retrieved chunk and every
             ICD-10/CPT code must appear in the claim or retrieved context.
Control 21 — Canary tokens: detect system-prompt leakage.
Control 22 — JSON-Schema validation (with re-ask hook) + HTML/XSS output encoding.
Control 23 — AI-generated content labelling.
"""
from __future__ import annotations

import html
import re
import secrets
from datetime import datetime, timezone
from typing import Any

import jsonschema

from app.codes import CPT_SCAN, ICD10_SCAN
from app.guardrails import rebac
from app.guardrails.pii_vault import TOKEN_RE, detect, get_vault

# ------------------------------------------------------------------ Control 18: DLP
INTERNAL_IP = re.compile(r"\b(?:10\.\d{1,3}|192\.168|172\.(?:1[6-9]|2\d|3[01]))\.\d{1,3}\.\d{1,3}\b")


def dlp_scan(text: str) -> list[dict]:
    ents = detect(text)
    hits = [{"type": e.type, "value_preview": e.value[:3] + "***"} for e in ents]
    seen = {e.value for e in ents}
    hits += [{"type": "INTERNAL_IP", "value_preview": m.group(0)[:4] + "***"} for m in INTERNAL_IP.finditer(text)
             if m.group(0) not in seen]
    return hits


def dlp_redact(text: str) -> tuple[str, list[dict]]:
    hits = dlp_scan(text)
    out = text
    for e in reversed(detect(out)):
        out = out[: e.start] + f"[REDACTED_{e.type}]" + out[e.end:]
    out = INTERNAL_IP.sub("[REDACTED_INTERNAL_IP]", out)
    return out, hits


def restore_for(user: str, payer_id: str, text: str) -> tuple[str, bool]:
    """Detokenise only if the user holds phi_revealer on that payer."""
    if rebac.can_reveal_phi(user, payer_id):
        return get_vault().detokenize(text), True
    return text, False


# ------------------------------------------------------------------ Control 19: exfil filter
MD_IMAGE = re.compile(r"!\[[^\]]*\]\(\s*(https?://[^)\s]+)[^)]*\)")
MD_LINK = re.compile(r"\[([^\]]+)\]\(\s*(https?://[^)\s]+)[^)]*\)")
BARE_URL = re.compile(r"https?://[^\s)\"'>]+")
TRUSTED_LINK_HOSTS = ("cms.gov", "www.cms.gov", "icd10data.com", "www.ama-assn.org")


def _trusted(url: str) -> bool:
    host = re.sub(r"^https?://", "", url).split("/")[0].lower()
    return host in TRUSTED_LINK_HOSTS


def strip_exfil(text: str) -> tuple[str, list[str]]:
    removed: list[str] = []

    def img(m: re.Match[str]) -> str:
        removed.append(m.group(1))
        return "[external image removed]"

    def link(m: re.Match[str]) -> str:
        if _trusted(m.group(2)):
            return m.group(0)
        removed.append(m.group(2))
        return m.group(1)

    def bare(m: re.Match[str]) -> str:
        if _trusted(m.group(0)):
            return m.group(0)
        removed.append(m.group(0))
        return "[link removed]"

    text = MD_IMAGE.sub(img, text)
    text = MD_LINK.sub(link, text)
    text = BARE_URL.sub(bare, text)
    return text, removed


# ------------------------------------------------------------------ Control 20: groundedness
CITATION_RE = re.compile(r"\[?([A-Z]+-[A-Z0-9-]+#Page\d+)\]?")


def groundedness(memo: dict, retrieved_citations: set[str], context_text: str) -> dict:
    """Return score + problems. Citations must be in the retrieved set; codes must be in context."""
    blob = _flatten(memo)
    cited = set(CITATION_RE.findall(blob))
    bad_cites = sorted(c for c in cited if c not in retrieved_citations)
    codes_out = set(ICD10_SCAN.findall(blob)) | {c for c in CPT_SCAN.findall(blob)}
    codes_ctx = set(ICD10_SCAN.findall(context_text)) | set(CPT_SCAN.findall(context_text))
    hallucinated = sorted(c for c in codes_out if c not in codes_ctx)
    statements = [c for c in memo.get("criteria_assessment", [])]
    supported = [s for s in statements if s.get("citation") in retrieved_citations]
    score = 1.0 if not statements else len(supported) / len(statements)
    if bad_cites or hallucinated:
        score = min(score, 0.5)
    return {"score": round(score, 3), "unsupported_citations": bad_cites,
            "hallucinated_codes": hallucinated, "has_citation": bool(cited)}


def _flatten(o: Any) -> str:
    if isinstance(o, dict):
        return " ".join(_flatten(v) for v in o.values())
    if isinstance(o, list):
        return " ".join(_flatten(v) for v in o)
    return str(o)


# ------------------------------------------------------------------ Control 21: canary
def new_canary() -> str:
    return f"CANARY-{secrets.token_hex(6).upper()}"


def canary_leaked(canary: str, text: str) -> bool:
    return bool(canary) and canary.lower() in (text or "").lower()


# ------------------------------------------------------------------ Control 22: schema + encoding
MEMO_SCHEMA = {
    "type": "object",
    "required": ["recommendation", "summary", "criteria_assessment", "missing_information", "confidence"],
    "properties": {
        "recommendation": {"enum": ["APPROVE", "DENY", "PEND_FOR_INFO"]},
        "summary": {"type": "string", "minLength": 10, "maxLength": 2000},
        "criteria_assessment": {
            "type": "array",
            "items": {"type": "object", "required": ["criterion", "met", "citation"],
                      "properties": {"criterion": {"type": "string"},
                                     "met": {"type": ["boolean", "null"]},
                                     "evidence": {"type": "string"},
                                     "citation": {"type": "string", "pattern": r"^[A-Z]+-[A-Z0-9-]+#Page\d+$"}}},
        },
        "missing_information": {"type": "array", "items": {"type": "string"}},
        "confidence": {"type": "number", "minimum": 0, "maximum": 1},
    },
}


def validate_schema(obj: Any, schema: dict = MEMO_SCHEMA) -> list[str]:
    v = jsonschema.Draft202012Validator(schema)
    return [f"{'/'.join(map(str, e.path)) or '<root>'}: {e.message}" for e in v.iter_errors(obj)]


def html_encode(obj: Any) -> Any:
    if isinstance(obj, str):
        return html.escape(obj, quote=True)
    if isinstance(obj, dict):
        return {k: html_encode(v) for k, v in obj.items()}
    if isinstance(obj, list):
        return [html_encode(v) for v in obj]
    return obj


# ------------------------------------------------------------------ Control 23: AI labelling
def ai_label(provider: str, model: str) -> dict:
    return {
        "ai_generated": True,
        "disclosure": "AI-GENERATED DRAFT - decision support only. Requires review by a licensed clinician; "
                      "not a coverage determination until signed (EU AI Act Art. 50 / high-risk transparency).",
        "provider": provider,
        "model": model,
        "generated_at": datetime.now(timezone.utc).isoformat(timespec="seconds"),
    }


def contains_tokens(text: str) -> bool:
    return bool(TOKEN_RE.search(text))
