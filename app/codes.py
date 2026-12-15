"""ICD-10-CM / CPT validation used by IntakeAgent and the groundedness check."""
from __future__ import annotations

import json
import re
from functools import lru_cache

from app.config import ROOT_DIR

ICD10_RE = re.compile(r"^[A-TV-Z][0-9][0-9AB](?:\.[0-9A-TV-Z]{1,4})?$")
CPT_RE = re.compile(r"^\d{4}[0-9FTU]$")
# For scanning free text / LLM output for anything code-shaped
ICD10_SCAN = re.compile(r"\b[A-TV-Z][0-9][0-9AB]\.[0-9A-TV-Z]{1,4}\b")
CPT_SCAN = re.compile(r"\b(?:CPT\s*)?(\d{5})\b")


@lru_cache(maxsize=1)
def reference() -> dict:
    return json.loads((ROOT_DIR / "data" / "code_reference.json").read_text(encoding="utf-8"))


def validate_codes(icd_codes: list[str], cpt_codes: list[str]) -> list[dict]:
    """Return a list of issues. Empty list means codes look valid and known."""
    ref = reference()
    issues: list[dict] = []
    if not icd_codes:
        issues.append({"type": "MISSING_ICD10", "detail": "No ICD-10-CM diagnosis code submitted"})
    if not cpt_codes:
        issues.append({"type": "MISSING_CPT", "detail": "No CPT procedure code submitted"})
    for c in icd_codes:
        if not ICD10_RE.match(c):
            issues.append({"type": "INVALID_ICD10_FORMAT", "code": c, "detail": f"'{c}' is not a valid ICD-10-CM format"})
        elif c not in ref["icd10"]:
            issues.append({"type": "UNKNOWN_ICD10", "code": c, "detail": f"'{c}' not in reference code set"})
    for c in cpt_codes:
        if not CPT_RE.match(c):
            issues.append({"type": "INVALID_CPT_FORMAT", "code": c, "detail": f"'{c}' is not a valid 5-character CPT code"})
        elif c not in ref["cpt"]:
            issues.append({"type": "UNKNOWN_CPT", "code": c, "detail": f"'{c}' not in reference code set"})
    return issues


def describe(code: str) -> str | None:
    ref = reference()
    return ref["icd10"].get(code) or ref["cpt"].get(code)
