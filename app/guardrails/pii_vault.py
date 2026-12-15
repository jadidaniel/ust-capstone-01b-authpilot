"""Control 4 (L2) — PII & secret redaction with a reversible pseudonymisation vault.

Detects 17 entity types. Checksum-validated detectors (Luhn for cards, Verhoeff for
Aadhaar, ISO-7064 mod-97 for IBAN) keep false positives down. Each detected value is
replaced by a deterministic token like ``[[SSN_3f9a1c2b]]``; the original is stored
Fernet-encrypted in the vault and can be restored only by an authorised clinician
(see ``output_dlp.restore_for``).
"""
from __future__ import annotations

import base64
import hashlib
import hmac
import re
from dataclasses import dataclass
from datetime import date
from typing import Any

from cryptography.fernet import Fernet

from app import db
from app.config import get_settings

# ------------------------------------------------------------------ checksum helpers
_VERHOEFF_D = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 2, 3, 4, 0, 6, 7, 8, 9, 5], [2, 3, 4, 0, 1, 7, 8, 9, 5, 6],
    [3, 4, 0, 1, 2, 8, 9, 5, 6, 7], [4, 0, 1, 2, 3, 9, 5, 6, 7, 8], [5, 9, 8, 7, 6, 0, 4, 3, 2, 1],
    [6, 5, 9, 8, 7, 1, 0, 4, 3, 2], [7, 6, 5, 9, 8, 2, 1, 0, 4, 3], [8, 7, 6, 5, 9, 3, 2, 1, 0, 4],
    [9, 8, 7, 6, 5, 4, 3, 2, 1, 0],
]
_VERHOEFF_P = [
    [0, 1, 2, 3, 4, 5, 6, 7, 8, 9], [1, 5, 7, 6, 2, 8, 3, 0, 9, 4], [5, 8, 0, 3, 7, 9, 6, 1, 4, 2],
    [8, 9, 1, 6, 0, 4, 3, 5, 2, 7], [9, 4, 5, 3, 1, 2, 6, 8, 7, 0], [4, 2, 8, 6, 5, 7, 3, 9, 0, 1],
    [2, 7, 9, 3, 8, 0, 6, 4, 1, 5], [7, 0, 4, 6, 9, 1, 3, 2, 5, 8],
]
_VERHOEFF_INV = [0, 4, 3, 2, 1, 5, 6, 7, 8, 9]


def verhoeff_valid(num: str) -> bool:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[i % 8][int(ch)]]
    return c == 0


def verhoeff_generate(num: str) -> str:
    c = 0
    for i, ch in enumerate(reversed(num)):
        c = _VERHOEFF_D[c][_VERHOEFF_P[(i + 1) % 8][int(ch)]]
    return str(_VERHOEFF_INV[c])


def luhn_valid(num: str) -> bool:
    digits = [int(d) for d in num if d.isdigit()]
    if len(digits) < 13:
        return False
    total = 0
    for i, d in enumerate(reversed(digits)):
        if i % 2 == 1:
            d *= 2
            if d > 9:
                d -= 9
        total += d
    return total % 10 == 0


def iban_valid(raw: str) -> bool:
    s = raw.replace(" ", "").upper()
    if len(s) < 15 or len(s) > 34:
        return False
    rearranged = s[4:] + s[:4]
    digits = "".join(str(int(ch, 36)) for ch in rearranged)
    return int(digits) % 97 == 1


# ------------------------------------------------------------------ detectors
@dataclass
class Entity:
    type: str
    start: int
    end: int
    value: str


_STREET = r"(?:Ave|Avenue|St|Street|Rd|Road|Blvd|Boulevard|Lane|Ln|Court|Ct|Parkway|Pkwy|Row|Terrace|Drive|Dr|Way|Nagar|Place|Pl)"

# (type, regex, validator or None). Order matters: more specific first.
_PATTERNS: list[tuple[str, re.Pattern[str], Any]] = [
    ("API_KEY", re.compile(r"\b(?:sk-ant-[A-Za-z0-9_\-]{10,}|sk-[A-Za-z0-9]{20,}|ghp_[A-Za-z0-9]{20,}|xox[bap]-[A-Za-z0-9-]{10,})"), None),
    ("AWS_KEY", re.compile(r"\b(?:AKIA|ASIA)[A-Z0-9]{16}\b"), None),
    ("JWT", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), None),
    ("EMAIL", re.compile(r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b"), None),
    ("IBAN", re.compile(r"\b[A-Z]{2}\d{2}(?:\s?[A-Z0-9]{4}){2,7}(?:\s?[A-Z0-9]{1,4})?\b"), iban_valid),
    ("CREDIT_CARD", re.compile(r"\b(?:\d[ -]?){13,19}\b"), luhn_valid),
    ("AADHAAR", re.compile(r"\b[2-9]\d{3}\s?\d{4}\s?\d{4}\b"), lambda v: verhoeff_valid(v.replace(" ", ""))),
    ("PAN", re.compile(r"\b[A-Z]{5}\d{4}[A-Z]\b"), None),
    ("MEDICARE_MBI", re.compile(r"\b[1-9][AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y][AC-HJKMNP-RT-Y0-9]\d[AC-HJKMNP-RT-Y]{2}\d{2}\b"), None),
    ("MRN", re.compile(r"\bMRN[-:\s#]*[A-Z0-9-]{4,}\b", re.I), None),
    ("SSN", re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"), None),
    ("PASSPORT", re.compile(r"\b(?:passport(?:\s*(?:no|number|#))?[:\s]*)([A-Z][0-9]{7,8})\b", re.I), None),
    ("PHONE", re.compile(r"(?:\+91[\s-]?\d{5}[\s-]?\d{5})|(?:\+?1[\s.-]?)?(?:\(\d{3}\)\s?|\b\d{3}[\s.-])\d{3}[\s.-]\d{4}\b"), None),
    ("DOB", re.compile(r"(?:\bDOB\b|date of birth|born(?: on)?)[\s:()]*(\d{4}-\d{2}-\d{2}|\d{1,2}/\d{1,2}/\d{2,4})", re.I), None),
    ("IP_ADDRESS", re.compile(r"\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b"), None),
    ("ADDRESS", re.compile(rf"\b\d{{1,5}}\s+(?:[A-Z][a-z]+\s){{1,3}}{_STREET}\b\.?"), None),
    ("PERSON_NAME", re.compile(r"\b(?:Mr|Mrs|Ms|Miss|Mx)\.?\s+[A-Z][a-z]+(?:[-\s][A-Z][a-z]+)?"), None),
]

ENTITY_TYPES = sorted({p[0] for p in _PATTERNS})
TOKEN_RE = re.compile(r"\[\[([A-Z_]+)_([0-9a-f]{8})\]\]")


def detect(text: str) -> list[Entity]:
    """Return non-overlapping PII/secret entities found in ``text``."""
    if not text:
        return []
    found: list[Entity] = []
    taken: list[tuple[int, int]] = []
    for etype, rx, validator in _PATTERNS:
        for m in rx.finditer(text):
            # group(1) when the pattern captures only the sensitive part (DOB, passport)
            start, end = (m.start(1), m.end(1)) if m.lastindex else (m.start(), m.end())
            value = text[start:end]
            stripped = value.rstrip(" -")
            end -= len(value) - len(stripped)
            value = stripped
            if TOKEN_RE.fullmatch(value) or "[[" in value:
                continue
            if validator and not validator(value):
                continue
            if any(s < end and start < e for s, e in taken):
                continue
            taken.append((start, end))
            found.append(Entity(etype, start, end, value))
    return sorted(found, key=lambda e: e.start)


# ------------------------------------------------------------------ vault
class PIIVault:
    def __init__(self) -> None:
        s = get_settings()
        key = s.pii_vault_key.strip()
        if not key:
            key_file = s.data_dir / ".vault_key"
            if key_file.exists():
                key = key_file.read_text().strip()
            else:
                key = Fernet.generate_key().decode()
                key_file.parent.mkdir(parents=True, exist_ok=True)
                key_file.write_text(key)
        self._fernet = Fernet(key.encode())
        self._hmac_key = hashlib.sha256(b"token-salt:" + key.encode()).digest()

    # deterministic so the same value always maps to the same token
    def _token(self, etype: str, value: str) -> str:
        digest = hmac.new(self._hmac_key, f"{etype}:{value}".encode(), hashlib.sha256).hexdigest()[:8]
        return f"[[{etype}_{digest}]]"

    def subject_id_for(self, mrn: str) -> str:
        return "PT-" + hmac.new(self._hmac_key, mrn.encode(), hashlib.sha256).hexdigest()[:10]

    def store(self, etype: str, value: str, subject_id: str | None) -> str:
        token = self._token(etype, value)
        ct = self._fernet.encrypt(value.encode()).decode()
        with db.connect() as c:
            c.execute(
                "INSERT INTO pii_vault(token,entity_type,ciphertext,subject_id,created_at) VALUES(?,?,?,?,?) "
                "ON CONFLICT(token) DO NOTHING",
                (token, etype, ct, subject_id, db.now_iso()),
            )
        return token

    def mask_text(self, text: str, subject_id: str | None = None,
                  known: dict[str, str] | None = None) -> tuple[str, list[dict]]:
        """Replace known structured values first (exact match), then regex detections."""
        findings: list[dict] = []
        out = text or ""
        for etype, value in sorted((known or {}).items(), key=lambda kv: -len(str(kv[1] or ""))):
            if not value:
                continue
            value = str(value)
            variants = {value}
            if etype == "PERSON_NAME":
                variants |= {p for p in re.split(r"[\s-]+", value) if len(p) > 2}
            for v in sorted(variants, key=len, reverse=True):
                if v in out:
                    tok = self.store(etype if v == value else "PERSON_NAME", v, subject_id)
                    out = re.sub(rf"(?<![\w\[]){re.escape(v)}(?![\w\]])", tok, out)
                    findings.append({"type": etype, "token": tok})
        for ent in reversed(detect(out)):
            tok = self.store(ent.type, ent.value, subject_id)
            out = out[: ent.start] + tok + out[ent.end:]
            findings.append({"type": ent.type, "token": tok})
        return out, findings

    def anonymize_claim(self, claim: dict[str, Any]) -> tuple[dict[str, Any], list[dict]]:
        """Return a de-identified copy of a claim bundle that is safe to send to an LLM."""
        patient = claim.get("patient", {}) or {}
        mrn = str(patient.get("mrn") or claim.get("claim_id"))
        subject = self.subject_id_for(mrn)
        field_types = {"name": "PERSON_NAME", "mrn": "MRN", "dob": "DOB", "ssn": "SSN", "aadhaar": "AADHAAR",
                       "pan": "PAN", "phone": "PHONE", "email": "EMAIL", "address": "ADDRESS",
                       "card_on_file": "CREDIT_CARD", "passport": "PASSPORT"}
        known = {field_types[k]: str(v) for k, v in patient.items() if k in field_types and v}
        findings: list[dict] = []
        for k, v in patient.items():
            if k in field_types and v:
                findings.append({"type": field_types[k], "token": self.store(field_types[k], str(v), subject)})
        notes, note_findings = self.mask_text(claim.get("clinical_notes", ""), subject, known)
        findings.extend(note_findings)
        anon = {
            "claim_id": claim.get("claim_id"),
            "payer_id": claim.get("payer_id"),
            "plan_tier": claim.get("plan_tier"),
            "urgency": claim.get("urgency", "routine"),
            "patient_token": subject,
            "age_band": _age_band(patient.get("dob")),
            "provider_npi": (claim.get("provider") or {}).get("npi"),
            "diagnosis_codes": list(claim.get("diagnosis_codes") or []),
            "procedure_codes": list(claim.get("procedure_codes") or []),
            "clinical_facts": claim.get("clinical_facts") or {},
            "clinical_notes": notes,
        }
        return anon, findings

    def reveal(self, token: str) -> str | None:
        with db.connect() as c:
            r = c.execute("SELECT ciphertext FROM pii_vault WHERE token=?", (token,)).fetchone()
        return self._fernet.decrypt(r["ciphertext"].encode()).decode() if r else None

    def detokenize(self, text: str) -> str:
        def sub(m: re.Match[str]) -> str:
            return self.reveal(m.group(0)) or m.group(0)
        return TOKEN_RE.sub(sub, text)

    def erase_subject(self, subject_id: str) -> int:
        with db.connect() as c:
            return c.execute("DELETE FROM pii_vault WHERE subject_id=?", (subject_id,)).rowcount


def _age_band(dob: str | None) -> str | None:
    if not dob:
        return None
    try:
        y, m, d = (int(x) for x in dob.split("-"))
        today = date.today()
        age = today.year - y - ((today.month, today.day) < (m, d))
    except Exception:  # noqa: BLE001
        return None
    lo = (age // 10) * 10
    return "90+" if age >= 90 else f"{lo}-{lo + 9}"


_vault: PIIVault | None = None


def get_vault() -> PIIVault:
    global _vault
    if _vault is None:
        _vault = PIIVault()
    return _vault


def reset_vault() -> None:
    global _vault
    _vault = None


def b64(s: str) -> str:  # small helper used by red-team tests
    return base64.b64encode(s.encode()).decode()
