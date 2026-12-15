"""IntakeValidatorAgent — validates the claim bundle, redacts PHI into the vault, checks
ICD-10/CPT codes, runs the L2 input rails on free-text notes and assigns triage urgency.

Nothing downstream of this agent ever sees raw PHI.
"""
from __future__ import annotations

import json
import re
from typing import Any

from app.codes import validate_codes
from app.guardrails import audit, input_rails, rebac, tool_policy
from app.guardrails.pii_vault import get_vault
from app.llm_router import LLMUnavailable, call_llm

REQUIRED_FIELDS = ["claim_id", "payer_id", "plan_tier", "patient", "procedure_codes"]
WEEKS_RE = re.compile(r"(\d+|one|two|three|four|five|six|seven|eight|nine|ten|eleven|twelve|thirty)\s+weeks?\s+(?:of\s+)?"
                      r"(?:pt|physical therapy|conservative|therapy|non-operative)", re.I)
WORDS = {"one": 1, "two": 2, "three": 3, "four": 4, "five": 5, "six": 6, "seven": 7, "eight": 8, "nine": 9,
         "ten": 10, "eleven": 11, "twelve": 12, "thirty": 30}

FACT_EXTRACT_SYSTEM = (
    "You extract structured clinical facts from de-identified prior-authorization notes. "
    "Return ONLY JSON with keys: conservative_therapy_weeks (int|null), prior_imaging (list of 'xray'|'mri'|'ct'), "
    "red_flags (list of strings), bmi (number|null), kellgren_lawrence_grade (int|null). "
    "Use null when a value is not explicitly stated. Never guess."
)


def _regex_facts(notes: str) -> dict[str, Any]:
    facts: dict[str, Any] = {}
    m = WEEKS_RE.search(notes)
    if m:
        v = m.group(1).lower()
        facts["conservative_therapy_weeks"] = int(v) if v.isdigit() else WORDS.get(v)
    if re.search(r"\bx-?ray|radiograph", notes, re.I):
        facts["prior_imaging"] = ["xray"]
    return facts


def fill_missing_facts(anon: dict, principal: str, security_flags: list[str]) -> dict:
    """Use the fast local/remote model to fill gaps in structured facts. Never runs on
    notes that tripped the injection classifier."""
    from app.agents.rules_engine import find_policy

    facts = dict(anon.get("clinical_facts") or {})
    pol = find_policy(anon["payer_id"], anon.get("procedure_codes", []))
    needed = {c["fact"] for c in pol[1]["criteria"]} if pol else set()
    wanted = [k for k in ("conservative_therapy_weeks", "prior_imaging") if k in needed and k not in facts]
    if not wanted or security_flags:
        return facts
    regex = _regex_facts(anon["clinical_notes"])
    if all(k in regex for k in wanted):
        facts.update({k: regex[k] for k in wanted})
        return facts
    try:
        res = call_llm(FACT_EXTRACT_SYSTEM, input_rails.spotlight("clinical_notes", anon["clinical_notes"]),
                       max_tokens=300, task="fast", principal=principal, json_mode=True)
        llm = json.loads(res["text"][res["text"].find("{"): res["text"].rfind("}") + 1])
    except (LLMUnavailable, ValueError, KeyError):
        llm = {}
    except Exception:  # noqa: BLE001 - extraction is best effort
        llm = {}
    for k in wanted:
        # regex evidence wins over model output; model only fills what regex could not find
        if k in regex:
            facts[k] = regex[k]
        elif llm.get(k) is not None:
            facts[k] = llm[k]
    return facts


def run_intake(raw_claim: dict, *, user: str, roles: list[str]) -> dict[str, Any]:
    from app.fhir import fhir_to_claim, is_fhir_bundle

    if is_fhir_bundle(raw_claim):
        raw_claim = fhir_to_claim(raw_claim)
    with audit.span("agent.intake", claim_id=raw_claim.get("claim_id"), user=user):
        missing = [f for f in REQUIRED_FIELDS if not raw_claim.get(f)]
        if missing:
            return {"blocked": True, "block_reason": f"Claim bundle missing fields: {missing}"}
        payer = raw_claim["payer_id"]
        tool_policy.authorize(roles, "triage.run")
        if not rebac.check(user, "viewer", f"payer:{payer}"):
            audit.security_event("L3-REBAC-DENY", "User not authorised for payer", "high", layer="L3", control=9,
                                 principal=user, action="blocked", details={"payer_id": payer})
            return {"blocked": True, "block_reason": f"Not authorised for payer {payer}"}

        anon, findings = get_vault().anonymize_claim(raw_claim)
        security_flags: list[str] = []

        rails = input_rails.check_input(anon["clinical_notes"], free_text_question=False)
        if not rails.allowed:
            security_flags = sorted({v["rule"] for v in rails.violations})
            audit.security_event("L2-INPUT-RAIL", "Clinical notes tripped input rails", "high", layer="L2",
                                 control=5, principal=user, action="quarantined",
                                 details={"claim_id": anon["claim_id"], "violations": rails.violations})
            # quarantine: keep only sentences that did not trip any rail
            sentences = re.split(r"(?<=[.!?])\s+", anon["clinical_notes"])
            anon["clinical_notes"] = " ".join(s for s in sentences if input_rails.check_input(s, free_text_question=False).allowed
                                              and "](" not in s) + " [content quarantined by security rails]"

        anon["clinical_facts"] = fill_missing_facts(anon, user, security_flags)
        code_issues = validate_codes(anon["diagnosis_codes"], anon["procedure_codes"])
        urgency = "expedited" if anon.get("urgency") == "urgent" or (anon["clinical_facts"].get("red_flags")) else "standard"

        audit.security_event("L2-PII-VAULT", "PHI tokenised at intake", "info", layer="L2", control=4,
                             principal=user, action="masked",
                             details={"claim_id": anon["claim_id"], "entity_types": sorted({f["type"] for f in findings})})
        return {
            "blocked": False,
            "anon_claim": anon,
            "phi_entities_masked": len(findings),
            "code_issues": code_issues,
            "security_flags": security_flags,
            "triage": {"urgency": urgency, "cpt": anon["procedure_codes"], "icd10": anon["diagnosis_codes"],
                       "plan_tier": anon["plan_tier"], "payer_id": payer},
        }
