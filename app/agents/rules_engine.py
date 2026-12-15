"""Deterministic medical-necessity checker.

It evaluates the machine-readable criteria in ``data/payer_policies/criteria.json``
against the claim's clinical facts. It is used (1) as the cross-check for the LLM draft
and (2) as the drafter of last resort when both Claude and Ollama are unavailable, so
the pipeline always produces a grounded, cited memo.
"""
from __future__ import annotations

import json
import operator
from functools import lru_cache
from typing import Any

from app.config import get_settings

OPS = {">=": operator.ge, ">": operator.gt, "<": operator.lt, "<=": operator.le, "==": operator.eq}


@lru_cache(maxsize=1)
def criteria_catalog() -> dict[str, Any]:
    raw = json.loads((get_settings().policy_dir / "criteria.json").read_text(encoding="utf-8"))
    return {k: v for k, v in raw.items() if not k.startswith("_")}


def find_policy(payer_id: str, cpt_codes: list[str]) -> tuple[str, dict] | None:
    for doc_id, pol in criteria_catalog().items():
        if pol["payer_id"] == payer_id and any(c in pol["cpt"] for c in cpt_codes):
            return doc_id, pol
    return None


def _eval(op: str, actual: Any, expected: Any) -> bool | None:
    if actual is None:
        return None
    if op == "contains":
        return expected in (actual or [])
    if op == "nonempty":
        return bool(actual)
    try:
        return bool(OPS[op](actual, expected))
    except TypeError:
        return None


def evaluate(anon_claim: dict, code_issues: list[dict]) -> dict[str, Any]:
    facts = anon_claim.get("clinical_facts") or {}
    cpts, icds = anon_claim.get("procedure_codes", []), anon_claim.get("diagnosis_codes", [])
    found = find_policy(anon_claim["payer_id"], cpts)
    result: dict[str, Any] = {"policy_doc_id": None, "recommendation": "PEND_FOR_INFO", "criteria_assessment": [],
                              "missing_information": [], "reasons": [], "complete_facts": False}
    blocking_code_issue = [i for i in code_issues if i["type"].startswith(("MISSING", "INVALID", "UNKNOWN"))]
    for i in blocking_code_issue:
        result["missing_information"].append(i["detail"])
    if not found:
        result["reasons"].append(f"No {anon_claim['payer_id']} medical policy found for CPT {', '.join(cpts) or 'n/a'}; "
                                 "route to medical director review")
        result["missing_information"].append("Applicable payer medical policy")
        return result
    doc_id, pol = found
    result["policy_doc_id"] = doc_id

    if anon_claim.get("plan_tier") not in pol["plan_tiers"]:
        result["criteria_assessment"].append({"criterion": f"Plan tier {anon_claim.get('plan_tier')} covered",
                                              "met": False, "evidence": "Plan tier not listed in policy",
                                              "citation": pol["icd_citation"]})
        result["recommendation"] = "DENY"
        result["reasons"].append("Plan tier not covered")
        return result

    if blocking_code_issue:
        result["reasons"].append("Claim codes missing or malformed; cannot assess medical necessity")
        return result

    icd_ok = any(c in pol["covered_icd10"] for c in icds)
    result["criteria_assessment"].append({
        "criterion": "Covered ICD-10-CM diagnosis submitted", "met": icd_ok,
        "evidence": f"Submitted: {', '.join(icds)}", "citation": pol["icd_citation"]})

    bypass = pol.get("bypass")
    bypass_met = bool(bypass and _eval(bypass["op"], facts.get(bypass["fact"]), None))
    if bypass_met:
        result["criteria_assessment"].append({
            "criterion": bypass["text"], "met": True,
            "evidence": f"Documented: {', '.join(facts.get(bypass['fact']) or [])}", "citation": bypass["citation"]})

    statuses = []
    for cr in pol["criteria"]:
        actual = facts.get(cr["fact"])
        met = _eval(cr["op"], actual, cr["value"])
        if bypass_met and met is not True:
            continue  # red-flag bypass waives conservative-care criteria
        statuses.append(met)
        evidence = "Not documented" if actual is None else f"{cr['fact'].replace('_', ' ')} = {actual}"
        result["criteria_assessment"].append({"criterion": f"Criterion {cr['id']}: {cr['text']}", "met": met,
                                              "evidence": evidence, "citation": cr["citation"]})
        if met is None:
            result["missing_information"].append(f"{cr['text']} (Criterion {cr['id']})")

    result["complete_facts"] = None not in statuses
    if not icd_ok:
        result["recommendation"] = "DENY"
        result["reasons"].append("Diagnosis not covered by policy")
    elif bypass_met:
        result["recommendation"] = "APPROVE"
        result["reasons"].append("Red-flag bypass criteria met")
    elif pol["logic"] == "ANY":
        result["recommendation"] = ("APPROVE" if True in statuses else
                                    "PEND_FOR_INFO" if None in statuses else "DENY")
    else:
        result["recommendation"] = ("DENY" if False in statuses else
                                    "PEND_FOR_INFO" if None in statuses else "APPROVE")
    return result
