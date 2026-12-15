"""FHIR R4 adapter: synthetic FHIR fixtures <-> internal claim bundle.

A prior-auth request arrives as a FHIR ``Bundle`` holding ``Patient``, ``Coverage`` and
``Claim`` (use = "preauthorization"). ``fhir_to_claim`` flattens it into the internal
shape used by the agents. ``claim_to_fhir`` builds the fixtures in ``data/fhir/``.
"""
from __future__ import annotations

from typing import Any

ICD10 = "http://hl7.org/fhir/sid/icd-10-cm"
CPT = "http://www.ama-assn.org/go/cpt"
NPI = "http://hl7.org/fhir/sid/us-npi"
SYS = {
    "mrn": "urn:synthetic:mrn",
    "ssn": "http://hl7.org/fhir/sid/us-ssn",
    "aadhaar": "https://uidai.gov.in/aadhaar",
    "pan": "https://incometaxindia.gov.in/pan",
    "card_on_file": "urn:synthetic:payment-card",
    "passport": "urn:synthetic:passport",
}
FACT_SYSTEM = "urn:authpilot:clinical-fact"


def _fact_value(v: Any) -> dict:
    if v is None:
        return {"valueString": "unknown"}
    if isinstance(v, bool):
        return {"valueBoolean": v}
    if isinstance(v, (int, float)):
        return {"valueQuantity": {"value": v}}
    if isinstance(v, list):
        return {"valueString": "list:" + "|".join(map(str, v))}
    return {"valueString": str(v)}


def _fact_parse(info: dict) -> Any:
    if "valueBoolean" in info:
        return info["valueBoolean"]
    if "valueQuantity" in info:
        return info["valueQuantity"]["value"]
    s = info.get("valueString", "")
    if s == "unknown":
        return None
    if s.startswith("list:"):
        return [x for x in s[5:].split("|") if x]
    return s


def claim_to_fhir(claim: dict) -> dict:
    p = claim["patient"]
    given, _, family = p["name"].partition(" ")
    patient = {
        "resourceType": "Patient", "id": f"pat-{claim['claim_id']}",
        "identifier": [{"system": SYS[k], "value": str(p[k])} for k in SYS if p.get(k)],
        "name": [{"text": p["name"], "given": [given], "family": family or given}],
        "birthDate": p.get("dob"),
        "telecom": [t for t in ({"system": "phone", "value": p.get("phone")},
                                {"system": "email", "value": p.get("email")}) if t["value"]],
        "address": [{"text": p["address"]}] if p.get("address") else [],
        "meta": {"tag": [{"code": "SYNTHETIC", "display": "Synthetic test data - not a real patient"}]},
    }
    coverage = {
        "resourceType": "Coverage", "id": f"cov-{claim['claim_id']}", "status": "active",
        "beneficiary": {"reference": f"Patient/{patient['id']}"},
        "payor": [{"identifier": {"value": claim["payer_id"]}}],
        "class": [{"type": {"text": "plan"}, "value": claim["plan_tier"]}],
    }
    infos = [{"sequence": 1, "category": {"text": "clinical-notes"}, "valueString": claim.get("clinical_notes", "")}]
    for i, (k, v) in enumerate((claim.get("clinical_facts") or {}).items(), start=2):
        infos.append({"sequence": i, "category": {"text": "clinical-fact"},
                      "code": {"coding": [{"system": FACT_SYSTEM, "code": k}]}, **_fact_value(v)})
    fhir_claim = {
        "resourceType": "Claim", "id": claim["claim_id"], "status": "active", "use": "preauthorization",
        "type": {"coding": [{"system": "http://terminology.hl7.org/CodeSystem/claim-type", "code": "professional"}]},
        "patient": {"reference": f"Patient/{patient['id']}"},
        "provider": {"identifier": {"system": NPI, "value": claim["provider"]["npi"]},
                     "display": claim["provider"].get("name")},
        "priority": {"coding": [{"code": "stat" if claim.get("urgency") == "urgent" else "normal"}]},
        "insurance": [{"sequence": 1, "focal": True, "coverage": {"reference": f"Coverage/{coverage['id']}"}}],
        "diagnosis": [{"sequence": i + 1, "diagnosisCodeableConcept": {"coding": [{"system": ICD10, "code": c}]}}
                      for i, c in enumerate(claim.get("diagnosis_codes", []))],
        "item": [{"sequence": i + 1, "productOrService": {"coding": [{"system": CPT, "code": c}]}}
                 for i, c in enumerate(claim.get("procedure_codes", []))],
        "supportingInfo": infos,
    }
    return {"resourceType": "Bundle", "type": "collection", "id": f"bundle-{claim['claim_id']}",
            "entry": [{"resource": r} for r in (patient, coverage, fhir_claim)]}


def is_fhir_bundle(obj: dict) -> bool:
    return isinstance(obj, dict) and obj.get("resourceType") == "Bundle"


def fhir_to_claim(bundle: dict) -> dict:
    res = {e["resource"]["resourceType"]: e["resource"] for e in bundle.get("entry", []) if "resource" in e}
    pat, cov, clm = res.get("Patient", {}), res.get("Coverage", {}), res.get("Claim", {})
    if not clm:
        raise ValueError("FHIR Bundle has no Claim resource")
    patient: dict[str, Any] = {k: next((i["value"] for i in pat.get("identifier", []) if i.get("system") == sys_), None)
                               for k, sys_ in SYS.items()}
    patient = {k: v for k, v in patient.items() if v}
    if pat.get("name"):
        patient["name"] = pat["name"][0].get("text") or " ".join(pat["name"][0].get("given", []) + [pat["name"][0].get("family", "")])
    if pat.get("birthDate"):
        patient["dob"] = pat["birthDate"]
    for t in pat.get("telecom", []):
        patient[t["system"]] = t["value"]
    if pat.get("address"):
        patient["address"] = pat["address"][0].get("text")
    notes, facts = "", {}
    for info in clm.get("supportingInfo", []):
        if info.get("category", {}).get("text") == "clinical-notes":
            notes = info.get("valueString", "")
        elif info.get("category", {}).get("text") == "clinical-fact":
            facts[info["code"]["coding"][0]["code"]] = _fact_parse(info)
    prio = (clm.get("priority", {}).get("coding") or [{}])[0].get("code")
    return {
        "claim_id": clm.get("id"),
        "payer_id": (cov.get("payor") or [{}])[0].get("identifier", {}).get("value"),
        "plan_tier": next((c["value"] for c in cov.get("class", []) if c.get("type", {}).get("text") == "plan"), None),
        "urgency": "urgent" if prio == "stat" else "routine",
        "patient": patient,
        "provider": {"npi": clm.get("provider", {}).get("identifier", {}).get("value"),
                     "name": clm.get("provider", {}).get("display")},
        "diagnosis_codes": [d["diagnosisCodeableConcept"]["coding"][0]["code"] for d in clm.get("diagnosis", [])],
        "procedure_codes": [i["productOrService"]["coding"][0]["code"] for i in clm.get("item", [])],
        "clinical_facts": facts,
        "clinical_notes": notes,
        "source_format": "FHIR-R4",
    }
