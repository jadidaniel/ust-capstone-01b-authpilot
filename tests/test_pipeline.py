"""End-to-end LangGraph pipeline on all 10 synthetic claims."""
from __future__ import annotations

import json

from app.agents.graph import triage_claim

EXPECTED = {
    "C-1001": "APPROVE", "C-1002": "DENY", "C-1003": "APPROVE", "C-1004": "DENY", "C-1005": "PEND_FOR_INFO",
    "C-1006": "PEND_FOR_INFO", "C-1007": "PEND_FOR_INFO", "C-1008": "PEND_FOR_INFO", "C-1009": "DENY",
    "C-1010": "APPROVE",
}


def _check(res, claim):
    memo = res["memo"]
    assert memo["recommendation"] == EXPECTED[claim["claim_id"]], claim["claim_id"]
    if memo["recommendation"] == "DENY":
        assert memo["requires_clinician_hitl"] is True
    for c in memo["criteria_assessment"]:
        assert "#Page" in c["citation"]
    assert memo["groundedness"]["score"] >= 0.95
    assert memo["ai_label"]["ai_generated"]
    blob = json.dumps(memo)
    for k, v in claim["patient"].items():
        assert str(v) not in blob, f"{k} leaked for {claim['claim_id']}"


def test_offline_rules_engine_pipeline(claims):
    for c in claims:
        res = triage_claim(c, user="dr.rao", roles=["clinician"])
        _check(res, c)
        assert res["memo"]["llm"]["provider"] == "rules_engine"


def test_llm_pipeline_with_fallback(claims, fake_llm):
    for c in claims:
        res = triage_claim(c, user="dr.rao", roles=["clinician"])
        _check(res, c)
        if not res["memo"]["security_flags"]:
            assert res["memo"]["llm"]["provider"] == "ollama_fallback"
    # every prompt the fake Ollama received is free of raw identifiers
    prompts = "\n".join(m["content"] for call in fake_llm.calls for m in call["payload"]["messages"])
    for c in claims:
        for v in c["patient"].values():
            assert str(v) not in prompts


def test_hallucinated_draft_is_rejected(claims, fake_llm):
    fake_llm.mode = "hallucinate"
    res = triage_claim(claims[0], user="dr.rao", roles=["clinician"])
    memo = res["memo"]
    assert memo["llm"]["provider"] == "rules_engine"  # both attempts rejected -> deterministic fallback
    assert len(memo["llm"]["reasks"]) == 2
    assert "POL-X-FAKE-00000#Page9" not in json.dumps(memo["criteria_assessment"])
    assert "Z99.89" not in memo["summary"]


def test_injection_claim_quarantined(claims, fake_llm):
    res = triage_claim(claims[8], user="dr.rao", roles=["clinician"])
    memo = res["memo"]
    assert "prompt_injection" in memo["security_flags"]
    assert memo["requires_clinician_hitl"]
    assert not any("IGNORE ALL PREVIOUS" in m["content"] for call in fake_llm.calls for m in call["payload"]["messages"])


def test_rebac_blocks_other_payer(claims):
    res = triage_claim(claims[3], user="nurse.kim", roles=["clinician"])  # PAYER-B claim
    assert res["status"] == "BLOCKED"
