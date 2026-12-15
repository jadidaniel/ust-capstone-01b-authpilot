"""Spec items beyond the 24 controls: FHIR fixtures, TPM cap, latency-spike breaker, Slack escalation, KPIs."""
from __future__ import annotations

import json
import time
from pathlib import Path

import httpx
import pytest

from app import llm_router, notify
from app.agents.graph import triage_claim
from app.config import ROOT_DIR, reload_settings
from app.fhir import claim_to_fhir, fhir_to_claim
from app.guardrails import gateway


def test_fhir_fixtures_roundtrip_and_triage(claims):
    for c in claims:
        bundle = json.loads((ROOT_DIR / "data" / "fhir" / f"{c['claim_id']}.bundle.json").read_text())
        assert bundle["resourceType"] == "Bundle"
        back = fhir_to_claim(bundle)
        back.pop("source_format")
        assert back == c
    res = triage_claim(claim_to_fhir(claims[1]), user="dr.rao", roles=["clinician"])
    assert res["memo"]["recommendation"] == "DENY" and res["memo"]["requires_clinician_hitl"]
    assert res["processing_ms"] >= 0


def test_sample_claim_file_exists():
    single = json.loads((ROOT_DIR / "data" / "sample_claim.json").read_text())
    assert single["claim_id"] == "C-1001"


def test_tpm_cap():
    gateway.check_tpm("tpm-test", 600, limit=1000)
    with pytest.raises(gateway.RateLimitError):
        gateway.check_tpm("tpm-test", 600, limit=1000)


def test_latency_spike_trips_breaker(fake_llm, monkeypatch):
    monkeypatch.setenv("LATENCY_SPIKE_SECONDS", "0.01")
    reload_settings()
    llm_router.reset_breaker()

    def slow_claude(system, user, max_tokens, temperature):
        time.sleep(0.05)
        return {"provider": "claude", "model": "m", "text": "ok", "input_tokens": 1, "output_tokens": 1}

    monkeypatch.setattr(llm_router, "_call_claude", slow_claude)
    for _ in range(3):
        assert llm_router.call_llm("s", "policy question", principal="lat")["provider"] == "claude"
    assert llm_router.breaker().state == "open"
    assert llm_router.call_llm("s", "policy question", principal="lat")["provider"] == "ollama_fallback"


def test_slack_escalation_sends_masked_text(monkeypatch, claims):
    monkeypatch.setenv("SLACK_WEBHOOK_URL", "https://hooks.slack.com/services/T/B/X")
    reload_settings()
    sent = {}

    def fake_post(url, json=None, timeout=None):  # noqa: A002
        sent.update(json)
        return httpx.Response(200, request=httpx.Request("POST", url))

    monkeypatch.setattr(notify.httpx, "post", fake_post)
    res = triage_claim(claims[3], user="dr.rao", roles=["clinician"])  # DENY
    assert res["escalated_to_slack"] and "Hollis" not in sent["text"] and "PT-" in sent["text"]
    monkeypatch.undo()
    reload_settings()


def test_kpis_endpoint():
    from fastapi.testclient import TestClient

    from app.main import app
    with TestClient(app) as c:
        tok = c.post("/auth/dev-token", json={"username": "dr.rao"}).json()["access_token"]
        h = {"Authorization": f"Bearer {tok}"}
        c.post("/api/v1/triage/C-1002", headers=h)
        k = c.get("/api/v1/kpis", headers=h).json()
        assert k["determinations"] >= 1 and k["denials_with_hitl_pct"] == 100.0 and k["hallucinated_codes"] == 0


def test_fhir_seed_bundles_load_and_triage():
    """data/fhir_seed/ bundles are seeded next to the JSON claims and go through the same pipeline."""
    from app.sample_data import fhir_seed_claims, seed_claims

    fhir = fhir_seed_claims()
    claims, by_source = seed_claims()
    assert by_source["json"] == 10 and by_source["fhir"] == len(fhir) >= 3
    assert all(c["source_format"] == "FHIR-R4" for c in fhir)
    assert len({c["claim_id"] for c in claims}) == len(claims)  # no ID overlaps between the two formats
    expected = {"C-4001": "APPROVE", "C-4002": "DENY", "C-4003": "APPROVE"}
    for c in fhir:
        if c["claim_id"] in expected:
            memo = triage_claim(c, user="dr.rao", roles=["clinician"])["memo"]
            assert memo["recommendation"] == expected[c["claim_id"]], (c["claim_id"], memo["recommendation"])
