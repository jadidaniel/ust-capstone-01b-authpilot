"""LLM router: .env config, Claude -> Ollama failover, model selection, rules-engine last resort."""
from __future__ import annotations

import pytest

from app import llm_router
from app.config import reload_settings


def test_settings_come_from_env(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_MODEL", "claude-test-model")
    monkeypatch.setenv("ANTHROPIC_BASE_URL", "https://llmproxy.example.test")
    monkeypatch.setenv("OLLAMA_FAST_MODEL", "fast:1b")
    monkeypatch.setenv("OLLAMA_REASONING_MODEL", "reason:27b")
    s = reload_settings()
    assert s.anthropic_model == "claude-test-model"
    assert "llmproxy.example.test" in s.egress_allowlist  # LLM host auto-allowlisted
    assert s.ollama_chat_url.endswith("/api/chat")
    assert llm_router._ollama_model("fast")[0] == "fast:1b"
    assert llm_router._ollama_model("reasoning")[0] == "reason:27b"
    monkeypatch.undo()
    reload_settings()


def test_placeholder_key_counts_as_not_configured(monkeypatch):
    monkeypatch.setenv("ANTHROPIC_API_KEY", "****")
    assert not reload_settings().anthropic_configured
    monkeypatch.undo()
    reload_settings()


def test_claude_failure_falls_back_to_ollama(fake_llm):
    r = llm_router.call_llm("sys", "Which criteria apply to CPT 73721?", task="reasoning", principal="t1")
    assert r["provider"] == "ollama_fallback"
    assert "simulated Claude outage" in r["fallback_reason"]
    assert fake_llm.calls[0]["url"].endswith("/api/chat")


def test_reasoning_model_falls_back_to_default_model(fake_llm, monkeypatch):
    monkeypatch.setenv("OLLAMA_MODEL", "small:1b")
    monkeypatch.setenv("OLLAMA_REASONING_MODEL", "big:27b")
    reload_settings()
    calls = []
    real = fake_llm.__call__

    def flaky(url, json=None, timeout=None):
        calls.append(json["model"])
        if len(calls) == 1:
            raise RuntimeError("model not pulled")
        return real(url, json=json, timeout=timeout)

    monkeypatch.setattr(llm_router.httpx, "post", flaky)
    r = llm_router.call_llm("sys", "hello policy", task="reasoning", principal="t2")
    assert calls == ["big:27b", "small:1b"] and r["model"] == "small:1b"


def test_offline_mode_raises_unavailable():
    with pytest.raises(llm_router.LLMUnavailable):
        llm_router.call_llm("sys", "x")


def test_phi_gate_masks_before_external_call(fake_llm, monkeypatch):
    sent = {}

    def claude_ok(system, user, max_tokens, temperature):
        sent["user"] = user
        return {"provider": "claude", "model": "m", "text": "ok", "input_tokens": 1, "output_tokens": 1}

    monkeypatch.setattr(llm_router, "_call_claude", claude_ok)
    llm_router.call_llm("sys", "Patient SSN 512-34-7781 needs MRI", principal="t3")
    assert "512-34-7781" not in sent["user"] and "[[SSN_" in sent["user"]


def test_localhost_is_rewritten_to_ipv4_loopback():
    from app.config import loopback_ipv4
    assert loopback_ipv4("http://localhost:11434") == "http://127.0.0.1:11434"
    assert loopback_ipv4("http://localhost:8000/x") == "http://127.0.0.1:8000/x"
    assert loopback_ipv4("https://llmproxy.example.test") == "https://llmproxy.example.test"


def test_runtime_mode_switch_and_active_route(fake_llm):
    try:
        assert llm_router.set_mode("ollama") == "ollama"
        r = llm_router.call_llm("sys", "Which criteria apply to CPT 73721?", principal="t-mode")
        assert r["provider"] == "ollama_fallback" and "fallback_reason" not in r  # Claude never attempted
        active = llm_router.health()["active"]
        assert active["provider"] == "ollama_fallback" and active["source"] == "last_call"
        llm_router.set_mode("offline")
        with pytest.raises(llm_router.LLMUnavailable):
            llm_router.call_llm("sys", "q", principal="t-mode")
        assert llm_router.health()["active"]["provider"] == "rules_engine"
        with pytest.raises(ValueError):
            llm_router.set_mode("gpt")
    finally:
        llm_router.set_mode(None)
