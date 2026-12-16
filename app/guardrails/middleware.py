"""Guardrail middleware: one place that wires the 6 layers / 24 controls together.

``ENABLE_SECURITY_GUARDRAILS=false`` switches the *blocking* input rails (controls 5-8)
to monitor-only mode for debugging. PHI redaction, ReBAC, HITL, DLP and the canary are
non-negotiable (HIPAA) and stay on regardless.
"""
from __future__ import annotations

from typing import Any

from app.config import get_settings
from app.guardrails import audit, input_rails, mcp_security, sandbox

CONTROLS: list[dict[str, Any]] = [
    {"id": 1, "layer": "L1 AI Gateway", "name": "OIDC Auth & Virtual Keys", "module": "app/guardrails/gateway.py"},
    {"id": 2, "layer": "L1 AI Gateway", "name": "Rate Limits, $ Budgets & Circuit Breaker", "module": "gateway.py + llm_router.py"},
    {"id": 3, "layer": "L1 AI Gateway", "name": "ZDR / Private Endpoints", "module": "gateway.py"},
    {"id": 4, "layer": "L2 Input Rails", "name": "PII & Secret Redaction (vault)", "module": "pii_vault.py"},
    {"id": 5, "layer": "L2 Input Rails", "name": "Injection & Jailbreak Classifier", "module": "input_rails.py"},
    {"id": 6, "layer": "L2 Input Rails", "name": "Topic Rails", "module": "input_rails.py"},
    {"id": 7, "layer": "L2 Input Rails", "name": "Harmful-Content Moderation", "module": "input_rails.py"},
    {"id": 8, "layer": "L2 Input Rails", "name": "Business-Domain Rule Pack (Healthcare/HIPAA)", "module": "input_rails.py"},
    {"id": 9, "layer": "L3 RAG & Memory", "name": "Permission-Aware Retrieval (ReBAC)", "module": "rebac.py + rag/store.py"},
    {"id": 10, "layer": "L3 RAG & Memory", "name": "Document Sanitiser + Spotlighting", "module": "sanitiser.py"},
    {"id": 11, "layer": "L3 RAG & Memory", "name": "Memory-Write Validation & Erasure", "module": "memory.py"},
    {"id": 12, "layer": "L4 Tool Policy", "name": "OBO User-Scoped Tokens", "module": "tool_policy.py"},
    {"id": 13, "layer": "L4 Tool Policy", "name": "Cedar/OPA Policy-as-Code", "module": "tool_policy.py"},
    {"id": 14, "layer": "L4 Tool Policy", "name": "Human-in-the-Loop", "module": "tool_policy.py"},
    {"id": 15, "layer": "L4 Tool Policy", "name": "MCP Pinning & Description Scan", "module": "mcp_security.py"},
    {"id": 16, "layer": "L5 Sandbox", "name": "Process/Container Isolation", "module": "sandbox.py"},
    {"id": 17, "layer": "L5 Sandbox", "name": "Egress Allowlist", "module": "gateway.py"},
    {"id": 18, "layer": "L6 Output & SIEM", "name": "Output DLP", "module": "output_rails.py"},
    {"id": 19, "layer": "L6 Output & SIEM", "name": "Markdown / Link Exfil Filter", "module": "output_rails.py"},
    {"id": 20, "layer": "L6 Output & SIEM", "name": "Groundedness Check", "module": "output_rails.py"},
    {"id": 21, "layer": "L6 Output & SIEM", "name": "Canary Detection", "module": "output_rails.py + llm_router.py"},
    {"id": 22, "layer": "L6 Output & SIEM", "name": "Schema & Encoding Validation", "module": "output_rails.py"},
    {"id": 23, "layer": "L6 Output & SIEM", "name": "AI Labelling", "module": "output_rails.py"},
    {"id": 24, "layer": "L6 Output & SIEM", "name": "OTel Audit Trail, SIEM & CI/Go-Live Gates", "module": "audit.py + tests/"},
]

_startup_report: dict[str, Any] = {}


def startup_checks() -> dict[str, Any]:
    """Run once at API boot: MCP pin verification (C15) and sandbox posture (C16)."""
    global _startup_report
    mcp = mcp_security.verify()
    if not mcp["ok"]:
        audit.security_event("L4-MCP-PIN", "MCP pin / description check failed", "critical", layer="L4", control=15,
                             action="alert", details={"issues": mcp["issues"]})
    _startup_report = {"mcp": mcp, "running_as_root": sandbox.running_as_root(),
                       "guardrails_enforced": get_settings().enable_security_guardrails}
    return _startup_report


def status() -> dict[str, Any]:
    from app import admin

    return {"enforced": get_settings().enable_security_guardrails, "controls": admin.guardrails_status(),
            "startup": _startup_report or startup_checks()}


def screen_question(text: str, principal: str) -> input_rails.RailResult:
    """Input rails for free-text copilot questions (controls 5-8)."""
    from app import admin

    res = input_rails.check_input(text, free_text_question=True)
    if res.violations:
        # Blocking needs the global switch AND at least one tripped control the admin has not set to monitor-only.
        enforcing = [v for v in res.violations if admin.guardrail_mode(int(v.get("control") or 0)) == "enforce"]
        enforced = get_settings().enable_security_guardrails and bool(enforcing)
        audit.security_event("L2-INPUT-RAIL", "Copilot question tripped input rails", "high", layer="L2",
                             control=res.violations[0]["control"], principal=principal,
                             action="blocked" if enforced else "monitor",
                             details={"violations": res.violations,
                                      "monitor_only_controls": sorted({v.get("control") for v in res.violations
                                                                       if v not in enforcing})})
        if not enforced:
            res.allowed = True
    return res
