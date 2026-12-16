"""LangGraph orchestration: IntakeValidatorAgent -> PolicyRAGAgent -> ClinicianBriefAgent -> persist."""
from __future__ import annotations

import time
import uuid
from typing import Any, TypedDict

from langgraph.graph import END, START, StateGraph

from app import db
from app.agents.clinician_brief import run_clinician_brief
from app.agents.intake import run_intake
from app.agents.policy_rag import run_policy_rag
from app.fhir import fhir_to_claim, is_fhir_bundle
from app.notify import escalate
from app.guardrails import audit


class TriageState(TypedDict, total=False):
    raw_claim: dict
    user: str
    roles: list[str]
    intake: dict
    rag: dict
    brief: dict
    determination_id: str
    started: float
    escalated: bool
    status: str
    error: str
    stage_ms: dict


def _ms(t0: float) -> int:
    return int((time.perf_counter() - t0) * 1000)


def intake_node(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    res = run_intake(state["raw_claim"], user=state["user"], roles=state["roles"])
    if res.get("blocked"):
        return {"intake": res, "status": "BLOCKED", "error": res["block_reason"]}
    return {"intake": res, "stage_ms": {"intake": _ms(t0)}}


def rag_node(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    rag = run_policy_rag(state["intake"]["anon_claim"], user=state["user"], roles=state["roles"])
    return {"rag": rag, "stage_ms": {**state.get("stage_ms", {}), "policy_rag": _ms(t0)}}


def brief_node(state: TriageState) -> TriageState:
    t0 = time.perf_counter()
    brief = run_clinician_brief(state["intake"], state["rag"], user=state["user"])
    return {"brief": brief, "stage_ms": {**state.get("stage_ms", {}), "clinician_brief": _ms(t0)}}


def persist_node(state: TriageState) -> TriageState:
    memo = state["brief"]["memo"]
    memo["processing_ms"] = int((time.perf_counter() - state["started"]) * 1000)  # KPI: triage prep time
    memo["stage_ms"] = state.get("stage_ms", {})  # per-agent timings for the UI pipeline timeline
    # structured (de-identified) facts the rules engine used: lets a reviewer run deterministic what-if scenarios
    memo["clinical_facts"] = state["intake"]["anon_claim"].get("clinical_facts") or {}
    det_id = "DET-" + uuid.uuid4().hex[:10].upper()
    status = "PENDING_HITL" if state["brief"]["requires_clinician_hitl"] else "PENDING_REVIEW"
    db.save_determination({"id": det_id, "claim_id": memo["claim_id"], "payer_id": memo["payer_id"],
                           "patient_token": memo["patient_token"], "recommendation": memo["recommendation"],
                           "requires_clinician_hitl": state["brief"]["requires_clinician_hitl"], "status": status,
                           "memo": memo, "created_by": state["user"]})
    db.supersede_drafts(memo["claim_id"], det_id)  # one open draft per claim: queue and HITL counts agree
    return {"determination_id": det_id, "status": status, "escalated": escalate(det_id, memo)}


def _after_intake(state: TriageState) -> str:
    return END if state.get("status") == "BLOCKED" else "policy_rag"


def build_graph():
    g = StateGraph(TriageState)
    g.add_node("intake", intake_node)
    g.add_node("policy_rag", rag_node)
    g.add_node("clinician_brief", brief_node)
    g.add_node("persist", persist_node)
    g.add_edge(START, "intake")
    g.add_conditional_edges("intake", _after_intake, {"policy_rag": "policy_rag", END: END})
    g.add_edge("policy_rag", "clinician_brief")
    g.add_edge("clinician_brief", "persist")
    g.add_edge("persist", END)
    return g.compile()


_GRAPH = None


def triage_claim(raw_claim: dict, *, user: str, roles: list[str]) -> dict[str, Any]:
    global _GRAPH
    if _GRAPH is None:
        _GRAPH = build_graph()
    if is_fhir_bundle(raw_claim):
        raw_claim = fhir_to_claim(raw_claim)
    with audit.span("pipeline.triage", claim_id=raw_claim.get("claim_id"), user=user):
        final = _GRAPH.invoke({"raw_claim": raw_claim, "user": user, "roles": roles, "started": time.perf_counter()})
    if final.get("status") == "BLOCKED":
        return {"status": "BLOCKED", "error": final.get("error")}
    return {"status": final["status"], "determination_id": final["determination_id"],
            "memo": final["brief"]["memo"], "top_k": final["rag"]["top_k"],
            "phi_entities_masked": final["intake"]["phi_entities_masked"],
            "processing_ms": final["brief"]["memo"]["processing_ms"], "escalated_to_slack": final.get("escalated", False)}
