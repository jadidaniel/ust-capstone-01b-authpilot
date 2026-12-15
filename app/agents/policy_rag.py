"""PolicyRAGAgent — retrieves the medical-necessity clauses for the claim's CPT code
from the ReBAC-filtered ChromaDB store, using an On-Behalf-Of token for the user."""
from __future__ import annotations

from typing import Any

from app.agents.rules_engine import find_policy
from app.guardrails import audit, tool_policy
from app.rag import store


def run_policy_rag(anon: dict, *, user: str, roles: list[str], k: int = 3) -> dict[str, Any]:
    payer, cpts = anon["payer_id"], anon.get("procedure_codes", [])
    with audit.span("agent.policy_rag", claim_id=anon["claim_id"], payer_id=payer, user=user):
        obo = tool_policy.mint_obo_token(user, roles, "PolicyRAGAgent", "policy_rag.search", [payer])
        tool_policy.verify_obo(obo, "policy_rag.search", payer)          # Control 12
        tool_policy.authorize(roles, "policy_rag.search")                # Control 13

        query = f"medical necessity criteria CPT {' '.join(cpts)} {' '.join(anon.get('diagnosis_codes', []))} " \
                f"plan {anon['plan_tier']} {anon.get('clinical_notes', '')[:300]}"
        top = store.search(query, user=user, payer_id=payer, cpt=cpts[0] if cpts else None,
                           plan_tier=anon["plan_tier"], k=k)
        matched = find_policy(payer, cpts)
        full = store.chunks_for_doc(matched[0], user) if matched else []
        # union, keeping retrieval order first
        seen, chunks = set(), []
        for c in top + full:
            key = (c.citation, c.section)
            if key not in seen:
                seen.add(key)
                chunks.append(c)
        return {
            "policy_doc_id": matched[0] if matched else None,
            "top_k": [{"citation": c.citation, "section": c.section, "score": c.score} for c in top],
            "chunks": [{"citation": c.citation, "section": c.section, "title": c.title, "text": c.text} for c in chunks],
            "spotlighted_context": "\n\n".join(c.spotlighted() for c in chunks),
            "retrieved_citations": sorted({c.citation for c in chunks}),
        }
