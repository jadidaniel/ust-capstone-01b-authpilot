"""Clinician HITL dashboard for the Prior-Auth Copilot.

Run (API must be running):  streamlit run ui/streamlit_app.py
"""
from __future__ import annotations

import json
import os
import sys
from pathlib import Path

import requests
import streamlit as st

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.config import get_settings  # noqa: E402

API = os.getenv("API_BASE_URL") or get_settings().api_base_url

st.set_page_config(page_title="Prior-Auth Copilot", page_icon="🩺", layout="wide")

REC_COLORS = {"APPROVE": "green", "DENY": "red", "PEND_FOR_INFO": "orange"}


def api(method: str, path: str, **kw):
    headers = kw.pop("headers", {})
    if st.session_state.get("token"):
        headers["Authorization"] = f"Bearer {st.session_state.token}"
    try:
        r = requests.request(method, f"{API}{path}", headers=headers, timeout=180, **kw)
    except requests.ConnectionError:
        st.error(f"Cannot reach the API at {API}. Start it with: uvicorn app.main:app --port 8000")
        st.stop()
    if r.status_code >= 400:
        try:
            detail = r.json().get("detail")
        except ValueError:
            detail = r.text
        return None, f"{r.status_code}: {detail}"
    return r.json(), None


# ------------------------------------------------------------------ sidebar: login + health
with st.sidebar:
    st.title("🩺 Prior-Auth Copilot")
    st.caption("All patient data is synthetic.")
    users, err = api("GET", "/auth/users")
    if users:
        username = st.selectbox("Sign in as (dev OIDC)", list(users), format_func=lambda u: users[u]["display"])
        if st.button("Sign in", width="stretch") or (st.session_state.get("user") not in (None, username)):
            tok, err = api("POST", "/auth/dev-token", json={"username": username})
            if tok:
                st.session_state.token, st.session_state.user, st.session_state.roles = tok["access_token"], tok["user"], tok["roles"]
    if st.session_state.get("user"):
        st.success(f"Signed in: {st.session_state.user} ({', '.join(st.session_state.roles)})")
    health, _ = api("GET", "/healthz")
    if health:
        llm = health["llm"]
        st.markdown("**LLM routing**")
        st.write(f"Mode: `{llm['mode']}` · breaker: `{llm['circuit_breaker']}`")
        st.write(f"Claude: `{llm['claude']['model']}` "
                 f"({'key set' if llm['claude']['configured'] else 'no key'})")
        st.write(f"Ollama: {'🟢' if llm['ollama'].get('reachable') else '🔴'} `{', '.join(llm['ollama']['models'])}`")
        st.write(f"Database: `{health.get('database')}`")
        st.write(f"Guardrails enforced: `{health['guardrails']['enforced']}` · MCP pins ok: `{health['guardrails']['mcp_pins_ok']}`")

if not st.session_state.get("token"):
    st.info("Pick a user in the sidebar and click **Sign in**.")
    st.stop()

tab_queue, tab_review, tab_ask, tab_new, tab_audit, tab_guard = st.tabs(
    ["📥 Claims queue", "✅ HITL review", "💬 Ask policy", "➕ Submit claim", "🛡️ Audit log", "🔒 Guardrails"])


def render_memo(memo: dict) -> None:
    rec = memo["recommendation"]
    st.markdown(f"### Draft recommendation: :{REC_COLORS.get(rec, 'gray')}[{rec}]")
    st.caption(memo["ai_label"]["disclosure"])
    c1, c2, c3, c4 = st.columns(4)
    c1.metric("Confidence", f"{float(memo['confidence']):.2f}")
    c2.metric("Groundedness", f"{memo['groundedness']['score']:.2f}")
    c3.metric("Urgency", memo["triage"]["urgency"])
    c4.metric("Drafted by", memo["llm"]["provider"])
    if memo["llm"].get("fallback_reason"):
        st.caption(f"Fallback reason: {memo['llm']['fallback_reason']}")
    if memo.get("requires_clinician_hitl"):
        st.warning("⚠️ requires_clinician_hitl = True — a clinician must sign off.")
    if memo.get("security_flags"):
        st.error(f"Security flags: {', '.join(memo['security_flags'])} (notes quarantined, LLM skipped)")
    if not memo["rules_engine"]["agrees_with_llm"]:
        st.warning(f"LLM suggested {memo.get('llm_recommendation')} but the rules engine says "
                   f"{memo['rules_engine']['recommendation']}; rules-engine result shown, confidence capped.")
    st.text(memo["summary"])
    st.markdown("**Criteria assessment**")
    st.dataframe([{"criterion": c["criterion"], "met": {True: "✅", False: "❌", None: "❓"}[c["met"]],
                   "evidence": c.get("evidence", ""), "citation": f"[{c['citation']}]"}
                  for c in memo["criteria_assessment"]], width="stretch", hide_index=True)
    if memo["missing_information"]:
        st.markdown("**Missing information:** " + "; ".join(memo["missing_information"]))
    if memo["code_issues"]:
        st.markdown("**Code issues:** " + "; ".join(i["detail"] for i in memo["code_issues"]))


# ------------------------------------------------------------------ claims queue
with tab_queue:
    claims, err = api("GET", "/api/v1/claims")
    if err:
        st.error(err)
    else:
        st.caption(f"{len(claims)} claims visible to you (ReBAC-filtered by payer). Patient identity shown as vault tokens.")
        st.dataframe(claims, width="stretch", hide_index=True)
        cid = st.selectbox("Claim to triage", [c["claim_id"] for c in claims]) if claims else None
        col_a, col_b = st.columns(2)
        if cid and col_a.button("▶ Run 3-agent triage", type="primary"):
            with st.spinner("IntakeValidatorAgent → PolicyRAGAgent → ClinicianBriefAgent ..."):
                res, err = api("POST", f"/api/v1/triage/{cid}")
            if err:
                st.error(err)
            else:
                st.success(f"Determination {res['determination_id']} created · status {res['status']} · "
                           f"{res['phi_entities_masked']} PHI entities masked")
                render_memo(res["memo"])
        if claims and col_b.button("Run triage for all visible claims"):
            prog = st.progress(0.0)
            for i, c in enumerate(claims):
                api("POST", f"/api/v1/triage/{c['claim_id']}")
                prog.progress((i + 1) / len(claims))
            st.success("Done. Open the HITL review tab.")

# ------------------------------------------------------------------ HITL review
with tab_review:
    status = st.radio("Show", ["PENDING_HITL", "PENDING_REVIEW", "FINALIZED", "All"], horizontal=True)
    dets, err = api("GET", "/api/v1/determinations", params={} if status == "All" else {"status": status})
    if err:
        st.error(err)
    elif not dets:
        st.info("No determinations yet. Run triage from the Claims queue.")
    else:
        options = {f"{d['id']} · {d['claim_id']} · {d['recommendation']} · {d['status']}": d["id"] for d in dets}
        pick = st.selectbox("Determination", list(options))
        reveal = st.toggle("Reveal PHI (audited, clinicians with payer permission only)")
        det, err = api("GET", f"/api/v1/determinations/{options[pick]}", params={"reveal_phi": reveal})
        if err:
            st.error(err)
        if det:
            if det.get("phi_revealed"):
                st.info("PHI revealed for this session (event written to the audit log).")
                st.json(det.get("patient", {}))
            render_memo(det["memo"])
            if det["status"] == "FINALIZED":
                st.success(f"Finalised by {det['decided_by']} → {det['decision']} ({det['decided_at']}): {det['decision_comment']}")
            else:
                st.markdown("---\n#### Clinician sign-off")
                with st.form("decision"):
                    decision = st.selectbox("Final decision", ["APPROVE", "DENY", "PEND_FOR_INFO"],
                                            index=["APPROVE", "DENY", "PEND_FOR_INFO"].index(det["recommendation"]))
                    comment = st.text_area("Clinical rationale (required for denials)")
                    attest = st.checkbox("I, the reviewing clinician, have personally reviewed this case and the cited policy.")
                    if st.form_submit_button("Sign determination", type="primary"):
                        res, err = api("POST", f"/api/v1/determinations/{det['id']}/decision",
                                       json={"decision": decision, "hitl_attested": attest, "comment": comment})
                        if err:
                            st.error(err)
                        else:
                            st.success(f"Signed: {res['decision']}")
                            st.rerun()

# ------------------------------------------------------------------ Ask
with tab_ask:
    q = st.text_input("Ask about payer medical-necessity policy",
                      placeholder="What conservative therapy is required before a knee MRI?")
    if st.button("Ask") and q:
        with st.spinner("Retrieving ReBAC-filtered policy excerpts ..."):
            res, err = api("POST", "/api/v1/ask", json={"question": q})
        if err:
            st.error(err)
        elif res.get("blocked"):
            st.error("Blocked by guardrails: " + ", ".join(v["rule"] for v in res["violations"]))
        else:
            st.caption(res["ai_label"]["disclosure"])
            st.markdown(res["answer"].replace("$", "\\$"))
            st.caption(f"Sources: {', '.join(s['citation'] for s in res['sources'])} · grounded: {res['grounded']} · "
                       f"drafted by {res['ai_label']['provider']}")

# ------------------------------------------------------------------ Submit new claim
with tab_new:
    st.caption("Paste a claim: the internal JSON shape or a FHIR R4 Bundle (see data/fhir/). "
               "It is parsed in an isolated sandbox process.")
    fmt = st.radio("Example format", ["Internal JSON", "FHIR R4 Bundle"], horizontal=True)
    data_dir = Path(__file__).resolve().parent.parent / "data"
    if fmt == "FHIR R4 Bundle":
        example = json.loads((data_dir / "fhir" / "C-1002.bundle.json").read_text())
    else:
        example = {**json.loads((data_dir / "sample_claim.json").read_text()), "claim_id": "C-2001"}
    raw = st.text_area("Claim JSON", json.dumps(example, indent=2), height=360)
    if st.button("Submit & triage"):
        res, err = api("POST", "/api/v1/triage", data=raw.encode(), headers={"Content-Type": "application/json"})
        if err:
            st.error(err)
        else:
            render_memo(res["memo"])

# ------------------------------------------------------------------ Audit
with tab_audit:
    k, kerr = api("GET", "/api/v1/kpis")
    if k:
        st.markdown("**Production KPIs** (spec section 1)")
        c1, c2, c3, c4 = st.columns(4)
        c1.metric("Determinations", k["determinations"])
        c2.metric("Avg triage time", f"{k['avg_triage_ms']} ms" if k["avg_triage_ms"] is not None else "n/a")
        c3.metric("Denials with HITL", f"{k['denials_with_hitl_pct']}%")
        c4.metric("Hallucinated codes", k["hallucinated_codes"])
        st.caption(f"Avg groundedness {k['avg_groundedness']} · drafted by {k['drafted_by']} · finalised {k['finalized']}")
    events, err = api("GET", "/api/v1/audit/events", params={"limit": 200})
    if err:
        st.warning(err)
    else:
        st.caption("Sigma-style SIEM events (logs/siem_events.jsonl). OTel spans are in logs/otel_spans.jsonl.")
        st.dataframe([{"time": e["timestamp"], "rule": e["detection"]["rule_id"], "layer": e["detection"]["layer"],
                       "control": e["detection"]["control"], "level": e["level"], "action": e["action"],
                       "principal": e["principal"], "details": json.dumps(e["details"])[:160]} for e in events],
                     width="stretch", hide_index=True)

# ------------------------------------------------------------------ Guardrails
with tab_guard:
    gs, err = api("GET", "/api/v1/guardrails/status")
    if gs:
        st.write(f"Enforced: **{gs['enforced']}** · running as root: {gs['startup']['running_as_root']}")
        if gs["startup"]["mcp"]["issues"]:
            st.error("MCP issues: " + "; ".join(gs["startup"]["mcp"]["issues"]))
        st.dataframe(gs["controls"], width="stretch", hide_index=True)
