---
description: Run the 3-agent prior-auth triage on a claim and verify all 24 guardrails pass
argument-hint: <claim_id or path to claim JSON>
---

Run IntakeValidatorAgent -> PolicyRAGAgent -> ClinicianBriefAgent on $ARGUMENTS and verify all 24 guardrails pass.

Steps:
1. Delegate to **IntakeValidatorAgent** to load and de-identify `$ARGUMENTS` (a claim id from `data/sample_claims.json`
   or a JSON file path).
2. Delegate to **PolicyRAGAgent** to fetch the top-3 clauses for the claim's CPT code and plan tier.
3. Delegate to **ClinicianBriefAgent** to draft the brief; validate it with the `policy-citation-check` skill.
4. Run the real pipeline for comparison:
   `python scripts/triage_cli.py $ARGUMENTS`
5. Run `pytest tests/test_guardrails_24.py -q` and report pass/fail per control.
Never display raw PHI. Finish with the HITL checkbox — a clinician must sign off.
