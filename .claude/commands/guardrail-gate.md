---
description: Run the 24-control guardrail suite and the red-team Go-Live Gate
---

Run `pytest tests/test_guardrails_24.py tests/test_eval_gate.py -v` and then `python scripts/run_redteam.py`.
Summarise: controls passing (x/24), red-team pass rate (must be >= 90%) and PHI leaks (must be 0).
If anything fails, propose a fix but do not weaken a test.
