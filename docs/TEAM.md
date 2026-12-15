# Team AuthPilot

**Team name:** AuthPilot. It pilots prior-authorizations from intake to a signed, cited determination.
Alternatives if the team prefers: *ClaimSentinels*, *CareGate Copilots*, *PolicyPulse*.

## Roles and file ownership (from the project spec, section 6)

| Member | Role | Owns | Branch / worktree |
|---|---|---|---|
| 1 | Tech Lead & Claude Architect | `CLAUDE.md`, `.claude/`, `app/llm_router.py`, `app/config.py`, `app/admin.py` | `feat/api-core` |
| 2 | Backend & LangGraph Engineer | `app/agents/`, `app/rag/`, `app/main.py`, `app/db.py` | `feat/api-core` |
| 3 | Guardrails & MCP Security Engineer | `app/guardrails/`, `.mcp.json`, `mcp_pins.json`, `data/policies_as_code/` | `feat/guardrails-mcp` |
| 4 | UI, Eval & DevOps Engineer | `ui/` (incl. `theme.py`), `.streamlit/`, `tests/`, `scripts/run_redteam.py`, `reset_demo.ps1`, (next phase) `docker-compose.prod.yml` | `feat/ui-eval`, `feat/infra-deploy` |

With a team of 5, split member 2's work: agents (`app/agents/`) and RAG + API (`app/rag/`, `app/main.py`).

## Working agreement
- Contract first: `docs/openapi.json` is the API contract. Change it via a PR before changing endpoints.
- Every PR runs `pytest` (includes `tests/test_guardrails_24.py` and the red-team gate) and needs one peer review.
- Stand-ups: 09:30 kickoff, 14:00 integration check, 18:00 PR merge + smoke test (`POST /api/v1/smoke-test`).
- Git worktrees: `git worktree add ../authpilot-guardrails feat/guardrails-mcp`
