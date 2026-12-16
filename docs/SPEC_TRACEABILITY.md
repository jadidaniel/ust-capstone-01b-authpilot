# Spec traceability: Project 01 document → AuthPilot implementation

Status legend: ✅ implemented and tested · 🟡 implemented with a local-scope substitution (reason given) ·
⏭️ deferred to the Docker/DevOps phase by agreement.

## Header table and stack
| Spec item | Status | Where / notes |
|---|---|---|
| Core LLM Claude (primary) | ✅ | `app/llm_router.py::_call_claude`; model, URL and key come from `.env` (`ANTHROPIC_*`) |
| Local fallback LLM via Ollama (auto-failover via circuit breaker) | ✅ | `_call_ollama`, `CircuitBreaker`; `OLLAMA_MODEL` / `_FAST_` / `_REASONING_` from `.env` |
| FastAPI | ✅ | `app/main.py` |
| LangGraph | ✅ | `app/agents/graph.py` (Intake → PolicyRAG → ClinicianBrief → persist) |
| ChromaDB | ✅ | `app/rag/store.py` |
| PostgreSQL (FHIR mock) | ✅ | `DATABASE_URL=postgresql://…` → claims stored as JSONB with their FHIR R4 bundle (`claims.fhir_json`); `scripts/setup_postgres.py`. SQLite remains the zero-install fallback. FHIR fixtures: `data/fhir/*.bundle.json`, adapter `app/fhir.py`. Full test suite passes on both engines |
| Streamlit/React | ✅ | Streamlit `ui/streamlit_app.py` |
| Docker | ⏭️ | Deferred by agreement |
| HIPAA, DPDP 2023/2025, EU AI Act, OWASP LLM Top 10 2025 | ✅ | Mapping in README §5 |

## §1 Problem statement and KPIs
| Item | Status | Where |
|---|---|---|
| Ingest anonymised/pseudonymised claim bundles | ✅ | `IntakeValidatorAgent` + `pii_vault.anonymize_claim`; FHIR Bundle or JSON |
| Check medical necessity vs payer policies via ReBAC-protected RAG | ✅ | `PolicyRAGAgent`, `rebac.py`, `rules_engine.py` |
| Flag missing ICD-10/CPT codes | ✅ | `app/codes.py` (MISSING / INVALID / UNKNOWN); claims C-1006, C-1007 |
| Draft grounded determination memo for mandatory HITL sign-off | ✅ | `ClinicianBriefAgent`; HITL tab in UI; `POST /determinations/{id}/decision` |
| KPI: triage prep time | ✅ | `processing_ms` per memo; `GET /api/v1/kpis`; KPI tiles in UI |
| KPI: 100% HITL sign-off on denials | ✅ | Enforced in code and tested (`denials_with_hitl_pct`) |
| KPI: 0 unmasked PHI to external LLMs | ✅ | Intake vault + router PHI gate; red-team `PIPE-PHI` inspects every outbound prompt |
| KPI: groundedness ≥ 95%, zero hallucinated codes | ✅ | `output_rails.groundedness`; schema re-ask; KPI `hallucinated_codes` |

## §2 Architecture and LLM router pattern
| Item | Status | Where |
|---|---|---|
| OIDC-authenticated FastAPI gateway | ✅ | `gateway.verify_bearer`: `AUTH_MODE=dev` (local issuer) or `oidc` (JWKS) |
| L2 PII vault with reversible tokens | ✅ | `pii_vault.py` (Fernet-encrypted, deterministic tokens) |
| LangGraph: IntakeAgent, PolicyRAGAgent (ChromaDB + ReBAC), DeterminationDrafter | ✅ | `graph.py`; the drafter is `clinician_brief.py` |
| L6 output DLP restores tokens only for authorised clinicians | ✅ | `output_rails.restore_for` + `phi_revealer` ReBAC relation |
| OTel audit spans | ✅ | `audit.py` → `logs/otel_spans.jsonl` |
| `app/llm_router.py`: `call_llm(system_prompt, user_prompt, max_tokens=1200)` → `{provider, model, text, fallback_reason}` | ✅ | Same signature and return keys, plus task routing (fast / reasoning) |
| Fallback to Ollama on any API/network/timeout error | ✅ | Tested in `tests/test_llm_router.py` |

## §3 Claude capabilities
| Item | Status | Where |
|---|---|---|
| CLAUDE.md at repo root with the 5 rules | ✅ | Spec bullets copied verbatim, plus project-specific additions |
| Skill `claims-triage` (validate ICD-10/CPT, mask identifiers, structured triage JSON) | ✅ | `.claude/skills/claims-triage/SKILL.md` |
| Skill `policy-citation-check` (reject drafts without an exact section reference) | ✅ | `.claude/skills/policy-citation-check/SKILL.md` |
| Subagent IntakeValidatorAgent (`sample_claim.json`, Luhn/checksum redaction) | ✅ | `.claude/agents/intake-validator.md`; `data/sample_claim.json` |
| Subagent PolicyRAGAgent (top-3, CPT 70553, Gold, spotlighting) | ✅ | `.claude/agents/policy-rag.md` |
| Subagent ClinicianBriefAgent (1-page brief, citations, confidence, HITL checkbox) | ✅ | `.claude/agents/clinician-brief.md` |
| `.mcp.json` / `claude_desktop_config.json` with pinned servers `claims_db` + `policy_docs` | ✅ | `@modelcontextprotocol/server-postgres@0.6.2` + `server-filesystem@2.4.3`, hash-pinned; `docs/claude_desktop_config.example.json` |
| "Connect to claims_db (read-only)…" | ✅ | `readonly_user` (as in the spec) can only SELECT the de-identified `claims_summary` view + `determinations`; verified that the `claims`/`pii_vault` tables are denied; `mcp_pins.json` + startup scan |
| Recommended: GitHub plugin | ✅ (setup) | Use `/install-github-app` in Claude Code for PR review; see CLAUDE_CODE_GUIDE §5 |
| Recommended: PostgreSQL/SQLite MCP, Filesystem MCP | ✅ | `.mcp.json` (Postgres); `docs/mcp.sqlite.example.json` (SQLite variant) |
| Recommended: Slack connector (clinician escalation alerts) | ✅ | `app/notify.py`; set `SLACK_WEBHOOK_URL` in `.env` (masked payload only) |
| Hooks: PreToolUse `check_no_phi.py` (Bash\|Write), PostToolUse `emit_otel_audit.py` | ✅ | `.claude/settings.json` (the matcher also covers Edit) |
| Slash command `/triage-claim` with the exact spec prompt | ✅ | `.claude/commands/triage-claim.md` (+ `/guardrail-gate`) |

## §4 24 controls
| # | Control | Status | Implementation | Test |
|---|---|---|---|---|
| 1 | OIDC auth & virtual keys | ✅ | dev issuer / JWKS, scoped hashed `vk_` keys | `test_c01` |
| 2 | Rate limits (RPM **and** TPM), $ budgets, circuit breaker on errors (429/5xx) **and** latency spikes | ✅ | `gateway.py`, `llm_router.py` | `test_c02`, `test_tpm_cap`, `test_latency_spike_trips_breaker` |
| 3 | ZDR / private endpoints | ✅ | ZDR headers on every Claude call; Ollama is local | `test_c03` |
| 4 | PII & secret redaction, 16+ entities, checksums, vault | ✅ | 17 entity types; Luhn/Verhoeff/mod-97 | `test_c04` |
| 5 | Injection classifier, Unicode/Base64/hex, multilingual, spotlighting | ✅ | `input_rails.py` (EN/FR/ES/DE/PT/HI) | `test_c05` ×7 |
| 6 | Topic rails | ✅ | `input_rails.check_topic` | `test_c06` |
| 7 | Harmful-content moderation | ✅ | `input_rails.moderate` | `test_c07` |
| 8 | Business-domain rule pack | ✅ | Healthcare/HIPAA pack (this project's domain); packs for other industries are out of scope | `test_c08` |
| 9 | Permission-aware retrieval (ReBAC) | ✅ | OpenFGA-style tuples; filters in the vector query **and** post-filtered | `test_c09` |
| 10 | Document sanitiser + spotlighting | ✅ | strips the planted `<!-- … -->` attack in `knee_mri_policy.md` | `test_c10` |
| 11 | Memory-write validation & erasure | ✅ | `memory.py`; `DELETE /api/v1/patients/{id}` | `test_c11` |
| 12 | OBO user-scoped tokens | ✅ | `tool_policy.mint_obo_token/verify_obo` | `test_c12` |
| 13 | Cedar/OPA policy-as-code (actions, $ limits, read vs write) | ✅ | `data/policies_as_code/tool_policy.json` | `test_c13` |
| 14 | HITL | ✅ | attestation + ReBAC `hitl_signer`; rationale required for DENY | `test_c14`, `test_api` |
| 15 | MCP pinning & description scan | ✅ | hash pins, version pins, typosquat, poisoning, shadowing | `test_c15` |
| 16 | MicroVM / container isolation | 🟡 | Locally: separate isolated process (scrubbed env, CPU/mem limits, timeout, `-I` mode). Non-root container in the Docker phase | `test_c16` |
| 17 | Egress allowlist | ✅ | Hosts auto-derived from `.env` + `EGRESS_ALLOWLIST` | `test_c17` |
| 18 | Output DLP | ✅ | `output_rails.dlp_redact` | `test_c18` |
| 19 | Markdown/link exfil filter | ✅ | `strip_exfil` (C-1009 carries a live example) | `test_c19` |
| 20 | Groundedness check | ✅ | citations ⊆ retrieved, codes ⊆ context | `test_c20` |
| 21 | Canary detection | ✅ | per-call canary in the system prompt | `test_c21` |
| 22 | Schema validation with auto re-ask + HTML/XSS encoding | ✅ | `MEMO_SCHEMA`, 1 re-ask, `html_encode` | `test_c22`, `test_hallucinated_draft_is_rejected` |
| 23 | AI labelling | ✅ | `ai_label` on every memo and answer | `test_c23` |
| 24 | OTel audit, Sigma SIEM, Red-Team CI gate, Go-Live gate | ✅ | `audit.py`, `tests/test_eval_gate.py`, `scripts/run_redteam.py` | `test_c24`, eval gate |

## §5 2-day sprint deliverables
| Phase | Item | Status |
|---|---|---|
| Day 1 AM | Repo setup, CLAUDE.md, OpenAPI contract (`docs/openapi.json`), synthetic FHIR dataset | ✅ |
| Day 1 AM | Postgres schema + FHIR mock | ✅ |
| Day 1 AM | Docker Compose (Postgres + Ollama) | ⏭️ |
| Day 1 PM | llm_router, PII vault, ChromaDB ReBAC RAG, 3-agent LangGraph; end-to-end local triage | ✅ |
| Day 2 AM | MCP pinning, OPA policy, DLP/groundedness, HITL UI; all 24 guardrail tests pass | ✅ |
| Day 2 PM | Red-team suite (PHI leak + injection), Go-Live gate ≥ 90% and 0 leaks | ✅ (25/25, 0 leaks) |
| Day 2 PM | `docker-compose.prod.yml`, Nginx, prod deploy, `/healthz` + `/api/v1/smoke-test` | 🟡 endpoints exist; deploy files ⏭️ |

## §6 Team collaboration
| Item | Status | Where |
|---|---|---|
| Roles and file ownership, worktree branches | ✅ | `docs/TEAM.md` |
| Contract-first OpenAPI | ✅ | `docs/openapi.json`, `scripts/export_openapi.py` |
| Shared CLAUDE.md + skills in git | ✅ | committed |
| PR gate: pytest + 24-control check + review | ✅ (local) | GitHub Actions workflow in the DevOps phase |

## Beyond the spec: value additions
These go past the Project 01 document. Each one keeps the spec's rules: no PHI to an LLM, router-only LLM calls, HITL on
denials, cited output.

| Addition | Where | Test |
|---|---|---|
| Admin role: enable/disable Claude or Ollama (timed or permanent, hidden from other users), lock the LLM mode, persisted default mode | `app/admin.py`, `/api/v1/admin/*`, policy P8, UI Admin page | `test_admin_panel_controls`, `test_c13_admin_actions_need_admin_role` |
| Per-guardrail admin switches (only controls 5–7 to monitor-only; 21 core controls locked, 403) and an admin colour theme for all users | `app/admin.py`, `middleware.screen_question`, `/api/v1/admin/guardrails/{id}`, `/api/v1/admin/theme`, `ui/theme.py` | `test_admin_guardrail_modes_and_theme` |
| One current draft per claim (re-triage supersedes unsigned drafts; superseded cannot be signed) | `db.supersede_drafts`, `graph.persist_node`, `main.decide` | `test_retriage_supersedes_older_unsigned_draft` |
| Bulk sign-off of clear approvals only (server re-checks, HITL policy per item) | `POST /api/v1/determinations/bulk-approve`, `bulk_eligibility` | `test_bulk_approve_only_signs_clear_approvals` |
| Guardrail playground (no storage, no LLM, identifiers never echoed) | `POST /api/v1/guardrails/playground`, policy P9 | `test_guardrail_playground_never_echoes_identifiers` |
| Decision history and diff, notifications, keyboard shortcuts | `ui/streamlit_app.py` | manual (checked in a browser) |
| Live database switch PostgreSQL ↔ SQLite and seeding/wipe from the UI | `app/db.py` (`set_backend`), `app/admin.py::seed` | `test_admin_database_switch_and_seed` |
| One-command demo reset (archives audit logs) | `reset_demo.ps1`, `scripts/reset_demo.py` | manual |
| Runtime LLM mode switch (Auto / Claude / Ollama / Rules only), audited | `PUT /api/v1/llm/mode`, policy P7 | `test_llm_mode_switch_is_policy_controlled` |
| Policy evidence view: criterion next to the cited policy page (ReBAC-filtered) | `GET /api/v1/policies/{doc_id}`, memo tab | `test_policy_excerpts_and_stage_timings` |
| Per-agent pipeline timings | `graph.py` (`memo.stage_ms`) | `test_policy_excerpts_and_stage_timings` |
| Deterministic what-if simulator (no LLM, nothing saved) | `POST /api/v1/determinations/{id}/what-if`, memo tab | `test_what_if_is_deterministic_and_permissioned` |
| Decision deadlines (72 h urgent / 7 days standard, CMS-0057-F), Insights dashboard (overrides, deadline risk, model mix, guardrail events) | `ui/streamlit_app.py` | manual |
| Request-for-info letter, Markdown and printable (PDF) memo downloads, all PHI-free | `ui/streamlit_app.py` | manual |
| Clinician UX: welcome screen, header status pills, verdict banner, tabbed memo, queue search/filters/CSV, chat-style Ask, light/dark themes, compact mode, presenter demo guide | `ui/streamlit_app.py`, `ui/theme.py`, `.streamlit/config.toml` | manual (checked in a browser) |

## Participant guide cross-check
| Guide item | Status |
|---|---|
| Prompt A folders `app/ app/agents/ app/guardrails/ data/ tests/ ui/ .claude/skills/ .claude/commands/` | ✅ |
| Prompt A requirements (fastapi, uvicorn, anthropic, httpx, streamlit, pytest, python-dotenv) | ✅ (`duckdb` not needed: SQLite + Chroma cover storage) |
| Prompt B `app/llm_router.py` + `app/guardrails/middleware.py` (6 layers) + `tests/test_guardrails_24.py` | ✅ |
| Project 01 Prompt 1: `data/sample_claims.json` (10 requests, Gold/Silver, ICD/CPT), `data/payer_policies/knee_mri_policy.md`, claims-triage skill | ✅ |
| Project 01 Prompt 2: app + `ui/streamlit_app.py`, redaction → policy lookup → memo with citations, HITL on denials, review/approve/reject UI | ✅ |
| MCP via Claude Desktop config | ✅ `docs/claude_desktop_config.example.json` |

## MCP configuration: Project 01 doc vs Participant Helper Guide
The two documents show different MCP configs. **This repo follows the Project 01 doc**, because it is
project-specific and is what gets evaluated.

| | Participant guide §3.2 (generic starter for all 10 projects) | Project 01 doc §3.4 (used here) |
|---|---|---|
| Servers | `project_files` (whole project folder), `project_db` (SQLite `data/app.db`) | `claims_db` (PostgreSQL `claims_mock`, `readonly_user`), `policy_docs` (only `./data/payer_policies`) |
| DB package | `npx @modelcontextprotocol/server-sqlite`: **does not exist on npm (E404)**. The official SQLite server is the Python package `mcp-server-sqlite` (run with `uvx`) | `@modelcontextprotocol/server-postgres` (exists; pinned to 0.6.2 here. Officially archived upstream, so it is pinned and confined to a read-only role) |
| Access scope | Read/write to the whole folder, including `.env` and the vault key; full DB with write tools | Least privilege: policies folder only; DB role can only SELECT a de-identified view |
| Pinning | None (`-y` installs latest: rug-pull risk, control 15) | Versions pinned + config hashes in `mcp_pins.json` |
| Where | Claude Desktop config | `.mcp.json` (Claude Code) and `docs/claude_desktop_config.example.json` (Claude Desktop) |

`project_files` is useful only in **Claude Desktop**, which otherwise can't see your files, so the Desktop example adds
it, scoped to the project folder and pinned. Claude Code already works inside the folder and doesn't need it. For an
SQLite-only setup, `docs/mcp.sqlite.example.json` uses the correct Python SQLite server (`uvx mcp-server-sqlite`).
