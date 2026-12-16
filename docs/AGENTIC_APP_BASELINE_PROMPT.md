# Baseline prompt for building a secure multi-agent (agentic) application

This file is a reusable prompt for Claude (Claude Code, the Claude app, or a Claude project). It captures everything
AuthPilot (Healthcare Claims & Prior-Authorization Copilot, UST AI Agent Orchestrator capstone, Project 01) ended up
with after many rounds of review, so the next project can start from that level in **one pass** instead of
rediscovering it.

**How to use it**
1. Copy everything between the two `=====` lines into Claude as your first message.
2. Fill in the `<<...>>` placeholders in **Part A**. Leave Part B as it is unless your project needs something different.
3. Attach your spec documents (for example the project .docx) and say "follow the spec where it differs from this baseline".
4. Read the "Cost-saving tips" at the end before you start. They come from this project, which used about $80 of
   credits in one day, mostly on iterations that this prompt now front-loads.

=====================================================================================================================

## PART A: Project-specific inputs (fill these in)

- **Project name / team name:** <<e.g. ClaimPilot>>
- **Domain and problem:** <<one paragraph: who the users are, what slow or risky manual task they do today>>
- **What the AI should do:** <<e.g. read incoming X, check it against policy Y, draft a cited recommendation Z>>
- **Who decides:** <<the human role that must approve AI output, e.g. clinician, underwriter, compliance officer>>
- **Agents (3 is a good default):** <<Agent 1: intake/validation · Agent 2: retrieval (RAG) · Agent 3: drafting>>
- **Input formats:** <<e.g. internal JSON + an industry standard such as FHIR R4 / ACORD / ISO 20022>>
- **Reference documents for RAG:** <<e.g. 5 policy documents as Markdown with page markers>>
- **Tenants / data partitions for access control:** <<e.g. PAYER-A "Synthetica", PAYER-B "Northwind">>
- **Demo users and roles:** <<e.g. reviewer (all tenants), reviewer (tenant A only), analyst (tenant B, no sign-off),
  auditor (audit only), admin (platform config, no domain data)>>
- **Sensitive data types:** <<e.g. names, DOB, SSN, MRN, Aadhaar, phone, email, address, card numbers>>
- **Regulations to map:** <<e.g. HIPAA, India DPDP 2023, EU AI Act, OWASP LLM Top 10 2025>>
- **Sample data:** <<how many synthetic records, which edge cases (approve, deny, pend, missing code, invalid code,
  no policy, injection attack, red-flag bypass)>>
- **LLM gateway:** <<direct Anthropic API, or a company LiteLLM proxy URL>> · **Local fallback:** <<Ollama models>>
- **Target OS for the team:** <<Windows 11 + PowerShell / macOS / Linux>>
- **Delivery:** <<local working copy first; Docker later; push to a GitHub repo only when I say so>>

## PART B: Baseline requirements (keep unless the spec says otherwise)

### 1. Working style
- Build a **complete, runnable working copy in one go**, with nothing stubbed. Then give me a short list of decisions you
  made on my behalf. Don't stop to ask about anything reversible; pick the sensible default and say so.
- Ask me before anything irreversible: pushing to GitHub, deleting data, or sending anything outside.
- **Never read, print or commit** `.env`, the vault key or real personal data. All sample data must be synthetic and
  labelled as such.
- I apply changes to my laptop copy as **`git apply` patch files**. Build them with `git -c core.autocrlf=false` so
  CRLF files match byte for byte, check each with `git apply --check` against the previous commit, and send large
  generated HTML as whole files to copy, not patches. Give exact PowerShell commands (paths quoted, `$HOME\Downloads\...`).
- Group related fixes into one patch. Re-run only the failing tests while fixing; run the full suite once at the end.
- When you say something works, say how you checked it (test, screenshot or command output).

### 2. Stack (pin exact versions in `requirements.txt`, Python 3.11–3.13)
- **FastAPI** gateway (contract-first: export `docs/openapi.json`), **LangGraph** `StateGraph` for the agents,
  **ChromaDB** vector store with a **local embedder** (feature hashing, no model download, works offline),
  **Streamlit** UI, **PostgreSQL** (psycopg3, JSONB) with a **SQLite fallback** using the same portable SQL
  (`?` placeholders, `ON CONFLICT`), **anthropic** SDK, **Ollama** over plain HTTP, PyJWT, cryptography (Fernet),
  jsonschema, OpenTelemetry SDK, pytest.
- Note: recent anthropic SDKs reject `temperature` for some models, so don't send it to Claude. Use `temperature: 0`
  for Ollama.

### 3. Configuration
- **All settings come from `.env`** through one module (`app/config.py:get_settings()`). `.env` values override the
  shell. Tests set `APP_ENV_FILE=none` so they never read the real `.env`.
- Ship a fully commented `.env.example` covering: LLM keys, model ids, base URLs, Ollama fast/reasoning models,
  `LLM_PROVIDER_MODE`, timeouts, circuit-breaker settings, rate and token limits, daily budgets, `AUTH_MODE`
  (dev / oidc), vault key, egress allowlist, `DATABASE_URL`, `DB_BACKEND`, `SQLITE_PATH`, data/log dirs,
  `API_BASE_URL`, an optional Slack webhook and `DISPLAY_TIMEZONE`.
- Hosts in the LLM base URLs join the egress allowlist automatically.

### 4. LLM routing (`app/llm_router.py` is the only file that may call an LLM)
- Modes: **Auto** (Claude → Ollama → rules engine), **Claude** (→ rules), **Ollama** (→ rules), **Rules only**.
  Switchable at runtime from the UI (policy-checked) and lockable by the admin.
- Circuit breaker (N failures or latency spikes → cool-down → fallback), per-call canary token, PHI gate, ZDR headers,
  egress allowlist, token and $ budgets.
- A **deterministic rules engine** mirrors the policy criteria (`criteria.json` kept in sync with the policy docs). It
  cross-checks every LLM draft (the rules result wins on disagreement and lowers confidence) and drafts the memo
  alone when no LLM is available, so the demo always works with no key and no network.
- The UI sidebar shows each engine's status, with a green dot on the engine that served the last call and the fallback
  reason. Provide `scripts/check_llm.py` to print the effective config and make one test call.

### 5. Agents (LangGraph: intake → retrieval → drafting → persist, with an early END when blocked)
- **Intake:** validate the schema and standard codes, accept internal JSON or the industry standard format, run input
  rails, **tokenise PII into an encrypted vault** (deterministic HMAC tokens like `[[SSN_1a2b3c4d]]`, Fernet ciphertext
  in a `pii_vault` table, key in a file or `.env` outside the DB), **quarantine** sentences that trip a rail (skip the
  LLM for that record), extract missing facts from free text (never guess), set urgency.
- **Retrieval:** ReBAC-filtered RAG (only chunks from tenants the user may see), document sanitiser (strip HTML
  comments, scripts, instruction-like lines), spotlighting (`<policy_excerpt cite="...">`), On-Behalf-Of token.
- **Drafting:** JSON-schema output with automatic re-ask, citations required (`[Doc#Page]`), groundedness check (every
  citation and code must come from retrieved chunks or the code reference), output DLP, exfiltration-link filter,
  HTML/XSS encoding, AI-generated disclosure label, confidence score.
- **Human in the loop:** a negative outcome (deny) always sets `requires_clinician_hitl = True`. Nothing is final until
  an authorised human attests and signs. The human may sign **any** outcome; a different one is stored as an
  **override**, keeping the AI draft for audit. Statuses: NEEDS_SIGNOFF / REVIEW / FINALIZED / SUPERSEDED (a re-run
  supersedes the older unsigned draft).

### 6. Security: 24 guardrails in 6 layers, each with a test in `tests/test_guardrails_24.py`
- **L1 gateway:** OIDC/JWT and hashed virtual keys; RPM, token-per-minute and daily budgets plus circuit breaker; ZDR headers.
- **L2 input:** PII detection with checksums (Luhn, Verhoeff, mod-97) and the vault; injection classifier (NFKC,
  zero-width, Base64/hex decoding, several languages); topic rail; moderation; domain rule pack (for example no
  re-identification, no auto-deny, no bulk export).
- **L3 data:** ReBAC (OpenFGA-style tuples file); sanitiser and spotlighting; memory-write validation and
  right-to-erasure endpoint.
- **L4 agent/tool:** OBO tokens; policy-as-code (Cedar/OPA-style JSON with permit and forbid rules, for example a batch
  cap); attested HITL sign-off; MCP pinning (hash of each server entry, version pinning, typosquat and poisoned
  description checks).
- **L5 sandbox:** untrusted uploads parsed in an isolated process (scrubbed env, CPU/memory limits, timeout);
  egress allowlist.
- **L6 output:** DLP with ReBAC-gated restore; markdown image/link exfiltration filter; groundedness; canary; schema
  re-ask + XSS encoding; AI label; OTel spans + Sigma-style SIEM JSONL events + a red-team Go-Live gate (≥ 90% pass
  rate and zero PII leaks) that runs in `pytest`.
- Per-guardrail enforce/monitor switch for the admin (core controls such as the vault, ReBAC, HITL and DLP are always on).
- A resource the user can't see returns **404, not 403**, so its existence isn't leaked.

### 7. UI (Streamlit; fast on Windows)
- Explicit sign-in and sign-out with demo users; a role-based menu (admin sees only Admin, Audit and Guardrails).
- Screens: **Queue** (clickable KPI tiles as filters, search, Source column, nothing selected by default, the triage
  button disabled until a row is ticked, batch triage with per-row progress, CSV export, Final decision column) ·
  **Review** (status filter, deadline-sorted picker, final-decision banner above the AI draft banner, memo tabs:
  Summary / Criteria / Evidence side by side / Missing info / AI provenance / What-if; decision history with diff;
  bulk sign-off for clear approvals only; reveal-PII toggle that is audited) · **Insights** (outcomes, engine used,
  overrides, deadline risk, guardrail events) · **Ask policy** (cited Q&A with starter questions) · **Submit**
  (upload or paste either format, samples folder) · **Audit log** (KPIs, a picker for the latest 100–2000 events,
  level/principal/search filters, CSV export) · **Guardrails** (all controls and a playground that shows every stage
  and the fully cleaned text) · **Admin** (enable/disable models for a time or permanently, lock mode switching, live
  Postgres↔SQLite switch, seed or wipe with typed confirmation and log archiving, theme, guardrail modes).
- All timestamps stored in UTC and shown in local time (with `DISPLAY_TIMEZONE` for containers).
- Performance: use `127.0.0.1`, not `localhost`, on Windows; cache API calls; one DB connection per thread; a
  single-section navigation bar instead of rendering every tab.
- Light/dark themes, a presenter "demo guide" toggle, notifications, keyboard shortcuts, printable memo and
  request-for-info letter.

### 8. Data and scripts
- `scripts/generate_synthetic_data.py` makes every fixture: JSON records + standard-format bundles (both formats are
  loaded by the seed, with a Source label), policies with page markers, the code reference, ReBAC tuples, red-team
  prompts, playground samples and extra files to submit.
- `scripts/seed.py`, `reset_demo.ps1`/`scripts/reset_demo.py` (wipe and reseed, archive logs), `setup_postgres.py`
  (creates the app role and a read-only role that sees only a de-identified view), `triage_cli.py`, `run_redteam.py`,
  `pin_mcp.py`, `export_openapi.py`, `check_llm.py`.
- One-command setup and run scripts for both shells: `setup.ps1`/`setup.sh`, `run_api`, `run_ui`.

### 9. Claude Code / MCP assets
- `CLAUDE.md` with the non-negotiable rules and layout; `.claude/agents/` (one subagent per agent), `.claude/skills/`,
  `.claude/commands/` (for example `/triage <id>`, `/guardrail-gate`), `.claude/settings.json` hooks (a PreToolUse
  check that blocks PII, a PostToolUse audit emitter) and tool allow/deny lists.
- `.mcp.json` with **read-only** servers (Postgres as the read-only role on the de-identified view; filesystem limited to
  the policy folder), version-pinned, with hashes in `mcp_pins.json`, checked at API startup. Also provide a Claude
  Desktop config example. MCP is for developer tooling; the app itself talks to its stores directly.

### 10. Docker (separate from the local setup; must not change it)
- `Dockerfile` (python slim, non-root uid, healthcheck), `docker-compose.yml` with **db** (Postgres on host port 5433
  so it never clashes with a local install) + **api** + **ui** (`pull_policy: never`), `env_file: .env` with
  `APP_ENV_FILE=none`, state on a named volume (vault key, ChromaDB, SQLite, logs), ports bound to 127.0.0.1, Postgres
  init as a plain **`.sql`** file (a `.sh` fails with exit 126 on Windows checkouts), `.gitattributes` forcing LF
  for Docker files, and `docs/DOCKER.md`.

### 11. Tests (all must pass with no API key, no Ollama and no network)
- One test per guardrail, router fallbacks with a fake Ollama, pipeline outcomes for every sample, API auth and ReBAC
  (404 for other tenants), HITL rules, playground, both data formats, red-team eval gate. Run on SQLite and on Postgres
  (`TEST_DATABASE_URL`).

### 12. Documentation to deliver in `docs/`
- `README.md` (quick start for both shells and Docker, config table, demo script with an expected-outcome table,
  architecture diagram, guardrail table, layout, troubleshooting) · `LOCAL_SETUP.md` (from a bare laptop) ·
  `SPEC_TRACEABILITY.md` (every spec item → code → test) · `TEAM.md` · `data_flow.html` (what moves where on every
  screen) · `runbook.html` · **one final runbook HTML** with a screenshot of every screen and a legend for each
  element, run/menu/agent flows, API reference, Docker, viewing the data in pgAdmin 4 and DB Browser for SQLite,
  backup and restore, a presentation walkthrough and a glossary · `presentation_script_5min.html` (spoken lines, what
  to show, demo test cards, code map, glossary, likely Q&A). Make the HTML docs mobile-friendly (no horizontal
  scroll at 390 px).
- Keep the screenshot capture script (Playwright) and the runbook generator **outside the repo**, and say where they are.

### 13. Acceptance checklist (report each item with how you verified it)
- [ ] `setup` → `run_api` → `run_ui` works in a clean folder from the shareable zip
- [ ] Full test suite passes; the guardrail tests pass; red-team gate ≥ 90% with 0 leaks
- [ ] Each sample record gives its expected outcome in Rules-only mode
- [ ] The injection sample is quarantined, the LLM is skipped and the outcome comes from the facts
- [ ] A user scoped to one tenant cannot see the other tenant's records (404)
- [ ] A deny cannot be finalised without attestation and a rationale; an override is shown and counted
- [ ] Docker: all three containers healthy, data survives `down`/`up`, not running as root
- [ ] No `.env`, vault key or real PII in git, logs or the shareable zip

=====================================================================================================================

## Cost-saving tips (lessons from AuthPilot)

- **Front-load decisions.** Most of the cost came from rounds of UI feedback (sign-in, selection defaults, status
  wording, sidebar width, time zones, audit row count). Part B now states those defaults, so give all UI preferences
  in the first message.
- **Batch your requests.** One message with ten fixes costs far less than ten messages with one fix each, because
  every turn re-reads the project context.
- **Patches, not live editing.** Have changes made in the cloud copy and delivered as `git apply` patches. Driving a
  local Claude Code session for every small edit doubles the work.
- **Ask for verification once, at the end.** Screenshots and full test runs are expensive. Ask for them for the
  final check, not after every small change.
- **Questions are cheap; rebuilds are not.** Ask "how does X work" in chat. Ask for code changes only when you've
  decided you want them.
- **Keep generated HTML out of patches.** Large generated files (runbooks with images) should be re-sent as files to
  copy; patches on them fail when the local copy differs.
- **Check usage** on the gateway (`GET /key/info` on a LiteLLM proxy) at the start and end of each session.

## Reference: what AuthPilot shipped (for comparison)
- 3 agents, 24 guardrails in 6 layers, 72 tests, 13 seed claims (10 JSON + 3 FHIR R4), 5 payer policies (12 chunks),
  2 payers, 5 demo users, 9 policy-as-code permits + 4 forbid rules, 4 LLM modes, PostgreSQL + SQLite, Docker
  (3 containers).
- Key files to copy as starting points: `app/llm_router.py`, `app/guardrails/*`, `app/agents/graph.py`,
  `app/rag/store.py`, `app/db.py`, `app/config.py`, `ui/theme.py`, `docker-compose.yml`, `CLAUDE.md`, `.claude/`,
  `tests/test_guardrails_24.py`.
