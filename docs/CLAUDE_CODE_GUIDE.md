# Editing AuthPilot locally with Claude Code

Do all further changes **in place** in your unzipped folder with Claude Code. Nothing needs to be downloaded again:
the code, the `.venv` with every package, the database and your `.env` all stay on your laptop. Git records every
change, so you can review or undo it, and push to the trainer's repo when you're ready.

---

## 1. Install Claude Code (once)
Official docs: https://code.claude.com/docs/en/setup

| OS | Command |
|---|---|
| Windows (PowerShell) | `irm https://claude.ai/install.ps1 \| iex` |
| Windows (CMD) | `curl -fsSL https://claude.ai/install.cmd -o install.cmd && install.cmd && del install.cmd` |
| Windows (WinGet) | `winget install Anthropic.ClaudeCode` |
| macOS / Linux | `curl -fsSL https://claude.ai/install.sh \| bash` |

We recommend [Git for Windows](https://git-scm.com/downloads/win) on Windows. It gives Claude Code a Bash shell, and you
need `git` for pushing anyway. Check the install with `claude --version`.

**Sign in:** run `claude` once and log in with your Claude account. If your trainer gave you a gateway or proxy key
instead, set it for Claude Code in your *user* settings file, never in the repo:
`%USERPROFILE%\.claude\settings.json` (Mac: `~/.claude/settings.json`)
```json
{ "env": { "ANTHROPIC_BASE_URL": "https://llmproxy.ustrnd.com", "ANTHROPIC_AUTH_TOKEN": "<proxy key>" } }
```
This only affects Claude Code. The app itself always reads its own `.env`, and `.env` wins over shell variables.

You can also use the **VS Code extension** (search "Claude Code" in Extensions) or the **Claude Desktop app → Code**
tab and open the same folder. They all read the same project files.

## 2. Open the project
```powershell
cd D:\UST-Capstone\prior-auth-copilot
claude
```
On the first start, Claude Code asks you to trust the folder. Say yes. It then automatically loads:

| What | File | Effect |
|---|---|---|
| Project rules | `CLAUDE.md` | No PHI, all LLM calls via `app/llm_router.py`, HITL on denials, `[PolicyDoc#Page]` citations, run guardrail tests |
| Hooks | `.claude/settings.json` | **PreToolUse** `scripts/check_no_phi.py` blocks writes or commands containing SSNs, Aadhaar, cards, keys. **PostToolUse** `scripts/emit_otel_audit.py` logs every tool call to `logs/claude_code_audit.jsonl` |
| Permissions | `.claude/settings.json` | Claude cannot read `.env` or the vault key; `claims_db` MCP writes are denied (read-only) |
| Skills | `.claude/skills/claims-triage`, `policy-citation-check` | Used automatically when relevant |
| Subagents | `.claude/agents/*.md` | IntakeValidatorAgent, PolicyRAGAgent, ClinicianBriefAgent (`/agents` lists them) |
| Slash commands | `.claude/commands/*.md` | `/triage-claim`, `/guardrail-gate` |
| MCP servers | `.mcp.json` | `claims_db` (Postgres MCP @0.6.2, read-only role, de-identified view only) and `policy_docs` (filesystem @2.4.3), both pinned. Claude Code asks you to approve them on first use; `/mcp` shows their status |

> **Mac only:** if `python` is not on your PATH, change `python` to `python3` in the two hook commands in
> `.claude/settings.json`. Hooks run with your system Python and need no packages.
> The MCP servers need **Node.js** (for `npx`, https://nodejs.org). They download once and are then cached.
> `claims_db` needs PostgreSQL running with the DB from `scripts/setup_postgres.py`. If you changed the read-only
> password, set `CLAIMS_DB_URL=postgresql://readonly_user:<pw>@localhost:5432/claims_mock` before starting `claude`.
> On SQLite only? Copy `docs/mcp.sqlite.example.json` over `.mcp.json` (it needs **uv**:
> https://docs.astral.sh/uv/), then run `python scripts/pin_mcp.py`.
> The spec's Postgres MCP package is officially archived upstream. It's pinned and limited to a read-only role here.

## 3. Try the spec's prompts inside Claude Code
```text
Use IntakeValidatorAgent to parse data/sample_claim.json, run Luhn/checksum PII redaction, and return a clean anonymized claim payload.

Invoke PolicyRAGAgent to retrieve top-3 medical necessity clauses for CPT 70553 under plan_tier='Gold', spotlighting retrieved chunks.

Delegate to ClinicianBriefAgent to synthesize a 1-page clinician brief with citations, confidence score, and mandatory HITL checkbox.

/triage-claim C-1002

Connect to claims_db (read-only) and policy_docs MCP servers. Verify tool descriptions for poisoning, pin versions, and fetch policy rules for CPT 27447.

/guardrail-gate
```

## 4. Everyday edit loop (no re-downloads)
1. **Make a branch** for the change:
   `git checkout -b feat/<short-name>`
2. **Ask Claude** in plain English, for example:
   - "Add a PAYER-B brain MRI policy for CPT 70553 and its criteria.json entry, then re-ingest."
   - "Add a new red-team case for Unicode homoglyph injection and make sure it is blocked."
   - "Show the processing time KPI as a chart on the Audit tab."
3. **Let it test.** CLAUDE.md tells Claude to run `pytest tests/test_guardrails_24.py`. Ask for the full gate with
   `/guardrail-gate` or `python -m pytest`.
4. **Review the change:** `git diff` (or ask Claude "summarise what you changed").
5. **Commit:** `git add -A && git commit -m "..."`. `.env`, the DB, logs and `.venv` are git-ignored.
6. **Run it:** if `run_api` is running with `--reload`, the API restarts by itself; Streamlit picks up changes to
   `ui/streamlit_app.py` when you refresh the page (click *Rerun*). Changes to `ui/theme.py` or `.streamlit/config.toml`
   need a UI restart (`.\run_ui.ps1`).

### When do I need to download anything?
| Change | Action needed |
|---|---|
| Python code, policies, prompts, tests, UI | None |
| Synthetic data or policies changed | `python scripts/seed.py` (re-indexes locally, no download) |
| `.env` values changed | Restart `run_api` and `run_ui` |
| A new package added to `requirements.txt` | `.\.venv\Scripts\python.exe -m pip install -r requirements.txt` (downloads only the new package) |
| `.mcp.json` changed (after review) | `python scripts/pin_mcp.py`, then restart Claude Code |

### Undo a bad change
- In Claude Code: press `Esc` twice to rewind, or run `/rewind`.
- With git: `git restore <file>` (single file) or `git reset --hard HEAD` (drops all uncommitted changes).

## 5. Push to the trainer's GitHub repo (when ready)
```powershell
git remote add origin https://github.com/<trainer-org>/<your-team-repo>.git
git push -u origin main                       # or push your feature branch and open a PR
```
The zip already contains one local commit on `main`. If the trainer's repo already has commits, use a feature branch:
`git checkout -b feat/api-core && git push -u origin feat/api-core`, then open a Pull Request.
