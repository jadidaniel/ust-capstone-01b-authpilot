# Step-by-step: run AuthPilot on your laptop

This guide assumes nothing is installed yet. Steps marked **(once)** only need to be done the first time. After that,
starting the app is just **Step 7**.

---

## Step 1: Install Python (once)
- **Windows:** download Python 3.11, 3.12 or 3.13 from https://www.python.org/downloads/ .
  In the installer, **tick "Add python.exe to PATH"**, then click *Install Now*.
- **macOS:** install it from python.org, or run `brew install python@3.12`.

Check it: open a new PowerShell (Windows) or Terminal (Mac) and run
```powershell
python --version        # Mac: python3 --version
```
You should see `Python 3.11.x` or newer.

## Step 2: (Optional) Install Ollama for the local fallback (once)
1. Download it from https://ollama.com/download and install it. It runs in the background on port 11434.
2. Pull the model(s) named in your `.env`:
   ```powershell
   ollama pull llama3.2:1b
   ollama pull qwen3.8:27b     # only if that tag exists and your laptop has the RAM; otherwise skip it
   ```
   If the reasoning model is missing, the app automatically uses `OLLAMA_MODEL` instead.

You can skip Ollama completely. Without it, the app uses Claude, and if Claude is also unreachable it falls back to the
built-in rules engine.

## Step 2b: (Optional) Install PostgreSQL (once)
Skip this step to use SQLite, which needs no install. To match the spec stack (PostgreSQL FHIR mock + Postgres MCP):
1. Install PostgreSQL 14 or newer from https://www.postgresql.org/download/ (Windows: the EDB installer).
   Note the password you set for the `postgres` superuser. Keep the port at 5432.
2. You'll create the database in Step 6b, after the project's Python environment exists.

## Step 3: Unzip the project (once)
Unzip `authpilot-prior-auth-copilot.zip` to a permanent location, for example
`D:\UST-Capstone\prior-auth-copilot` (Windows) or `~/UST-Capstone/prior-auth-copilot` (Mac).
**From now on, always work in this folder.** You never need to download the zip again (see `docs/CLAUDE_CODE_GUIDE.md`).

## Step 4: Open a terminal in the project folder
- **Windows:** in File Explorer open the folder, click the address bar, type `powershell` and press Enter.
- **Mac:** in Terminal run `cd ~/UST-Capstone/prior-auth-copilot`.

## Step 5: Run the setup script (once, takes 2–5 minutes)
```powershell
# Windows
Set-ExecutionPolicy -Scope CurrentUser RemoteSigned   # only if PowerShell refuses to run scripts
.\setup.ps1
```
```bash
# Mac / Linux
chmod +x *.sh && ./setup.sh
```
The script:
1. creates a private Python environment in `.venv\` (all packages are downloaded **once**, into this folder only)
2. installs the pinned packages from `requirements.txt`
3. keeps your existing `.env` (or creates one from `.env.example`)
4. creates the SQLite database and the ChromaDB policy index from the synthetic data

## Step 6: Fill in `.env` (once)
Open `.env` in any editor (`notepad .env` or VS Code) and set:
```ini
ANTHROPIC_API_KEY=<your key>
ANTHROPIC_MODEL=claude-sonnet-5-gama
ANTHROPIC_BASE_URL=https://llmproxy.ustrnd.com
OLLAMA_BASE_URL=http://localhost:11434
OLLAMA_MODEL=llama3.2:1b
OLLAMA_FAST_MODEL=llama3.2:1b
OLLAMA_REASONING_MODEL=qwen3.8:27b
ENABLE_SECURITY_GUARDRAILS=true

# Recommended: give the Claude proxy time to answer before failing over
LLM_TIMEOUT_SECONDS=60
LATENCY_SPIKE_SECONDS=30

# Database selection (the Admin user can also switch this at runtime)
DB_BACKEND=auto                  # auto = PostgreSQL if DATABASE_URL is set, else SQLite | postgres | sqlite
SQLITE_PATH=data/claims_mock.db
```
Save it, then check the wiring:
```powershell
.\.venv\Scripts\python.exe scripts\check_llm.py     # Mac: ./.venv/bin/python scripts/check_llm.py
```
Expected output: `"provider": "claude"`. If Claude fails, you'll see `"provider": "ollama_fallback"` together with
`fallback_reason`. If neither answers, a message says the rules engine will be used.

## Step 6b: (Only if you installed PostgreSQL) create the database (once)
```powershell
.\.venv\Scripts\python.exe scripts\setup_postgres.py --admin-url postgresql://postgres:<postgres-pw>@localhost:5432/postgres --app-password <choose-one>
```
It creates the `claims_mock` database, an app role `copilot_app` and a read-only role `readonly_user`, whose default
password `readonly_pass` matches `.mcp.json`. Copy the printed `DATABASE_URL=...` line into `.env`, then run:
```powershell
.\.venv\Scripts\python.exe scripts\seed.py
```
It should print `postgres ready at localhost:5432/claims_mock`. To switch to SQLite at any time, either sign in as
**Admin** → Database → SQLite (no restart; seed SQLite first from the same panel), or set `DB_BACKEND=sqlite` in `.env`
and restart the API.

## Step 7: Start the app (every time)
You need **two** terminals, both opened in the project folder.

| | Windows | Mac / Linux |
|---|---|---|
| Terminal 1: API | `.\run_api.ps1` | `./run_api.sh` |
| Terminal 2: UI | `.\run_ui.ps1` | `./run_ui.sh` |

- UI: http://localhost:8501
- API docs (Swagger): http://localhost:8000/docs
- Health: http://localhost:8000/healthz

To stop, press `Ctrl+C` in each terminal. After pulling new code, restart **both** (the UI does not reload
`ui/theme.py` on its own).

## Step 8: Try it
Follow the 5-minute demo in `README.md` section 3: sign in as Dr. Rao, triage claims, sign a denial and try an
injection attack. Then:
- switch on **🎬 Demo guide** in the sidebar for step-by-step tips on every section;
- in HITL review open a determination and try the **Policy evidence** and **What-if** tabs;
- open **📊 Insights** for the dashboard;
- sign in as **Admin** to see the admin panel (models, mode lock, guardrails 5–7 monitor-only, colour theme, database switch, seed/wipe).
- in **HITL review** try ⚡ Bulk sign-off (clear approvals only) and 🕘 Decision history; on **Guardrails** try the
  playground. Press `1`–`7` to switch sections; the 🔔 in the sidebar lists deadlines and admin changes.

Light or dark mode: ⋮ menu (top right) → Settings → Choose app theme. Sidebar → 🎨 Appearance → Compact layout.

The full user manual is `docs/runbook.html`; the presentation script and Q&A are in `docs/presentation_guide.html`.

## Step 9: Run the tests and the Go-Live gate
```powershell
.\.venv\Scripts\python.exe -m pytest                       # 70 tests, about 10 s, no API key needed
.\.venv\Scripts\python.exe -m pytest tests\test_guardrails_24.py -v
.\.venv\Scripts\python.exe scripts\run_redteam.py          # must print GO-LIVE GATE: PASSED
```

## Useful extras
| Task | Command (Windows; on Mac use `./.venv/bin/python` and `/`) |
|---|---|
| Triage one claim in the terminal | `.\.venv\Scripts\python.exe scripts\triage_cli.py C-1002` |
| Triage a FHIR bundle | `.\.venv\Scripts\python.exe scripts\triage_cli.py data\fhir\C-1004.bundle.json` |
| Wipe and reseed before a demo | `.\reset_demo.ps1` (asks for YES; `--db both --yes` for PostgreSQL and SQLite, `--keep-logs` to keep the audit log, `--reset-admin-settings` to go back to `.env` defaults). Or Admin → Seed or wipe. |
| Reset all data (lower level) | `.\.venv\Scripts\python.exe scripts\seed.py --reset` (works for Postgres and SQLite) |
| Run tests against Postgres | `$env:TEST_DATABASE_URL="postgresql://copilot_app:<pw>@localhost:5432/claims_test"; .\.venv\Scripts\python.exe -m pytest` (create an empty `claims_test` DB owned by `copilot_app` first) |
| Regenerate synthetic data | `.\.venv\Scripts\python.exe scripts\generate_synthetic_data.py` then `scripts\seed.py` |
| Re-export the API contract | `.\.venv\Scripts\python.exe scripts\export_openapi.py` |
| Activate the venv for plain `python`/`pytest` | `.\.venv\Scripts\Activate.ps1` (Mac: `source .venv/bin/activate`) |

## Common problems
| Problem | Fix |
|---|---|
| `connection refused` on port 5432 | The PostgreSQL service isn't running (Windows: Services → postgresql-x64-NN → Start), or blank `DATABASE_URL` to use SQLite. |
| `password authentication failed` | Re-run `setup_postgres.py` with the right `--admin-url`; it resets the role passwords. |
| `python` not found | Reinstall Python with "Add to PATH" ticked, then open a **new** terminal. |
| `running scripts is disabled` | `Set-ExecutionPolicy -Scope CurrentUser RemoteSigned` |
| UI shows "Cannot reach the API" | Terminal 1 (API) must be running first. |
| Port 8000 or 8501 in use | Close the other app, or change `--port` in `run_api.*` and `API_BASE_URL` in `.env`. |
| Memos say *Drafted by rules_engine* | No LLM reachable. Run `scripts\check_llm.py` to see the reason (key, proxy, Ollama not running). |
| `Egress to 'x' is not in the allowlist` | Add that host to `EGRESS_ALLOWLIST` in `.env`. |
| A model or the mode switch is missing in the sidebar | The Admin disabled it or locked switching: sign in as Admin → LLM providers / LLM mode policy. |
| Triage takes 20–40 s or falls back to Ollama | Set `LLM_TIMEOUT_SECONDS=60` and `LATENCY_SPIKE_SECONDS=30` in `.env` and restart the API. |
| New screens or styling not showing | Restart the UI (`.\run_ui.ps1`). |
| Behind a corporate proxy, pip fails | `pip install --proxy http://proxy:port -r requirements.txt` inside the venv. |
