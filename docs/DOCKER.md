# Running AuthPilot on Docker Desktop

Docker packages the whole app into containers. The same setup runs on a laptop or a production server.
It **does not change the normal setup**: `.venv`, `run_api.ps1` and `run_ui.ps1` keep working exactly as before. Docker uses
its own database and its own storage volumes, so the two never touch each other's data.

| Container | What it runs | Address on your machine |
|---|---|---|
| `db` | PostgreSQL 17 (claims, determinations, sign-offs, PII vault) | `127.0.0.1:5433` (5433, so it never clashes with a local PostgreSQL on 5432) |
| `api` | FastAPI + the 3 agents + guardrails | http://127.0.0.1:8000/docs |
| `ui` | Streamlit dashboard | http://127.0.0.1:8501 |

## 1. Install Docker Desktop (once)
1. Download it from https://www.docker.com/products/docker-desktop/ and install it. On Windows, accept the WSL 2 option.
2. Start Docker Desktop and wait until it says *Engine running*.
3. Check it in PowerShell: `docker --version` and `docker compose version`.

## 2. Start AuthPilot in Docker
First stop the normal app if it is running (Ctrl+C in both windows), because both use ports 8000 and 8501.
Then, in the project folder:
```powershell
docker compose up -d --build
```
The first build takes a few minutes. After that, open http://127.0.0.1:8501 and sign in as usual.
On first start the API creates the tables and loads the 13 sample claims (10 JSON + 3 FHIR). It also builds the policy index.

Check the containers:
```powershell
docker compose ps            # all three should say "healthy"
docker compose logs -f api   # live API log (Ctrl+C to stop following)
```

## 3. Daily use
| Task | Command |
|---|---|
| Stop (data is kept) | `docker compose stop` |
| Start again | `docker compose start` |
| Stop and remove containers (data is kept in volumes) | `docker compose down` |
| Rebuild after applying a patch / changing code | `docker compose up -d --build` |
| Wipe Docker's data and start fresh | `docker compose down -v` (deletes the `pgdata` and `state` volumes) |
| Query the Docker database | `docker compose exec db psql -U copilot_app -d claims_mock` |
| Reset demo data inside Docker | `docker compose exec api python scripts/reset_demo.py --yes` |

## 4. Configuration
- **LLM settings come from your existing `.env`**: the key, model, base URL and mode. Compose passes them into the
  containers at start-up. They are **never copied into the image**: `.dockerignore` excludes `.env` and the vault key.
- Docker overrides only the values that must differ inside containers:

  | Setting | Value in Docker | Why |
  |---|---|---|
  | `DATABASE_URL` | the `db` container | Its own PostgreSQL, separate from your local one |
  | `OLLAMA_BASE_URL` | `http://host.docker.internal:11434` | Reaches Ollama running on your machine |
  | `API_BASE_URL` | `http://api:8000` | The UI talks to the API container |
  | `SQLITE_PATH`, `CHROMA_DIR`, `LOG_DIR`, `ADMIN_SETTINGS_PATH` | `/var/lib/authpilot/...` | Stored in the `state` volume |
- Optional extra lines for `.env` (they only affect Docker):
  ```
  DOCKER_PG_PASSWORD=choose-a-password      # default: authpilot-docker (set before the first "up")
  DOCKER_API_PORT=8000                      # change if 8000 is busy
  DOCKER_UI_PORT=8501
  DOCKER_PG_PORT=5433
  DOCKER_OLLAMA_URL=http://host.docker.internal:11434
  DISPLAY_TIMEZONE=Asia/Kolkata             # time zone for times shown in the UI (containers run on UTC)
  ```
- All ports are bound to `127.0.0.1`, so they are reachable only from this machine. To expose the app on a server,
  put a reverse proxy with HTTPS and real sign-in (`AUTH_MODE=oidc`) in front. Do not open the ports directly.

## 5. Where the data lives
| Volume | Contents |
|---|---|
| `authpilot_pgdata` | PostgreSQL database |
| `authpilot_state` | PII vault key, ChromaDB index, SQLite fallback, admin settings, audit logs (`siem_events.jsonl`, `otel_spans.jsonl`) |

The vault key is in a volume, so it survives rebuilds. Do not delete `authpilot_state` unless you also wipe the database:
without the key, revealed PHI cannot be decrypted.

Back up the Docker data:
```powershell
docker compose exec -T db pg_dump -U copilot_app claims_mock > authpilot-docker-db.sql
docker run --rm -v authpilot_state:/s -v ${PWD}:/b alpine tar czf /b/authpilot-docker-state.tgz -C /s .
```

## 6. Security notes
- Containers run as a non-root user (uid 10001). The Guardrails page shows `running as root: False`.
- The read-only `readonly_user` role for the claims_db MCP is created automatically by `docker/postgres-init.sql` (password `readonly-docker`; change it with `ALTER ROLE readonly_user PASSWORD '...'`).
- The image contains only synthetic sample data and no secrets.

## 7. Troubleshooting
| Problem | Fix |
|---|---|
| `port is already allocated` | Stop the local app, or set `DOCKER_API_PORT` / `DOCKER_UI_PORT` in `.env` |
| `db` exits during first start | `docker compose logs db`, then `docker compose down -v` and `docker compose up -d` to re-run the first-time database setup |
| `api` stays "starting" | `docker compose logs api`. Usually a wrong `DOCKER_PG_PASSWORD` after the first start: use `docker compose down -v` to recreate the database |
| Claude fails in Docker but works locally | Your company proxy or VPN may need to be configured in Docker Desktop → Settings → Resources → Proxies |
| Ollama not reachable | Ollama must be running on the host. On Linux servers, `host.docker.internal` comes from `extra_hosts` |
