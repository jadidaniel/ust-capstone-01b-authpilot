"""One-time PostgreSQL setup for AuthPilot (spec stack: PostgreSQL FHIR mock + Postgres MCP).

Creates:
  * database  claims_mock
  * role      copilot_app    (owner; used by the app via DATABASE_URL)
  * role      readonly_user  (SELECT on de-identified view + determinations only; used by the claims_db MCP server)

Usage (any OS, from the project folder, with the venv python):
  python scripts/setup_postgres.py --admin-url postgresql://postgres:<postgres-password>@localhost:5432/postgres \
         --app-password <choose>  [--readonly-password readonly_pass]

Then put the printed DATABASE_URL into .env and run `python scripts/seed.py`.
"""
from __future__ import annotations

import argparse
import sys

import psycopg
from psycopg import sql


def ensure_role(cur, name: str, password: str) -> None:
    cur.execute("SELECT 1 FROM pg_roles WHERE rolname=%s", (name,))
    stmt = "ALTER ROLE {} WITH LOGIN PASSWORD {}" if cur.fetchone() else "CREATE ROLE {} WITH LOGIN PASSWORD {}"
    cur.execute(sql.SQL(stmt).format(sql.Identifier(name), sql.Literal(password)))


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--admin-url", required=True, help="superuser URL, e.g. postgresql://postgres:pw@localhost:5432/postgres")
    ap.add_argument("--app-password", required=True)
    ap.add_argument("--readonly-password", default="readonly_pass",
                    help="default matches .mcp.json; if you change it, set CLAIMS_DB_URL before starting Claude Code")
    ap.add_argument("--db", default="claims_mock")
    ap.add_argument("--host", default="localhost")
    ap.add_argument("--port", default="5432")
    a = ap.parse_args()

    with psycopg.connect(a.admin_url, autocommit=True) as conn, conn.cursor() as cur:
        ensure_role(cur, "copilot_app", a.app_password)
        ensure_role(cur, "readonly_user", a.readonly_password)
        cur.execute("SELECT 1 FROM pg_database WHERE datname=%s", (a.db,))
        if not cur.fetchone():
            cur.execute(sql.SQL("CREATE DATABASE {} OWNER copilot_app").format(sql.Identifier(a.db)))
        cur.execute(sql.SQL("GRANT CONNECT ON DATABASE {} TO readonly_user").format(sql.Identifier(a.db)))

    print("PostgreSQL ready.\nAdd this line to .env:\n")
    print(f"DATABASE_URL=postgresql://copilot_app:{a.app_password}@{a.host}:{a.port}/{a.db}\n")
    print("MCP (.mcp.json claims_db) connection string:")
    print(f"postgresql://readonly_user:{a.readonly_password}@{a.host}:{a.port}/{a.db}")
    print("\nNext: python scripts/seed.py   (creates tables, view and read-only grants, loads synthetic data)")


if __name__ == "__main__":
    sys.exit(main())
