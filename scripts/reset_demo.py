"""Wipe the demo data and start from scratch (before a demo).

What it does, for the chosen database(s):
  1. drops every app table (claims, determinations / sign-offs, PII vault, memory, virtual keys, usage)
  2. recreates the schema (+ the PostgreSQL read-only view and grants for the MCP user)
  3. reloads the 10 synthetic sample claims (payer policies in ChromaDB are not user data and are kept)
  4. moves logs/*.jsonl to logs/archive/<timestamp>/ (so the audit log starts empty but nothing is lost)

Usage:
  python scripts/reset_demo.py                 # the database the app is currently using (asks to confirm)
  python scripts/reset_demo.py --db both --yes # PostgreSQL and SQLite, no prompt
  python scripts/reset_demo.py --db sqlite --keep-logs
  python scripts/reset_demo.py --reset-admin-settings   # also re-enable all LLMs, allow mode switching, .env DB/mode

Stop nothing: the API can keep running. Users must sign in again only if their UI page is reloaded.
"""
from __future__ import annotations

import argparse
import shutil
import sys
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import admin, db  # noqa: E402
from app.config import get_settings  # noqa: E402


def main() -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--db", choices=["current", "postgres", "sqlite", "both"], default="current")
    ap.add_argument("--keep-logs", action="store_true", help="do not archive logs/*.jsonl")
    ap.add_argument("--reset-admin-settings", action="store_true",
                    help="archive data/runtime/admin_settings.json (back to .env defaults)")
    ap.add_argument("--yes", action="store_true", help="do not ask for confirmation")
    a = ap.parse_args()

    persisted = admin.load().get("db_backend")
    if persisted:
        try:
            db.set_backend(persisted)
        except ValueError:
            pass
    targets = {"current": [db.backend()], "both": db.available_backends()}.get(a.db, [a.db])
    missing = [t for t in targets if t not in db.available_backends()]
    if missing:
        print(f"Not available: {missing}. PostgreSQL needs DATABASE_URL in .env.")
        return 2

    print("This deletes ALL determinations, clinician sign-offs, submitted claims, vault entries and memory in: "
          + ", ".join(targets))
    if not a.yes and input("Type YES to continue: ").strip() != "YES":
        print("Cancelled. Nothing changed.")
        return 1

    for t in targets:
        out = admin.seed(t, reset=True, reingest=False)
        print(f"[{t}] wiped and reseeded: {out['claims_loaded']} sample claims; now {out['counts']}")
    if not a.keep_logs:
        dest = admin.archive_logs()
        print(f"Logs archived to {dest}" if dest else "No logs to archive")
    if a.reset_admin_settings:
        path = get_settings().admin_settings_path
        if path.exists():
            dest = path.with_name(f"admin_settings.{time.strftime('%Y%m%d-%H%M%S')}.bak.json")
            shutil.move(str(path), dest)
            print(f"Admin settings moved to {dest} (restart the API to apply the .env defaults)")
    print("Done. Refresh the UI and sign in again.")
    return 0


if __name__ == "__main__":
    sys.exit(main())
