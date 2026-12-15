"""Create the schema (SQLite or PostgreSQL per DATABASE_URL), load synthetic claims (data/sample_claims.json
plus the FHIR R4 bundles in data/fhir_seed/),
and ingest payer policies into ChromaDB.

Run:  python scripts/seed.py            (idempotent)
      python scripts/seed.py --reset    (drop app tables first: wipes determinations, vault, memory)
"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.rag import store  # noqa: E402
from app.sample_data import seed_claims  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("--reset", action="store_true")
    a = ap.parse_args()
    s = get_settings()
    if a.reset:
        db.drop_all()
    db.init_db()
    claims, by_source = seed_claims()
    for c in claims:
        db.upsert_claim(c)
    n = store.ingest()
    where = s.database_url.split("@")[-1] if db.backend() == "postgres" else str(s.sqlite_path)
    print(f"{db.backend()} ready at {where} with {len(claims)} synthetic claims "
          f"({by_source['json']} from internal JSON, {by_source['fhir']} from FHIR R4 bundles)")
    print(f"ChromaDB ready at {s.chroma_dir} with {n} policy chunks")


if __name__ == "__main__":
    main()
