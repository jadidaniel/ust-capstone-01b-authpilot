"""One-time setup: create SQLite schema, load synthetic claims, ingest payer policies into ChromaDB.

Run:  python scripts/seed.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.config import get_settings  # noqa: E402
from app.rag import store  # noqa: E402


def main() -> None:
    s = get_settings()
    db.init_db()
    claims = json.loads((s.data_dir / "sample_claims.json").read_text(encoding="utf-8"))["claims"]
    for c in claims:
        db.upsert_claim(c)
    n = store.ingest()
    print(f"SQLite ready at {s.sqlite_path} with {len(claims)} synthetic claims")
    print(f"ChromaDB ready at {s.chroma_dir} with {n} policy chunks")


if __name__ == "__main__":
    main()
