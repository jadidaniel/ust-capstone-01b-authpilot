"""Triage one claim from the command line (de-identified output only).

Usage:  python scripts/triage_cli.py C-1001 [--user dr.rao]
        python scripts/triage_cli.py path/to/claim.json
"""
from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

from app import db  # noqa: E402
from app.agents.graph import triage_claim  # noqa: E402
from app.guardrails.gateway import known_users  # noqa: E402


def main() -> None:
    ap = argparse.ArgumentParser()
    ap.add_argument("claim")
    ap.add_argument("--user", default="dr.rao")
    a = ap.parse_args()
    db.init_db()
    p = Path(a.claim)
    claim = json.loads(p.read_text()) if p.exists() else db.get_claim(a.claim)
    if claim is None:
        from app.sample_data import seed_claims
        claims = seed_claims()[0]  # JSON claims + FHIR seed bundles
        claim = next((c for c in claims if c["claim_id"] == a.claim), None)
    if claim is None:
        sys.exit(f"Claim {a.claim} not found")
    res = triage_claim(claim, user=a.user, roles=known_users()[a.user]["roles"])
    print(json.dumps(res, indent=2))


if __name__ == "__main__":
    main()
