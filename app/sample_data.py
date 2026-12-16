"""Synthetic seed data: the internal-JSON claims plus the FHIR R4 seed bundles.

Both formats end up in the same internal claim shape, so the queue, agents and tests treat them alike.
- data/sample_claims.json        -> 10 claims in the internal JSON shape (C-1001 ... C-1010)
- data/fhir_seed/*.bundle.json   -> extra claims delivered as FHIR R4 Bundles (C-4001 ...), converted with fhir_to_claim
(data/fhir/ holds FHIR copies of the 10 JSON claims; they are test fixtures, not loaded again.)
"""
from __future__ import annotations

import json
from typing import Any

from app.config import get_settings
from app.fhir import fhir_to_claim


def json_claims() -> list[dict[str, Any]]:
    return json.loads((get_settings().data_dir / "sample_claims.json").read_text(encoding="utf-8"))["claims"]


def fhir_seed_claims() -> list[dict[str, Any]]:
    folder = get_settings().data_dir / "fhir_seed"
    if not folder.is_dir():
        return []
    return [fhir_to_claim(json.loads(p.read_text(encoding="utf-8"))) for p in sorted(folder.glob("*.bundle.json"))]


def seed_claims() -> tuple[list[dict[str, Any]], dict[str, int]]:
    """All seed claims and a count per source format."""
    j, f = json_claims(), fhir_seed_claims()
    return j + f, {"json": len(j), "fhir": len(f)}
