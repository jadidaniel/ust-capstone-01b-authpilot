"""Control 9 (L3) — Permission-aware retrieval with OpenFGA-style ReBAC.

Tuples look like ``payer:PAYER-A#viewer@team:clinical-reviewers#member``. ``check``
expands usersets transitively, so a user who is a member of a team that is a viewer of
a payer can read that payer's policies and claims, and nothing else.
"""
from __future__ import annotations

import json
from functools import lru_cache

from app.config import ROOT_DIR


@lru_cache(maxsize=1)
def _tuples() -> list[tuple[str, str, str]]:
    raw = json.loads((ROOT_DIR / "data" / "rebac_tuples.json").read_text(encoding="utf-8"))["tuples"]
    out = []
    for t in raw:
        obj_rel, subject = t.split("@", 1)
        obj, rel = obj_rel.split("#", 1)
        out.append((obj, rel, subject))
    return out


def check(user: str, relation: str, obj: str, _depth: int = 0) -> bool:
    if _depth > 5:
        return False
    for o, r, subject in _tuples():
        if o != obj or r != relation:
            continue
        if subject == f"user:{user}":
            return True
        if "#" in subject:  # userset e.g. team:x#member
            s_obj, s_rel = subject.split("#", 1)
            if check(user, s_rel, s_obj, _depth + 1):
                return True
    return False


def allowed_payers(user: str, relation: str = "viewer") -> list[str]:
    payers = sorted({o.split(":", 1)[1] for o, _, _ in _tuples() if o.startswith("payer:")})
    return [p for p in payers if check(user, relation, f"payer:{p}")]


def can_reveal_phi(user: str, payer_id: str) -> bool:
    return check(user, "phi_revealer", f"payer:{payer_id}")


def can_sign_hitl(user: str, payer_id: str) -> bool:
    return check(user, "hitl_signer", f"payer:{payer_id}")


def can_read_audit(user: str) -> bool:
    return check(user, "reader", "system:audit")
