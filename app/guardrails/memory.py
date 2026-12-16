"""Control 11 (L3) — Memory-write validation & right-to-erasure (GDPR / India DPDP Act 2023).

Agents may persist short "case facts" (e.g. "PT-ab12 completed 8 weeks PT") for
follow-up requests. Before a write we reject facts that contain raw PII, contain
instruction-like text (memory poisoning), or have no provenance. ``erase_subject``
removes every trace of a patient pseudonym: vault entries, memory, determinations, claims.
"""
from __future__ import annotations

from app import db
from app.guardrails.input_rails import detect_injection
from app.guardrails.pii_vault import detect, get_vault


class MemoryRejected(Exception):
    pass


def validate_fact(fact: str, source: str) -> None:
    if not source or "#" not in source and not source.startswith("claim:"):
        raise MemoryRejected("Fact has no verifiable provenance (needs claim:<id> or Doc#Page)")
    if detect(fact):
        raise MemoryRejected("Fact contains raw PII; store tokens only")
    if detect_injection(fact):
        raise MemoryRejected("Fact contains instruction-like content (memory poisoning)")
    if len(fact) > 500:
        raise MemoryRejected("Fact too long")


def remember(subject_id: str, fact: str, source: str) -> int:
    validate_fact(fact, source)
    with db.connect() as c:
        row = c.execute("INSERT INTO agent_memory(subject_id,fact,source,created_at) VALUES(?,?,?,?) RETURNING id",
                        (subject_id, fact, source, db.now_iso())).fetchone()
        return int(row["id"])


def recall(subject_id: str, limit: int = 20) -> list[dict]:
    with db.connect() as c:
        rows = c.execute("SELECT fact, source, created_at FROM agent_memory WHERE subject_id=? ORDER BY id DESC LIMIT ?",
                         (subject_id, limit)).fetchall()
    return [dict(r) for r in rows]


def erase_subject(subject_id: str) -> dict:
    with db.connect() as c:
        mem = c.execute("DELETE FROM agent_memory WHERE subject_id=?", (subject_id,)).rowcount
    dets, claim_ids = db.delete_determinations_for_subject(subject_id)
    claims = db.delete_claims_for_subject(claim_ids)
    vault = get_vault().erase_subject(subject_id)
    return {"subject_id": subject_id, "vault_entries": vault, "memory_facts": mem,
            "determinations": dets, "claims": claims}
