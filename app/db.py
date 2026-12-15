"""SQLite persistence: mock payer claims DB (FHIR-like), PII vault, determinations,
agent memory, virtual keys and usage metering.

SQLite keeps the local working copy install-free. The schema is plain SQL so it can
move to PostgreSQL later (Docker phase) without code changes beyond the driver.
"""
from __future__ import annotations

import json
import sqlite3
import threading
from contextlib import contextmanager
from datetime import datetime, timezone
from pathlib import Path
from typing import Any, Iterator

from app.config import get_settings

_LOCK = threading.RLock()

SCHEMA = """
CREATE TABLE IF NOT EXISTS claims (
    claim_id TEXT PRIMARY KEY,
    payer_id TEXT NOT NULL,
    plan_tier TEXT NOT NULL,
    urgency TEXT,
    resource_json TEXT NOT NULL,          -- source-of-record claim bundle (synthetic)
    received_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS pii_vault (
    token TEXT PRIMARY KEY,
    entity_type TEXT NOT NULL,
    ciphertext TEXT NOT NULL,             -- Fernet-encrypted original value
    subject_id TEXT,                      -- patient pseudonym, used for right-to-erasure
    created_at TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_vault_subject ON pii_vault(subject_id);
CREATE TABLE IF NOT EXISTS determinations (
    id TEXT PRIMARY KEY,
    claim_id TEXT NOT NULL,
    payer_id TEXT NOT NULL,
    patient_token TEXT,
    recommendation TEXT NOT NULL,
    requires_clinician_hitl INTEGER NOT NULL,
    status TEXT NOT NULL,                 -- PENDING_HITL | FINALIZED | BLOCKED
    memo_json TEXT NOT NULL,
    created_by TEXT NOT NULL,
    created_at TEXT NOT NULL,
    decided_by TEXT,
    decision TEXT,
    decision_comment TEXT,
    decided_at TEXT
);
CREATE TABLE IF NOT EXISTS agent_memory (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    subject_id TEXT,
    fact TEXT NOT NULL,
    source TEXT NOT NULL,
    created_at TEXT NOT NULL
);
CREATE TABLE IF NOT EXISTS virtual_keys (
    key_hash TEXT PRIMARY KEY,
    sub TEXT NOT NULL,
    scopes TEXT NOT NULL,
    created_at TEXT NOT NULL,
    expires_at TEXT NOT NULL,
    revoked INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS usage (
    day TEXT NOT NULL,
    principal TEXT NOT NULL,
    tokens INTEGER NOT NULL DEFAULT 0,
    usd REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (day, principal)
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def _db_path() -> Path:
    p = get_settings().sqlite_path
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


@contextmanager
def connect() -> Iterator[sqlite3.Connection]:
    with _LOCK:
        conn = sqlite3.connect(_db_path(), check_same_thread=False)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def init_db() -> None:
    with connect() as c:
        c.executescript(SCHEMA)


# ---------------------------------------------------------------- claims (read-mostly)
def upsert_claim(claim: dict[str, Any]) -> None:
    with connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO claims(claim_id,payer_id,plan_tier,urgency,resource_json,received_at) "
            "VALUES(?,?,?,?,?,?)",
            (claim["claim_id"], claim["payer_id"], claim["plan_tier"], claim.get("urgency", "routine"),
             json.dumps(claim), now_iso()),
        )


def get_claim(claim_id: str) -> dict[str, Any] | None:
    with connect() as c:
        row = c.execute("SELECT resource_json FROM claims WHERE claim_id=?", (claim_id,)).fetchone()
    return json.loads(row["resource_json"]) if row else None


def list_claims(payer_ids: list[str]) -> list[dict[str, Any]]:
    if not payer_ids:
        return []
    marks = ",".join("?" * len(payer_ids))
    with connect() as c:
        rows = c.execute(
            f"SELECT resource_json FROM claims WHERE payer_id IN ({marks}) ORDER BY claim_id", payer_ids
        ).fetchall()
    return [json.loads(r["resource_json"]) for r in rows]


def delete_claims_for_subject(claim_ids: list[str]) -> int:
    if not claim_ids:
        return 0
    marks = ",".join("?" * len(claim_ids))
    with connect() as c:
        cur = c.execute(f"DELETE FROM claims WHERE claim_id IN ({marks})", claim_ids)
        return cur.rowcount


# ---------------------------------------------------------------- determinations
def save_determination(row: dict[str, Any]) -> None:
    with connect() as c:
        c.execute(
            "INSERT OR REPLACE INTO determinations(id,claim_id,payer_id,patient_token,recommendation,"
            "requires_clinician_hitl,status,memo_json,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?)",
            (row["id"], row["claim_id"], row["payer_id"], row.get("patient_token"), row["recommendation"],
             int(row["requires_clinician_hitl"]), row["status"], json.dumps(row["memo"]), row["created_by"],
             now_iso()),
        )


def _det_row(r: sqlite3.Row) -> dict[str, Any]:
    d = dict(r)
    d["memo"] = json.loads(d.pop("memo_json"))
    d["requires_clinician_hitl"] = bool(d["requires_clinician_hitl"])
    return d


def get_determination(det_id: str) -> dict[str, Any] | None:
    with connect() as c:
        r = c.execute("SELECT * FROM determinations WHERE id=?", (det_id,)).fetchone()
    return _det_row(r) if r else None


def list_determinations(payer_ids: list[str], status: str | None = None) -> list[dict[str, Any]]:
    if not payer_ids:
        return []
    marks = ",".join("?" * len(payer_ids))
    sql = f"SELECT * FROM determinations WHERE payer_id IN ({marks})"
    args: list[Any] = list(payer_ids)
    if status:
        sql += " AND status=?"
        args.append(status)
    sql += " ORDER BY created_at DESC"
    with connect() as c:
        return [_det_row(r) for r in c.execute(sql, args).fetchall()]


def record_decision(det_id: str, user: str, decision: str, comment: str) -> None:
    with connect() as c:
        c.execute(
            "UPDATE determinations SET status='FINALIZED', decided_by=?, decision=?, decision_comment=?, "
            "decided_at=? WHERE id=?",
            (user, decision, comment, now_iso(), det_id),
        )


def delete_determinations_for_subject(subject_id: str) -> tuple[int, list[str]]:
    with connect() as c:
        ids = [r["claim_id"] for r in c.execute(
            "SELECT claim_id FROM determinations WHERE patient_token=?", (subject_id,)).fetchall()]
        cur = c.execute("DELETE FROM determinations WHERE patient_token=?", (subject_id,))
        return cur.rowcount, ids


# ---------------------------------------------------------------- usage metering (L1)
def add_usage(principal: str, tokens: int, usd: float) -> None:
    day = datetime.now(timezone.utc).date().isoformat()
    with connect() as c:
        c.execute(
            "INSERT INTO usage(day,principal,tokens,usd) VALUES(?,?,?,?) "
            "ON CONFLICT(day,principal) DO UPDATE SET tokens=tokens+excluded.tokens, usd=usd+excluded.usd",
            (day, principal, tokens, usd),
        )


def get_usage(principal: str) -> tuple[int, float]:
    day = datetime.now(timezone.utc).date().isoformat()
    with connect() as c:
        r = c.execute("SELECT tokens, usd FROM usage WHERE day=? AND principal=?", (day, principal)).fetchone()
    return (r["tokens"], r["usd"]) if r else (0, 0.0)
