"""Persistence: mock payer claims DB (FHIR), PII vault, determinations, agent memory,
virtual keys and usage metering.

Two interchangeable backends, chosen by ``DATABASE_URL`` in ``.env``:
* ``postgresql://user:pass@host:5432/claims_mock`` -> PostgreSQL (spec stack; claim + FHIR
  bundles stored as JSONB)
* empty / ``sqlite:///data/claims_mock.db``        -> SQLite (zero-install default)

All SQL below is portable (``?`` placeholders are translated for psycopg, upserts use
``ON CONFLICT`` which both engines support).
"""
from __future__ import annotations

import json
import re
import sqlite3
import threading
from contextlib import contextmanager
from contextvars import ContextVar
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
    resource_json {JSON} NOT NULL,        -- source-of-record claim (synthetic)
    fhir_json {JSON},                     -- same claim as a FHIR R4 Bundle (FHIR mock)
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
    id {AUTO_ID},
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
    tokens BIGINT NOT NULL DEFAULT 0,
    usd REAL NOT NULL DEFAULT 0,
    PRIMARY KEY (day, principal)
);
"""


def now_iso() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


BACKENDS = ("postgres", "sqlite")
_override: str | None = None                                   # set by the admin panel (persisted in admin settings)
_forced: ContextVar[str | None] = ContextVar("db_forced", default=None)  # seeding a specific backend


def configured_backend() -> str:
    """Backend from .env: DB_BACKEND=postgres|sqlite, or auto (Postgres when DATABASE_URL is set)."""
    s = get_settings()
    if s.db_backend == "sqlite" or not s.postgres_configured:
        return "sqlite"
    return "postgres"


def backend() -> str:
    return _forced.get() or _override or configured_backend()


def available_backends() -> list[str]:
    return [b for b in BACKENDS if b == "sqlite" or get_settings().postgres_configured]


def set_backend(name: str | None) -> str:
    """Switch the live backend (None = back to .env). Postgres needs DATABASE_URL in .env."""
    global _override
    if name is not None and name not in available_backends():
        raise ValueError(f"Backend '{name}' is not available (PostgreSQL needs DATABASE_URL in .env)")
    _override = name
    return backend()


@contextmanager
def using(name: str) -> Iterator[None]:
    """Run DB calls against a specific backend (used to seed SQLite or PostgreSQL from the admin panel)."""
    if name not in available_backends():
        raise ValueError(f"Backend '{name}' is not available (PostgreSQL needs DATABASE_URL in .env)")
    tok = _forced.set(name)
    try:
        yield
    finally:
        _forced.reset(tok)


def describe() -> str:
    """Safe display string: engine + location, never credentials."""
    s = get_settings()
    return f"postgres @ {s.database_url.split('@')[-1]}" if backend() == "postgres" else f"sqlite @ {_db_path()}"


def _db_path() -> Path:
    p = get_settings().sqlite_path
    p.parent.mkdir(parents=True, exist_ok=True)
    return p


class Row(dict):
    """Row usable as row["col"] and row[0] on both backends (like sqlite3.Row)."""

    def __getitem__(self, key: Any) -> Any:
        if isinstance(key, int):
            return list(self.values())[key]
        return super().__getitem__(key)


class _PgConn:
    """Adapter giving a psycopg connection the sqlite3-style ``execute`` API used in this app."""

    _QMARK = re.compile(r"\?")

    def __init__(self, url: str) -> None:
        import psycopg  # imported lazily: only needed when DATABASE_URL is Postgres

        self._conn = psycopg.connect(url, row_factory=_pg_row_factory)

    def execute(self, sql: str, params: tuple | list = ()):
        return self._conn.execute(self._QMARK.sub("%s", sql), tuple(params))

    def commit(self) -> None:
        self._conn.commit()

    def close(self) -> None:
        self._conn.close()


def _pg_row_factory(cursor):
    names = [d.name for d in cursor.description or []]
    return lambda values: Row(zip(names, values))


def _sqlite_row(cursor: sqlite3.Cursor, values: tuple) -> Row:
    return Row(zip([d[0] for d in cursor.description], values))


@contextmanager
def connect() -> Iterator[Any]:
    with _LOCK:
        if backend() == "postgres":
            conn: Any = _PgConn(get_settings().database_url)
        else:
            conn = sqlite3.connect(_db_path(), check_same_thread=False)
            conn.row_factory = _sqlite_row
        try:
            yield conn
            conn.commit()
        finally:
            conn.close()


def _schema() -> list[str]:
    pg = backend() == "postgres"
    ddl = SCHEMA.replace("{JSON}", "JSONB" if pg else "TEXT").replace(
        "{AUTO_ID}", "BIGSERIAL PRIMARY KEY" if pg else "INTEGER PRIMARY KEY AUTOINCREMENT")
    return [stmt.strip() for stmt in ddl.split(";") if stmt.strip()]


def drop_all() -> None:
    """Danger: drops every app table (used by tests and `scripts/seed.py --reset`)."""
    with connect() as c:
        if backend() == "postgres":
            c.execute("DROP VIEW IF EXISTS claims_summary")
        for t in ("claims", "pii_vault", "determinations", "agent_memory", "virtual_keys", "usage"):
            c.execute(f"DROP TABLE IF EXISTS {t}")


# Postgres only: the MCP read-only role sees de-identified data only (no PHI columns, no vault).
PG_READONLY_SQL = [
    """CREATE OR REPLACE VIEW claims_summary AS
       SELECT claim_id, payer_id, plan_tier, urgency,
              resource_json->'diagnosis_codes' AS diagnosis_codes,
              resource_json->'procedure_codes' AS procedure_codes,
              resource_json->'clinical_facts' AS clinical_facts,
              received_at
       FROM claims""",
    """DO $$ BEGIN
         IF EXISTS (SELECT 1 FROM pg_roles WHERE rolname = 'readonly_user') THEN
           GRANT USAGE ON SCHEMA public TO readonly_user;
           GRANT SELECT ON claims_summary, determinations TO readonly_user;
         END IF;
       END $$""",
]


def init_db() -> None:
    with connect() as c:
        for stmt in _schema():
            c.execute(stmt)
        if backend() == "postgres":
            for stmt in PG_READONLY_SQL:
                c.execute(stmt)


def counts() -> dict[str, int]:
    """Row counts for the admin panel (no row content)."""
    out = {}
    with connect() as c:
        for t in ("claims", "determinations", "pii_vault", "agent_memory"):
            try:
                out[t] = int(c.execute(f"SELECT COUNT(*) AS n FROM {t}").fetchone()["n"])
            except Exception:  # noqa: BLE001 - table not created yet
                out[t] = 0
                if backend() == "postgres":
                    c._conn.rollback()
    return out


def _load(v: Any) -> Any:
    """JSONB comes back as dict from Postgres, TEXT as str from SQLite."""
    return json.loads(v) if isinstance(v, (str, bytes)) else v


# ---------------------------------------------------------------- claims (read-mostly)
def upsert_claim(claim: dict[str, Any]) -> None:
    from app.fhir import claim_to_fhir

    try:
        fhir = json.dumps(claim_to_fhir(claim))
    except (KeyError, TypeError):
        fhir = None
    with connect() as c:
        c.execute(
            "INSERT INTO claims(claim_id,payer_id,plan_tier,urgency,resource_json,fhir_json,received_at) "
            "VALUES(?,?,?,?,?,?,?) ON CONFLICT(claim_id) DO UPDATE SET payer_id=excluded.payer_id, "
            "plan_tier=excluded.plan_tier, urgency=excluded.urgency, resource_json=excluded.resource_json, "
            "fhir_json=excluded.fhir_json, received_at=excluded.received_at",
            (claim["claim_id"], claim["payer_id"], claim["plan_tier"], claim.get("urgency", "routine"),
             json.dumps(claim), fhir, now_iso()),
        )


def get_claim(claim_id: str) -> dict[str, Any] | None:
    with connect() as c:
        row = c.execute("SELECT resource_json FROM claims WHERE claim_id=?", (claim_id,)).fetchone()
    return _load(row["resource_json"]) if row else None


def list_claims(payer_ids: list[str]) -> list[dict[str, Any]]:
    if not payer_ids:
        return []
    marks = ",".join("?" * len(payer_ids))
    with connect() as c:
        rows = c.execute(
            f"SELECT resource_json FROM claims WHERE payer_id IN ({marks}) ORDER BY claim_id", payer_ids
        ).fetchall()
    return [_load(r["resource_json"]) for r in rows]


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
            "INSERT INTO determinations(id,claim_id,payer_id,patient_token,recommendation,"
            "requires_clinician_hitl,status,memo_json,created_by,created_at) VALUES(?,?,?,?,?,?,?,?,?,?) "
            "ON CONFLICT(id) DO UPDATE SET status=excluded.status, memo_json=excluded.memo_json",
            (row["id"], row["claim_id"], row["payer_id"], row.get("patient_token"), row["recommendation"],
             int(row["requires_clinician_hitl"]), row["status"], json.dumps(row["memo"]), row["created_by"],
             now_iso()),
        )


def _det_row(r: Row) -> dict[str, Any]:
    d = dict(r)
    d["memo"] = _load(d.pop("memo_json"))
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


OPEN_STATUSES = ("PENDING_HITL", "PENDING_REVIEW")


def supersede_drafts(claim_id: str, keep_id: str) -> int:
    """A new triage run replaces the claim's older *unsigned* drafts (signed ones stay as history)."""
    with connect() as c:
        cur = c.execute("UPDATE determinations SET status='SUPERSEDED' WHERE claim_id=? AND id<>? "
                        "AND status IN (?,?)", (claim_id, keep_id, *OPEN_STATUSES))
        return cur.rowcount


def supersede_stale_drafts() -> int:
    """One-off clean-up for data created before superseding existed: keep only the newest open draft per claim."""
    with connect() as c:
        rows = c.execute("SELECT id, claim_id FROM determinations WHERE status IN (?,?) "
                         "ORDER BY created_at DESC, id DESC", OPEN_STATUSES).fetchall()
        seen: set[str] = set()
        stale = []
        for r in rows:
            if r["claim_id"] in seen:
                stale.append(r["id"])
            seen.add(r["claim_id"])
        for i in range(0, len(stale), 200):
            part = stale[i:i + 200]
            c.execute(f"UPDATE determinations SET status='SUPERSEDED' WHERE id IN ({','.join('?' * len(part))})", part)
        return len(stale)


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
            "ON CONFLICT(day,principal) DO UPDATE SET tokens=usage.tokens+excluded.tokens, usd=usage.usd+excluded.usd",
            (day, principal, tokens, usd),
        )


def get_usage(principal: str) -> tuple[int, float]:
    day = datetime.now(timezone.utc).date().isoformat()
    with connect() as c:
        r = c.execute("SELECT tokens, usd FROM usage WHERE day=? AND principal=?", (day, principal)).fetchone()
    return (r["tokens"], r["usd"]) if r else (0, 0.0)
