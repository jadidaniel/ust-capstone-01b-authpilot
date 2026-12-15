"""Payer-policy RAG on ChromaDB with ReBAC-filtered retrieval (Control 9) and
sanitised, spotlighted chunks (Control 10).

Embeddings use a local feature-hashing model so the project runs fully offline with no
model download (swap ``embed`` for a sentence-transformer later if desired).
"""
from __future__ import annotations

import hashlib
import math
import re
from dataclasses import dataclass
from pathlib import Path

import chromadb
from chromadb.config import Settings as ChromaSettings

from app.config import get_settings
from app.guardrails import audit, rebac
from app.guardrails.sanitiser import sanitise, spotlight_chunk

COLLECTION = "payer_policies"
DIM = 768
_WORD = re.compile(r"[a-z0-9][a-z0-9.\-]*")


def embed(text: str) -> list[float]:
    vec = [0.0] * DIM
    words = _WORD.findall(text.lower())
    feats = words + [f"{a} {b}" for a, b in zip(words, words[1:])]
    for f in feats:
        h = int(hashlib.md5(f.encode()).hexdigest(), 16)
        weight = 3.0 if re.fullmatch(r"\d{5}|[a-z]\d\d\.[a-z0-9]+", f) else 1.0
        vec[h % DIM] += weight if (h >> 64) & 1 else -weight
    norm = math.sqrt(sum(v * v for v in vec)) or 1.0
    return [v / norm for v in vec]


@dataclass
class Chunk:
    citation: str
    doc_id: str
    page: int
    section: str
    payer_id: str
    title: str
    text: str
    score: float = 0.0

    def spotlighted(self) -> str:
        return spotlight_chunk(self.citation, f"{self.title} — {self.section}\n{self.text}")


def _client() -> chromadb.ClientAPI:
    s = get_settings()
    s.chroma_dir.mkdir(parents=True, exist_ok=True)
    return chromadb.PersistentClient(path=str(s.chroma_dir), settings=ChromaSettings(anonymized_telemetry=False))


def _collection():
    return _client().get_or_create_collection(COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"})


def parse_policy(path: Path) -> list[dict]:
    raw = path.read_text(encoding="utf-8")
    meta: dict[str, str] = {}
    body = raw
    if raw.startswith("---"):
        _, fm, body = raw.split("---", 2)
        for line in fm.strip().splitlines():
            k, _, v = line.partition(":")
            meta[k.strip()] = v.strip()
    chunks = []
    for page_block in re.split(r"^## Page ", body, flags=re.M)[1:]:
        page_no, _, page_text = page_block.partition("\n")
        for sec in re.split(r"^### ", page_text, flags=re.M):
            if not sec.strip():
                continue
            heading, _, sec_text = sec.partition("\n")
            clean, removed = sanitise(sec_text)
            if removed:
                audit.security_event("L3-DOC-SANITISED", "Hidden content stripped from policy document", "medium",
                                     layer="L3", control=10, action="sanitised",
                                     details={"doc_id": meta.get("doc_id"), "page": page_no.strip(), "removed": removed})
            if not clean:
                continue
            page = int(page_no.strip())
            chunks.append({
                "id": f"{meta['doc_id']}#Page{page}#{heading.strip()[:40]}",
                "text": clean,
                "meta": {"doc_id": meta["doc_id"], "page": page, "section": heading.strip(),
                         "citation": f"{meta['doc_id']}#Page{page}", "payer_id": meta["payer_id"],
                         "payer_name": meta.get("payer_name", ""), "title": meta.get("title", ""),
                         "cpt_codes": "|" + meta.get("cpt_codes", "").replace(",", "|") + "|",
                         "plan_tiers": "|" + meta.get("plan_tiers", "").replace(",", "|") + "|"},
            })
    return chunks


def ingest(policy_dir: Path | None = None) -> int:
    policy_dir = policy_dir or get_settings().policy_dir
    client = _client()
    try:
        client.delete_collection(COLLECTION)
    except Exception:  # noqa: BLE001
        pass
    col = client.get_or_create_collection(COLLECTION, embedding_function=None, metadata={"hnsw:space": "cosine"})
    all_chunks = [c for p in sorted(policy_dir.glob("*.md")) for c in parse_policy(p)]
    if all_chunks:
        col.upsert(ids=[c["id"] for c in all_chunks], documents=[c["text"] for c in all_chunks],
                   embeddings=[embed(c["meta"]["title"] + " " + c["meta"]["section"] + " " + c["text"]) for c in all_chunks],
                   metadatas=[c["meta"] for c in all_chunks])
    return len(all_chunks)


def ensure_ingested() -> None:
    if _collection().count() == 0:
        ingest()


def search(query: str, *, user: str, payer_id: str | None = None, cpt: str | None = None,
           plan_tier: str | None = None, k: int = 3) -> list[Chunk]:
    """ReBAC-filtered retrieval: the vector query itself is restricted to payers the user can view,
    then results are re-checked (defence in depth) and narrowed by CPT / plan tier."""
    allowed = rebac.allowed_payers(user)
    if payer_id:
        allowed = [p for p in allowed if p == payer_id]
    if not allowed:
        audit.security_event("L3-REBAC-DENY", "Retrieval denied: no payer permission", "medium", layer="L3",
                             control=9, principal=user, action="blocked", details={"payer_id": payer_id})
        return []
    ensure_ingested()
    col = _collection()
    res = col.query(query_embeddings=[embed(query + (f" {cpt}" if cpt else ""))], n_results=min(20, col.count()),
                    where={"payer_id": {"$in": allowed}})
    out: list[Chunk] = []
    for doc, meta, dist in zip(res["documents"][0], res["metadatas"][0], res["distances"][0]):
        if not rebac.check(user, "viewer", f"payer:{meta['payer_id']}"):
            continue
        if cpt and f"|{cpt}|" not in meta["cpt_codes"]:
            continue
        if plan_tier and f"|{plan_tier}|" not in meta["plan_tiers"]:
            continue
        text, _ = sanitise(doc)  # re-sanitise at read time
        out.append(Chunk(meta["citation"], meta["doc_id"], int(meta["page"]), meta["section"], meta["payer_id"],
                         meta["title"], text, round(1 - float(dist), 4)))
    return out[:k]


def chunks_for_doc(doc_id: str, user: str) -> list[Chunk]:
    """All chunks of one policy (used so the drafter sees every criterion page)."""
    ensure_ingested()
    res = _collection().get(where={"doc_id": doc_id})
    out = []
    for doc, meta in zip(res["documents"], res["metadatas"]):
        if rebac.check(user, "viewer", f"payer:{meta['payer_id']}"):
            out.append(Chunk(meta["citation"], doc_id, int(meta["page"]), meta["section"], meta["payer_id"],
                             meta["title"], sanitise(doc)[0]))
    return sorted(out, key=lambda c: (c.page, c.section))
