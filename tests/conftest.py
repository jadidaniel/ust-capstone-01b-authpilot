"""Test isolation: every test session gets its own SQLite DB, Chroma dir, logs and vault key,
and runs with LLM_PROVIDER_MODE=offline unless a test opts into the fake-LLM fixture."""
from __future__ import annotations

import json
import os
import re
import sys
import tempfile
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(ROOT))

_TMP = Path(tempfile.mkdtemp(prefix="pa_copilot_test_"))
os.environ.update({
    "APP_ENV_FILE": "none",  # tests never read the developer's real .env
    "LLM_PROVIDER_MODE": "offline",
    "SQLITE_PATH": str(_TMP / "test.db"),
    "CHROMA_DIR": str(_TMP / "chroma"),
    "LOG_DIR": str(_TMP / "logs"),
    "ADMIN_SETTINGS_PATH": str(_TMP / "admin_settings.json"),
    "DB_BACKEND": "auto",
    "DATA_DIR": str(ROOT / "data"),
    "RATE_LIMIT_RPM": "100000",
    "TOKENS_PER_MINUTE": "100000000",
    "SLACK_WEBHOOK_URL": "",
    "DAILY_TOKEN_BUDGET": "100000000",
    "DAILY_USD_BUDGET": "1000",
    "AUTH_MODE": "dev",
    # Set TEST_DATABASE_URL=postgresql://... to run the whole suite against PostgreSQL
    "DATABASE_URL": os.environ.get("TEST_DATABASE_URL", ""),
    "ENABLE_SECURITY_GUARDRAILS": "true",
})

from cryptography.fernet import Fernet  # noqa: E402

os.environ["PII_VAULT_KEY"] = Fernet.generate_key().decode()

from app import db, llm_router  # noqa: E402
from app.config import reload_settings  # noqa: E402
from app.guardrails.pii_vault import reset_vault  # noqa: E402
from app.rag import store  # noqa: E402

reload_settings()
reset_vault()
if db.backend() == "postgres":
    db.drop_all()  # tests always start from an empty database
db.init_db()
CLAIMS = json.loads((ROOT / "data" / "sample_claims.json").read_text())["claims"]
for _c in CLAIMS:
    db.upsert_claim(_c)
store.ingest()


@pytest.fixture
def claims():
    return [json.loads(json.dumps(c)) for c in CLAIMS]


def _fake_memo_from_prompt(user_prompt: str) -> dict:
    allowed = re.search(r"allowed citations: ([^)]*)\)", user_prompt)
    cites = [c.strip() for c in allowed.group(1).split(",") if c.strip()] if allowed else []
    checklist = json.loads(user_prompt.split("PRE-COMPUTED RULES-ENGINE CHECKLIST (verify it, do not copy blindly):\n", 1)[1]
                           .rsplit("\n\nWrite the JSON brief now.", 1)[0])
    return {"recommendation": checklist["recommendation"],
            "summary": "Fake LLM brief: criteria reviewed against the cited payer policy excerpts.",
            "criteria_assessment": [{"criterion": c["criterion"], "met": c["met"], "evidence": c.get("evidence", ""),
                                     "citation": c["citation"]} for c in checklist["criteria"]] or
                                   ([{"criterion": "Policy reviewed", "met": None, "evidence": "n/a", "citation": cites[0]}] if cites else []),
            "missing_information": checklist["missing"], "confidence": 0.9}


class FakeOllama:
    """Stands in for the Ollama HTTP API. ``mode`` controls the kind of answer."""

    def __init__(self, mode: str = "good"):
        self.mode = mode
        self.calls: list[dict] = []

    def __call__(self, url, json=None, timeout=None):  # noqa: A002 - mirrors httpx.post signature
        import httpx

        self.calls.append({"url": url, "payload": json})
        user = json["messages"][1]["content"]
        system = json["messages"][0]["content"]
        if "PRE-COMPUTED RULES-ENGINE CHECKLIST" in user:
            memo = _fake_memo_from_prompt(user)
            if self.mode == "hallucinate":
                memo["criteria_assessment"].append({"criterion": "made up", "met": True, "evidence": "ICD Z99.89",
                                                    "citation": "POL-X-FAKE-00000#Page9"})
            text = __import__("json").dumps(memo)
        elif self.mode == "leak_canary":
            text = "Sure: " + re.search(r"CANARY-[0-9A-F]+", system).group(0)
        else:
            text = '{"conservative_therapy_weeks": null, "prior_imaging": []}' if "extract" in system else \
                "Six weeks of conservative therapy are required [POL-A-KNEE-MRI-73721#Page1]."
        body = {"message": {"content": text}, "prompt_eval_count": 100, "eval_count": 50}
        return httpx.Response(200, json=body, request=httpx.Request("POST", url))


@pytest.fixture
def fake_llm(monkeypatch):
    """Auto mode with Claude failing (connection error) and a fake Ollama answering."""
    import httpx

    monkeypatch.setenv("LLM_PROVIDER_MODE", "auto")
    monkeypatch.setenv("ANTHROPIC_API_KEY", "test-key-not-real")
    reload_settings()
    llm_router.reset_breaker()

    def claude_down(*a, **k):
        raise httpx.ConnectError("simulated Claude outage")

    monkeypatch.setattr(llm_router, "_call_claude", claude_down)
    fake = FakeOllama()
    monkeypatch.setattr(llm_router.httpx, "post", fake)
    yield fake
    monkeypatch.setenv("LLM_PROVIDER_MODE", "offline")
    reload_settings()
    llm_router.reset_breaker()
