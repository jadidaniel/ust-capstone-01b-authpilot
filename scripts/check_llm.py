"""Verify the LLM settings in .env: config, Claude reachability, Ollama models, and the fallback path.

Run:  python scripts/check_llm.py
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

from app.config import get_settings  # noqa: E402
from app.llm_router import LLMUnavailable, call_llm, health  # noqa: E402


def main() -> None:
    s = get_settings()
    print("Config loaded from .env:")
    print(json.dumps(s.public_summary(), indent=2))
    print("\nConnectivity:")
    print(json.dumps(health(), indent=2))
    print("\nTest call (Claude first, Ollama fallback):")
    try:
        r = call_llm("You are a terse assistant.", "Reply with exactly: PRIOR-AUTH COPILOT ONLINE", max_tokens=20,
                     task="fast", principal="check_llm")
        print(json.dumps({k: r[k] for k in ("provider", "model", "text")} | {"fallback_reason": r.get("fallback_reason")},
                         indent=2))
    except LLMUnavailable as exc:
        print(f"No LLM reachable ({exc}). The app still runs using the deterministic rules engine.")


if __name__ == "__main__":
    main()
