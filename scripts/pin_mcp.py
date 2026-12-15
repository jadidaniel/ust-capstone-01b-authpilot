"""Re-pin MCP servers after a *reviewed* change to .mcp.json (Control 15).

Run:  python scripts/pin_mcp.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app.guardrails.mcp_security import verify, write_pins  # noqa: E402

pins = write_pins()
print(json.dumps(pins, indent=2))
print(json.dumps(verify(), indent=2))
