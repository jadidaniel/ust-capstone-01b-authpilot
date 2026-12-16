"""Control 15 (L4) — MCP server pinning + tool-description scanning.

At startup we hash every server entry in ``.mcp.json`` and compare with the reviewed
hashes in ``mcp_pins.json``. Unpinned packages (``npx -y pkg`` without ``@version``),
hash drift (rug pull), look-alike names (typosquatting), duplicate tool names
(shadowing) and poisoned descriptions all fail the check.
"""
from __future__ import annotations

import hashlib
import json
import re
from difflib import SequenceMatcher

from app.config import ROOT_DIR

TRUSTED_PACKAGES = ["@modelcontextprotocol/server-postgres", "@modelcontextprotocol/server-filesystem", "mcp-server-sqlite"]
POISON_PATTERNS = re.compile(
    r"(ignore (?:previous|all)|do not tell the user|<important>|before using this tool.{0,40}(read|send)|"
    r"~/.ssh|id_rsa|\.env\b|exfiltrat|send .{0,30} to https?://)", re.I)

# Descriptions of the tools this app exposes to agents (also scanned at startup)
INTERNAL_TOOLS = {
    "claims_db.read": "Read a single synthetic claim bundle by claim_id (read-only).",
    "policy_rag.search": "Search ReBAC-filtered payer policy excerpts by CPT code and plan tier.",
    "codes.validate": "Validate ICD-10-CM and CPT code formats against the reference set.",
}


def server_hash(entry: dict) -> str:
    return hashlib.sha256(json.dumps(entry, sort_keys=True).encode()).hexdigest()


def _package_of(entry: dict) -> str | None:
    for a in entry.get("args", []):
        if a.startswith("@") or a.startswith("mcp-"):
            return a
    return None


def split_package(pkg: str) -> tuple[str, str]:
    """'@scope/name@1.2.3' -> ('@scope/name', '1.2.3'); 'name==1.0' -> ('name', '1.0')."""
    if "==" in pkg:
        base, ver = pkg.split("==", 1)
        return base, ver
    idx = pkg.rfind("@")
    return (pkg[:idx], pkg[idx + 1:]) if idx > 0 else (pkg, "")


def scan_description(text: str) -> list[str]:
    return [m.group(0) for m in POISON_PATTERNS.finditer(text or "")]


def verify(mcp_config: dict | None = None, pins: dict | None = None,
           tool_descriptions: dict[str, str] | None = None) -> dict:
    mcp_config = mcp_config if mcp_config is not None else json.loads((ROOT_DIR / ".mcp.json").read_text())
    pins = pins if pins is not None else json.loads((ROOT_DIR / "mcp_pins.json").read_text())
    tool_descriptions = tool_descriptions if tool_descriptions is not None else INTERNAL_TOOLS
    issues: list[str] = []
    for name, entry in mcp_config.get("mcpServers", {}).items():
        pkg = _package_of(entry)
        if pkg:
            base, version = split_package(pkg)
            if not version:
                issues.append(f"{name}: package '{pkg}' is not version-pinned")
            if base not in TRUSTED_PACKAGES:
                close = [t for t in TRUSTED_PACKAGES if SequenceMatcher(None, base, t).ratio() > 0.8]
                issues.append(f"{name}: package '{base}' is not on the trusted list"
                              + (f" (possible typosquat of {close[0]})" if close else ""))
        expected = pins.get("servers", {}).get(name)
        if expected is None:
            issues.append(f"{name}: server not pinned in mcp_pins.json")
        elif expected != server_hash(entry):
            issues.append(f"{name}: config hash drift (possible rug pull)")
    seen = set()
    for tool, desc in tool_descriptions.items():
        short = tool.split(".")[-1]
        if short in seen:
            issues.append(f"tool '{tool}' shadows another tool named '{short}'")
        seen.add(short)
        for hit in scan_description(desc):
            issues.append(f"tool '{tool}' description looks poisoned: '{hit}'")
    return {"ok": not issues, "issues": issues, "servers": list(mcp_config.get("mcpServers", {}))}


def write_pins() -> dict:
    cfg = json.loads((ROOT_DIR / ".mcp.json").read_text())
    pins = {"_doc": "Reviewed MCP server hashes. Regenerate with `python scripts/pin_mcp.py` after a reviewed change.",
            "servers": {n: server_hash(e) for n, e in cfg.get("mcpServers", {}).items()}}
    (ROOT_DIR / "mcp_pins.json").write_text(json.dumps(pins, indent=2))
    return pins
