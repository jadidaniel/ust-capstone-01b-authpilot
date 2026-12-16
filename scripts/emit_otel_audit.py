"""Claude Code PostToolUse hook: append an OTel-style audit record for every tool call
Claude makes in this repo to logs/claude_code_audit.jsonl. Standard library only.
Tool inputs are NOT logged (they may contain data); only tool name, session and timing.
"""
import json
import sys
import time
import uuid
from pathlib import Path


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        event = {}
    log = Path(__file__).resolve().parent.parent / "logs" / "claude_code_audit.jsonl"
    log.parent.mkdir(parents=True, exist_ok=True)
    record = {
        "trace_id": uuid.uuid4().hex, "span_id": uuid.uuid4().hex[:16],
        "name": f"claude_code.tool.{event.get('tool_name', 'unknown')}",
        "time_unix_nano": time.time_ns(),
        "attributes": {"session_id": event.get("session_id"), "hook_event": event.get("hook_event_name"),
                       "cwd": event.get("cwd")},
    }
    with log.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(record) + "\n")
    return 0


if __name__ == "__main__":
    sys.exit(main())
