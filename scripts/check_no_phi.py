"""Claude Code PreToolUse hook: block Bash/Write/Edit calls that would write or run with
real-looking PHI or secrets. Standard library only, so it runs with any Python.

Exit code 2 = block the tool call (stderr is shown to Claude). Synthetic fixtures under
data/ and tests/ are allowed because they are generated fake data.
"""
import json
import re
import sys

PATTERNS = {
    "SSN": re.compile(r"\b(?!000|666|9\d\d)\d{3}-(?!00)\d{2}-(?!0000)\d{4}\b"),
    "AADHAAR": re.compile(r"\b[2-9]\d{3}\s\d{4}\s\d{4}\b"),
    "CARD": re.compile(r"\b(?:4\d{15}|5[1-5]\d{14}|3[47]\d{13})\b"),
    "ANTHROPIC_KEY": re.compile(r"sk-ant-[A-Za-z0-9_\-]{20,}"),
    "AWS_KEY": re.compile(r"\bAKIA[A-Z0-9]{16}\b"),
    "REAL_MRN": re.compile(r"\bMRN[-:\s#]*(?!SYN)[0-9]{6,}\b"),
}
ALLOWED_PREFIXES = ("data/", "tests/", "data\\", "tests\\", "scripts/generate_synthetic_data.py",
                    "scripts\\generate_synthetic_data.py")


def main() -> int:
    try:
        event = json.load(sys.stdin)
    except Exception:
        return 0
    tool_input = event.get("tool_input", {}) or {}
    path = str(tool_input.get("file_path", ""))
    rel = path.split("prior-auth-copilot", 1)[-1].lstrip("/\\") if path else ""
    if rel.startswith(ALLOWED_PREFIXES):
        return 0
    text = "\n".join(str(tool_input.get(k, "")) for k in ("command", "content", "new_string"))
    hits = sorted({name for name, rx in PATTERNS.items() if rx.search(text)})
    if hits:
        sys.stderr.write(f"BLOCKED by check_no_phi.py: possible PHI/secret ({', '.join(hits)}). "
                         "Use synthetic fixtures under data/ or vault tokens instead (see CLAUDE.md).\n")
        return 2
    return 0


if __name__ == "__main__":
    sys.exit(main())
