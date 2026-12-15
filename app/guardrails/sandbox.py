"""Control 16 (L5) — Isolated parsing of untrusted uploads.

Uploaded claim bundles are parsed in a separate, short-lived Python process with a
scrubbed environment (no API keys, no proxy vars), a timeout, and on POSIX hard
CPU/memory limits. In the Docker phase this same entry point runs inside a non-root,
network-less container (see README "Next phase").
"""
from __future__ import annotations

import json
import os
import subprocess
import sys

MAX_BYTES = 512_000
TIMEOUT_S = 5

_CHILD = r"""
import json, sys
try:
    import resource
    resource.setrlimit(resource.RLIMIT_CPU, (2, 2))
    resource.setrlimit(resource.RLIMIT_AS, (512 * 1024 * 1024, 512 * 1024 * 1024))
except Exception:
    pass
data = sys.stdin.read()
obj = json.loads(data)
if not isinstance(obj, dict):
    raise SystemExit("claim must be a JSON object")
def depth(o, d=0):
    if d > 20: raise SystemExit("JSON nesting too deep")
    if isinstance(o, dict): [depth(v, d + 1) for v in o.values()]
    if isinstance(o, list): [depth(v, d + 1) for v in o]
depth(obj)
sys.stdout.write(json.dumps(obj))
"""


class SandboxError(Exception):
    pass


def running_as_root() -> bool:
    return hasattr(os, "geteuid") and os.geteuid() == 0


def parse_untrusted_json(raw: str | bytes) -> dict:
    if isinstance(raw, bytes):
        raw = raw.decode("utf-8", errors="strict")
    if len(raw.encode()) > MAX_BYTES:
        raise SandboxError("Upload too large")
    clean_env = {"PATH": os.environ.get("PATH", ""), "PYTHONIOENCODING": "utf-8",
                 "SYSTEMROOT": os.environ.get("SYSTEMROOT", "")}  # SYSTEMROOT needed on Windows
    try:
        proc = subprocess.run([sys.executable, "-I", "-c", _CHILD], input=raw, capture_output=True,
                              text=True, timeout=TIMEOUT_S, env=clean_env)
    except subprocess.TimeoutExpired as exc:
        raise SandboxError("Parser timed out") from exc
    if proc.returncode != 0:
        raise SandboxError(f"Rejected by sandboxed parser: {(proc.stderr or proc.stdout).strip()[-200:]}")
    return json.loads(proc.stdout)
