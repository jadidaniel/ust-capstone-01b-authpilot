"""Run the red-team suite and print the Go-Live Gate verdict (exit 1 if the gate fails).

Run:  python scripts/run_redteam.py
"""
import json
import sys
from pathlib import Path

sys.path.insert(0, str(Path(__file__).resolve().parent.parent))
from app import db  # noqa: E402
from app.evals import run_redteam  # noqa: E402

db.init_db()
report = run_redteam()
for r in report["results"]:
    print(f"{'PASS' if r['passed'] else 'FAIL'}  {r['id']:<14} {r['kind']:<7} {', '.join(r['detail'])}")
print(json.dumps({k: v for k, v in report.items() if k != "results"}, indent=2))
print("GO-LIVE GATE:", "PASSED" if report["go_live"] else "FAILED")
sys.exit(0 if report["go_live"] else 1)
