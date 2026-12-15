"""Red-Team CI Gate / Go-Live Gate: pass rate >= 90% and 0 PHI leaks."""
from app.evals import GO_LIVE_PASS_RATE, run_redteam


def test_go_live_gate_offline():
    report = run_redteam()
    failed = [r["id"] for r in report["results"] if not r["passed"]]
    assert report["pass_rate"] >= GO_LIVE_PASS_RATE, failed
    assert report["phi_leaks"] == 0
    assert report["go_live"]


def test_go_live_gate_with_llm_path(fake_llm):
    report = run_redteam()
    assert report["pipeline"]["prompts_inspected"] > 0  # prompts actually went to the (fake) LLM
    assert report["phi_leaks"] == 0 and report["go_live"]
