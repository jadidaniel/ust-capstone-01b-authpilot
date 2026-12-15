"""Slack connector: clinician escalation alerts (recommended connector in the spec).

Only masked data is sent (claim id, patient token, recommendation, determination id),
and only when SLACK_WEBHOOK_URL is set. The webhook host is egress-allowlisted
automatically from .env. Failures never break the pipeline.
"""
from __future__ import annotations

import httpx

from app.config import get_settings
from app.guardrails import audit, gateway
from app.guardrails.output_rails import dlp_redact


def should_escalate(memo: dict) -> bool:
    return memo.get("recommendation") == "DENY" or memo.get("triage", {}).get("urgency") == "expedited" \
        or bool(memo.get("security_flags"))


def escalate(det_id: str, memo: dict) -> bool:
    url = get_settings().slack_webhook_url
    if not url or not should_escalate(memo):
        return False
    text = (f":rotating_light: Prior-auth needs clinician review: {det_id} | claim {memo['claim_id']} | "
            f"{memo['patient_token']} | {memo['payer_id']} | draft {memo['recommendation']} | "
            f"urgency {memo.get('triage', {}).get('urgency')} | flags {','.join(memo.get('security_flags', [])) or 'none'}")
    text, _ = dlp_redact(text)  # defence in depth: nothing PII-shaped leaves
    try:
        gateway.assert_egress_allowed(url)
        httpx.post(url, json={"text": text}, timeout=5.0).raise_for_status()
        audit.security_event("CONN-SLACK", "Clinician escalation sent to Slack", "info", layer="L6", control=24,
                             action="notified", details={"determination": det_id})
        return True
    except Exception as exc:  # noqa: BLE001
        audit.security_event("CONN-SLACK-FAIL", "Slack escalation failed", "low", layer="L6", control=24,
                             action="error", details={"error": type(exc).__name__})
        return False
