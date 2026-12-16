"""L4 tool-policy controls.

Control 12 — On-Behalf-Of (OBO) user-scoped tokens: agents call tools with a short-lived
             token that carries the *user* as subject and the agent as actor, with a
             narrowed scope. Tools re-verify it, preventing confused-deputy escalation.
Control 13 — Cedar/OPA-style policy-as-code (``data/policies_as_code/tool_policy.json``).
Control 14 — Human-in-the-loop: denials / pends can only be finalised by an attested clinician.
"""
from __future__ import annotations

import json
from dataclasses import dataclass
from datetime import datetime, timedelta, timezone
from functools import lru_cache

import jwt

from app.config import ROOT_DIR, get_settings
from app.guardrails import rebac


class PolicyDenied(Exception):
    pass


# ------------------------------------------------------------------ Control 12: OBO tokens
def mint_obo_token(user: str, roles: list[str], agent: str, scope: str, payer_ids: list[str], ttl_s: int = 120) -> str:
    now = datetime.now(timezone.utc)
    claims = {"iss": "prior-auth-copilot/obo", "sub": user, "roles": roles, "act": {"sub": agent},
              "scope": scope, "payers": payer_ids, "iat": int(now.timestamp()),
              "exp": int((now + timedelta(seconds=ttl_s)).timestamp())}
    return jwt.encode(claims, get_settings().dev_jwt_secret + ":obo", algorithm="HS256")


def verify_obo(token: str, required_scope: str, payer_id: str | None = None) -> dict:
    try:
        claims = jwt.decode(token, get_settings().dev_jwt_secret + ":obo", algorithms=["HS256"])
    except jwt.PyJWTError as exc:
        raise PolicyDenied(f"OBO token invalid: {exc}") from exc
    if required_scope not in claims["scope"].split():
        raise PolicyDenied(f"OBO token lacks scope {required_scope}")
    if payer_id and payer_id not in claims.get("payers", []):
        raise PolicyDenied(f"OBO token not valid for payer {payer_id}")
    # Re-check the *user's* live permission, not the agent's
    if payer_id and not rebac.check(claims["sub"], "viewer", f"payer:{payer_id}"):
        raise PolicyDenied("User no longer authorised for this payer")
    return claims


# ------------------------------------------------------------------ Control 13: policy-as-code
@dataclass
class Decision:
    allowed: bool
    policy_id: str
    reason: str


@lru_cache(maxsize=1)
def _policies() -> list[dict]:
    return json.loads((ROOT_DIR / "data" / "policies_as_code" / "tool_policy.json").read_text(encoding="utf-8"))["policies"]


def _when_matches(when: dict | None, ctx: dict) -> bool:
    if not when:
        return True
    for key, expected in when.items():
        if key.endswith("_gt"):
            if not (ctx.get(key[:-3], 0) > expected):
                return False
        elif ctx.get(key) != expected:
            return False
    return True


def evaluate(roles: list[str], action: str, ctx: dict | None = None) -> Decision:
    ctx = ctx or {}
    permit = None
    for p in _policies():
        role_match = "*" in p["principal_roles"] or any(r in p["principal_roles"] for r in roles)
        if not role_match or action not in p["actions"] or not _when_matches(p.get("when"), ctx):
            continue
        if p["effect"] == "forbid":
            return Decision(False, p["id"], p.get("reason", "forbidden"))
        permit = permit or p
    if permit:
        return Decision(True, permit["id"], "permitted")
    return Decision(False, "DEFAULT", f"No policy permits '{action}' for roles {roles}")


def authorize(roles: list[str], action: str, ctx: dict | None = None) -> Decision:
    d = evaluate(roles, action, ctx)
    if not d.allowed:
        raise PolicyDenied(f"[{d.policy_id}] {d.reason}")
    return d


# ------------------------------------------------------------------ Control 14: HITL
HITL_REQUIRED_FOR = {"DENY", "PEND_FOR_INFO"}


def requires_hitl(recommendation: str, confidence: float, security_flags: list[str]) -> bool:
    return recommendation in HITL_REQUIRED_FOR or confidence < 0.75 or bool(security_flags)


def assert_can_finalize(user: str, roles: list[str], payer_id: str, attested: bool) -> None:
    authorize(roles, "determination.finalize", {"hitl_attested": bool(attested)})
    authorize(roles, "hitl.decide")
    if not rebac.can_sign_hitl(user, payer_id):
        raise PolicyDenied(f"{user} is not a HITL signer for {payer_id}")
