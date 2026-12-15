"""L1 AI gateway controls + L5 egress.

Control 1  — OIDC authentication + scoped virtual API keys (raw Anthropic key never leaves the server).
Control 2  — Rate limits (RPM), daily token / $ budgets. The circuit breaker lives in ``app/llm_router.py``.
Control 3  — Zero-data-retention headers / private endpoints for every LLM call.
Control 17 — Egress allowlist: outbound calls only to hosts named in ``.env``.
"""
from __future__ import annotations

import hashlib
import json
import secrets
import time
from collections import defaultdict, deque
from dataclasses import dataclass, field
from datetime import datetime, timedelta, timezone
from urllib.parse import urlparse

import jwt

from app import db
from app.config import ROOT_DIR, get_settings


class AuthError(Exception):
    pass


class RateLimitError(Exception):
    pass


class EgressDenied(Exception):
    pass


@dataclass
class Principal:
    sub: str
    roles: list[str]
    scopes: list[str] = field(default_factory=list)
    auth_method: str = "oidc"
    token: str = ""

    def has_role(self, role: str) -> bool:
        return role in self.roles


def _directory() -> dict:
    return json.loads((ROOT_DIR / "data" / "rebac_tuples.json").read_text(encoding="utf-8"))["users"]


def known_users() -> dict:
    return _directory()


# ------------------------------------------------------------------ Control 1: OIDC + virtual keys
def issue_dev_token(username: str, ttl_minutes: int = 480) -> str:
    """Local OIDC-style issuer used in AUTH_MODE=dev so the project runs without an IdP."""
    s = get_settings()
    if s.auth_mode != "dev":
        raise AuthError("Dev token issuer disabled outside AUTH_MODE=dev")
    users = _directory()
    if username not in users:
        raise AuthError("Unknown user")
    now = datetime.now(timezone.utc)
    claims = {
        "iss": s.oidc_issuer, "aud": s.oidc_audience, "sub": username,
        "roles": users[username]["roles"], "name": users[username]["display"],
        "iat": int(now.timestamp()), "exp": int((now + timedelta(minutes=ttl_minutes)).timestamp()),
        "scope": "claims:read triage:run hitl:decide",
    }
    return jwt.encode(claims, s.dev_jwt_secret, algorithm="HS256")


def verify_bearer(token: str) -> Principal:
    s = get_settings()
    if token.startswith("vk_"):
        return verify_virtual_key(token)
    try:
        if s.auth_mode == "oidc":
            if not s.oidc_jwks_url:
                raise AuthError("OIDC_JWKS_URL not configured")
            assert_egress_allowed(s.oidc_jwks_url)
            key = jwt.PyJWKClient(s.oidc_jwks_url).get_signing_key_from_jwt(token).key
            claims = jwt.decode(token, key, algorithms=["RS256", "ES256"], audience=s.oidc_audience, issuer=s.oidc_issuer)
        else:
            claims = jwt.decode(token, s.dev_jwt_secret, algorithms=["HS256"], audience=s.oidc_audience, issuer=s.oidc_issuer)
    except jwt.PyJWTError as exc:
        raise AuthError(f"Invalid token: {exc}") from exc
    roles = claims.get("roles") or _directory().get(claims["sub"], {}).get("roles", [])
    return Principal(sub=claims["sub"], roles=list(roles), scopes=str(claims.get("scope", "")).split(), token=token)


def create_virtual_key(principal: Principal, scopes: list[str], ttl_hours: int = 24) -> str:
    """Scoped, revocable, hashed-at-rest key for service-to-service use."""
    allowed = set(principal.scopes) | {"claims:read", "triage:run"}
    scopes = [sc for sc in scopes if sc in allowed]
    raw = "vk_" + secrets.token_urlsafe(24)
    now = datetime.now(timezone.utc)
    with db.connect() as c:
        c.execute("INSERT INTO virtual_keys(key_hash,sub,scopes,created_at,expires_at) VALUES(?,?,?,?,?)",
                  (hashlib.sha256(raw.encode()).hexdigest(), principal.sub, " ".join(scopes),
                   now.isoformat(), (now + timedelta(hours=ttl_hours)).isoformat()))
    return raw


def verify_virtual_key(raw: str) -> Principal:
    with db.connect() as c:
        r = c.execute("SELECT * FROM virtual_keys WHERE key_hash=?", (hashlib.sha256(raw.encode()).hexdigest(),)).fetchone()
    if not r or r["revoked"] or datetime.fromisoformat(r["expires_at"]) < datetime.now(timezone.utc):
        raise AuthError("Invalid or expired virtual key")
    roles = _directory().get(r["sub"], {}).get("roles", [])
    return Principal(sub=r["sub"], roles=roles, scopes=r["scopes"].split(), auth_method="virtual_key", token=raw)


# ------------------------------------------------------------------ Control 2: rate limits & budgets
_windows: dict[str, deque] = defaultdict(deque)

# rough public list prices per 1M tokens used only for budget estimation
PRICE_PER_MTOK = {"claude": (3.0, 15.0), "ollama_fallback": (0.0, 0.0)}


def check_rate_limit(principal: str, limit: int | None = None) -> None:
    rpm = limit or get_settings().rate_limit_rpm
    now = time.monotonic()
    win = _windows[principal]
    while win and now - win[0] > 60:
        win.popleft()
    if len(win) >= rpm:
        raise RateLimitError(f"Rate limit exceeded ({rpm} requests/min)")
    win.append(now)


_token_windows: dict[str, deque] = defaultdict(deque)


def check_tpm(principal: str, tokens: int, limit: int | None = None) -> None:
    """Tokens-per-minute cap (sliding 60 s window)."""
    tpm = limit or get_settings().tokens_per_minute
    now = time.monotonic()
    win = _token_windows[principal]
    while win and now - win[0][0] > 60:
        win.popleft()
    used = sum(t for _, t in win)
    if used + tokens > tpm:
        raise RateLimitError(f"Token rate limit exceeded ({used + tokens}/{tpm} tokens/min)")
    win.append((now, tokens))


def check_budget(principal: str, projected_tokens: int = 0) -> None:
    s = get_settings()
    tokens, usd = db.get_usage(principal)
    if tokens + projected_tokens > s.daily_token_budget:
        raise RateLimitError(f"Daily token budget exhausted ({tokens}/{s.daily_token_budget})")
    if usd > s.daily_usd_budget:
        raise RateLimitError(f"Daily $ budget exhausted (${usd:.2f}/${s.daily_usd_budget:.2f})")


def meter(principal: str, provider: str, in_tokens: int, out_tokens: int) -> float:
    pin, pout = PRICE_PER_MTOK.get(provider, (0.0, 0.0))
    usd = in_tokens / 1e6 * pin + out_tokens / 1e6 * pout
    db.add_usage(principal, in_tokens + out_tokens, usd)
    return usd


def estimate_tokens(text: str) -> int:
    return max(1, len(text) // 4)


# ------------------------------------------------------------------ Control 3: ZDR / private endpoints
def zdr_headers() -> dict[str, str]:
    """Headers asking the gateway/proxy not to retain prompts. Pair with an org-level
    ZDR agreement for the Anthropic API; Ollama is local so nothing leaves the host."""
    return {"X-Data-Retention": "none", "X-No-Log": "true", "Cache-Control": "no-store"}


def endpoint_is_private(url: str) -> bool:
    host = (urlparse(url).hostname or "").lower()
    return host in {"localhost", "127.0.0.1", "::1", "ollama"} or host.endswith(".internal") or host.startswith("10.") or host.startswith("192.168.")


# ------------------------------------------------------------------ Control 17: egress allowlist
def assert_egress_allowed(url: str) -> None:
    host = (urlparse(url if "://" in url else f"http://{url}").hostname or "").lower()
    if host not in get_settings().egress_allowlist:
        raise EgressDenied(f"Egress to '{host}' is not in the allowlist")
