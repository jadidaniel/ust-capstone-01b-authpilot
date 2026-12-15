"""Central configuration. Every setting is read from the `.env` file in the repo root.

Nothing else in the code base should call `os.getenv` for LLM settings: import
`get_settings()` instead so the env file stays the single source of truth.
"""
from __future__ import annotations

import os
from dataclasses import dataclass, field
from functools import lru_cache
from pathlib import Path
from urllib.parse import urlparse

from dotenv import dotenv_values

ROOT_DIR = Path(__file__).resolve().parent.parent
ENV_FILE = ROOT_DIR / ".env"


def _bool(value: str | None, default: bool) -> bool:
    if value is None or value == "":
        return default
    return value.strip().lower() in {"1", "true", "yes", "on"}


def _path(value: str | None, default: str) -> Path:
    p = Path(value or default)
    return p if p.is_absolute() else ROOT_DIR / p


@dataclass(frozen=True)
class Settings:
    # Claude
    anthropic_api_key: str
    anthropic_model: str
    anthropic_base_url: str
    # Ollama
    ollama_base_url: str
    ollama_model: str
    ollama_fast_model: str
    ollama_reasoning_model: str
    # System
    enable_security_guardrails: bool
    llm_provider_mode: str
    llm_timeout_seconds: float
    ollama_timeout_seconds: float
    circuit_breaker_failures: int
    circuit_breaker_cooldown_seconds: float
    # L1 gateway
    rate_limit_rpm: int
    tokens_per_minute: int
    latency_spike_seconds: float
    daily_token_budget: int
    daily_usd_budget: float
    # Auth
    auth_mode: str
    oidc_issuer: str
    oidc_audience: str
    oidc_jwks_url: str
    dev_jwt_secret: str
    # Storage
    pii_vault_key: str
    data_dir: Path
    database_url: str
    sqlite_path: Path
    chroma_dir: Path
    log_dir: Path
    api_base_url: str
    slack_webhook_url: str
    egress_allowlist: tuple[str, ...] = field(default_factory=tuple)
    db_backend: str = "auto"                 # auto | postgres | sqlite (admin panel can override at runtime)
    admin_settings_path: Path = ROOT_DIR / "data" / "runtime" / "admin_settings.json"

    @property
    def postgres_configured(self) -> bool:
        return self.database_url.startswith(("postgresql://", "postgres://"))

    @property
    def anthropic_configured(self) -> bool:
        key = self.anthropic_api_key.strip()
        return bool(key) and set(key) != {"*"}

    @property
    def ollama_chat_url(self) -> str:
        base = loopback_ipv4(self.ollama_base_url).rstrip("/")
        return base if base.endswith("/api/chat") else f"{base}/api/chat"

    @property
    def ollama_root_url(self) -> str:
        return loopback_ipv4(self.ollama_base_url).rstrip("/").removesuffix("/api/chat")

    @property
    def policy_dir(self) -> Path:
        return self.data_dir / "payer_policies"

    def public_summary(self) -> dict:
        """Safe-to-display config (never includes secrets)."""
        return {
            "anthropic_model": self.anthropic_model,
            "anthropic_base_url": self.anthropic_base_url,
            "anthropic_key_configured": self.anthropic_configured,
            "ollama_base_url": self.ollama_base_url,
            "ollama_model": self.ollama_model,
            "ollama_fast_model": self.ollama_fast_model,
            "ollama_reasoning_model": self.ollama_reasoning_model,
            "enable_security_guardrails": self.enable_security_guardrails,
            "llm_provider_mode": self.llm_provider_mode,
            "auth_mode": self.auth_mode,
        }


def loopback_ipv4(url: str) -> str:
    """Use 127.0.0.1 instead of 'localhost' for local HTTP calls.

    On Windows 'localhost' resolves to ::1 first. Ollama and uvicorn listen on 127.0.0.1 only,
    so every call waited about 2 seconds for the IPv6 attempt to fail before retrying on IPv4.
    """
    p = urlparse(url if "://" in url else f"http://{url}")
    if (p.hostname or "").lower() != "localhost":
        return url
    netloc = "127.0.0.1" + (f":{p.port}" if p.port else "")
    return p._replace(netloc=netloc).geturl()


def _hosts_from(*urls: str) -> set[str]:
    hosts = set()
    for u in urls:
        if u:
            h = urlparse(u if "://" in u else f"http://{u}").hostname
            if h:
                hosts.add(h.lower())
    return hosts


def _env_file() -> Path | None:
    """APP_ENV_FILE lets tests/CI point at another file (or 'none' to use only process env)."""
    custom = os.environ.get("APP_ENV_FILE")
    if custom:
        return None if custom.lower() == "none" else Path(custom)
    return ENV_FILE


@lru_cache(maxsize=1)
def get_settings() -> Settings:
    # Values in the .env file WIN over variables already set in the shell, so the .env file
    # is the single source of truth for LLM configuration (as required by the project).
    env_file = _env_file()
    file_values = {k: v for k, v in (dotenv_values(env_file) if env_file and env_file.exists() else {}).items()
                   if v is not None}

    def g(key: str, default: str | None = None) -> str | None:
        return file_values.get(key, os.environ.get(key, default))

    anthropic_base = g("ANTHROPIC_BASE_URL", "https://api.anthropic.com")
    ollama_base = g("OLLAMA_BASE_URL", "http://localhost:11434")
    extra = {h.strip().lower() for h in g("EGRESS_ALLOWLIST", "localhost,127.0.0.1").split(",") if h.strip()}
    hosts = extra | _hosts_from(anthropic_base, ollama_base, g("OIDC_JWKS_URL", ""), g("SLACK_WEBHOOK_URL", "") or "")
    if "localhost" in hosts:
        hosts.add("127.0.0.1")  # loopback_ipv4() rewrites localhost URLs to 127.0.0.1
    allow = tuple(sorted(hosts))
    return Settings(
        anthropic_api_key=g("ANTHROPIC_API_KEY", ""),
        anthropic_model=g("ANTHROPIC_MODEL", "claude-sonnet-4-5"),
        anthropic_base_url=anthropic_base,
        ollama_base_url=ollama_base,
        ollama_model=g("OLLAMA_MODEL", "llama3.1:8b"),
        ollama_fast_model=g("OLLAMA_FAST_MODEL", "") or g("OLLAMA_MODEL", "llama3.1:8b"),
        ollama_reasoning_model=g("OLLAMA_REASONING_MODEL", "") or g("OLLAMA_MODEL", "llama3.1:8b"),
        enable_security_guardrails=_bool(g("ENABLE_SECURITY_GUARDRAILS"), True),
        llm_provider_mode=(g("LLM_PROVIDER_MODE", "auto") or "auto").lower(),
        llm_timeout_seconds=float(g("LLM_TIMEOUT_SECONDS", "60") or 60),
        ollama_timeout_seconds=float(g("OLLAMA_TIMEOUT_SECONDS", "60") or 60),
        circuit_breaker_failures=int(g("CIRCUIT_BREAKER_FAILURES", "3") or 3),
        circuit_breaker_cooldown_seconds=float(g("CIRCUIT_BREAKER_COOLDOWN_SECONDS", "60") or 60),
        rate_limit_rpm=int(g("RATE_LIMIT_RPM", "60") or 60),
        tokens_per_minute=int(g("TOKENS_PER_MINUTE", "40000") or 40000),
        latency_spike_seconds=float(g("LATENCY_SPIKE_SECONDS", "30") or 30),
        daily_token_budget=int(g("DAILY_TOKEN_BUDGET", "200000") or 200000),
        daily_usd_budget=float(g("DAILY_USD_BUDGET", "5.00") or 5),
        auth_mode=(g("AUTH_MODE", "dev") or "dev").lower(),
        oidc_issuer=g("OIDC_ISSUER", "http://localhost:8000/auth"),
        oidc_audience=g("OIDC_AUDIENCE", "prior-auth-copilot"),
        oidc_jwks_url=g("OIDC_JWKS_URL", ""),
        dev_jwt_secret=g("DEV_JWT_SECRET", "change-me-dev-only-secret-at-least-32-bytes!!"),
        pii_vault_key=g("PII_VAULT_KEY", ""),
        data_dir=_path(g("DATA_DIR"), "data"),
        database_url=(g("DATABASE_URL", "") or "").strip(),
        sqlite_path=_path(g("SQLITE_PATH"), "data/claims_mock.db"),
        chroma_dir=_path(g("CHROMA_DIR"), "data/chroma"),
        log_dir=_path(g("LOG_DIR"), "logs"),
        api_base_url=g("API_BASE_URL", "http://localhost:8000"),
        slack_webhook_url=g("SLACK_WEBHOOK_URL", "") or "",
        egress_allowlist=allow,
        db_backend=(g("DB_BACKEND", "auto") or "auto").strip().lower(),
        admin_settings_path=_path(g("ADMIN_SETTINGS_PATH"), "data/runtime/admin_settings.json"),
    )


def reload_settings() -> Settings:
    get_settings.cache_clear()
    return get_settings()
