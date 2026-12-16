"""Platform-admin controls: LLM provider kill switches, who may switch LLM mode, live database
backend, and seeding / wiping the demo data.

Admin settings are persisted to ``ADMIN_SETTINGS_PATH`` (default ``data/runtime/admin_settings.json``,
git-ignored) so they survive API restarts. They never contain secrets.
"""
from __future__ import annotations

import json
import shutil
import threading
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from app import db
from app.config import get_settings

PROVIDERS = ("claude", "ollama")
_LOCK = threading.RLock()
_DEFAULTS: dict[str, Any] = {
    "providers": {"claude": {"enabled": True, "until": None, "reason": ""},
                  "ollama": {"enabled": True, "until": None, "reason": ""}},
    "allow_user_mode_switch": True,
    "default_mode": None,   # overrides LLM_PROVIDER_MODE from .env when set
    "db_backend": None,     # overrides DB_BACKEND / DATABASE_URL choice when set
    "guardrail_modes": {},  # {"6": "monitor"}: only TUNABLE_CONTROLS may be set to monitor-only
    "theme": "teal",        # colour theme for every user (THEMES)
}

# Controls an admin may switch to monitor-only (they still log every hit). Everything else is
# non-negotiable (HIPAA / CLAUDE.md): PHI vault, ReBAC, HITL, DLP, canary, groundedness, audit ...
TUNABLE_CONTROLS = {
    5: "Blocks prompt-injection in policy questions. Claim notes stay quarantined.",
    6: "Keeps policy questions on prior-authorisation topics.",
    7: "Blocks harmful or abusive policy questions.",
}
LOCKED_REASON = {
    4: "PHI must never reach an LLM (CLAUDE.md rule 1, HIPAA)",
    8: "HIPAA rule pack: no re-identification, no auto-deny, no bulk PHI export",
    9: "Permission-aware retrieval stops cross-payer data leaks",
    14: "Denials always need a clinician (CLAUDE.md rule 3)",
    18: "Output DLP is the last PHI safety net",
    20: "Every policy claim must be cited and grounded (CLAUDE.md rule 4)",
    21: "Canary detects system-prompt extraction",
    24: "Audit trail of the admin's own actions cannot be switched off",
}
THEMES = {
    "teal":   {"label": "Clinical teal", "primary": "#0F6E7A", "accent": "#18A0AE", "dark": "#0F2F3A", "dark2": "#16424F", "hero2": "#1D2B53"},
    "blue":   {"label": "Health-plan blue", "primary": "#1F5FBF", "accent": "#3B82F6", "dark": "#0F1E3A", "dark2": "#1A3263", "hero2": "#2A1F5C"},
    "indigo": {"label": "Indigo", "primary": "#4F46E5", "accent": "#6366F1", "dark": "#1E1B4B", "dark2": "#312E81", "hero2": "#4C1D95"},
    "green":  {"label": "Care green", "primary": "#1F7A4D", "accent": "#22A06B", "dark": "#0F2E22", "dark2": "#164A35", "hero2": "#0F3D3E"},
    "plum":   {"label": "Plum", "primary": "#8E3B73", "accent": "#B4569A", "dark": "#2E1229", "dark2": "#4A1E42", "hero2": "#3B1D5A"},
    "slate":  {"label": "Slate (neutral)", "primary": "#334155", "accent": "#64748B", "dark": "#0F172A", "dark2": "#1E293B", "hero2": "#111827"},
}
_cache: dict[str, Any] | None = None


def _now() -> datetime:
    return datetime.now(timezone.utc)


def load() -> dict[str, Any]:
    global _cache
    with _LOCK:
        if _cache is None:
            data = json.loads(json.dumps(_DEFAULTS))
            path = get_settings().admin_settings_path
            if path.exists():
                try:
                    saved = json.loads(path.read_text(encoding="utf-8"))
                    data.update({k: v for k, v in saved.items() if k in data and k != "providers"})
                    for p in PROVIDERS:
                        data["providers"][p].update(saved.get("providers", {}).get(p, {}))
                except (ValueError, OSError):
                    pass
            _cache = data
        return _cache


def _save(data: dict[str, Any]) -> None:
    path = get_settings().admin_settings_path
    path.parent.mkdir(parents=True, exist_ok=True)
    path.write_text(json.dumps(data, indent=2), encoding="utf-8")


def reset_cache() -> None:
    global _cache
    _cache = None


def apply_on_startup() -> None:
    """Re-apply persisted DB backend and default LLM mode after an API restart."""
    from app import llm_router

    data = load()
    if data.get("db_backend"):
        try:
            db.set_backend(data["db_backend"])
        except ValueError:
            data["db_backend"] = None
    if data.get("default_mode"):
        llm_router.set_mode(data["default_mode"])


# ------------------------------------------------------------------ LLM provider switches
def provider_enabled(name: str) -> bool:
    p = load()["providers"][name]
    if p.get("enabled", True):
        return True
    until = p.get("until")
    if until and _now() >= datetime.fromisoformat(until):
        with _LOCK:  # temporary disable expired: switch back on
            p.update({"enabled": True, "until": None, "reason": ""})
            _save(load())
        return True
    return False


def set_provider(name: str, enabled: bool, minutes: int | None = None, reason: str = "") -> dict[str, Any]:
    if name not in PROVIDERS:
        raise ValueError(f"provider must be one of {PROVIDERS}")
    with _LOCK:
        data = load()
        until = (_now() + timedelta(minutes=minutes)).isoformat(timespec="seconds") if (not enabled and minutes) else None
        data["providers"][name] = {"enabled": enabled, "until": until, "reason": reason[:200]}
        _save(data)
    from app import llm_router
    if not enabled and llm_router.current_mode() == name:
        llm_router.set_mode(load().get("default_mode") if load().get("default_mode") != name else None)
        if llm_router.current_mode() == name:  # .env itself selects the disabled provider
            llm_router.set_mode("auto")
    llm_router.reset_breaker()
    return status()


def allowed_modes() -> list[str]:
    """Modes other users may pick: modes that need a disabled provider are hidden."""
    modes = ["auto"]
    if provider_enabled("claude"):
        modes.append("claude")
    if provider_enabled("ollama"):
        modes.append("ollama")
    return modes + ["offline"]


def set_user_mode_switch(allowed: bool) -> dict[str, Any]:
    with _LOCK:
        data = load()
        data["allow_user_mode_switch"] = bool(allowed)
        _save(data)
    return status()


def set_default_mode(mode: str | None) -> dict[str, Any]:
    from app import llm_router

    with _LOCK:
        data = load()
        data["default_mode"] = mode
        _save(data)
    llm_router.set_mode(mode)
    return status()


# ------------------------------------------------------------------ guardrails
def guardrail_mode(control: int) -> str:
    """"enforce" or "monitor". Only tunable controls can be in monitor mode."""
    if control not in TUNABLE_CONTROLS:
        return "enforce"
    return load().get("guardrail_modes", {}).get(str(control), "enforce")


def set_guardrail_mode(control: int, mode: str) -> dict[str, Any]:
    if mode not in ("enforce", "monitor"):
        raise ValueError("mode must be enforce or monitor")
    if control not in TUNABLE_CONTROLS:
        raise PermissionError(f"Control {control} is non-negotiable and cannot be changed: "
                              + LOCKED_REASON.get(control, "core safety control"))
    with _LOCK:
        data = load()
        modes = data.setdefault("guardrail_modes", {})
        if mode == "enforce":
            modes.pop(str(control), None)
        else:
            modes[str(control)] = "monitor"
        _save(data)
    return guardrails_status()


def guardrails_status() -> list[dict[str, Any]]:
    from app.guardrails.middleware import CONTROLS

    out = []
    for c in CONTROLS:
        tunable = c["id"] in TUNABLE_CONTROLS
        out.append({**c, "mode": guardrail_mode(c["id"]), "tunable": tunable,
                    "note": TUNABLE_CONTROLS.get(c["id"]) or LOCKED_REASON.get(c["id"], "Core control, always on")})
    return out


# ------------------------------------------------------------------ theme
def theme() -> dict[str, Any]:
    name = load().get("theme") or "teal"
    return {"name": name if name in THEMES else "teal", **THEMES.get(name, THEMES["teal"])}


def set_theme(name: str) -> dict[str, Any]:
    if name not in THEMES:
        raise ValueError(f"theme must be one of {sorted(THEMES)}")
    with _LOCK:
        data = load()
        data["theme"] = name
        _save(data)
    return theme()


# ------------------------------------------------------------------ database
def set_db_backend(name: str | None) -> dict[str, Any]:
    db.set_backend(name)
    with db.using(db.backend()):
        db.init_db()  # make sure the tables exist on the newly selected backend
    with _LOCK:
        data = load()
        data["db_backend"] = name
        _save(data)
    return status()


def seed(target: str, reset: bool = False, reingest: bool = True) -> dict[str, Any]:
    """Create tables (and the Postgres read-only view/grants) and load the synthetic sample claims.
    ``reset=True`` drops all app tables first: every determination, sign-off and submitted claim is deleted."""
    from app.rag import store

    from app.sample_data import seed_claims

    claims, by_source = seed_claims()
    with db.using(target):
        if reset:
            db.drop_all()
        db.init_db()
        for c in claims:
            db.upsert_claim(c)
        counts = db.counts()
    chunks = None
    if reingest:  # policies are shared by both databases; only (re)build the index if it is empty
        store.ensure_ingested()
        chunks = store._collection().count()
    return {"backend": target, "reset": reset, "claims_loaded": len(claims), "claims_by_source": by_source, "policy_chunks": chunks,
            "counts": counts}


def archive_logs() -> str | None:
    """Move logs/*.jsonl into logs/archive/<timestamp>/ (recoverable) and start empty logs."""
    log_dir = get_settings().log_dir
    files = list(log_dir.glob("*.jsonl")) if log_dir.exists() else []
    if not files:
        return None
    dest = log_dir / "archive" / time.strftime("%Y%m%d-%H%M%S")
    dest.mkdir(parents=True, exist_ok=True)
    for f in files:
        shutil.move(str(f), dest / f.name)
    return str(dest)


# ------------------------------------------------------------------ status
def status() -> dict[str, Any]:
    from app import llm_router

    data = load()
    providers = {}
    for p in PROVIDERS:
        cfg = data["providers"][p]
        providers[p] = {"enabled": provider_enabled(p), "until": data["providers"][p].get("until"),
                        "reason": cfg.get("reason", "")}
    per_db = {}
    for b in db.available_backends():
        try:
            with db.using(b):
                per_db[b] = {"ok": True, "counts": db.counts()}
        except Exception as exc:  # noqa: BLE001 - e.g. Postgres not running
            per_db[b] = {"ok": False, "error": f"{type(exc).__name__}: {str(exc)[:160]}"}
    return {"providers": providers, "allow_user_mode_switch": data["allow_user_mode_switch"],
            "guardrails": guardrails_status(), "theme": theme(), "themes": THEMES,
            "allowed_modes": allowed_modes(), "default_mode": data["default_mode"],
            "llm_mode": llm_router.current_mode(),
            "database": {"active": db.backend(), "configured": db.configured_backend(), "override": data["db_backend"],
                         "available": db.available_backends(), "describe": db.describe(), "backends": per_db}}
