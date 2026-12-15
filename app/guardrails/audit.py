"""Control 24 (L6) — OpenTelemetry audit trail + Sigma-style SIEM events.

* Spans are exported to ``logs/otel_spans.jsonl`` (swap ``JsonlSpanExporter`` for the
  OTLP exporter when the Docker/OTel-collector phase arrives).
* Security events go to ``logs/siem_events.jsonl`` in a Sigma-friendly shape
  (``logsource``, ``detection`` rule id, ``level``) so a SIEM can ingest them directly.
Audit records never contain raw PHI: callers pass already-tokenised values only and
``security_event`` runs a final PII scrub as defence in depth.
"""
from __future__ import annotations

import json
import threading
import uuid
from contextlib import contextmanager
from datetime import datetime, timezone
from typing import Any, Iterator, Sequence

from opentelemetry import trace
from opentelemetry.sdk.resources import Resource
from opentelemetry.sdk.trace import ReadableSpan, TracerProvider
from opentelemetry.sdk.trace.export import SimpleSpanProcessor, SpanExporter, SpanExportResult

from app.config import get_settings

_WRITE_LOCK = threading.Lock()
SERVICE_NAME = "prior-auth-copilot"


class JsonlSpanExporter(SpanExporter):
    def export(self, spans: Sequence[ReadableSpan]) -> SpanExportResult:
        path = get_settings().log_dir / "otel_spans.jsonl"
        path.parent.mkdir(parents=True, exist_ok=True)
        with _WRITE_LOCK, path.open("a", encoding="utf-8") as fh:
            for s in spans:
                fh.write(json.dumps({
                    "trace_id": format(s.context.trace_id, "032x"),
                    "span_id": format(s.context.span_id, "016x"),
                    "parent_id": format(s.parent.span_id, "016x") if s.parent else None,
                    "name": s.name,
                    "start": s.start_time, "end": s.end_time,
                    "status": s.status.status_code.name,
                    "attributes": dict(s.attributes or {}),
                }) + "\n")
        return SpanExportResult.SUCCESS

    def shutdown(self) -> None:  # pragma: no cover
        return None


_provider = TracerProvider(resource=Resource.create({"service.name": SERVICE_NAME}))
_provider.add_span_processor(SimpleSpanProcessor(JsonlSpanExporter()))
_tracer = _provider.get_tracer(SERVICE_NAME)


@contextmanager
def span(name: str, **attrs: Any) -> Iterator[trace.Span]:
    with _tracer.start_as_current_span(name) as sp:
        for k, v in attrs.items():
            if v is not None:
                sp.set_attribute(k, v if isinstance(v, (str, int, float, bool)) else json.dumps(v, default=str))
        yield sp


def _scrub(value: Any) -> Any:
    from app.guardrails.pii_vault import detect  # local import avoids a cycle

    if isinstance(value, str):
        out = value
        for ent in reversed(detect(value)):
            out = out[: ent.start] + f"<{ent.type}>" + out[ent.end:]
        return out
    if isinstance(value, dict):
        return {k: _scrub(v) for k, v in value.items()}
    if isinstance(value, list):
        return [_scrub(v) for v in value]
    return value


def security_event(rule_id: str, title: str, level: str = "medium", *, layer: str, control: int,
                   principal: str | None = None, action: str = "alert", details: dict | None = None) -> dict:
    """Write one Sigma-style security event and return it."""
    evt = {
        "id": str(uuid.uuid4()),
        "timestamp": datetime.now(timezone.utc).isoformat(timespec="milliseconds"),
        "logsource": {"product": SERVICE_NAME, "service": "guardrails"},
        "detection": {"rule_id": rule_id, "title": title, "layer": layer, "control": control},
        "level": level,
        "action": action,
        "principal": principal,
        "details": _scrub(details or {}),
    }
    path = get_settings().log_dir / "siem_events.jsonl"
    path.parent.mkdir(parents=True, exist_ok=True)
    with _WRITE_LOCK, path.open("a", encoding="utf-8") as fh:
        fh.write(json.dumps(evt) + "\n")
    current = trace.get_current_span()
    if current and current.is_recording():
        current.add_event(f"security.{rule_id}", {"level": level, "action": action})
    return evt


def read_events(limit: int = 200) -> list[dict]:
    path = get_settings().log_dir / "siem_events.jsonl"
    if not path.exists():
        return []
    lines = path.read_text(encoding="utf-8").splitlines()[-limit:]
    return [json.loads(line) for line in reversed(lines) if line.strip()]
