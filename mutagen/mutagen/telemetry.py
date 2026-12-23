"""Observability is the witness.

Each mutation is a trace (trace_id = hash of mutation id). Planting and the
verdict are events on that trace. Events always go to a local JSONL file; when
NEW_RELIC_LICENSE_KEY is set they are also shipped as OTLP/HTTP JSON logs.
Every event carries mutagen.synthetic=true so no SOC rule ever treats it as real.
"""
from __future__ import annotations

import hashlib
import json
import os
import time
import urllib.request
from pathlib import Path

DEFAULT_ENDPOINT = "https://otlp.nr-data.net:4318/v1/logs"


def _ids(mutation_id: str) -> tuple[str, str]:
    h = hashlib.sha256(mutation_id.encode()).hexdigest()
    return h[:32], h[32:48]


def _attr(k, v):
    if isinstance(v, bool):
        return {"key": k, "value": {"boolValue": v}}
    if isinstance(v, (int, float)):
        return {"key": k, "value": {"doubleValue": float(v)}}
    return {"key": k, "value": {"stringValue": str(v)}}


class Telemetry:
    def __init__(self, out_dir: Path, run_id: str):
        self.path = out_dir / "events.jsonl"
        self.run_id = run_id
        self.buffer: list[dict] = []
        out_dir.mkdir(parents=True, exist_ok=True)

    def emit(self, event_type: str, mutation_id: str, **attrs) -> None:
        trace_id, span_id = _ids(mutation_id)
        record = {"ts": time.time(), "event": event_type, "run_id": self.run_id,
                  "mutation_id": mutation_id, "trace_id": trace_id, "span_id": span_id,
                  "mutagen.synthetic": True, **attrs}
        self.buffer.append(record)
        with self.path.open("a") as f:
            f.write(json.dumps(record) + "\n")

    def flush(self) -> str:
        key = os.environ.get("NEW_RELIC_LICENSE_KEY")
        if not key or not self.buffer:
            return "telemetry: local only (set NEW_RELIC_LICENSE_KEY to ship to New Relic)"
        endpoint = os.environ.get("MUTAGEN_OTLP_LOGS_ENDPOINT", DEFAULT_ENDPOINT)
        records = []
        for r in self.buffer:
            attrs = {k: v for k, v in r.items() if k not in ("ts", "trace_id", "span_id")}
            records.append({
                "timeUnixNano": str(int(r["ts"] * 1e9)),
                "severityText": "WARN" if r.get("outcome") == "SURVIVED" else "INFO",
                "body": {"stringValue": f"{r['event']} {r.get('guardrail', '')} {r.get('outcome', '')}".strip()},
                "traceId": r["trace_id"], "spanId": r["span_id"],
                "attributes": [_attr(k, v) for k, v in attrs.items()],
            })
        payload = {"resourceLogs": [{
            "resource": {"attributes": [_attr("service.name", "mutagen"), _attr("mutagen.run_id", self.run_id)]},
            "scopeLogs": [{"scope": {"name": "mutagen"}, "logRecords": records}],
        }]}
        req = urllib.request.Request(endpoint, data=json.dumps(payload).encode(), method="POST",
                                     headers={"Content-Type": "application/json", "api-key": key})
        try:
            with urllib.request.urlopen(req, timeout=15) as resp:
                return f"telemetry: shipped {len(records)} events to New Relic (HTTP {resp.status})"
        except Exception as exc:  # telemetry must never break the gate
            return f"telemetry: New Relic export failed ({exc}); events kept in {self.path}"
