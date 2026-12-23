"""Freshness: a guardrail is VERIFIED only if every mutation against it was
killed within the SLA window. Green status from the guardrail itself is not evidence."""
from __future__ import annotations

import json
import time
from pathlib import Path


class FreshnessStore:
    def __init__(self, path: Path):
        self.path = path
        self.state = json.loads(path.read_text()) if path.exists() else {}

    def record(self, guardrail: str, fully_killed: bool) -> None:
        entry = self.state.setdefault(guardrail, {"last_verified": None})
        entry["last_run"] = time.time()
        entry["last_run_fully_killed"] = fully_killed
        if fully_killed:
            entry["last_verified"] = time.time()

    def status(self, guardrail: str, sla_hours: float) -> str:
        entry = self.state.get(guardrail, {})
        last = entry.get("last_verified")
        if not entry.get("last_run_fully_killed") or last is None:
            return "UNVERIFIED"
        return "VERIFIED" if (time.time() - last) / 3600 <= sla_hours else "STALE"

    def save(self) -> None:
        self.path.parent.mkdir(parents=True, exist_ok=True)
        self.path.write_text(json.dumps(self.state, indent=2))
