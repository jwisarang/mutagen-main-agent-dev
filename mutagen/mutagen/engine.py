"""Run every registered guardrail against its mutations and produce a gate verdict."""
from __future__ import annotations

import os
import secrets
import time
import tomllib
import uuid
from dataclasses import dataclass
from pathlib import Path

from mutagen.adapters.registry import ADAPTERS
from mutagen.contract import Guardrail, Outcome, Result
from mutagen.freshness import FreshnessStore
from mutagen.safety import ephemeral_workspace
from mutagen.telemetry import Telemetry


@dataclass
class GuardrailReport:
    guardrail: Guardrail
    results: list[Result]
    freshness: str

    @property
    def survivors(self):
        return [r for r in self.results if r.outcome is not Outcome.KILLED]

    @property
    def blocks_merge(self) -> bool:
        return self.guardrail.mandatory and bool(self.survivors)


def load_config(path: Path) -> tuple[dict, list[Guardrail]]:
    cfg = tomllib.loads(path.read_text())
    base = path.parent
    guardrails = []
    for g in cfg.get("guardrail", []):
        if g["adapter"] not in ADAPTERS:
            raise SystemExit(f"unknown adapter '{g['adapter']}' for guardrail '{g['name']}'")
        cmd = [p.replace("{config_dir}", str(base.resolve())) for p in g["command"]]
        guardrails.append(Guardrail(name=g["name"], adapter=g["adapter"], command=cmd,
                                    mandatory=g.get("mandatory", True), owner=g.get("owner", "unassigned"),
                                    category=g.get("category", "security")))
    return cfg.get("mutagen", {}), guardrails


def run(config_path: Path, target: Path | None, out_dir: Path) -> list[GuardrailReport]:
    settings, guardrails = load_config(config_path)
    run_id = os.environ.get("GITHUB_RUN_ID") or uuid.uuid4().hex[:8]
    signing_key = secrets.token_bytes(32)  # per-run key; never persisted
    telemetry = Telemetry(out_dir, run_id)
    store = FreshnessStore(out_dir / "freshness.json")
    sla = float(settings.get("freshness_sla_hours", 24))
    reports = []

    for g in guardrails:
        adapter = ADAPTERS[g.adapter](g, run_id, signing_key)
        with ephemeral_workspace(target) as ws:
            mutations = adapter.plant(ws)
            results = []
            for m in mutations:
                telemetry.emit("mutation.planted", m.mutation_id, guardrail=g.name,
                               adapter=g.adapter, category=g.category, kind=m.payload.get("kind"))
                outcome, detail = adapter.witness(m, ws)
                elapsed = time.time() - m.planted_at
                telemetry.emit("guardrail.verdict", m.mutation_id, guardrail=g.name, adapter=g.adapter,
                               category=g.category, kind=m.payload.get("kind"), outcome=outcome.value,
                               owner=g.owner, mandatory=g.mandatory, seconds_to_verdict=round(elapsed, 3))
                results.append(Result(m, outcome, detail, elapsed))
        store.record(g.name, all(r.outcome is Outcome.KILLED for r in results))
        reports.append(GuardrailReport(g, results, store.status(g.name, sla)))

    store.save()
    print(telemetry.flush())
    return reports
