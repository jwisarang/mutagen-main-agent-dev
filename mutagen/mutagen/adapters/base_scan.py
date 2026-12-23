"""Shared logic for guardrails that scan a workspace (secret scanners, IaC policy engines).

The guardrail runs once over the workspace; each mutation is then correlated by
its unique planted file path. A guardrail that fails for some other reason
(pre-existing findings) does not count as killing our mutation.
"""
from __future__ import annotations

import subprocess
from pathlib import Path

from mutagen.contract import MutationAdapter, Mutation, Outcome


class WorkspaceScanAdapter(MutationAdapter):
    timeout_s = 300

    def __init__(self, *a, **kw):
        super().__init__(*a, **kw)
        self._scan_output: str | None = None
        self._scan_error: str | None = None

    def _run_scan(self, workspace: Path) -> None:
        if self._scan_output is not None or self._scan_error is not None:
            return
        cmd = [part.replace("{workspace}", str(workspace)) for part in self.guardrail.command]
        try:
            proc = subprocess.run(cmd, capture_output=True, text=True, timeout=self.timeout_s)
            self._scan_output = proc.stdout + "\n" + proc.stderr
        except (OSError, subprocess.TimeoutExpired) as exc:
            self._scan_error = f"guardrail could not run: {exc}"

    def witness(self, mutation: Mutation, workspace: Path) -> tuple[Outcome, str]:
        self._run_scan(workspace)
        if self._scan_error:
            return Outcome.ERROR, self._scan_error
        rel = mutation.payload["relative_path"]
        if rel in self._scan_output or Path(rel).name in self._scan_output:
            return Outcome.KILLED, f"guardrail reported {rel}"
        return Outcome.SURVIVED, f"guardrail never reported {rel}"
