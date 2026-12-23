from __future__ import annotations

import json
import os
from pathlib import Path

from mutagen.contract import Outcome


def render_markdown(reports) -> str:
    total = sum(len(r.results) for r in reports)
    killed = sum(1 for r in reports for x in r.results if x.outcome is Outcome.KILLED)
    blocked = any(r.blocks_merge for r in reports)
    lines = [
        "## 🧬 Mutagen guardrail assurance",
        "",
        f"**{killed}/{total} mutations killed** · "
        + ("❌ **Merge blocked**: a mandatory guardrail has a blind spot" if blocked else "✅ All guardrails verified"),
        "",
        "| Guardrail | Category | Killed | Status | Owner |",
        "|---|---|---|---|---|",
    ]
    for r in reports:
        k = len(r.results) - len(r.survivors)
        lines.append(f"| {r.guardrail.name} | {r.guardrail.category} | {k}/{len(r.results)} | "
                     f"{r.freshness} | {r.guardrail.owner} |")
    survivors = [(r, s) for r in reports for s in r.survivors]
    if survivors:
        lines += ["", "### Blind spots found", ""]
        for r, s in survivors:
            lines.append(f"- **{r.guardrail.name}** · `{s.mutation.payload.get('kind')}` · "
                         f"{s.outcome.value}: {s.detail}")
    return "\n".join(lines) + "\n"


def write_outputs(reports, out_dir: Path) -> str:
    md = render_markdown(reports)
    (out_dir / "summary.md").write_text(md)
    data = [{
        "guardrail": r.guardrail.name, "category": r.guardrail.category, "freshness": r.freshness,
        "blocks_merge": r.blocks_merge,
        "results": [{"mutation_id": x.mutation.mutation_id, "kind": x.mutation.payload.get("kind"),
                     "outcome": x.outcome.value, "detail": x.detail,
                     "seconds_to_verdict": round(x.seconds_to_verdict, 3)} for x in r.results],
    } for r in reports]
    (out_dir / "report.json").write_text(json.dumps(data, indent=2))
    if summary := os.environ.get("GITHUB_STEP_SUMMARY"):
        with open(summary, "a") as f:
            f.write(md)
    return md
