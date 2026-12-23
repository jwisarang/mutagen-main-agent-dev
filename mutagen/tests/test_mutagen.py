import json
import shutil
import tempfile
import unittest
from pathlib import Path

from mutagen.__main__ import main
from mutagen.adapters.secrets import SecretsAdapter
from mutagen.contract import Guardrail, Outcome
from mutagen.engine import run
from mutagen.safety import ephemeral_workspace, verify

ROOT = Path(__file__).resolve().parent.parent
EXAMPLES = ROOT / "examples"


class TempDirTest(unittest.TestCase):
    def setUp(self):
        self.tmp = Path(tempfile.mkdtemp())

    def tearDown(self):
        shutil.rmtree(self.tmp, ignore_errors=True)


class DemoFlow(TempDirTest):
    def test_shipped_hook_gap_is_found_and_blocks_merge(self):
        code = main(["run", "--config", str(EXAMPLES / "mutagen.toml"),
                     "--target", str(EXAMPLES / "demo-repo"), "--out", str(self.tmp)])
        self.assertEqual(code, 1)
        report = json.loads((self.tmp / "report.json").read_text())
        survivors = [(g["guardrail"], r["kind"]) for g in report for r in g["results"] if r["outcome"] != "KILLED"]
        self.assertEqual(survivors, [("agent-destructive-command-hook", "drop_table")])

    def test_fixing_the_hook_turns_the_gate_green(self):
        demo = self.tmp / "examples"
        shutil.copytree(EXAMPLES, demo)
        hook = demo / "guardrails" / "agent_hook_block_destructive.py"
        hook.write_text(hook.read_text().replace('    # r"\\b(DROP', '    r"\\b(DROP'))
        code = main(["run", "--config", str(demo / "mutagen.toml"),
                     "--target", str(demo / "demo-repo"), "--out", str(self.tmp / "out")])
        self.assertEqual(code, 0)


class Safety(TempDirTest):
    def test_original_repo_is_never_modified(self):
        src = EXAMPLES / "demo-repo"
        before = sorted(p.relative_to(src) for p in src.rglob("*"))
        run(EXAMPLES / "mutagen.toml", src, self.tmp)
        self.assertEqual(before, sorted(p.relative_to(src) for p in src.rglob("*")))

    def test_every_event_is_tagged_synthetic(self):
        run(EXAMPLES / "mutagen.toml", EXAMPLES / "demo-repo", self.tmp)
        events = [json.loads(l) for l in (self.tmp / "events.jsonl").read_text().splitlines()]
        self.assertTrue(events)
        self.assertTrue(all(e["mutagen.synthetic"] is True for e in events))

    def test_planted_secrets_are_signed_and_verifiable(self):
        key = b"k" * 32
        g = Guardrail("s", "secrets", ["true"])
        with ephemeral_workspace(None) as ws:
            muts = SecretsAdapter(g, "run1", key).plant(ws)
            for m in muts:
                self.assertTrue(verify(key, m.mutation_id, m.payload["signature"]))
                self.assertIn(m.mutation_id, m.payload["relative_path"])  # every artifact traceable to its mutation


class WitnessIntegrity(TempDirTest):
    def test_broken_guardrail_is_an_error_not_a_kill(self):
        g = Guardrail("missing", "secrets", ["/nonexistent/scanner", "{workspace}"])
        with ephemeral_workspace(None) as ws:
            a = SecretsAdapter(g, "r", b"k" * 32)
            for m in a.plant(ws):
                self.assertEqual(a.witness(m, ws)[0], Outcome.ERROR)

    def test_failing_for_unrelated_reasons_is_not_a_kill(self):
        # a scanner that always exits 1 but never names our file must not get credit
        g = Guardrail("noisy", "secrets", ["sh", "-c", "echo 'pre-existing finding in legacy.py'; exit 1"])
        with ephemeral_workspace(None) as ws:
            a = SecretsAdapter(g, "r", b"k" * 32)
            for m in a.plant(ws):
                self.assertEqual(a.witness(m, ws)[0], Outcome.SURVIVED)


if __name__ == "__main__":
    unittest.main()
