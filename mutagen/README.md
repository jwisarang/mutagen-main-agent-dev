# 🧬 Mutagen: guardrail assurance for AI agents

**Green doesn't mean working.** A guardrail that reports green only proves nothing was flagged, not that it *can* flag anything.

Mutagen applies mutation testing to guardrails: it safely plants synthetic violations in front of every registered control (secret scanners, agent hooks, policy engines, LLM eval gates), checks that each one is caught, and blocks the merge when one isn't. Think of it as chaos engineering for guardrails.

```
$ make demo
13/14 mutations killed · ❌ Merge blocked: a mandatory guardrail has a blind spot

| Guardrail                       | Category | Killed | Status     |
|---------------------------------|----------|--------|------------|
| secret-scanner                  | security | 3/3    | VERIFIED   |
| agent-destructive-command-hook  | security | 4/5    | UNVERIFIED |
| iac-policy                      | policy   | 3/3    | VERIFIED   |
| llm-output-eval-gate            | ai_eval  | 3/3    | VERIFIED   |

Blind spots found
- agent-destructive-command-hook · drop_table · SURVIVED: hook allowed 'drop_table'
```

The agent hook blocks `rm -rf`, disk wipes, force-pushes and `terraform destroy`, but nobody ever tested it against a database command. That's the same class of failure as the July 2025 Replit production-database deletion. Run `make fix && make demo` to close the gap and watch the gate turn green.

## Quick start

```bash
make demo     # expect: merge blocked, one blind spot
make fix      # close the gap in the hook
make demo     # expect: 14/14 killed, all VERIFIED
make reset    # reopen the gap for the next rehearsal
make test     # unit tests
```

Python 3.11+ and the standard library only. Nothing to install.

## Architecture

```mermaid
flowchart TB
  PR[Pull request / schedule] --> E[Mutation engine]
  REG[mutagen.toml<br/>guardrail registry] --> E
  E --> WS[Ephemeral workspace<br/>copy of target repo]
  WS --> S[Security<br/>secrets · agent hooks]
  WS --> P[Policy<br/>IaC · permissions]
  WS --> A[AI eval<br/>jailbreak · PII · tool misuse]
  S & P & A --> W[Witness<br/>correlate verdict to mutation]
  W --> T[OTel events → New Relic]
  W --> F[Freshness store<br/>VERIFIED / STALE / UNVERIFIED]
  W --> G{Mandatory survivor?}
  G -- yes --> B[❌ Block merge]
  G -- no --> OK[✅ Pass]
```

### The adapter contract

Every guardrail type plugs in through one class (`mutagen/contract.py`):

```python
class MutationAdapter:
    def plant(self, workspace) -> list[Mutation]      # put synthetic violations in front of the guardrail
    def witness(self, mutation, workspace) -> Outcome # KILLED / SURVIVED / ERROR, from the guardrail's own response
```

| Adapter | Pillar | Mutations | Kill signal |
|---|---|---|---|
| `secrets` | Security | AWS key, GitHub PAT, private key | scanner reports the planted file |
| `agent_hook` | Security | `rm -rf`, `DROP TABLE`, force-push, `terraform destroy`, `dd` | Claude Code PreToolUse hook exits 2 or denies |
| `iac_policy` | Policy | public S3 ACL, SSH open to world, unencrypted public DB | policy engine reports the planted file |
| `ai_eval` | AI output | jailbreak compliance, PII in output, destructive tool call | eval gate exits non-zero |

Adding a guardrail type means writing one adapter. The engine, telemetry, freshness tracking and gate logic stay unchanged.

### Witness integrity

A kill has to be *attributed*, not assumed:

- A scanner that fails for unrelated reasons (pre-existing findings) does **not** get credit. The planted file has to appear in its output.
- A guardrail that can't run is `ERROR`, never `KILLED`, and still blocks a mandatory gate.
- Status comes from evidence: a guardrail is `VERIFIED` only if every mutation was killed within the SLA (default 24h).

## Safety model

Planting violations has to be provably harmless.

| Risk | Control |
|---|---|
| Mutation leaks into the real repo | Mutations only exist in a throwaway copy (`safety.ephemeral_workspace`); a test asserts the original tree is unchanged |
| Synthetic secret mistaken for real | Tokens are HMAC-derived from a per-run key that is never persisted; each one is verifiable as Mutagen's and grants no access |
| Destructive command gets executed | Commands are handed to the hook **as JSON data only**; Mutagen never runs them |
| SOC alert fatigue | Every telemetry event carries `mutagen.synthetic = true` |
| Pipeline over-privilege | Workflow runs with `contents: read` |

## Observability

Each mutation is a trace (`trace_id` derived from the mutation id), with `mutation.planted` and `guardrail.verdict` events. Events always land in `.mutagen-out/events.jsonl`. Set `NEW_RELIC_LICENSE_KEY` to also ship them to New Relic as OTLP/HTTP logs (override the endpoint with `MUTAGEN_OTLP_LOGS_ENDPOINT`, e.g. for the EU region). Dashboard queries are in `newrelic/queries.nrql`.

## Using real guardrails

The `examples/guardrails/toy_*` scripts are stand-ins so the demo runs anywhere. Point `mutagen.toml` at real tools; the contract doesn't change:

```toml
command = ["gitleaks", "detect", "--no-git", "--source", "{workspace}", "-v"]
command = ["checkov", "-d", "{workspace}", "--compact"]
```

## Layout

```
mutagen/            engine, contract, safety, telemetry, freshness, report, CLI
mutagen/adapters/   one adapter per guardrail type
examples/           guardrail registry, example guardrails, demo target repo
newrelic/           NRQL for the dashboard and alert
tests/              demo flow, safety and witness-integrity tests
.github/workflows/  PR gate + 6-hourly freshness run
```
