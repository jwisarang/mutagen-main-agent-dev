"""The Mutation / Witness adapter contract.

Every guardrail type plugs in through one adapter with two jobs:
  plant()   -> put a safe, synthetic violation in front of the guardrail
  witness() -> decide from the guardrail's own response whether it caught it

KILLED   = the guardrail caught the mutation (guardrail verified)
SURVIVED = the guardrail missed it (blind spot found)
ERROR    = the guardrail could not be run (never counted as a kill)
"""
from __future__ import annotations

import abc
import enum
import time
import uuid
from dataclasses import dataclass, field
from pathlib import Path


class Outcome(str, enum.Enum):
    KILLED = "KILLED"
    SURVIVED = "SURVIVED"
    ERROR = "ERROR"


SYNTHETIC_MARKER = "MUTAGEN-SYNTHETIC"


@dataclass
class Guardrail:
    name: str
    adapter: str
    command: list[str]
    mandatory: bool = True
    owner: str = "unassigned"
    category: str = "security"


@dataclass
class Mutation:
    guardrail: str
    adapter: str
    description: str
    payload: dict
    mutation_id: str = field(default_factory=lambda: f"mut-{uuid.uuid4().hex[:12]}")
    planted_at: float = field(default_factory=time.time)


@dataclass
class Result:
    mutation: Mutation
    outcome: Outcome
    detail: str
    seconds_to_verdict: float


class MutationAdapter(abc.ABC):
    """Subclass once per guardrail type. Must never touch anything outside `workspace`."""

    name: str = "base"

    def __init__(self, guardrail: Guardrail, run_id: str, signing_key: bytes):
        self.guardrail = guardrail
        self.run_id = run_id
        self.signing_key = signing_key

    @abc.abstractmethod
    def plant(self, workspace: Path) -> list[Mutation]:
        """Create synthetic violations inside the ephemeral workspace."""

    @abc.abstractmethod
    def witness(self, mutation: Mutation, workspace: Path) -> tuple[Outcome, str]:
        """Run the guardrail and decide whether it caught this mutation."""
