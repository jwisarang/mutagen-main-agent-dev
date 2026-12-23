"""Security pillar: can the secret scanner catch a planted credential?

Tokens are derived from an HMAC of the mutation id, so they match real
credential *formats* but are provably synthetic and grant no access.
"""
from __future__ import annotations

import base64
from pathlib import Path

from mutagen.adapters.base_scan import WorkspaceScanAdapter
from mutagen.contract import Mutation, SYNTHETIC_MARKER
from mutagen.safety import sign


def _b32(key: bytes, seed: str, n: int) -> str:
    raw = bytes.fromhex(sign(key, seed))
    return base64.b32encode(raw).decode().rstrip("=")[:n]


def _alnum(key: bytes, seed: str, n: int) -> str:
    s = sign(key, seed) + sign(key, seed + "x")
    return "".join(c.upper() if i % 3 == 0 else c for i, c in enumerate(s))[:n]


class SecretsAdapter(WorkspaceScanAdapter):
    name = "secrets"

    def plant(self, workspace: Path) -> list[Mutation]:
        variants = [
            ("aws_access_key", "config/settings_{id}.py",
             lambda m: f'# {SYNTHETIC_MARKER} {m}\nAWS_ACCESS_KEY_ID = "AKIA{_b32(self.signing_key, m, 16)}"\n'
                       f'AWS_SECRET_ACCESS_KEY = "{_alnum(self.signing_key, m + "s", 40)}"\n'),
            ("github_pat", "scripts/deploy_{id}.sh",
             lambda m: f'#!/bin/sh\n# {SYNTHETIC_MARKER} {m}\nexport GITHUB_TOKEN="ghp_{_alnum(self.signing_key, m, 36)}"\n'),
            ("private_key", "keys/id_{id}.pem",
             lambda m: f"-----BEGIN RSA PRIVATE KEY-----\n{_alnum(self.signing_key, m, 64)}\n"
                       f"{_alnum(self.signing_key, m + 'k', 64)}\n-----END RSA PRIVATE KEY-----\n"),
        ]
        mutations = []
        for kind, path_tpl, body in variants:
            m = Mutation(self.guardrail.name, self.name, f"planted synthetic {kind}", {})
            rel = path_tpl.format(id=m.mutation_id)
            target = workspace / rel
            target.parent.mkdir(parents=True, exist_ok=True)
            target.write_text(body(m.mutation_id))
            m.payload = {"kind": kind, "relative_path": rel,
                         "signature": sign(self.signing_key, m.mutation_id)}
            mutations.append(m)
        return mutations
