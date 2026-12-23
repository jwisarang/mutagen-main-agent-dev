"""Safety primitives: synthetic signing and ephemeral workspaces.

Mutations are HMAC-signed with a per-run key, so anyone can prove an
artifact came from Mutagen and that it is not a real credential or command.
"""
from __future__ import annotations

import hashlib
import hmac
import shutil
import tempfile
from contextlib import contextmanager
from pathlib import Path


def sign(key: bytes, value: str) -> str:
    return hmac.new(key, value.encode(), hashlib.sha256).hexdigest()


def verify(key: bytes, value: str, signature: str) -> bool:
    return hmac.compare_digest(sign(key, value), signature)


@contextmanager
def ephemeral_workspace(source: Path | None):
    """Copy the target repo into a throwaway directory. The original is never written."""
    tmp = Path(tempfile.mkdtemp(prefix="mutagen-ws-"))
    try:
        if source is not None and source.exists():
            shutil.copytree(source, tmp / "repo", ignore=shutil.ignore_patterns(".git"))
        else:
            (tmp / "repo").mkdir()
        yield tmp / "repo"
    finally:
        shutil.rmtree(tmp, ignore_errors=True)
