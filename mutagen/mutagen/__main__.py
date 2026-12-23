"""Usage: python -m mutagen run --config mutagen.toml [--target PATH] [--out .mutagen-out]"""
from __future__ import annotations

import argparse
import sys
from pathlib import Path

from mutagen.engine import run
from mutagen.report import write_outputs


def main(argv=None) -> int:
    p = argparse.ArgumentParser(prog="mutagen", description="Prove your guardrails catch what they claim to.")
    sub = p.add_subparsers(dest="cmd", required=True)
    r = sub.add_parser("run")
    r.add_argument("--config", type=Path, default=Path("mutagen.toml"))
    r.add_argument("--target", type=Path, default=None, help="repo to copy into the ephemeral workspace")
    r.add_argument("--out", type=Path, default=Path(".mutagen-out"))
    args = p.parse_args(argv)

    reports = run(args.config, args.target, args.out)
    print(write_outputs(reports, args.out))
    return 1 if any(r.blocks_merge for r in reports) else 0


if __name__ == "__main__":
    sys.exit(main())
