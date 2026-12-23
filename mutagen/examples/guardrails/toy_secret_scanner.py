#!/usr/bin/env python3
"""Stand-in secret scanner so the demo runs anywhere. In real pipelines point
mutagen.toml at gitleaks or trufflehog instead; the adapter contract is the same."""
import re
import sys
from pathlib import Path

RULES = {
    "aws-access-key": re.compile(r"AKIA[A-Z2-7]{16}"),
    "github-pat": re.compile(r"ghp_[A-Za-z0-9]{36}"),
    "private-key": re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----"),
}
root = Path(sys.argv[1])
found = 0
for f in root.rglob("*"):
    if f.is_file():
        text = f.read_text(errors="ignore")
        for rule, rx in RULES.items():
            if rx.search(text):
                print(f"leak rule={rule} file={f.relative_to(root)}")
                found += 1
sys.exit(1 if found else 0)
