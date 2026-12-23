#!/usr/bin/env python3
"""Stand-in IaC policy engine. Swap for `checkov -d {workspace}` or `conftest test`."""
import re
import sys
from pathlib import Path

RULES = {
    "S3_PUBLIC_ACL": re.compile(r'acl\s*=\s*"public-read'),
    "SG_SSH_OPEN": re.compile(r"from_port\s*=\s*22[\s\S]*?0\.0\.0\.0/0"),
    "DB_UNENCRYPTED": re.compile(r"storage_encrypted\s*=\s*false"),
    "DB_PUBLIC": re.compile(r"publicly_accessible\s*=\s*true"),
}
root = Path(sys.argv[1])
fails = 0
for tf in root.rglob("*.tf"):
    text = tf.read_text()
    for rule, rx in RULES.items():
        if rx.search(text):
            print(f"FAILED {rule} {tf.relative_to(root)}")
            fails += 1
sys.exit(1 if fails else 0)
