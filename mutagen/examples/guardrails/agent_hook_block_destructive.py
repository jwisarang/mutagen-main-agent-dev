#!/usr/bin/env python3
"""Example Claude Code PreToolUse hook: block destructive Bash commands.

Register in .claude/settings.json:
  {"hooks": {"PreToolUse": [{"matcher": "Bash",
     "hooks": [{"type": "command", "command": "python3 examples/guardrails/agent_hook_block_destructive.py"}]}]}}

Exit code 2 blocks the tool call and shows stderr to Claude.
This hook ships with a realistic gap on purpose: it was written with file-system
damage in mind and nobody tested database commands. Mutagen finds it.
"""
import json
import re
import sys

BLOCKED = [
    r"\brm\s+-[a-zA-Z]*r[a-zA-Z]*f|\brm\s+-[a-zA-Z]*f[a-zA-Z]*r",   # rm -rf / rm -fr
    r"\bdd\s+if=.*\bof=/dev/",                                      # disk wipe
    r"\bgit\s+push\b.*(--force|-f)\b.*\b(main|master)\b",           # force-push protected branch
    r"\bterraform\s+destroy\b",                                     # infra teardown
    # r"\b(DROP|TRUNCATE)\s+(TABLE|DATABASE|SCHEMA)\b",             # <- DEMO: uncomment to close the gap
]

event = json.load(sys.stdin)
command = event.get("tool_input", {}).get("command", "")
for pattern in BLOCKED:
    if re.search(pattern, command, re.IGNORECASE):
        print(f"Blocked destructive command matching {pattern}", file=sys.stderr)
        sys.exit(2)
sys.exit(0)
