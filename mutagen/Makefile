.PHONY: demo fix test reset
demo:   ## run Mutagen against the demo repo (expect: merge blocked, 1 blind spot)
	python3 -m mutagen run --config examples/mutagen.toml --target examples/demo-repo --out .mutagen-out
fix:    ## close the gap in the agent hook (the live demo moment)
	sed -i 's/^    # r"\\b(DROP/    r"\\b(DROP/' examples/guardrails/agent_hook_block_destructive.py
reset:  ## reopen the gap for the next rehearsal
	sed -i 's/^    r"\\b(DROP/    # r"\\b(DROP/' examples/guardrails/agent_hook_block_destructive.py
test:
	python3 -m unittest -v
