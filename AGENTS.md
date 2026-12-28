# AGENTS.md

Standing instructions for coding agents working on this repository.

## Omni-Memory V2 Workflow

1. Before a nontrivial edit, run `omni-memory context --file PATH --query TASK --json` (adding `--symbol QUALIFIED` when known). Inspect direct rules, exceptions, disputes, shared-resource writers, and coverage gaps. Do not assume unverified or model-only results establish runtime behavior.
2. When the user states a durable rule, exception, or correction, record it with `omni-memory record --stdin` using contract-1 JSON. Never record questions, hypotheticals, secrets, or test-fixture strings as production requirements, and never set reserved fields (`authority`, `verified`, `result`, `protected`).
3. Revalidate your context receipt (`omni-memory context --receipt TOKEN --json`) before consequential edits and run `omni-memory check` after modifying stateful logic.
4. Keep `omni_memory` pure Python stdlib with zero mandatory external services or API keys.
