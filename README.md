# Omni-Memory V2

**Behavioral memory for existing repositories.**

A developer explains a business rule and its exceptions once. The next coding agent touching related code—even in a different module sharing a database table or state field—automatically recovers the rule, its provenance, its exceptions, any conflicting implementation behavior, and a bounded counterexample witness without repeatedly paying for model generation or asking developers to write TLA+.

## Core Design

- **Four public commands**, one private per-repository SQLite database outside source control, and one short-lived local worker.
- **Zero mandatory dependencies**: pure Python 3.9+ standard library. No HTTP server, no web dashboard, no vector database, no API keys, no telemetry, and no mandatory Java installation.
- **On-demand formal verification**: Python AST and literal SQLite effect extraction synthesize bounded Typed IR ABI 1 models, compile deterministic TLA+ specifications and configs, and execute a user-configured local SANY/TLC toolchain when available.
- **Honest evidence**: model-only checks never claim runtime conformance; stale, partial, disputed, or missing-writer states immediately withdraw current assurance.

## Installation

```sh
pip install omni-memory-agent
```

Optional multi-language hints:
```sh
pip install "omni-memory-agent[treesitter]"
```

No Java or external API key is required for core conversational memory, incremental indexing, shared-resource discovery, and host adapters.

## Public CLI

```sh
# 1. Initialize private store, inventory paths, and index supported source
omni-memory init [--import-v1 PATH] [--import-specular DIR] [--host claude|codex] [--remove] [--dry-run] [--json]

# 2. Retrieve scoped obligations, exceptions, shared writers, witnesses, and receipt
omni-memory context --file PATH [--symbol QUALIFIED] [--query TEXT] [--receipt TOKEN] [--cursor TOKEN] [--claim ID] [--export] [--json]

# 3. Record a validated claim, correction, model proposal, trace, or retirement
omni-memory record --stdin [--direct-user] [--json]

# 4. Schedule affected checks, inspect status/toolchain/costs, or wait for TLC verdict
omni-memory check [CLAIM_ID] [--status] [--wait] [--json]
```

Exit codes: `0` success, `2` malformed input / conflict / retired V1 command, `3` unavailable or incomplete check, `4` confirmed counterexample in `check --wait`.

## Workflows

### No-Java Workflow
Initialize any repository (`omni-memory init`), capture requirements (`omni-memory record --stdin`), and pull scoped context (`omni-memory context --file ... --json`). If Java or `tla2tools.jar` is absent, `check --status --json` reports the missing toolchain and `context` continues returning rules, exceptions, shared-resource writers, and honest unchecked status.

### Bounded Formal Verification Workflow
Point Omni-Memory at a local `tla2tools.jar` via explicit CLI flag (`--tla-jar`), environment variable (`OMNI_MEMORY_TLA_JAR`, optional `OMNI_MEMORY_JAVA`), or your user-owned settings file (`~/.local/share/omni-memory/settings.json` / `~/Library/Application Support/omni-memory/settings.json`). Repository files can never select executables.

```sh
OMNI_MEMORY_TLA_JAR=/path/to/tla2tools.jar omni-memory check booking.capacity --wait --json
```

### Host Adapters (Claude Code & Codex)
- **Claude Code plugin**: `.claude-plugin/plugin.json` and `hooks/hooks.json` wire `SessionStart`, `UserPromptSubmit`, `PreToolUse`, `PostToolUse`, `PreCompact`, and `Stop` directly.
- **Project-local registration** (never touches global settings):
  ```sh
  omni-memory init --host claude --dry-run
  omni-memory init --host claude
  omni-memory init --host codex --dry-run
  omni-memory init --host codex
  ```
- **Reversible removal** (preserves all non-V2 hooks and user prose):
  ```sh
  omni-memory init --host claude --remove
  omni-memory init --host codex --remove
  ```

### Trace & Specular Read-Only Imports
- **Execution trace validation**: pipe `{"contract": 1, "op": "import_trace", ...}` to `omni-memory record --stdin` with declared operation/field mappings and local NDJSON events.
- **Read-only Specular artifact import**: `omni-memory init --import-specular /path/to/specular-output --dry-run` (works without installing Specular; never executes imported harness scripts).

## Upgrading from V1 & Rollback

V2 never mutates your V1 `.omni-memory/omni.db` in place:

```sh
# Preview V1 import and optional AGENTS.md V1 managed-block removal
omni-memory init --import-v1 .omni-memory/omni.db --dry-run --json

# Perform read-only snapshot import (idempotent; preserves protected flags & unresolved conflicts)
omni-memory init --import-v1 .omni-memory/omni.db --json
```

**Rollback**: run `omni-memory init --host <host> --remove`, optionally export post-cutover V2 claims with `omni-memory context --export --json`, reinstall V1, and reopen the untouched `.omni-memory/omni.db`.

## Removed V1 Surface (Breaking Changes in 2.0.0)

Removed modules and features:
- HTTP dashboard & file watcher (`serve.py`, `systemmap.py`, `healthmap.py`, `graphbuild.py`, `static/` ~3.58 MiB)
- Auto-generated standing docs & whole-repo snapshots (`agentsmd.py`, `digest.py`, `artifacts.py`, V1 `context.py`)
- Independent LLM provider clients & key management (`llm.py`)
- Estimated token savings & ID collision analytics (`savings.py`, `identifier.py`)
- Autonomous prose eviction & transcript mining (`cleanup.py`, `eviction.py`, `collector.py`)
- Automatic Git team shard sync (`team.py`) and short-name proximity boosting (`graph/proximity.py`)

Retired V1 CLI commands (`bind`, `inject`, `recall`, `remember`, `doctor`, `ui`, etc.) exit with code `2` and print actionable V2 migration guidance with zero side effects.
