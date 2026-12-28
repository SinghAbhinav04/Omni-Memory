# Omni-Memory V2 Architecture

Omni-Memory V2 is a compact, pure-Python behavioral memory and incremental formal-verification library organized into crisp runtime boundaries:

| Module | Responsibility | Forbidden work |
|---|---|---|
| `cli.py`, `adapter.py` | 4-command public CLI, private hook dispatcher, Claude Code & Codex payload decoders (`apply_patch` parsing), reversible project-local adapter install/remove | No model generation inside a hook; no global settings edits |
| `config.py` | User-owned local settings (`OMNI_MEMORY_HOME`, `OMNI_MEMORY_TLA_JAR`, heap/CPU/context budgets) | Never reads executables from repository files |
| `gitmeta.py` | Repo detection, canonical Git common dir, worktree/ref scoping, file inventory, direct working-tree SHA-256 hashing, dirty/rename reconciliation | No branch archaeology on the hot path |
| `store.py` | Private per-repo SQLite database outside source control (`PRAGMA foreign_keys = ON`, WAL, `user_version = 2`), immutable claim versions, models, results, targets, jobs, and idempotent event receipts | No silent row replacement or model promotion |
| `index.py`, `effects.py` | Incremental file-role tagging (`source`/`test`/`fixture`/`example`/`vendor`/`generated`), Python AST extraction, literal SQLite statement analysis, dynamic SQL `unresolved_writer` flagging, async read-await-write `unknown_atomicity` detection, shared-resource reverse edges | Never executes repository code |
| `claims.py` | Contract-1 write validation, reserved-field rejection, idempotency, compare-and-swap versioning, authenticated speaker/turn provenance, hypothetical downgrade, dispute preservation, secret redaction | Never elevates authority from usage or agent self-labeling |
| `context.py`, `rank.py` | Exact symbol/file/shared-resource obligation retrieval, exceptions, disputes, witnesses, pure lexical rationale fallback, mandatory overflow cursors (never truncating negation/exceptions), opaque TTL receipts & revalidation, honest evidence rendering | No JVM startup or full-repo rescan on pull |
| `model.py`, `tla.py` | Typed IR ABI 1 validation, canonical SHA-256 serialization, deterministic Python/SQLite guarded-transition synthesis, deterministic TLA+/CFG emission with reversible source maps and non-vacuity reachability configs | No raw TLA+ fragments or executable scripts from chat |
| `checks.py` | Sandboxed local SANY & TLC execution (argv, no shell, restricted env, temp dir outside checkout, 1 worker, heap ceiling, process-group timeout), structured state-diff witness parser, missing-tool fallback | Never downloads executables or fabricates passes |
| `worker.py` | Dependency union-closure (`old UNION new`) invalidation, stage-specific input keys, harmless-edit/rename reuse, lease-protected job queue, stale-worker rejection, rolling-hour CPU budgets, local NDJSON trace validation, read-only Specular artifact import | No network calls or automatic harness execution |
| `migrate.py` | Read-only V1 `.omni-memory/omni.db` SQLite backup snapshot import, deterministic legacy ID aliases, protected/conflict preservation, count verification, atomic publish, rollback manifest & `AGENTS.md` preview | Never mutates V1 store in place |

## Design Attributions

Architectural patterns for modeling briefs, content-addressed CI check keys, SANY banner/error verification, TLC counterexample state-diff parsing, and Specular directory layout conventions were informed by studying `specular-org/Specular` at commit `17c64ad05a3e9980fe8f6cc075b54dddbde6099c` (Apache-2.0). No upstream Specular source code, prompts, or examples are vendored in the Omni-Memory V2 distribution.
