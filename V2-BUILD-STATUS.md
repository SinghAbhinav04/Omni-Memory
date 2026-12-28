# Omni-Memory V2 Build Status Ledger

- **Repository**: `SinghAbhinav04/Omni-Memory` (local clone `/Users/entity/elip/Omni-Memory`)
- **Baseline V1 revision**: `20f9f9ffd7ece0c6514542677ba6a549841f5536` (`v0.11.0`)
- **Specular reference revision**: `17c64ad05a3e9980fe8f6cc075b54dddbde6099c` (design & conventions studied; zero upstream Python/prompts/examples vendored)
- **Active branch**: `feature/omni-memory-v2`
- **Local verification toolchain**:
  - Python: `.venv/bin/python` (CPython 3.13.18) + system Python 3.14.10
  - JRE: portable Adoptium Temurin OpenJDK 21.0.13.1+2-jre (outside repo, user-configured path)
  - TLA+ Tools: `tla2tools.jar` v1.8.0 (outside repo, user-configured path; TLC verified on `Booking.tla` reference fixture)
  - Host CLIs present locally: `claude` (`/usr/local/bin/claude`), `codex` not installed

## V1 Surface Inventory (Baseline `20f9f9f`, 32 Python files / 8,259 LOC)

### 16 Modules Scheduled for Whole Deletion (M6 Cutover)
`serve.py`, `systemmap.py`, `healthmap.py`, `graphbuild.py`, `static/` (~3.58 MiB),
`agentsmd.py`, `digest.py`, `artifacts.py`, `context.py` (V1),
`identifier.py`, `savings.py`, `llm.py`, `cleanup.py`, `eviction.py`,
`team.py`, `collector.py`, `graph/proximity.py`

### 10 Modules Scheduled for Wholesale Replacement (M1–M6)
`cli.py`, `store.py`, `branch.py` (folded into `gitmeta.py` + `store.py`), `staleness.py` (folded into `index.py`/`worker.py`), `session_memory.py` (folded into `claims.py`), `inject.py` (replaced by new `context.py`), `witness.py` (replaced by scoped receipts in `context.py`), `install.py` (replaced by `adapter.py`), `graph/build.py` (replaced by `index.py`/`effects.py`), `graph/affected.py` (replaced by union-closure in `worker.py`).

### 6 Modules Retained / Slimmed (M6 Cutover)
`__init__.py`, `__main__.py`, `gitmeta.py`, `rank.py`, `graph/__init__.py` (or simplified flat layout), `graph/extract.py` (Python AST + optional tree-sitter hints; JS regex removed from authoritative analysis).

---

## Milestones (M0–M7)

| Milestone | Status | Summary & Evidence | Exact Acceptance Commands |
|---|---|---|---|
| **M0 • Baseline** | `done` | Cloned baseline `20f9f9f`, created `feature/omni-memory-v2`, studied Specular `17c64ad`, verified local JRE 21 + `tla2tools.jar` on `Booking.tla`, froze evaluation rubric (`eval/frozen_rubric.json`), ran V1 baseline pytest (all non-HTTP tests passed; 15 `test_serve.py` socket tests blocked by network-less sandbox). | `git rev-parse HEAD && git branch --show-current && PYTHONPATH=. .venv/bin/pytest -q` |
| **M1 • Minimal vertical slice** | `done` | Implemented `config.py`, `gitmeta.py`, `store.py` (exact `schema.sql` DDL + ancillary tables), `rank.py`, `claims.py`, `context.py`, `migrate.py`, `cli.py`. All 4 M1 test suites passed (two-process delivery, receipt revalidation on dirty edit, reserved-field/hypothetical/secret/dispute guards, read-only idempotent V1 import with 0 mutation & 0 duplicates, retired V1 command guidance). | `.venv/bin/pytest tests/v2/test_m1_vertical_slice.py -q` |
| **M2 • Existing-repo understanding** | `done` | Implemented `effects.py` (Python AST + literal SQLite SELECT/UPDATE/INSERT/DELETE + dynamic SQL `unresolved_writer` + async read-await-write `unknown_atomicity` + formatting-invariant semantic digests) and `index.py` (file role tagging, incremental digest cache, shared-resource reverse edges). 3/3 tests passed: cross-file writer discovery without call edges, unrelated short-name exclusion, branch isolation, unsupported/syntax-error honesty. | `.venv/bin/pytest tests/v2/test_m2_index_effects.py -q` |
| **M3 • Discussion & host adapters** | `done` | Implemented `adapter.py` with Claude Code & Codex payload decoders (`apply_patch` path parser without execution), authenticated `turn_registry` verification, pre-edit context delivery & deduplication, reversible project-local install/remove preserving user hooks, and one-time stale V1 hook notice. 3/3 tests passed. | `.venv/bin/pytest tests/v2/test_m3_discussion_adapters.py -q` |
| **M4 • Formal generation** | `in_progress` | Implementing `model.py` (Typed IR ABI 1 validator, canonical SHA-256 serializer, deterministic Python/SQLite transition synthesizer), `tla.py` (deterministic TLA+/CFG compiler with source maps & non-vacuity checks), and `checks.py` (sandboxed local SANY/TLC runner with process-tree timeout & missing-tool fallback). | `.venv/bin/pytest tests/v2/test_m4_formal_model.py -q` |
| **M5 • Incremental maintenance & imports** | `pending` | Union-closure dependency invalidation (`old UNION new`), stage-specific input keys, lease-protected job queue, detached/sync worker, rolling-hour & per-job CPU budgets, historical witnesses, NDJSON trace import & validation (`op=import_trace`), read-only Specular artifact import (`init --import-specular DIR`). | `.venv/bin/pytest tests/v2/test_m5_maintenance_imports.py -q` |
| **M6 • Remove V1 surface & packaging** | `pending` | Delete 16 V1 modules + `static/`, replace 10, slim 6, promote V2 to top-level `omni_memory`, actionable 1-release migration errors for retired commands, update `pyproject.toml`/plugin/hooks/docs, remove `setup.py`, build & inspect wheel + sdist, verify installed `omni-memory` CLI, port core behavioral regression tests. | `.venv/bin/python -m build && .venv/bin/pytest tests/ -q` |
| **M7 • Controlled adoption trial & scorecard** | `pending` | Run controlled messy-repo trial + holdout targets + all local H01–H10 & V01–V09 benchmarks, write `reports/v2-acceptance.md` and `reports/v2-acceptance.json`, document field-gate blockers honestly. | `.venv/bin/python eval/run_acceptance.py --report-dir reports` |

---

## Open Risks & Known External Constraints

1. **Field-validation gates requiring external agents/maintainers**:
   - No independent human repository maintainer is available in this autonomous session; founder discussions in the controlled messy-repo trial must be labeled honestly as synthetic demonstrations, leaving the external-maintainer field gate `blocked`.
   - `codex` CLI is not installed on this machine; Codex adapter will be thoroughly verified via recorded payload replay and CLI hook invocation, with live Codex host execution noted as `blocked`.
   - Paid external LLM API calls are forbidden without explicit permission; V03/V04 multi-arm LLM agent comparison requiring paid host inference across 40 live coding-agent runs will be reported transparently (separating deterministic CLI/retrieval/checker evaluation from paid live-LLM comparative arms).
2. **Local TLA+ verification**:
   - Portable JRE 21 and `tla2tools.jar` v1.8.0 are available locally in scratch storage and passed the `Booking.tla` reference check; all M4/M5/M7 formal generation, SANY, TLC, vacuity, witness, and timing checks will execute real TLC.

## Next Action
Finish recording V1 baseline pytest results, mark M0 `done`, and implement M1 (V2 store, schema, config, gitmeta, claims, context, migrate, CLI vertical slice + tests).
