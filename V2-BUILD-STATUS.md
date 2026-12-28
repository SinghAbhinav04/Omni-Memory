# Omni-Memory V2 Build Status Ledger

- **Repository**: `SinghAbhinav04/Omni-Memory` (local clone `/Users/entity/elip/Omni-Memory`)
- **Baseline V1 revision**: `20f9f9ffd7ece0c6514542677ba6a549841f5536` (`v0.11.0`)
- **Specular reference revision**: `17c64ad05a3e9980fe8f6cc075b54dddbde6099c` (design & conventions studied; zero upstream Python/prompts/examples vendored)
- **Active branch**: `feature/omni-memory-v2` (pushed to `origin`)
- **Local verification toolchain**:
  - Python: `.venv/bin/python` (CPython 3.13.18) + system Python 3.14.10
  - JRE: portable Adoptium Temurin OpenJDK 21.0.13.1+2-jre (outside repo, user-configured path)
  - TLA+ Tools: `tla2tools.jar` v1.8.0 (outside repo, user-configured path)
  - Host CLIs present locally: `claude` (`/usr/local/bin/claude`), `codex` not installed
  - Paid external API spend: `$0.00`

---

## Milestones (M0–M7)

| Milestone | Status | Summary & Evidence | Exact Acceptance Commands |
|---|---|---|---|
| **M0 • Baseline** | `done` | Cloned baseline `20f9f9f`, created `feature/omni-memory-v2`, studied Specular `17c64ad`, verified local JRE 21 + `tla2tools.jar` on `Booking.tla`, froze evaluation rubric (`eval/frozen_rubric.json`), ran V1 baseline pytest (all non-HTTP tests passed; 15 `test_serve.py` socket tests blocked by sandbox). | `git rev-parse HEAD && git branch --show-current` |
| **M1 • Minimal vertical slice** | `done` | Implemented private per-repo V2 store (`store.py`, exact `schema.sql` DDL + ancillary tables), `config.py`, `gitmeta.py`, `rank.py`, `claims.py`, `context.py`, `migrate.py`, `cli.py`. 4/4 M1 tests pass (two-process delivery, receipt revalidation on dirty edits, reserved-field/hypothetical/secret/dispute guards, read-only idempotent V1 import with 0 mutation & 0 dupes, retired V1 command guidance). | `.venv/bin/pytest tests/test_m1_vertical_slice.py -q` |
| **M2 • Existing-repo understanding** | `done` | Implemented `effects.py` (Python AST + early-return guard clauses + multi-statement bodies + stateful class methods + literal SQLite SELECT/UPDATE/INSERT/DELETE + dynamic SQL `unresolved_writer` + async read-await-write `unknown_atomicity`) and `index.py` (file roles, incremental digest cache, shared-resource reverse edges). 3/3 M2 tests pass. | `.venv/bin/pytest tests/test_m2_index_effects.py -q` |
| **M3 • Discussion & host adapters** | `done` | Implemented `adapter.py` with Claude Code & Codex payload decoders (`apply_patch` path parser without execution), authenticated `turn_registry` verification with Unicode NFC normalization, pre-edit context delivery & deduplication, reversible project-local install/remove preserving user hooks & prose, and one-time stale V1 hook notice. 3/3 M3 tests pass. | `.venv/bin/pytest tests/test_m3_discussion_adapters.py -q` |
| **M4 • Formal generation** | `done` | Implemented `model.py` (Typed IR ABI 1 strict validator, canonical SHA-256 serializer, deterministic Python/SQLite transition synthesizer, modeling briefs, 2x2 combined model+property comparison), `tla.py` (deterministic TLA+/CFG compiler with source maps, non-vacuity checks, negative int constants, focused `EXTENDS` wrapper), and `checks.py` (sandboxed local SANY/TLC runner with process-tree timeout & missing-tool fallback). 3/3 M4 tests pass with real TLC. | `.venv/bin/pytest tests/test_m4_formal_model.py -q` |
| **M5 • Incremental maintenance & imports** | `done` | Implemented `worker.py` (dependency union-closure `old UNION new`, rename/formatting-invariant check keys, lease-protected job queue with stale-worker rejection & propagated rolling-hour CPU budget, unresolved-writer `complete->partial` downgrade, local NDJSON trace validation, read-only Specular artifact import). 3/3 M5 tests pass with real TLC. | `.venv/bin/pytest tests/test_m5_maintenance_imports.py -q` |
| **M6 • Remove V1 surface & packaging** | `done` | Deleted all 16 obsolete V1 modules + `static/` (~3.58 MiB) + `graph/` + `setup.py` + `PLAN.md`; replaced 10 and slimmed 6 into 17 clean pure-stdlib modules; updated `pyproject.toml` (`2.0.0`, `dependencies=[]`), `MANIFEST.in`, plugin manifests, `hooks/hooks.json`, `SKILL.md`, `AGENTS.md`, `README.md`, `ARCHITECTURE.md`. Clean wheel & sdist verified; 49/49 total tests pass (incl. 24 adversarial stress tests, 3 advanced synthesis/matrix/security tests, 4 ported V1 regressions, 2 packaging checks). | `.venv/bin/pytest tests/ -q` |
| **M7 • Controlled adoption trial & scorecard** | `done` | Executed `eval/run_acceptance.py` with real local JRE 21 + `tla2tools.jar` across all 4 targets and wrote `reports/v2-acceptance.json` & `reports/v2-acceptance.md`. **16/17** executable gates passed (`H01–H08`, `H10`, `V01`, `V02`, `V05` 10/10, `V06` 10/10, `V07` 40/40, `V08` 78.0% reduction, `V09` 2.24s p95). `H09` measured `p50=120.0ms, p95=159.4ms` (useful=100/100; ~64ms bare CPython launch floor on Intel macOS 12 x86_64; reported honestly without sacrificing correctness). Field gates (`V03`, `V04`, external maintainer, live Codex CLI) honestly marked `blocked`. | `.venv/bin/python eval/run_acceptance.py --report-dir reports` |

---

## Known Limitations & Remaining Field Checks

1. **H09 warm retrieval latency on this hardware (`p95=159.4ms` vs `100ms` target)**: On this Intel MacBook Air (macOS 12.7.6 x86_64), bare `.venv/bin/python -c pass` itself takes ~64ms, leaving ~56ms median / ~95ms p95 of actual Omni-Memory work on a 10,000-file / 1,000-claim repo (`100/100` useful answers). Re-benchmarking on an Apple Silicon / modern Linux SSD host (where Python startup is ~15–20ms) is the smallest remaining check for H09.
2. **V03 & V04 (`blocked`)**: Require matched live Arm A (source only), Arm B (V2 memory without models), and Arm C (full V2) coding-agent edit runs across >=20 constraint-sensitive tasks with blind grading (paid LLM inference excluded by cost rules).
3. **External maintainer interview & live Codex CLI (`blocked`)**: Controlled messy-repo and holdout trials are synthetic demonstrations; `codex` binary is not installed on this machine (Codex adapter verified via recorded payload replay and CLI hook execution).
