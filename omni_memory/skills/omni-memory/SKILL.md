---
name: omni-memory
description: Behavioral memory and incremental formal verification for existing repositories. Pull scoped rules, exceptions, disputes, and checker witnesses before editing; record explicit user decisions via contract-1 JSON.
---

# Omni-Memory V2

Omni-Memory V2 keeps behavioral requirements, exceptions, shared-resource source bindings, and bounded formal evidence in a private per-repository SQLite store outside source control. It requires no server, no API keys, and no hand-written TLA+.

## Public Commands

```sh
omni-memory init [--import-v1 PATH] [--import-specular DIR] [--host claude|codex] [--remove] [--dry-run] [--json]
omni-memory context [--file PATH] [--symbol QUALIFIED] [--query TEXT] [--receipt TOKEN] [--cursor TOKEN] [--claim ID] [--export] [--json]
omni-memory record --stdin [--direct-user] [--json]
omni-memory check [CLAIM_ID] [--status] [--wait] [--json]
```

## Host-Agent Contract

1. **Before a nontrivial edit**, call `omni-memory context --file PATH --query TASK --json` with the real target (add `--symbol QUALIFIED` when known). Read direct constraints, exceptions, disputed interpretations, shared-resource writers, and coverage gaps. Resolve any `expand_before_relying` overflow (`--claim ID` or `--cursor TOKEN`) before relying on the result.
2. **After a durable user requirement or correction**, emit one contract-1 JSON object to `omni-memory record --stdin`. Do not record questions, brainstorming, code excerpts, secrets, or speculative alternatives as requirements. Preserve negation, units, conditions, reasons, and exceptions. Never save full transcripts.
3. **Distinguish provenance**: separate the user's statement, your interpretation, and the current implementation. Supply `turn_ref` only when available. Never supply reserved fields (`authority`, `verified`, `result`, `protected`). Label agent reasoning as `hypothesis` or `observation`.
4. **For stateful behavior**, inspect actual writers and shared resources. Propose a small typed IR (`op: "propose_model"`) only when deterministic extraction cannot express the mapping. Always preserve the implementation's actual guard even when it contradicts the user. Never emit executable scripts or raw TLA+.
5. **Handle ambiguity carefully**: ask at most one decisive clarification at a time when ambiguity materially changes the task; otherwise preserve ambiguity as disputed or candidate.
6. **Verify before relying**: revalidate receipts (`omni-memory context --receipt TOKEN --json`) before consequential edits. After editing, check affected claims (`omni-memory check`). Cite actual verdict, scope, and source; model-only results do not establish production behavior.
