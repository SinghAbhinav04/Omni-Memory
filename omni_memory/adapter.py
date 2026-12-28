"""Host adapters for Claude Code and Codex, event decoders, and reversible local install.

Implements Section 4, Section 8, and HOST-CONTRACT.md:
- Shared internal event model with host-specific payload decoders for Claude
  Code and Codex (including safe `apply_patch` path extraction without execution).
- Authenticated user turn registration (`UserPromptSubmit`) using digest +
  bounded excerpt (never storing raw full transcripts) so `record --stdin` can
  verify speaker provenance without letting an agent self-elevate authority.
- Pre-edit bounded context lookup (`PreToolUse`) with per-session delivery
  deduplication.
- Immediate evidence invalidation on `PostToolUse` writes and ambiguous shell
  commands.
- Stale V1 hook arguments (`start`, `inject`, `precompact`, `capture`, `read`)
  emit a short one-time upgrade notice and exit 0 without reinterpreting V1
  transcript bytes.
- Reversible project-local adapter registration (`init --host claude|codex
  [--dry-run] [--remove]`) that NEVER modifies global user settings.
"""
from __future__ import annotations

import argparse
import json
import os
import re
import sys
from pathlib import Path
from typing import Any, Optional

from . import CONTRACT_VERSION, claims, config, context, gitmeta, index
from .store import Scope, V2Store, canonical_json, new_id, now_ms, sha256_text, store_path_for_repo


V2_HOOK_MARKER = "omni-memory hook"
STALE_V1_HOOK_EVENTS = frozenset({"start", "inject", "precompact", "capture", "read"})

# Concise static host instruction distilled directly from HOST-CONTRACT.md
HOST_CONTRACT_INSTRUCTION = """\
<!-- OMNI-MEMORY-V2:START -->
# Omni-Memory V2 Host Contract

1. Before a nontrivial edit, run `omni-memory context --file PATH --query TASK --json` (add `--symbol QUALIFIED` when known). Read direct constraints, exceptions, disputes, and coverage gaps. Resolve any mandatory overflow before relying on the result.
2. After a durable user requirement or correction, emit one `omni-memory record --stdin` contract-1 JSON object. Do not record brainstorming, questions, code excerpts, secrets, or speculative alternatives as requirements. Preserve negation, units, conditions, reasons, and exceptions. Never save full transcripts.
3. Distinguish the author's statement, your interpretation, and the current code. Supply the original `turn_ref` only when available. Never set `authority`, `verified`, `result`, or `protected`. Label agent reasoning as an inference or hypothesis.
4. For stateful behavior, inspect actual writers and shared resources. Propose a small typed IR when deterministic extraction is insufficient. Preserve the implementation's actual guard even when it contradicts the user. Never emit executable scripts or raw TLA+ in proposals.
5. Ask at most one decisive clarification at a time when ambiguity materially changes the task; otherwise preserve ambiguity. A lack of reply is not a decision.
6. Revalidate the context receipt before consequential edits (`omni-memory context --receipt TOKEN --json`). After editing, refresh changed inputs and check affected claims (`omni-memory check`). Model-only results do not establish production behavior.
<!-- OMNI-MEMORY-V2:END -->
"""

_PATCH_FILE_PATTERNS = [
    re.compile(r"^\*\*\*\s+(?:Update|Add|Delete)\s+File:\s*(.+?)\s*$", re.MULTILINE),
    re.compile(r"^\*\*\*\s+Move\s+to:\s*(.+?)\s*$", re.MULTILINE),
    re.compile(r"^\+\+\+\s+(.+?)(?:\t.*)?$", re.MULTILINE),
    re.compile(r"^---\s+(.+?)(?:\t.*)?$", re.MULTILINE),
]


def parse_apply_patch_paths(command_text: str) -> list[str]:
    """Extract affected relative file paths from Codex `apply_patch` text without executing it (RT6-C14)."""
    if not command_text:
        return []
    found: list[str] = []
    for idx, pat in enumerate(_PATCH_FILE_PATTERNS):
        for m in pat.finditer(command_text):
            raw = m.group(1).strip().strip("'\"")
            if idx == 2 and raw.startswith("b/"):
                raw = raw[2:]
            elif idx == 3 and raw.startswith("a/"):
                raw = raw[2:]
            if not raw or raw == "/dev/null":
                continue
            if raw not in found:
                found.append(raw)
    return found


def _resolve_hook_path(raw_path: str, repo_root: Path, invoke_dir: Optional[Path] = None) -> Optional[str]:
    """Resolve a relative hook path against `invoke_dir` first when invoked from a subdirectory (RT6-C07)."""
    if not raw_path:
        return None
    p = Path(raw_path)
    if not p.is_absolute() and invoke_dir is not None and invoke_dir.resolve() != repo_root.resolve():
        sub_norm = gitmeta.normalize_rel_path(str(invoke_dir / raw_path), repo_root)
        root_norm = gitmeta.normalize_rel_path(raw_path, repo_root)
        if sub_norm and (repo_root / sub_norm).exists():
            return sub_norm
        if root_norm and (repo_root / root_norm).exists():
            return root_norm
        if sub_norm:
            return sub_norm
    return gitmeta.normalize_rel_path(raw_path, repo_root)


_NON_CODE_SHELL_EXTS = frozenset({
    ".db", ".sqlite", ".sqlite3", ".wal", ".shm", ".pyc", ".pyo", ".so", ".dylib",
    ".bin", ".png", ".jpg", ".jpeg", ".gif", ".pdf", ".zip", ".gz", ".tar",
})


def _extract_shell_candidate_paths(command: str, repo_root: Path, invoke_dir: Optional[Path] = None) -> list[str]:
    """Best-effort, non-executing extraction of existing repo-relative source file paths referenced in a Bash command (RT6-C08 / RT7-C06)."""
    if not command:
        return []
    import shlex
    cands: list[str] = []
    try:
        toks = shlex.split(command)
    except ValueError:
        toks = re.findall(r"[^\s'\"`<>|;&]+", command)
    extra_toks = re.findall(r"[A-Za-z0-9_./-]+\.[A-Za-z0-9]{1,8}", command)
    for raw in [*toks, *extra_toks]:
        cleaned = raw.strip().strip("'\"`,;:()[]{}")
        if not cleaned or cleaned.startswith("-"):
            continue
        if Path(cleaned).suffix.lower() in _NON_CODE_SHELL_EXTS:
            continue
        norm = _resolve_hook_path(cleaned, repo_root, invoke_dir)
        if norm and (repo_root / norm).is_file() and norm not in cands:
            cands.append(norm)
    return cands


def decode_claude_payload(event_hint: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Decode a Claude Code hook JSON payload into the shared internal event format."""
    ev_name = (raw.get("hook_event_name") or event_hint or "").strip()
    ev_low = ev_name.lower()
    session_id = str(raw.get("session_id") or "claude-default")
    tool_name = str(raw.get("tool_name") or "")
    tool_input = raw.get("tool_input") if isinstance(raw.get("tool_input"), dict) else {}

    paths: list[str] = []
    for key in ("file_path", "path", "target_file", "notebook_path"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            paths.append(val.strip())
    if isinstance(tool_input.get("edits"), list):
        for ed in tool_input["edits"]:
            if isinstance(ed, dict) and isinstance(ed.get("file_path"), str):
                paths.append(ed["file_path"])

    ambiguous_shell = tool_name.lower() in ("bash", "shell", "terminal")
    command_text = str(tool_input.get("command") or "")
    if ev_low in ("sessionstart", "session_start"):
        kind = "session_start"
    elif ev_low in ("userpromptsubmit", "user_prompt_submit", "user_prompt"):
        kind = "user_prompt"
    elif ev_low in ("pretooluse", "pre_tool_use", "pre_edit"):
        kind = "pre_edit"
    elif ev_low in ("posttooluse", "post_tool_use", "post_tool"):
        kind = "post_tool"
    elif ev_low in ("precompact", "pre_compact", "stop", "sessionend", "session_end"):
        kind = "flush"
    else:
        kind = "unknown"

    is_read = tool_name.lower() in ("read", "view", "glob", "grep")
    is_write = tool_name.lower() in ("edit", "write", "multiedit", "notebookedit") or ambiguous_shell

    return {
        "host": "claude",
        "kind": kind,
        "session_id": session_id,
        "turn_ref": str(raw.get("turn_ref") or raw.get("turn_id") or f"{session_id}.{now_ms()}"),
        "prompt": str(raw.get("prompt") or raw.get("user_prompt") or ""),
        "tool_name": tool_name,
        "command": command_text,
        "paths": list(dict.fromkeys(paths)),
        "is_read": is_read,
        "is_write": is_write,
        "ambiguous_shell": ambiguous_shell,
        "line_start": tool_input.get("offset") or tool_input.get("line_start"),
        "line_end": tool_input.get("limit") or tool_input.get("line_end"),
        "staged_records": raw.get("records") if isinstance(raw.get("records"), list) else [],
    }


def decode_codex_payload(event_hint: str, raw: dict[str, Any]) -> dict[str, Any]:
    """Decode a Codex hook JSON payload (including `apply_patch` commands) without executing it."""
    ev_name = (raw.get("event") or raw.get("hook_event_name") or event_hint or "").strip()
    ev_low = ev_name.lower()
    session_id = str(raw.get("session_id") or raw.get("thread_id") or "codex-default")
    tool_name = str(raw.get("tool_name") or raw.get("tool") or "")
    tool_input = raw.get("tool_input") if isinstance(raw.get("tool_input"), dict) else {}

    paths: list[str] = []
    for key in ("file_path", "path"):
        val = tool_input.get(key)
        if isinstance(val, str) and val.strip():
            paths.append(val.strip())

    cmd_text = str(tool_input.get("command") or tool_input.get("patch") or raw.get("patch") or "")
    is_apply_patch = tool_name.lower() == "apply_patch" or "*** Begin Patch" in cmd_text
    if is_apply_patch:
        for p in parse_apply_patch_paths(cmd_text):
            if p not in paths:
                paths.append(p)

    ambiguous_shell = (tool_name.lower() in ("shell", "bash", "exec", "command") and not is_apply_patch)

    if ev_low in ("sessionstart", "session_start", "start"):
        kind = "session_start"
    elif ev_low in ("userpromptsubmit", "user_prompt_submit", "user_prompt", "prompt"):
        kind = "user_prompt"
    elif ev_low in ("pretooluse", "pre_tool_use", "pre_edit"):
        kind = "pre_edit"
    elif ev_low in ("posttooluse", "post_tool_use", "post_tool"):
        kind = "post_tool"
    elif ev_low in ("stop", "precompact", "pre_compact", "sessionend", "session_end"):
        kind = "flush"
    else:
        kind = "unknown"

    is_read = tool_name.lower() in ("read_file", "read", "view_file")
    is_write = is_apply_patch or tool_name.lower() in ("write_file", "edit_file", "patch") or ambiguous_shell

    return {
        "host": "codex",
        "kind": kind,
        "session_id": session_id,
        "turn_ref": str(raw.get("turn_ref") or raw.get("turn_id") or f"{session_id}.{now_ms()}"),
        "prompt": str(raw.get("prompt") or raw.get("input") or ""),
        "tool_name": tool_name,
        "command": cmd_text,
        "paths": list(dict.fromkeys(paths)),
        "is_read": is_read,
        "is_write": is_write,
        "ambiguous_shell": ambiguous_shell,
        "line_start": tool_input.get("start_line"),
        "line_end": tool_input.get("end_line"),
        "staged_records": raw.get("records") if isinstance(raw.get("records"), list) else [],
    }


def process_host_event(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    event: dict[str, Any],
    *,
    budget_chars: int = config.DEFAULT_CONTEXT_CHARS,
    invoke_dir: Optional[Path] = None,
) -> dict[str, Any]:
    """Handle one decoded host event without ever launching a model check or paid LLM."""
    kind = event["kind"]
    # B6-SEC-04: Redact secrets in `session_id` before persisting to `hook_delivery` or `read_observation`!
    session_id, _ = claims.redact_secrets(str(event["session_id"]))

    if kind == "session_start":
        # C16: Reconcile committed HEAD advances AND working-tree edits/renames on session start!
        from . import worker as worker_mod
        worker_mod.reconcile_scope_freshness(store, scope, repo_root)
        scope = store.get_scope(scope.id) or scope
        return {
            "event": "session_start",
            "host": event["host"],
            "scope_id": scope.id,
            "ref": scope.ref,
            "snapshot": scope.snapshot,
            "index_state": scope.index_state,
            "capabilities": {
                "pre_edit_context": True,
                "authenticated_user_turns": True,
                "sync_checker_on_prompt": False,
                "provider_budget": 0,
            },
            "instruction": HOST_CONTRACT_INSTRUCTION.strip(),
        }

    if kind == "user_prompt":
        prompt_text = event.get("prompt", "")
        # B6-SEC-03a: Redact secrets in `turn_ref` before persisting or echoing!
        turn_ref, had_tr_secret = claims.redact_secrets(str(event["turn_ref"]))
        clean_prompt, had_secret = claims.redact_secrets(prompt_text)
        try:
            digest = store.register_turn(scope.id, turn_ref, "user", clean_prompt)
            rejected_conflict = False
        except ValueError:
            # B-03: Immutable turn_ref cannot be overwritten with different text!
            existing_t = store.get_turn(scope.id, turn_ref)
            digest = existing_t["text_digest"] if existing_t else ""
            rejected_conflict = True
        return {
            "event": "user_prompt",
            "host": event["host"],
            "turn_ref": turn_ref,
            "turn_digest": digest,
            "secret_redacted": had_secret or had_tr_secret,
            "rejected_immutable_conflict": rejected_conflict,
            "checker_launched": False,
        }

    if kind == "pre_edit":
        norm_paths = [
            p for p in (_resolve_hook_path(x, repo_root, invoke_dir) for x in event.get("paths") or [])
            if p
        ]
        cmd_str = str(event.get("command") or "")
        is_ambig_shell = bool(event.get("ambiguous_shell", False))
        if not norm_paths and is_ambig_shell and cmd_str:
            norm_paths = _extract_shell_candidate_paths(cmd_str, repo_root, invoke_dir)
        if not norm_paths and not is_ambig_shell:
            return {
                "event": "pre_edit",
                "host": event["host"],
                "delivered": False,
                "reason": "no_target_files_resolved",
                "ambiguous_shell": False,
            }
        delivered_blocks: list[dict[str, Any]] = []
        skipped_dedup: list[str] = []
        # Req 5, RT12, C4-02 & RT6-C08: Reconcile committed & external working-tree writers before delivering
        # pre-edit context — INCLUDING on `PreToolUse(Bash)`!
        reconcile_gap: Optional[str] = None
        try:
            from . import worker as worker_mod
            worker_mod.reconcile_scope_freshness(store, scope, repo_root)
            scope = store.get_scope(scope.id) or scope
        except Exception as exc:
            reconcile_gap = f"freshness_reconciliation_failed:{type(exc).__name__}"
            try:
                store.set_scope_state(scope.id, "dirty")
            except Exception:
                pass
            scope = store.get_scope(scope.id) or Scope(
                id=scope.id, worktree=scope.worktree, ref=scope.ref, snapshot=scope.snapshot, index_state="dirty"
            )
        if not norm_paths and is_ambig_shell:
            ctx = context.query_context(
                store,
                scope,
                repo_root=repo_root,
                query=cmd_str or event.get("prompt") or None,
                budget_chars=budget_chars,
            )
            if not ctx["items"]:
                ctx = context.query_context(
                    store,
                    scope,
                    repo_root=repo_root,
                    budget_chars=budget_chars,
                )
            if reconcile_gap and reconcile_gap not in ctx["gaps"]:
                ctx["gaps"].append(reconcile_gap)
            # RT7-C09: Enforce per-session `hook_delivery` deduplication for `<shell>` Bash fallback too!
            rcpt_obj = store.get_receipt(ctx["receipt"], kind="receipt") if ctx.get("receipt") else None
            app_sig = rcpt_obj["payload"].get("applicable_signature") if rcpt_obj else None
            shell_target_key = f"shell:{sha256_text(cmd_str)[:16]}"
            shell_sig = sha256_text(
                canonical_json({
                    "snapshot": scope.snapshot,
                    "items": [(it["claim_id"], it["version"], it["state"], it.get("evidence_summary")) for it in ctx["items"]],
                    "overflow_count": ctx.get("overflow_count", 0),
                    "applicable_signature": app_sig,
                    "gaps": ctx["gaps"],
                })
            )
            prev_sh = store.conn.execute(
                "SELECT delivery_digest FROM hook_delivery WHERE scope_id = ? AND session_id = ? AND target_key = ?",
                (scope.id, session_id, shell_target_key),
            ).fetchone()
            if prev_sh is not None and prev_sh["delivery_digest"] == shell_sig:
                skipped_dedup.append("<shell>")
            elif ctx["items"] or ctx["gaps"]:
                with store.transaction():
                    store.conn.execute(
                        "INSERT INTO hook_delivery(scope_id, session_id, target_key, delivery_digest, delivered_at) "
                        "VALUES (?, ?, ?, ?, ?) "
                        "ON CONFLICT(scope_id, session_id, target_key) DO UPDATE SET "
                        "delivery_digest=excluded.delivery_digest, delivered_at=excluded.delivered_at",
                        (scope.id, session_id, shell_target_key, shell_sig, now_ms()),
                    )
                delivered_blocks.append({"file": "<shell>", "context": ctx})
            return {
                "event": "pre_edit",
                "host": event["host"],
                "delivered": bool(delivered_blocks),
                "blocks": delivered_blocks,
                "deduplicated_files": skipped_dedup,
                "ambiguous_shell": True,
                "checker_launched": False,
            }
        for rel in norm_paths:
            if (repo_root / rel).is_file():
                if store.get_node(scope.id, f"file:{rel}") is None:
                    index.ensure_file_indexed(store, scope, repo_root, rel)
            ctx = context.query_context(
                store,
                scope,
                repo_root=repo_root,
                file_path=rel,
                query=(event.get("prompt") or (cmd_str if is_ambig_shell else None)) or None,
                budget_chars=budget_chars,
            )
            if reconcile_gap and reconcile_gap not in ctx["gaps"]:
                ctx["gaps"].append(reconcile_gap)
            # C4-22b: Include `overflow_count` and receipt `applicable_signature` in dedup signature so newly
            # added overflow rules are never silently suppressed!
            rcpt_obj = store.get_receipt(ctx["receipt"], kind="receipt") if ctx.get("receipt") else None
            app_sig = rcpt_obj["payload"].get("applicable_signature") if rcpt_obj else None
            item_sig = sha256_text(
                canonical_json({
                    "snapshot": scope.snapshot,
                    "items": [(it["claim_id"], it["version"], it["state"], it.get("evidence_summary")) for it in ctx["items"]],
                    "overflow_count": ctx.get("overflow_count", 0),
                    "applicable_signature": app_sig,
                    "gaps": ctx["gaps"],
                })
            )
            prev = store.conn.execute(
                "SELECT delivery_digest FROM hook_delivery WHERE scope_id = ? AND session_id = ? AND target_key = ?",
                (scope.id, session_id, f"file:{rel}"),
            ).fetchone()
            if prev is not None and prev["delivery_digest"] == item_sig:
                skipped_dedup.append(rel)
                continue
            with store.transaction():
                store.conn.execute(
                    "INSERT INTO hook_delivery(scope_id, session_id, target_key, delivery_digest, delivered_at) "
                    "VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(scope_id, session_id, target_key) DO UPDATE SET "
                    "delivery_digest=excluded.delivery_digest, delivered_at=excluded.delivered_at",
                    (scope.id, session_id, f"file:{rel}", item_sig, now_ms()),
                )
            delivered_blocks.append({"file": rel, "context": ctx})

        return {
            "event": "pre_edit",
            "host": event["host"],
            "delivered": bool(delivered_blocks),
            "blocks": delivered_blocks,
            "deduplicated_files": skipped_dedup,
            "checker_launched": False,
        }

    if kind == "post_tool":
        norm_paths = [
            p for p in (_resolve_hook_path(x, repo_root, invoke_dir) for x in event.get("paths") or [])
            if p
        ]
        if event.get("is_read") and norm_paths:
            observations = []
            for rel in norm_paths:
                obs = index.record_read_observation(
                    store,
                    scope,
                    repo_root,
                    session_id=session_id,
                    rel_path=rel,
                    line_start=event.get("line_start"),
                    line_end=event.get("line_end"),
                    attested=False,
                )
                if obs:
                    observations.append(obs)
            return {
                "event": "post_tool",
                "action": "read_observed",
                "observations": observations,
            }

        if event.get("is_write") or event.get("ambiguous_shell"):
            # C16 & D-06: Use full freshness reconciliation (catches committed `git commit`/`git reset`
            # AND preserves `delta.renames` for `git mv`!) plus explicit tool paths.
            from . import worker as worker_mod
            rec_res = worker_mod.reconcile_scope_freshness(store, scope, repo_root)
            scope = store.get_scope(scope.id) or scope
            drifted = set(rec_res.get("drifted_paths") or [])
            extra_paths = sorted(set(norm_paths) - drifted)
            inv_res = rec_res.get("invalidation")
            if extra_paths:
                delta = gitmeta.working_tree_delta(repo_root)
                inv_res = _invalidate_paths(store, scope, repo_root, extra_paths, renames=list(delta.renames))
            touched = sorted(drifted | set(extra_paths))
            return {
                "event": "post_tool",
                "action": "invalidated",
                "touched_paths": touched,
                "invalidation": inv_res,
            }

        return {"event": "post_tool", "action": "noop"}

    if kind == "flush":
        # C4-15: Reconcile freshness BEFORE applying staged Stop-hook records so new symbols bind as `exact`!
        try:
            from . import worker as worker_mod
            worker_mod.reconcile_scope_freshness(store, scope, repo_root)
            scope = store.get_scope(scope.id) or scope
        except Exception:
            pass
        staged = event.get("staged_records") or []
        receipts = []
        errors = []
        for rec in staged:
            try:
                receipts.append(claims.apply_record(store, scope, rec, repo_root=repo_root, direct_user=False))
            except claims.ClaimError as exc:
                errors.append({"code": exc.code, "message": exc.message})
        return {
            "event": "flush",
            "applied": len(receipts),
            "receipts": receipts,
            "errors": errors,
        }

    return {"event": "unknown", "action": "noop"}


def _invalidate_paths(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    rel_paths: list[str],
    *,
    renames: Optional[list[tuple[str, str]]] = None,
) -> dict[str, Any]:
    """Immediately withdraw stale current evidence pointers and refresh touched paths."""
    try:
        from . import worker as worker_mod
        return worker_mod.on_paths_changed(store, scope, repo_root, rel_paths, renames=renames)
    except ImportError:
        pass

    # Fallback before M5 worker is added: mark scope dirty, revoke published targets on touched files, reindex
    with store.transaction():
        store.conn.execute(
            "UPDATE scope SET index_state = 'dirty', snapshot = ? WHERE id = ?",
            (gitmeta.snapshot_token(repo_root), scope.id),
        )
        for rel in rel_paths:
            store.conn.execute(
                "UPDATE target SET published = NULL, generation = generation + 1 "
                "WHERE scope_id = ? AND claim_id IN ("
                "  SELECT substr(dependent, 6, instr(dependent, '@') - 6) FROM dep "
                "  WHERE scope_id = ? AND dependency = ? AND dependent LIKE 'rule:%'"
                ")",
                (scope.id, scope.id, f"file:{rel}"),
            )
    for rel in rel_paths:
        index.index_single_file(store, scope, repo_root, rel)
    return {"revoked_paths": rel_paths, "scope_marked_dirty": True}


# ── Reversible project-local host adapter installation (Section 8) ──────────


def _claude_hooks_config() -> dict[str, Any]:
    return {
        "SessionStart": [{"hooks": [{"type": "command", "command": "omni-memory hook claude SessionStart"}]}],
        "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "omni-memory hook claude UserPromptSubmit"}]}],
        "PreToolUse": [
            {
                "matcher": "Edit|Write|MultiEdit|Bash",
                "hooks": [{"type": "command", "command": "omni-memory hook claude PreToolUse"}],
            }
        ],
        "PostToolUse": [
            {
                "matcher": "Read|Edit|Write|MultiEdit|Bash",
                "hooks": [{"type": "command", "command": "omni-memory hook claude PostToolUse"}],
            }
        ],
        "PreCompact": [{"hooks": [{"type": "command", "command": "omni-memory hook claude PreCompact"}]}],
        "Stop": [{"hooks": [{"type": "command", "command": "omni-memory hook claude Stop"}]}],
    }


def _codex_hooks_config() -> dict[str, Any]:
    return {
        "hooks": {
            "SessionStart": [{"hooks": [{"type": "command", "command": "omni-memory hook codex SessionStart"}]}],
            "UserPromptSubmit": [{"hooks": [{"type": "command", "command": "omni-memory hook codex UserPromptSubmit"}]}],
            "PreToolUse": [
                {
                    "matcher": "apply_patch|shell",
                    "hooks": [{"type": "command", "command": "omni-memory hook codex PreToolUse"}],
                }
            ],
            "PostToolUse": [
                {
                    "matcher": "apply_patch|shell|read_file",
                    "hooks": [{"type": "command", "command": "omni-memory hook codex PostToolUse"}],
                }
            ],
            "Stop": [{"hooks": [{"type": "command", "command": "omni-memory hook codex Stop"}]}],
        }
    }


def _is_v2_hook_entry(entry: Any) -> bool:
    return V2_HOOK_MARKER in json.dumps(entry, sort_keys=True)


def _strip_v2_from_hook_entries(entries: list[Any]) -> list[Any]:
    """Remove ONLY V2-owned command hooks while preserving user hooks even inside shared matcher blocks (D-11)."""
    kept: list[Any] = []
    for entry in entries:
        if isinstance(entry, dict) and isinstance(entry.get("hooks"), list):
            inner_kept = [h for h in entry["hooks"] if not _is_v2_hook_entry(h)]
            if inner_kept:
                kept.append({**entry, "hooks": inner_kept})
        elif not _is_v2_hook_entry(entry):
            kept.append(entry)
    return kept


def _assert_inside_repo_no_symlink(target: Path, repo_root: Path) -> None:
    """Refuse symlinks or paths escaping `repo_root` so project-local adapters can NEVER overwrite global user configs (D-R5-10)."""
    root_res = repo_root.resolve()
    cur = target
    while True:
        if cur.is_symlink():
            raise ValueError(f"Refusing to read or write symlinked adapter path: {cur}")
        if cur == repo_root or cur == cur.parent:
            break
        cur = cur.parent
    try:
        target.resolve().relative_to(root_res)
    except ValueError as exc:
        raise ValueError(f"Refusing to access adapter path outside repository root: {target}") from exc


def install_host_adapter(
    store: V2Store,
    repo_root: Path,
    host: str,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Install project-local adapter config for `claude` or `codex` without touching global settings."""
    if host not in ("claude", "codex"):
        raise ValueError(f"Unsupported host {host!r}; expected 'claude' or 'codex'.")

    if host == "claude":
        # Avoid duplicate registration when the repository already uses the Claude Code plugin route
        plugin_manifest = repo_root / ".claude-plugin" / "plugin.json"
        plugin_hooks = repo_root / "hooks" / "hooks.json"
        if plugin_manifest.is_file() and plugin_hooks.is_file():
            try:
                hook_txt = plugin_hooks.read_text(encoding="utf-8")
                if "omni_memory" in hook_txt or V2_HOOK_MARKER in hook_txt:
                    return {
                        "host": "claude",
                        "mode": "plugin_route_active",
                        "dry_run": dry_run,
                        "action": "skipped_duplicate",
                        "detail": "Claude Code plugin hooks/hooks.json is already present; avoiding duplicate project hook registration.",
                    }
            except OSError:
                pass

        target = repo_root / ".claude" / "settings.local.json"
        _assert_inside_repo_no_symlink(target, repo_root)
        existing_data: dict[str, Any] = {}
        backup_sha: Optional[str] = None
        if target.is_file():
            raw_text = target.read_text(encoding="utf-8")
            backup_sha = sha256_text(raw_text)
            try:
                parsed = json.loads(raw_text)
                if not isinstance(parsed, dict):
                    raise ValueError(f"Refusing to overwrite non-object JSON in {target}")
                existing_data = parsed
            except json.JSONDecodeError as exc:
                raise ValueError(f"Refusing to overwrite malformed JSON in {target}: {exc}") from exc

        merged = dict(existing_data)
        raw_hooks = merged.get("hooks")
        if raw_hooks is not None and not isinstance(raw_hooks, dict):
            raise ValueError(f"Refusing to overwrite invalid 'hooks' field (expected object) in {target}")
        hooks_map = dict(raw_hooks or {})
        desired = _claude_hooks_config()
        for ev, entries in desired.items():
            raw_ev = hooks_map.get(ev)
            if raw_ev is not None and not isinstance(raw_ev, list):
                raise ValueError(f"Refusing to overwrite non-list hook entry '{ev}' in {target}")
            cur_list = _strip_v2_from_hook_entries(list(raw_ev or []))
            cur_list.extend(entries)
            hooks_map[ev] = cur_list
        merged["hooks"] = hooks_map
        rendered = json.dumps(merged, indent=2) + "\n"
        new_sha = sha256_text(rendered)

        if dry_run:
            return {
                "host": "claude",
                "mode": "project_local",
                "dry_run": True,
                "target_path": str(target),
                "would_create": not target.is_file(),
                "preview": merged,
            }

        target.parent.mkdir(parents=True, exist_ok=True)
        target.write_text(rendered, encoding="utf-8")
        inst_id = new_id("ad_")
        with store.transaction():
            # D-11: Preserve original `existed` flag & deactivate prior active rows for same target_path!
            prev_row = store.conn.execute(
                "SELECT meta_json FROM adapter_install WHERE host = 'claude' AND target_path = ? AND active = 1 "
                "ORDER BY installed_at ASC LIMIT 1",
                (str(target),),
            ).fetchone()
            orig_existed = json.loads(prev_row["meta_json"]).get("existed", False) if prev_row else (backup_sha is not None)
            store.conn.execute(
                "UPDATE adapter_install SET active = 0 WHERE host = 'claude' AND target_path = ? AND active = 1",
                (str(target),),
            )
            store.conn.execute(
                "INSERT INTO adapter_install(id, host, target_path, backup_sha256, installed_sha256, meta_json, installed_at, active) "
                "VALUES (?, 'claude', ?, ?, ?, ?, ?, 1)",
                (inst_id, str(target), backup_sha, new_sha, canonical_json({"existed": orig_existed}), now_ms()),
            )
        return {
            "host": "claude",
            "mode": "project_local",
            "dry_run": False,
            "install_id": inst_id,
            "target_path": str(target),
            "backup_sha256": backup_sha,
            "installed_sha256": new_sha,
        }

    # Codex project-local adapter: `.codex/hooks.json` + `.codex/OMNI-MEMORY.md`
    hooks_target = repo_root / ".codex" / "hooks.json"
    instr_target = repo_root / ".codex" / "OMNI-MEMORY.md"
    _assert_inside_repo_no_symlink(hooks_target, repo_root)
    _assert_inside_repo_no_symlink(instr_target, repo_root)
    existing_hooks: dict[str, Any] = {}
    backup_hooks_sha: Optional[str] = None
    if hooks_target.is_file():
        raw_text = hooks_target.read_text(encoding="utf-8")
        backup_hooks_sha = sha256_text(raw_text)
        try:
            parsed = json.loads(raw_text)
            if not isinstance(parsed, dict):
                raise ValueError(f"Refusing to overwrite non-object JSON in {hooks_target}")
            existing_hooks = parsed
        except json.JSONDecodeError as exc:
            raise ValueError(f"Refusing to overwrite malformed JSON in {hooks_target}: {exc}") from exc

    merged_codex = dict(existing_hooks)
    raw_chooks = merged_codex.get("hooks")
    if raw_chooks is not None and not isinstance(raw_chooks, dict):
        raise ValueError(f"Refusing to overwrite invalid 'hooks' field (expected object) in {hooks_target}")
    chooks = dict(raw_chooks or {})
    for ev, entries in _codex_hooks_config()["hooks"].items():
        raw_ev = chooks.get(ev)
        if raw_ev is not None and not isinstance(raw_ev, list):
            raise ValueError(f"Refusing to overwrite non-list hook entry '{ev}' in {hooks_target}")
        cur_list = _strip_v2_from_hook_entries(list(raw_ev or []))
        cur_list.extend(entries)
        chooks[ev] = cur_list
    merged_codex["hooks"] = chooks
    rendered_hooks = json.dumps(merged_codex, indent=2) + "\n"
    hooks_sha = sha256_text(rendered_hooks)
    instr_sha = sha256_text(HOST_CONTRACT_INSTRUCTION)

    instr_existed = instr_target.is_file()
    instr_backup = None
    instr_content = HOST_CONTRACT_INSTRUCTION
    if instr_existed:
        existing_md = instr_target.read_text(encoding="utf-8")
        instr_backup = sha256_text(existing_md)
        start_m = "<!-- OMNI-MEMORY-V2:START -->"
        end_m = "<!-- OMNI-MEMORY-V2:END -->"
        s_pos = existing_md.find(start_m)
        e_pos = existing_md.find(end_m)
        if s_pos == -1 and e_pos == -1:
            # Append owned marker block while preserving all existing user prose!
            instr_content = existing_md.rstrip() + "\n\n" + HOST_CONTRACT_INSTRUCTION
        elif s_pos != -1 and e_pos != -1 and s_pos < e_pos and existing_md.count(start_m) == 1 and existing_md.count(end_m) == 1:
            # D-11 (Probe 7.5): Never clobber user edits made inside the V2 marker block!
            existing_block = existing_md[s_pos : e_pos + len(end_m)].strip()
            expected_block_sha = sha256_text(HOST_CONTRACT_INSTRUCTION.strip())
            if store is not None:
                prev_ad = store.conn.execute(
                    "SELECT meta_json FROM adapter_install WHERE host = 'codex' AND target_path = ? AND active = 1 "
                    "ORDER BY installed_at DESC LIMIT 1",
                    (str(instr_target),),
                ).fetchone()
                if prev_ad is not None:
                    expected_block_sha = json.loads(prev_ad["meta_json"]).get("block_sha256") or expected_block_sha
            if sha256_text(existing_block) != expected_block_sha:
                raise ValueError(
                    f"Refusing to overwrite {instr_target}: user edits detected inside OMNI-MEMORY-V2 marker block."
                )
            instr_content = existing_md[:s_pos] + HOST_CONTRACT_INSTRUCTION.strip() + existing_md[e_pos + len(end_m):]
        else:
            raise ValueError(f"Refusing to overwrite {instr_target}: malformed OMNI-MEMORY-V2 marker block.")
    instr_sha = sha256_text(instr_content)

    if dry_run:
        return {
            "host": "codex",
            "mode": "project_local",
            "dry_run": True,
            "targets": [str(hooks_target), str(instr_target)],
            "preview_hooks": merged_codex,
        }

    hooks_target.parent.mkdir(parents=True, exist_ok=True)
    # D4-23: Atomic two-file Codex write with rollback on second-file failure so no orphaned hooks.json is left!
    prev_hooks_bytes = hooks_target.read_bytes() if hooks_target.is_file() else None
    hooks_target.write_text(rendered_hooks, encoding="utf-8")
    try:
        instr_target.write_text(instr_content, encoding="utf-8")
    except OSError:
        try:
            if prev_hooks_bytes is None:
                hooks_target.unlink(missing_ok=True)
            else:
                hooks_target.write_bytes(prev_hooks_bytes)
        except OSError:
            pass
        raise

    ids = []
    with store.transaction():
        for tpath, bsha, nsha, existed in (
            (hooks_target, backup_hooks_sha, hooks_sha, backup_hooks_sha is not None),
            (instr_target, instr_backup, instr_sha, instr_existed),
        ):
            # D-11: Preserve original `existed` flag & deactivate prior active rows on re-install!
            prev_row = store.conn.execute(
                "SELECT meta_json FROM adapter_install WHERE host = 'codex' AND target_path = ? AND active = 1 "
                "ORDER BY installed_at ASC LIMIT 1",
                (str(tpath),),
            ).fetchone()
            orig_existed = json.loads(prev_row["meta_json"]).get("existed", False) if prev_row else existed
            store.conn.execute(
                "UPDATE adapter_install SET active = 0 WHERE host = 'codex' AND target_path = ? AND active = 1",
                (str(tpath),),
            )
            iid = new_id("ad_")
            ids.append(iid)
            store.conn.execute(
                "INSERT INTO adapter_install(id, host, target_path, backup_sha256, installed_sha256, meta_json, installed_at, active) "
                "VALUES (?, 'codex', ?, ?, ?, ?, ?, 1)",
                (
                    iid,
                    str(tpath),
                    bsha,
                    nsha,
                    canonical_json({"existed": orig_existed, "block_sha256": sha256_text(HOST_CONTRACT_INSTRUCTION.strip())}),
                    now_ms(),
                ),
            )
    return {
        "host": "codex",
        "mode": "project_local",
        "dry_run": False,
        "install_ids": ids,
        "targets": [str(hooks_target), str(instr_target)],
    }


def remove_host_adapter(
    store: V2Store,
    repo_root: Path,
    host: str,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Reverse ONLY recorded V2-owned adapter registrations inside `repo_root`, preserving user hooks & prose (D-11)."""
    root_res = repo_root.resolve()
    all_rows = store.conn.execute(
        "SELECT * FROM adapter_install WHERE host = ? AND active = 1 ORDER BY installed_at DESC",
        (host,),
    ).fetchall()
    # D-11: Filter strictly to targets inside THIS worktree `repo_root` (prevent cross-worktree deletion!)
    rows = []
    for r in all_rows:
        try:
            Path(r["target_path"]).resolve().relative_to(root_res)
            rows.append(r)
        except ValueError:
            continue
    if not rows:
        return {"host": host, "dry_run": dry_run, "removed": [], "preserved": [], "message": "No active recorded V2 adapter install."}

    # D-R6-11: Plan all removals & backup every file BEFORE mutating disk so read-only targets roll back atomically!
    removed: list[str] = []
    preserved: list[str] = []
    planned_ops: list[tuple[str, Path, Optional[str], Optional[str]]] = []
    for r in rows:
        target = Path(r["target_path"])
        try:
            _assert_inside_repo_no_symlink(target, repo_root)
        except ValueError:
            preserved.append(f"{target}:symlink_or_out_of_root_left_untouched")
            continue
        meta = json.loads(r["meta_json"])
        if not target.is_file():
            planned_ops.append((r["id"], target, "db_only", None))
            continue

        cur_text = target.read_text(encoding="utf-8")
        if target.suffix == ".json":
            try:
                data = json.loads(cur_text)
            except json.JSONDecodeError:
                preserved.append(f"{target}:malformed_json_left_untouched")
                continue
            if not isinstance(data, dict):
                preserved.append(f"{target}:non_object_json_left_untouched")
                continue
            hooks_map = data.get("hooks")
            if isinstance(hooks_map, dict):
                new_hooks = {}
                for ev, entries in hooks_map.items():
                    if isinstance(entries, list):
                        kept = _strip_v2_from_hook_entries(entries)
                        if kept:
                            new_hooks[ev] = kept
                    else:
                        new_hooks[ev] = entries
                if new_hooks:
                    data["hooks"] = new_hooks
                else:
                    data.pop("hooks", None)
            if not data and not meta.get("existed"):
                planned_ops.append((r["id"], target, "unlink", None))
            else:
                planned_ops.append((r["id"], target, "write", json.dumps(data, indent=2) + "\n"))
            removed.append(str(target))
        else:
            cur_sha = sha256_text(cur_text)
            start_m = "<!-- OMNI-MEMORY-V2:START -->"
            end_m = "<!-- OMNI-MEMORY-V2:END -->"
            expected_block_sha = meta.get("block_sha256") or sha256_text(HOST_CONTRACT_INSTRUCTION.strip())
            if cur_sha == r["installed_sha256"] and not meta.get("existed"):
                planned_ops.append((r["id"], target, "unlink", None))
                removed.append(str(target))
            elif cur_text.count(start_m) == 1 and cur_text.count(end_m) == 1 and cur_text.find(start_m) < cur_text.find(end_m):
                s_pos = cur_text.find(start_m)
                e_pos = cur_text.find(end_m) + len(end_m)
                block_text = cur_text[s_pos:e_pos].strip()
                if sha256_text(block_text) != expected_block_sha:
                    preserved.append(f"{target}:modified_by_user_preserved")
                    continue
                before = cur_text[:s_pos].rstrip()
                after = cur_text[e_pos:].lstrip()
                cleaned = "\n\n".join(part for part in (before, after) if part)
                cleaned = (cleaned + "\n") if cleaned else ""
                if not cleaned and not meta.get("existed"):
                    planned_ops.append((r["id"], target, "unlink", None))
                else:
                    planned_ops.append((r["id"], target, "write", cleaned))
                removed.append(str(target))
            else:
                preserved.append(f"{target}:modified_by_user_preserved")

    if not dry_run and planned_ops:
        backups: list[tuple[Path, bytes]] = []
        try:
            for _, target, action, new_text in planned_ops:
                if action in ("write", "unlink") and target.is_file():
                    backups.append((target, target.read_bytes()))
                if action == "unlink":
                    target.unlink()
                elif action == "write" and new_text is not None:
                    target.write_text(new_text, encoding="utf-8")
        except OSError:
            for bpath, bbytes in reversed(backups):
                try:
                    bpath.write_bytes(bbytes)
                except OSError:
                    pass
            raise
        with store.transaction():
            for row_id, _, _, _ in planned_ops:
                store.conn.execute("UPDATE adapter_install SET active = 0 WHERE id = ?", (row_id,))

    return {"host": host, "dry_run": dry_run, "removed": removed, "preserved": preserved}


def handle_hook_cli(args: argparse.Namespace) -> int:
    """Private `omni-memory hook` CLI handler. Never breaks the editor (always returns 0) (D4-21)."""
    try:
        return _handle_hook_cli_inner(args)
    except Exception as exc:
        # Fail-safe contract: locked/corrupted store, read-only dir, or bad payload must NEVER break host editor!
        try:
            sys.stdout.write(
                json.dumps(
                    {
                        "contract": CONTRACT_VERSION,
                        "data": {"event": "error", "degraded": True, "error": type(exc).__name__},
                    },
                    ensure_ascii=False,
                )
                + "\n"
            )
        except Exception:
            pass
        return 0


def _handle_hook_cli_inner(args: argparse.Namespace) -> int:
    hook_args = list(getattr(args, "hook_args", None) or [])
    if not hook_args:
        return 0

    first = hook_args[0].lower()
    # Stale V1 hook notice (Section 1.4): short notice once, never reinterpret V1 transcript bytes
    if first in STALE_V1_HOOK_EVENTS:
        root = gitmeta.worktree_root(Path(args.repo).resolve() if getattr(args, "repo", None) else Path.cwd())
        settings = config.load_settings(store_dir=getattr(args, "store_dir", None))
        db_path, repo_id = store_path_for_repo(root, settings)
        with V2Store(db_path, repo_root=root, repo_id=repo_id) as st:
            if not st.get_meta("v1_hook_notice_emitted"):
                st.set_meta("v1_hook_notice_emitted", "1")
                sys.stderr.write(
                    "Omni-Memory V2: detected a legacy V1 hook invocation "
                    f"(`omni-memory hook {first}`). Re-register V2 hooks with "
                    "`omni-memory init --host claude` or update the plugin.\n"
                )
        return 0

    host = first if first in ("claude", "codex") else "claude"
    event_hint = hook_args[1] if len(hook_args) > 1 else ""

    raw_stdin = ""
    if not sys.stdin.isatty():
        try:
            raw_stdin = sys.stdin.read()
        except OSError:
            raw_stdin = ""
    payload_obj: dict[str, Any] = {}
    if raw_stdin.strip():
        try:
            parsed = json.loads(raw_stdin)
            if isinstance(parsed, dict):
                payload_obj = parsed
        except json.JSONDecodeError:
            # Never crash the host editor on malformed hook bytes
            return 0

    decoded = decode_codex_payload(event_hint, payload_obj) if host == "codex" else decode_claude_payload(event_hint, payload_obj)
    invoke_dir = Path(args.repo).resolve() if getattr(args, "repo", None) else Path.cwd()
    root = gitmeta.worktree_root(invoke_dir)
    settings = config.load_settings(store_dir=getattr(args, "store_dir", None))
    db_path, repo_id = store_path_for_repo(root, settings)
    with V2Store(db_path, repo_root=root, repo_id=repo_id) as store:
        ref = gitmeta.current_ref(root)
        snap = gitmeta.snapshot_token(root)
        scope = store.ensure_scope(root, ref, snap, index_state="partial")
        out = process_host_event(store, scope, root, decoded, budget_chars=settings.context_chars, invoke_dir=invoke_dir)
        envelope: dict[str, Any] = {"contract": CONTRACT_VERSION, "data": out}
        # Req 14: Emit host-compatible delivery envelope (`hookSpecificOutput.additionalContext` for BOTH Claude & Codex)
        # ONLY when `additional_ctx` is non-empty (omit empty hookSpecificOutput on non-injecting events!).
        additional_ctx = _render_host_additional_context(out)
        if host in ("claude", "codex") and event_hint and additional_ctx:
            envelope["hookSpecificOutput"] = {
                "hookEventName": event_hint,
                "additionalContext": additional_ctx,
            }
        sys.stdout.write(json.dumps(envelope, ensure_ascii=False) + "\n")
    return 0


def _render_host_additional_context(out: dict[str, Any]) -> str:
    ev = out.get("event")
    if ev == "session_start":
        return str(out.get("instruction") or "")
    if ev == "pre_edit" and out.get("delivered"):
        lines: list[str] = ["Omni-Memory V2 pre-edit obligations:"]
        for blk in out.get("blocks") or []:
            ctx = blk.get("context") or {}
            for it in ctx.get("items") or []:
                if it.get("expand_before_relying"):
                    exc = f" (Exception: {it['exception']})" if it.get("exception") else (
                        " (Has exception — expand before relying)" if it.get("has_exception") else ""
                    )
                    cond_flag = " (Has activation conditions — expand before relying)" if it.get("has_conditions") else ""
                    lines.append(f"- [{it['claim_id']} v{it['version']}] {it['notice']}{exc}{cond_flag}")
                else:
                    meta_parts: list[str] = []
                    if it.get("scope"):
                        meta_parts.append(f"Scope: {it['scope']}")
                    if it.get("exception"):
                        meta_parts.append(f"Exception: {it['exception']}")
                    conds = it.get("conditions")
                    if isinstance(conds, dict) and conds:
                        cond_str = ", ".join(f"{k}={v}" for k, v in sorted(conds.items()))
                        meta_parts.append(f"Conditions: {cond_str}")
                    meta_suffix = f" ({'; '.join(meta_parts)})" if meta_parts else ""
                    lines.append(
                        f"- [{it['claim_id']} v{it['version']} {it['authority']}/{it['state']}] "
                        f"{it['wording']}{meta_suffix} — {it['evidence_summary']}"
                    )
                # D4-09 & D-R6-06: Always surface counterexample witness steps & active disputes in host
                # additionalContext — INCLUDING when `expand_before_relying=True`!
                w = it.get("witness")
                ws = it.get("witness_summary")
                if isinstance(w, dict):
                    steps = w.get("steps") or []
                    step_names = [str(s.get("action") or s.get("binding") or "") for s in steps if isinstance(s, dict)]
                    vprop = w.get("violated_property") or w.get("property") or ""
                    w_summary = " -> ".join(s for s in step_names if s) or canonical_json(w)[:160]
                    lines.append(f"  Counterexample witness ({vprop}): {w_summary}")
                elif isinstance(ws, dict):
                    vprop = ws.get("violated_property") or ""
                    acts = " -> ".join(str(a) for a in (ws.get("actions") or []) if a)
                    lines.append(f"  Counterexample witness ({vprop}): {acts or 'see claim detail'}")
                elif it.get("has_witness"):
                    lines.append("  Counterexample witness present — expand claim before relying")
                disputes = it.get("disputes") or []
                dcount = len(disputes) if disputes else int(it.get("disputes_count") or 0)
                if dcount:
                    lines.append(f"  Disputes: {dcount} open conflict(s)")
            if ctx.get("overflow_count"):
                lines.append(
                    f"  Overflow: {ctx['overflow_count']} additional obligation(s) not shown — "
                    f"run `omni-memory context --cursor {ctx.get('cursor')} --json` before relying."
                )
            if ctx.get("gaps"):
                lines.append(f"  Gaps: {', '.join(ctx['gaps'])}")
        return "\n".join(lines)
    return ""
