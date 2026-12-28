"""Incremental maintenance, dependency union-closure, job worker, trace & Specular imports.

Implements Sections 3.2, 6, and 8:
- Dependency union-closure (`old_edges UNION new_edges`) to a fixed point.
- Stage-specific input keys enabling exact reuse across formatting/renames
  while immediately invalidating on guard, writer, assumption, or rule changes.
- Lease-protected job queue with stale-worker race rejection and rolling-hour
  checker CPU budget enforcement.
- Local NDJSON trace validation (`op="import_trace"`) against IR actions and
  claim predicates without inventing order for gaps or partially ordered traces.
- Read-only Specular directory import (`init --import-specular DIR`) with path
  escape rejection, idempotent external artifact registration, source anchor
  resolution, and zero script execution.
"""
from __future__ import annotations

import hashlib
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path
from typing import Any, Iterable, Optional

from . import checks, claims, config, gitmeta, index, model, tla
from .store import Scope, V2Store, canonical_json, new_id, now_ms, sha256_text


def check_input_key(
    compiled: tla.CompiledTLA,
    toolchain: dict[str, Any],
) -> str:
    """Stage-specific check key (Section 6.2). Excludes HEAD and file paths/comments."""
    doc = {
        "stage": "model",
        "model_digest": compiled.model_digest,
        "generator_version": model.GENERATOR_VERSION,
        "cfg_sha": sha256_text(compiled.cfg_source),
        "properties": compiled.property_names,
        "jar_sha": toolchain.get("tla_jar_sha256") or "none",
        "java_version": toolchain.get("java_version") or "none",
    }
    return hashlib.sha256(b"omni-memory:check:v1:" + canonical_json(doc).encode("utf-8")).hexdigest()


def _load_all_edges(store: V2Store, scope_id: str) -> set[tuple[str, str, str]]:
    rows = store.conn.execute(
        "SELECT dependent, dependency, role FROM dep WHERE scope_id = ?",
        (scope_id,),
    ).fetchall()
    return {(r["dependent"], r["dependency"], r["role"]) for r in rows}


def _reverse_closure(
    changed_nodes: set[str],
    edges: set[tuple[str, str, str]],
) -> set[str]:
    """Fixed-point reverse reachability over `old_edges UNION new_edges` (no hop cutoff!).

    Edge direction is `dependent -> dependency`.
    When `dependency` changes, `dependent` is affected.
    """
    adj: dict[str, set[str]] = {}
    for dep_ent, dep_cy, _ in edges:
        adj.setdefault(dep_cy, set()).add(dep_ent)
    visited = set(changed_nodes)
    stack = list(changed_nodes)
    while stack:
        cur = stack.pop()
        for nxt in adj.get(cur, ()):
            if nxt not in visited:
                visited.add(nxt)
                stack.append(nxt)
    return visited


def _rebind_renamed_files(
    store: V2Store,
    scope_id: str,
    renames: Iterable[tuple[str, str]],
) -> list[tuple[str, str]]:
    """Update rule bindings when a file is renamed without changing semantic meaning."""
    applied: list[tuple[str, str]] = []
    for old_p, new_p in renames:
        with store.transaction():
            # Update file-level rule bindings
            store.conn.execute(
                "UPDATE OR IGNORE dep SET dependency = ? "
                "WHERE scope_id = ? AND dependency = ? AND dependent LIKE 'rule:%'",
                (f"file:{new_p}", scope_id, f"file:{old_p}"),
            )
            # Update symbol-level rule bindings (`symbol:old::fn` -> `symbol:new::fn`)
            old_prefix = f"symbol:{old_p}::"
            new_prefix = f"symbol:{new_p}::"
            srows = store.conn.execute(
                "SELECT dependent, dependency, role, resolution, provenance FROM dep "
                "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND dependency LIKE ?",
                (scope_id, f"{old_prefix}%"),
            ).fetchall()
            for sr in srows:
                new_dep = new_prefix + sr["dependency"].removeprefix(old_prefix)
                store.conn.execute(
                    "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                    (scope_id, sr["dependent"], sr["dependency"], sr["role"]),
                )
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (scope_id, sr["dependent"], new_dep, sr["role"], sr["resolution"], sr["provenance"]),
                )
            # Update claim conditions_json symbol strings for display
            crows = store.conn.execute(
                "SELECT c.id, c.version, c.conditions_json FROM claim c "
                "JOIN active a ON a.claim_id = c.id AND a.version = c.version "
                "WHERE a.scope_id = ?",
                (scope_id,),
            ).fetchall()
            for cr in crows:
                cond = json.loads(cr["conditions_json"])
                syms = cond.get("symbols") or []
                changed_c = False
                new_syms = []
                for s in syms:
                    if isinstance(s, str) and s.startswith(f"{old_p}::"):
                        new_syms.append(f"{new_p}::" + s.removeprefix(f"{old_p}::"))
                        changed_c = True
                    else:
                        new_syms.append(s)
                if changed_c:
                    cond["symbols"] = new_syms
                    store.conn.execute(
                        "UPDATE claim SET conditions_json = ? WHERE id = ? AND version = ?",
                        (canonical_json(cond), cr["id"], cr["version"]),
                    )
        applied.append((old_p, new_p))
    return applied


def on_paths_changed(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    changed_paths: list[str],
    *,
    renames: Optional[list[tuple[str, str]]] = None,
    settings: Optional[config.Settings] = None,
) -> dict[str, Any]:
    """Execute the Section 6.3 scheduling protocol on changed/added/deleted/renamed paths.

    1. Immediately mark scope dirty & collect old edges and symbol semantic digests.
    2. Re-extract changed files (capturing new writers and removed writers).
    3. Compute `reverse_closure(changed_inputs, old_edges UNION new_edges)` to fixed point.
    4. For each affected claim:
       - If model semantic input_key is UNCHANGED and an exact admissible result exists:
         reattach cached result immediately (`cache_hit=True`), zero regeneration!
         Suspend trace stage separately if source bytes changed.
       - Otherwise bump generation, withdraw `published`, and queue an idempotent job.
    """
    cfg = settings or config.load_settings()
    toolchain: Optional[dict[str, Any]] = None

    norm_paths = sorted({
        p for p in (gitmeta.normalize_rel_path(x, repo_root) for x in changed_paths)
        if p
    })
    rename_pairs: list[tuple[str, str]] = list(renames or [])
    for old_p, new_p in rename_pairs:
        if old_p not in norm_paths:
            norm_paths.append(old_p)
        if new_p not in norm_paths:
            norm_paths.append(new_p)

    # Step 1: Collect old edges & old symbol digests BEFORE modifying index
    old_edges = _load_all_edges(store, scope.id)
    old_symbol_digests: dict[str, str] = {}
    for r in store.conn.execute(
        "SELECT key, digest FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
        (scope.id,),
    ).fetchall():
        old_symbol_digests[r["key"]] = r["digest"]

    # Immediately mark scope dirty so no concurrent reader mistakes stale state for current
    new_snap = gitmeta.snapshot_token(repo_root)
    store.set_scope_state(scope.id, "dirty", snapshot=new_snap)

    # Handle renames in rule bindings
    if rename_pairs:
        _rebind_renamed_files(store, scope.id, rename_pairs)

    # Step 2: Re-extract changed files
    parse_errors = 0
    for rel in norm_paths:
        res = index.index_single_file(store, scope, repo_root, rel, force=True)
        if not res.get("parse_ok", True):
            parse_errors += 1

    new_edges = _load_all_edges(store, scope.id)
    new_symbol_digests: dict[str, str] = {}
    for r in store.conn.execute(
        "SELECT key, digest FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
        (scope.id,),
    ).fetchall():
        new_symbol_digests[r["key"]] = r["digest"]

    # Detect changed inputs: touched files, added/removed/changed symbols, and any resource whose writer set changed!
    changed_seeds: set[str] = {f"file:{p}" for p in norm_paths}
    all_syms = set(old_symbol_digests.keys()) | set(new_symbol_digests.keys())
    for sk in all_syms:
        if old_symbol_digests.get(sk) != new_symbol_digests.get(sk):
            changed_seeds.add(sk)

    # Any resource whose edges changed (added or removed writer!) is a changed seed!
    edge_diff = old_edges ^ new_edges
    for dep_ent, dep_cy, role in edge_diff:
        if dep_ent.startswith("field:") or dep_ent.startswith("resource:"):
            changed_seeds.add(dep_ent)
        if dep_cy.startswith("field:") or dep_cy.startswith("resource:"):
            changed_seeds.add(dep_cy)
        if role == "unresolved_writer":
            changed_seeds.add(dep_ent)
            changed_seeds.add(dep_cy)

    # Also bridge shared resources -> readers/writers -> rules
    # (In `dep`, `resource -> writer` for writes, `reader -> resource` for reads, and `rule -> symbol`.)
    # To reach a rule bound to `symbolA` when a NEW writer `symbolB` writes the same `resource`,
    # link `symbolA` as affected whenever `resource` is in `changed_seeds` and `symbolA` writes/reads `resource`!
    union_edges = old_edges | new_edges
    resource_seeds = {s for s in changed_seeds if s.startswith(("field:", "resource:"))}
    for dep_ent, dep_cy, role in union_edges:
        if dep_ent in resource_seeds and dep_cy.startswith("symbol:"):
            changed_seeds.add(dep_cy)
        elif dep_cy in resource_seeds and dep_ent.startswith("symbol:"):
            changed_seeds.add(dep_ent)

    affected_nodes = _reverse_closure(changed_seeds, union_edges)
    affected_rules: list[tuple[str, int]] = []
    for key in sorted(affected_nodes):
        if key.startswith("rule:") and "@" in key:
            rest = key.removeprefix("rule:")
            cid, ver_s = rest.rsplit("@", 1)
            try:
                affected_rules.append((cid, int(ver_s)))
            except ValueError:
                continue

    reused_models: list[str] = []
    invalidated_claims: list[str] = []
    queued_jobs: list[str] = []

    for cid, ver in affected_rules:
        arow = store.conn.execute(
            "SELECT state FROM active WHERE scope_id = ? AND claim_id = ? AND version = ?",
            (scope.id, cid, ver),
        ).fetchone()
        if arow is None or arow["state"] == "retired":
            continue

        # Always invalidate trace stage when underlying files changed (Section 6.4)
        with store.transaction():
            store.conn.execute(
                "UPDATE target SET published = NULL, generation = generation + 1 "
                "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'trace'",
                (scope.id, cid, ver),
            )

        trow = store.conn.execute(
            "SELECT * FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
            (scope.id, cid, ver),
        ).fetchone()
        if trow is None:
            continue

        # Check if any unresolved writer now touches this claim's resources
        has_unresolved = _claim_has_unresolved_writer(store, scope.id, cid, ver)
        if parse_errors > 0 or has_unresolved:
            with store.transaction():
                store.conn.execute(
                    "UPDATE target SET published = NULL, generation = generation + 1 "
                    "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
                    (scope.id, cid, ver),
                )
            invalidated_claims.append(f"{cid}@{ver}")
            continue

        # Re-synthesize IR from updated AST/SQLite effects (or check existing model)
        try:
            if toolchain is None:
                toolchain = checks.toolchain_status(cfg)
            new_ir = model.synthesize_ir_for_claim(store, scope, cid, ver, repo_root=repo_root)
            compiled = tla.compile_ir(new_ir)
            new_digest = model.store_model(store, new_ir, repo_root=repo_root)
            desired_key = check_input_key(compiled, toolchain)
        except model.IRValidationError:
            with store.transaction():
                store.conn.execute(
                    "UPDATE target SET published = NULL, generation = generation + 1 "
                    "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
                    (scope.id, cid, ver),
                )
            invalidated_claims.append(f"{cid}@{ver}")
            continue

        # Exact cache hit check!
        cached_res = store.conn.execute(
            "SELECT id FROM result WHERE input_key = ? AND stage = 'model' "
            "AND verdict IN ('complete','counterexample') ORDER BY created_at DESC LIMIT 1",
            (desired_key,),
        ).fetchone()

        if cached_res is not None:
            # Harmless edit / rename: preserve exact admissible result with ZERO regeneration!
            with store.transaction():
                if trow["input_key"] != desired_key or trow["model_digest"] != new_digest or trow["published"] != cached_res["id"]:
                    new_gen = int(trow["generation"]) + 1
                    store.conn.execute(
                        "UPDATE target SET generation = ?, input_key = ?, model_digest = ?, published = ? "
                        "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
                        (new_gen, desired_key, new_digest, cached_res["id"], scope.id, cid, ver),
                    )
            store.record_budget(scope.id, "model_reuse", cpu_ms=0, cache_hit=True)
            reused_models.append(f"{cid}@{ver}")
        else:
            # Semantic change! Withdraw published pointer, bump generation, queue job
            new_gen = int(trow["generation"]) + 1
            job_id = new_id("job_")
            with store.transaction():
                store.conn.execute(
                    "UPDATE target SET generation = ?, input_key = ?, model_digest = ?, published = NULL "
                    "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
                    (new_gen, desired_key, new_digest, scope.id, cid, ver),
                )
                # Mark older queued/leased jobs for this target obsolete
                store.conn.execute(
                    "UPDATE job SET state = 'obsolete' "
                    "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model' "
                    "AND generation < ? AND state IN ('queued','paused')",
                    (scope.id, cid, ver, new_gen),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO job("
                    "id, scope_id, claim_id, version, stage, generation, input_key, payload_json, "
                    "priority, due_at, state, lease_token, lease_until, attempts) "
                    "VALUES (?, ?, ?, ?, 'model', ?, ?, ?, 10, ?, 'queued', NULL, NULL, 0)",
                    (
                        job_id,
                        scope.id,
                        cid,
                        ver,
                        new_gen,
                        desired_key,
                        canonical_json({"model_digest": new_digest}),
                        now_ms(),
                    ),
                )
            invalidated_claims.append(f"{cid}@{ver}")
            queued_jobs.append(job_id)

    final_state = "partial" if parse_errors > 0 else "current"
    store.set_scope_state(scope.id, final_state, snapshot=new_snap)
    return {
        "changed_paths": norm_paths,
        "affected_claims": [f"{c}@{v}" for c, v in affected_rules],
        "reused_models": reused_models,
        "invalidated_claims": invalidated_claims,
        "queued_jobs": queued_jobs,
        "index_state": final_state,
    }


def _claim_has_unresolved_writer(store: V2Store, scope_id: str, claim_id: str, version: int) -> bool:
    rule_key = f"rule:{claim_id}@{version}"
    sym_rows = store.conn.execute(
        "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND dependency LIKE 'symbol:%'",
        (scope_id, rule_key),
    ).fetchall()
    syms = [r["dependency"] for r in sym_rows]
    if not syms:
        return False
    placeholders = ",".join("?" * len(syms))
    res_rows = store.conn.execute(
        f"SELECT dependent, dependency FROM dep WHERE scope_id = ? "
        f"AND (dependent IN ({placeholders}) OR dependency IN ({placeholders}))",
        (scope_id, *syms, *syms),
    ).fetchall()
    resources = {
        ep for r in res_rows for ep in (r["dependent"], r["dependency"])
        if ep.startswith(("field:", "resource:"))
    }
    if not resources:
        return False
    rph = ",".join("?" * len(resources))
    uw = store.conn.execute(
        f"SELECT COUNT(*) FROM dep WHERE scope_id = ? AND dependent IN ({rph}) "
        f"AND (resolution = 'unknown' OR role = 'unresolved_writer')",
        (scope_id, *resources),
    ).fetchone()[0]
    return int(uw) > 0


# ── Job Leasing, Execution, Stale-Worker Protection & Budgets ───────────────


def lease_next_job(
    store: V2Store,
    scope_id: str,
    settings: config.Settings,
    *,
    lease_ms: int = 30_000,
    ignore_hour_budget: bool = False,
) -> Optional[dict[str, Any]]:
    """Acquire next ready job (or reclaim expired lease) while enforcing rolling-hour CPU budget."""
    ts = now_ms()
    hour_limit_ms = settings.repo_hour_seconds * 1000
    if not ignore_hour_budget and store.rolling_checker_ms() >= hour_limit_ms:
        # Pause queued jobs rather than retrying continuously
        with store.transaction():
            store.conn.execute(
                "UPDATE job SET state = 'paused' WHERE scope_id = ? AND state = 'queued'",
                (scope_id,),
            )
        return None

    with store.transaction():
        # Reclaim expired leases
        store.conn.execute(
            "UPDATE job SET state = 'queued', lease_token = NULL, lease_until = NULL "
            "WHERE scope_id = ? AND state = 'leased' AND lease_until < ?",
            (scope_id, ts),
        )
        row = store.conn.execute(
            "SELECT * FROM job WHERE scope_id = ? AND state = 'queued' AND due_at <= ? "
            "ORDER BY priority ASC, due_at ASC LIMIT 1",
            (scope_id, ts),
        ).fetchone()
        if row is None:
            return None
        token = new_id("lease_")
        store.conn.execute(
            "UPDATE job SET state = 'leased', lease_token = ?, lease_until = ?, attempts = attempts + 1 "
            "WHERE id = ? AND state = 'queued'",
            (token, ts + lease_ms, row["id"]),
        )
        return {
            "id": row["id"],
            "scope_id": row["scope_id"],
            "claim_id": row["claim_id"],
            "version": int(row["version"]),
            "stage": row["stage"],
            "generation": int(row["generation"]),
            "input_key": row["input_key"],
            "payload": json.loads(row["payload_json"]),
            "lease_token": token,
        }


def complete_job(
    store: V2Store,
    job: dict[str, Any],
    outcome: dict[str, Any],
) -> dict[str, Any]:
    """Persist immutable result FIRST, then conditionally publish iff lease, generation & key match.

    Section 6.3: A stale worker finishing late (even with the same input_key)
    cannot overwrite a newer generation or revoked target! Its result is kept
    as immutable history and the stale job is marked `obsolete`.
    """
    res_id = new_id("res_")
    ts = now_ms()
    manifest = {
        "scope_id": job["scope_id"],
        "claim_id": job["claim_id"],
        "version": job["version"],
        "stage": job["stage"],
        "generation": job["generation"],
        "input_key": job["input_key"],
        "toolchain": outcome.get("toolchain"),
    }
    detail = outcome.get("detail") or {}
    witness = outcome.get("witness")
    verdict = outcome.get("verdict") or "unknown"
    cpu_ms = int(outcome.get("cpu_ms") or 0)

    published = False
    reason = "published"

    with store.transaction():
        # 1. Persist immutable result unconditionally
        store.conn.execute(
            "INSERT INTO result(id, input_key, stage, verdict, manifest_json, detail_json, witness_json, "
            "cpu_ms, input_tokens, output_tokens, created_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, NULL, NULL, ?)",
            (
                res_id,
                job["input_key"],
                job["stage"],
                verdict,
                canonical_json(manifest),
                canonical_json(detail),
                canonical_json(witness) if witness is not None else None,
                cpu_ms,
                ts,
            ),
        )

        # 2. Verify lease ownership
        jrow = store.conn.execute(
            "SELECT state, lease_token FROM job WHERE id = ?",
            (job["id"],),
        ).fetchone()
        if jrow is None or jrow["state"] != "leased" or jrow["lease_token"] != job["lease_token"]:
            if jrow is not None:
                store.conn.execute("UPDATE job SET state = 'obsolete' WHERE id = ?", (job["id"],))
            reason = "stale_lease_rejected"
        else:
            # 3. Verify target generation + input_key + active claim still live
            trow = store.conn.execute(
                "SELECT generation, input_key FROM target "
                "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ?",
                (job["scope_id"], job["claim_id"], job["version"], job["stage"]),
            ).fetchone()
            arow = store.conn.execute(
                "SELECT state FROM active WHERE scope_id = ? AND claim_id = ? AND version = ?",
                (job["scope_id"], job["claim_id"], job["version"]),
            ).fetchone()
            if (
                trow is not None
                and int(trow["generation"]) == job["generation"]
                and trow["input_key"] == job["input_key"]
                and arow is not None
                and arow["state"] != "retired"
            ):
                store.conn.execute(
                    "UPDATE target SET published = ? "
                    "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ? "
                    "AND generation = ? AND input_key = ?",
                    (
                        res_id,
                        job["scope_id"],
                        job["claim_id"],
                        job["version"],
                        job["stage"],
                        job["generation"],
                        job["input_key"],
                    ),
                )
                store.conn.execute(
                    "UPDATE job SET state = 'done', lease_token = NULL WHERE id = ?",
                    (job["id"],),
                )
                published = True
            else:
                store.conn.execute(
                    "UPDATE job SET state = 'obsolete', lease_token = NULL WHERE id = ?",
                    (job["id"],),
                )
                reason = "target_generation_or_claim_superseded"

    store.record_budget(job["scope_id"], "tlc", cpu_ms=cpu_ms, cache_hit=False)
    return {
        "job_id": job["id"],
        "result_id": res_id,
        "verdict": verdict,
        "published": published,
        "reason": reason,
        "cpu_ms": cpu_ms,
        "witness": witness,
        "detail": detail,
    }


def execute_leased_job(
    store: V2Store,
    job: dict[str, Any],
    settings: config.Settings,
) -> dict[str, Any]:
    """Compile the job's model IR, run local SANY/TLC, and complete/publish atomically."""
    mdigest = (job.get("payload") or {}).get("model_digest")
    if not mdigest:
        trow = store.conn.execute(
            "SELECT model_digest FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ?",
            (job["scope_id"], job["claim_id"], job["version"], job["stage"]),
        ).fetchone()
        mdigest = trow["model_digest"] if trow else None
    if not mdigest:
        outcome = {"verdict": "error", "detail": {"reason": "missing_model_digest"}, "cpu_ms": 0}
        return complete_job(store, job, outcome)

    mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (mdigest,)).fetchone()
    if mrow is None:
        outcome = {"verdict": "error", "detail": {"reason": "model_not_found"}, "cpu_ms": 0}
        return complete_job(store, job, outcome)

    ir = json.loads(mrow["ir_json"])
    compiled = tla.compile_ir(ir)
    outcome = checks.run_compiled_check(compiled, settings)
    # Downgrade `complete` -> `partial` if an unresolved writer targets a shared resource
    # (a violation witness is still valid; a pass cannot be complete with unknown writers!)
    if outcome.get("verdict") == "complete" and _claim_has_unresolved_writer(
        store, job["scope_id"], job["claim_id"], job["version"]
    ):
        outcome = {
            **outcome,
            "verdict": "partial",
            "status": "unresolved_writer_present",
            "detail": {**(outcome.get("detail") or {}), "unresolved_writer_present": True},
        }
    return complete_job(store, job, outcome)


def drain_jobs(
    store: V2Store,
    scope_id: str,
    settings: config.Settings,
    *,
    max_jobs: int = 20,
    ignore_hour_budget: bool = False,
) -> list[dict[str, Any]]:
    """Synchronously drain queued jobs for `scope_id`."""
    outcomes: list[dict[str, Any]] = []
    for _ in range(max_jobs):
        job = lease_next_job(store, scope_id, settings, ignore_hour_budget=ignore_hour_budget)
        if job is None:
            break
        outcomes.append(execute_leased_job(store, job, settings))
    return outcomes


def run_check_command(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    settings: config.Settings,
    *,
    claim_id: Optional[str] = None,
    wait: bool = False,
) -> dict[str, Any]:
    """Schedule affected checks (or target claim) and optionally wait for results.

    Exit codes (Section 2.2):
      0 — scheduled or all waited checks passed (`complete`)
      3 — unavailable toolchain, incomplete/partial/unknown/error, or budget exhausted
      4 — confirmed checker counterexample in a waited job
    """
    # Reconcile any dirty working-tree changes before checking
    delta = gitmeta.working_tree_delta(repo_root)
    if delta.all_touched:
        on_paths_changed(
            store,
            scope,
            repo_root,
            sorted(delta.all_touched),
            renames=list(delta.renames),
            settings=settings,
        )
        scope = store.get_scope(scope.id) or scope

    toolchain = checks.toolchain_status(settings)
    warnings: list[str] = []
    if not toolchain["available"]:
        warnings.append("local_toolchain_unavailable")

    # Select candidate claims to check
    if claim_id:
        rows = store.conn.execute(
            "SELECT a.claim_id, a.version, a.state, c.conditions_json, c.predicate_json "
            "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
            "WHERE a.scope_id = ? AND a.claim_id = ? AND a.state IN ('active','candidate','disputed') "
            "ORDER BY a.version DESC LIMIT 1",
            (scope.id, claim_id),
        ).fetchall()
    else:
        rows = store.conn.execute(
            "SELECT a.claim_id, a.version, a.state, c.conditions_json, c.predicate_json "
            "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
            "WHERE a.scope_id = ? AND a.state IN ('active','candidate') "
            "ORDER BY a.claim_id ASC",
            (scope.id,),
        ).fetchall()

    scheduled: list[dict[str, Any]] = []
    reused: list[dict[str, Any]] = []
    skipped_unmodeled: list[dict[str, Any]] = []

    for r in rows:
        cid = r["claim_id"]
        ver = int(r["version"])
        cond = json.loads(r["conditions_json"])
        if not claim_id and not cond.get("requests_model") and not r["predicate_json"]:
            continue

        # Check existing target first (could have been supplied via op=propose_model!)
        has_uw = _claim_has_unresolved_writer(store, scope.id, cid, ver)
        trow = store.conn.execute(
            "SELECT * FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
            (scope.id, cid, ver),
        ).fetchone()

        ir: Optional[dict[str, Any]] = None
        proposed_digest = store.get_meta(f"proposed_model:{scope.id}:{cid}@{ver}")
        if trow is not None and trow["model_digest"] and proposed_digest == trow["model_digest"]:
            # Audit #8: Respect explicit host `propose_model` IR instead of silently overriding it!
            mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (trow["model_digest"],)).fetchone()
            if mrow:
                ir = json.loads(mrow["ir_json"])
        elif trow is not None and trow["model_digest"]:
            try:
                ir = model.synthesize_ir_for_claim(store, scope, cid, ver, repo_root=repo_root)
            except model.IRValidationError:
                mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (trow["model_digest"],)).fetchone()
                if mrow:
                    ir = json.loads(mrow["ir_json"])
        else:
            try:
                ir = model.synthesize_ir_for_claim(store, scope, cid, ver, repo_root=repo_root)
            except model.IRValidationError as exc:
                skipped_unmodeled.append({"claim_id": cid, "version": ver, "reason": exc.code, "message": exc.message})
                continue

        if ir is None:
            continue

        mdigest = model.store_model(store, ir, repo_root=repo_root)
        compiled = tla.compile_ir(ir)
        ikey = check_input_key(compiled, toolchain)

        # Check exact cached result (never reuse a `complete` pass if an unresolved writer is present!)
        allowed_cached = ("counterexample",) if has_uw else ("complete", "counterexample")
        ph_c = ",".join("?" * len(allowed_cached))
        cached = store.conn.execute(
            f"SELECT id, verdict, witness_json FROM result "
            f"WHERE input_key = ? AND stage = 'model' AND verdict IN ({ph_c}) "
            f"ORDER BY created_at DESC LIMIT 1",
            (ikey, *allowed_cached),
        ).fetchone()

        new_gen = (int(trow["generation"]) + 1) if trow else 1
        if cached is not None and toolchain["available"]:
            with store.transaction():
                store.conn.execute(
                    "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
                    "VALUES (?, ?, ?, 'model', ?, ?, ?, ?) "
                    "ON CONFLICT(scope_id, claim_id, version, stage) DO UPDATE SET "
                    "generation=excluded.generation, input_key=excluded.input_key, "
                    "model_digest=excluded.model_digest, published=excluded.published",
                    (scope.id, cid, ver, new_gen, ikey, mdigest, cached["id"]),
                )
            store.record_budget(scope.id, "model_reuse", cpu_ms=0, cache_hit=True)
            reused.append({"claim_id": cid, "version": ver, "result_id": cached["id"], "verdict": cached["verdict"]})
            continue

        job_id = new_id("job_")
        with store.transaction():
            store.conn.execute(
                "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
                "VALUES (?, ?, ?, 'model', ?, ?, ?, NULL) "
                "ON CONFLICT(scope_id, claim_id, version, stage) DO UPDATE SET "
                "generation=excluded.generation, input_key=excluded.input_key, "
                "model_digest=excluded.model_digest, published=NULL",
                (scope.id, cid, ver, new_gen, ikey, mdigest),
            )
            store.conn.execute(
                "INSERT OR IGNORE INTO job("
                "id, scope_id, claim_id, version, stage, generation, input_key, payload_json, "
                "priority, due_at, state, lease_token, lease_until, attempts) "
                "VALUES (?, ?, ?, ?, 'model', ?, ?, ?, 10, ?, 'queued', NULL, NULL, 0)",
                (job_id, scope.id, cid, ver, new_gen, ikey, canonical_json({"model_digest": mdigest}), now_ms()),
            )
        scheduled.append({"job_id": job_id, "claim_id": cid, "version": ver, "generation": new_gen, "model_digest": mdigest})

    outcomes: list[dict[str, Any]] = []
    if wait:
        # Explicit `check --wait` uses its own wait execution (doesn't starve on background budget)
        outcomes = drain_jobs(store, scope.id, settings, max_jobs=max(1, len(scheduled) + 5), ignore_hour_budget=True)
    elif scheduled and settings.allow_background_worker and toolchain["available"]:
        spawn_detached_worker(store.db_path, scope.id, settings)

    # Determine CLI exit code strictly per Section 2.2
    all_verdicts = [o["verdict"] for o in outcomes] + [r["verdict"] for r in reused]
    if wait:
        if any(v == "counterexample" for v in all_verdicts):
            exit_code = 4
            status_str = "counterexample"
        elif not toolchain["available"] or any(v in ("unknown", "partial", "error") for v in all_verdicts) or (claim_id and skipped_unmodeled and not all_verdicts):
            exit_code = 3
            status_str = "incomplete_or_unavailable"
        else:
            exit_code = 0
            status_str = "complete"
    else:
        exit_code = 3 if (not toolchain["available"] and scheduled) else 0
        status_str = "queued" if scheduled else ("reused" if reused else "idle")

    return {
        "status": status_str,
        "exit_code": exit_code,
        "summary": f"scheduled={len(scheduled)}, reused={len(reused)}, completed={len(outcomes)}, skipped={len(skipped_unmodeled)}",
        "toolchain": toolchain,
        "scheduled": scheduled,
        "reused": reused,
        "outcomes": outcomes,
        "skipped_unmodeled": skipped_unmodeled,
        "warnings": warnings,
    }


def spawn_detached_worker(db_path: Path, scope_id: str, settings: config.Settings) -> None:
    """Spawn one short-lived detached worker process that drains jobs and exits after 15s idle."""
    cmd = [
        sys.executable,
        "-m",
        __name__,
        "--db",
        str(db_path),
        "--scope-id",
        scope_id,
        "--idle-seconds",
        str(settings.idle_worker_seconds),
        "--max-heap-mb",
        str(settings.max_heap_mb),
        "--worker-seconds",
        str(settings.worker_job_seconds),
        "--repo-hour-seconds",
        str(settings.repo_hour_seconds),
    ]
    if settings.java_path:
        cmd += ["--java-path", str(settings.java_path)]
    if settings.tla_jar:
        cmd += ["--tla-jar", str(settings.tla_jar)]
    try:
        subprocess.Popen(
            cmd,
            stdin=subprocess.DEVNULL,
            stdout=subprocess.DEVNULL,
            stderr=subprocess.DEVNULL,
            start_new_session=True,
        )
    except OSError:
        pass


# ── Local NDJSON Trace Import & Validator (Section 8) ───────────────────────


def _eval_ir_expr(expr: Any, env: dict[str, Any]) -> Any:
    if isinstance(expr, bool):
        return expr
    if isinstance(expr, int):
        return expr
    if isinstance(expr, str):
        if expr not in env:
            raise KeyError(expr)
        return env[expr]
    op = expr[0]
    if op == "enum":
        return expr[1]
    if op == "not":
        return not _eval_ir_expr(expr[1], env)
    if op == "and":
        return all(_eval_ir_expr(a, env) for a in expr[1:])
    if op == "or":
        return any(_eval_ir_expr(a, env) for a in expr[1:])
    if op == "add":
        return int(_eval_ir_expr(expr[1], env)) + int(_eval_ir_expr(expr[2], env))
    if op == "sub":
        return int(_eval_ir_expr(expr[1], env)) - int(_eval_ir_expr(expr[2], env))
    if op == "eq":
        return _eval_ir_expr(expr[1], env) == _eval_ir_expr(expr[2], env)
    if op == "ne":
        return _eval_ir_expr(expr[1], env) != _eval_ir_expr(expr[2], env)
    if op == "lt":
        return _eval_ir_expr(expr[1], env) < _eval_ir_expr(expr[2], env)
    if op == "le":
        return _eval_ir_expr(expr[1], env) <= _eval_ir_expr(expr[2], env)
    if op == "gt":
        return _eval_ir_expr(expr[1], env) > _eval_ir_expr(expr[2], env)
    if op == "ge":
        return _eval_ir_expr(expr[1], env) >= _eval_ir_expr(expr[2], env)
    if op == "if":
        return _eval_ir_expr(expr[2], env) if _eval_ir_expr(expr[1], env) else _eval_ir_expr(expr[3], env)
    raise ValueError(f"Unsupported op {op}")


def import_trace_payload(
    store: V2Store,
    scope: Scope,
    payload: dict[str, Any],
    *,
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Validate local NDJSON execution traces against a claim's model IR (Section 8).

    Enforces:
    - Declared observation mapping required.
    - Contiguous sequence numbers per entity; gaps or partial order -> `partial` (never invents order).
    - Missing relevant fields or mismatched runtime source digest -> `partial`.
    - Post-state violating predicate -> `counterexample` (observed violation).
    - Guard/effect disagreement -> `mismatch`.
    - Synthetic fixture traces are flagged explicitly and cannot masquerade as live observations.
    """
    claim_id = payload.get("claim_id")
    claim_version = payload.get("claim_version", 1)
    trace_id = payload.get("trace_id") or new_id("trace_")
    mapping = payload.get("mapping")
    synthetic = bool(payload.get("synthetic", False))
    runtime_digest = payload.get("runtime_source_digest")

    if not isinstance(claim_id, str) or not claim_id.strip():
        raise claims.ClaimError("missing_claim_id", "import_trace requires 'claim_id'.")
    if not isinstance(mapping, dict) or not mapping:
        raise claims.ClaimError("missing_observation_mapping", "import_trace requires a declared 'mapping' object.")

    raw_events = payload.get("events")
    if isinstance(raw_events, str):
        events = [json.loads(ln) for ln in raw_events.splitlines() if ln.strip()]
    elif isinstance(raw_events, list):
        events = raw_events
    else:
        raise claims.ClaimError("missing_events", "import_trace requires 'events' (list or NDJSON string).")

    trow = store.conn.execute(
        "SELECT model_digest FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
        (scope.id, claim_id, int(claim_version)),
    ).fetchone()
    if trow is None or not trow["model_digest"]:
        raise claims.ClaimError("missing_model", f"No model found for {claim_id}@{claim_version}.")
    mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (trow["model_digest"],)).fetchone()
    ir = json.loads(mrow["ir_json"])

    actions_by_name = {a["name"]: a for a in ir["actions"]}
    consts = {
        k: (v[1] if isinstance(v, list) and len(v) == 2 and v[0] == "enum" else v)
        for k, v in (ir.get("constants") or {}).items()
    }
    var_names = list(ir["variables"].keys())
    props = ir["properties"]
    op_map: dict[str, str] = mapping.get("operations") or mapping
    field_map: dict[str, str] = mapping.get("fields") or {v: v for v in var_names}

    # Check source digest alignment if provided
    stale_snapshot = False
    if not runtime_digest:
        stale_snapshot = True
    elif repo_root:
        bound_files = {a["binding"].split("::", 1)[0] for a in ir["actions"] if "::" in a["binding"]}
        cur_digests = {gitmeta.file_sha256(repo_root / f) for f in bound_files if (repo_root / f).is_file()}
        if cur_digests and runtime_digest not in cur_digests and runtime_digest != scope.snapshot:
            stale_snapshot = True

    # Group by independent entity key and verify contiguous ordering
    by_entity: dict[str, list[dict[str, Any]]] = {}
    for ev in events:
        ent = str(ev.get("key") or ev.get("entity") or "default")
        by_entity.setdefault(ent, []).append(ev)

    # Severity ordering (Audit #4): counterexample > mismatch > partial > fits
    _SEV = {"fits": 0, "partial": 1, "mismatch": 2, "counterexample": 3}

    def _escalate(cur: str, nxt: str) -> str:
        return nxt if _SEV[nxt] > _SEV[cur] else cur

    issues: list[dict[str, Any]] = []
    verdict = "fits"
    witness: Optional[dict[str, Any]] = None
    checked_steps = 0

    if not events:
        verdict = _escalate(verdict, "partial")
        issues.append({"reason": "empty_trace_events"})

    if payload.get("partially_ordered"):
        verdict = _escalate(verdict, "partial")
        issues.append({"reason": "partially_ordered_trace_rejected"})

    for ent, evs in by_entity.items():
        seqs = [ev.get("seq") for ev in evs]
        if any(not isinstance(s, int) for s in seqs):
            verdict = _escalate(verdict, "partial")
            issues.append({"entity": ent, "reason": "missing_integer_sequence"})
            continue
        # Must already be in strict contiguous order (seq[i+1] == seq[i] + 1); never invent order!
        for i in range(1, len(seqs)):
            if seqs[i] != seqs[i - 1] + 1:
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "reason": "non_contiguous_sequence", "prev": seqs[i - 1], "curr": seqs[i]})
                break

        for ev in evs:
            op_name = ev.get("op") or ev.get("operation")
            act_name = op_map.get(str(op_name))
            if not act_name or act_name not in actions_by_name:
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "seq": ev.get("seq"), "reason": f"unmapped_operation:{op_name}"})
                continue

            before_raw = ev.get("before") or {}
            after_raw = ev.get("after") or {}
            before_env = dict(consts)
            after_env = dict(consts)
            missing_fields = []
            for ir_var in var_names:
                src_field = field_map.get(ir_var, ir_var)
                if src_field not in before_raw or src_field not in after_raw:
                    missing_fields.append(ir_var)
                else:
                    before_env[ir_var] = before_raw[src_field]
                    after_env[ir_var] = after_raw[src_field]
            if missing_fields:
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "seq": ev.get("seq"), "reason": "missing_projected_fields", "fields": missing_fields})
                continue

            act = actions_by_name[act_name]
            guard_ok = bool(_eval_ir_expr(act["guard"], before_env))
            outcome_str = str(ev.get("outcome") or "ok").lower()
            checked_steps += 1

            # Check observed post-state against model action
            if outcome_str in ("ok", "success", "applied"):
                if not guard_ok:
                    verdict = _escalate(verdict, "mismatch")
                    issues.append({
                        "entity": ent,
                        "seq": ev.get("seq"),
                        "reason": "guard_false_in_model_but_succeeded_in_trace",
                        "action": act_name,
                    })
                else:
                    for v in var_names:
                        expected = _eval_ir_expr(act["updates"][v], before_env) if v in act["updates"] else before_env[v]
                        if after_env[v] != expected:
                            verdict = _escalate(verdict, "mismatch")
                            issues.append({
                                "entity": ent,
                                "seq": ev.get("seq"),
                                "reason": "post_state_mismatch",
                                "variable": v,
                                "expected": expected,
                                "observed": after_env[v],
                            })

            # Check claim predicate on observed post-state!
            for prop in props:
                if not bool(_eval_ir_expr(prop["expr"], after_env)):
                    verdict = _escalate(verdict, "counterexample")
                    if witness is None:
                        witness = {
                            "trace_id": trace_id,
                            "entity": ent,
                            "seq": ev.get("seq"),
                            "violated_property": prop["name"],
                            "observed_before": {v: before_env[v] for v in var_names},
                            "observed_after": {v: after_env[v] for v in var_names},
                            "synthetic": synthetic,
                        }
                    break

    if checked_steps == 0 and verdict == "fits":
        verdict = "partial"
        issues.append({"reason": "no_steps_checked"})
    if stale_snapshot and verdict == "fits":
        verdict = "partial"
        issues.append({"reason": "runtime_source_digest_unknown_or_stale"})
    if synthetic and verdict == "fits":
        # Synthetic fixtures must NEVER masquerade as live production fit!
        verdict = "partial"
        issues.append({"reason": "synthetic_fixture_trace_only"})

    trace_input_key = hashlib.sha256(
        f"trace:{trow['model_digest']}:{trace_id}:{runtime_digest or 'unknown'}".encode("utf-8")
    ).hexdigest()
    res_id = new_id("res_")
    ts = now_ms()
    cov_note = (
        f"{checked_steps} observed event(s) across {len(by_entity)} entit(ies); "
        f"{'synthetic fixture only' if synthetic else 'sampled subset'}"
    )
    detail = {
        "trace_id": trace_id,
        "entities": len(by_entity),
        "checked_steps": checked_steps,
        "synthetic": synthetic,
        "runtime_source_digest": runtime_digest,
        "issues": issues,
        "coverage_note": cov_note,
    }

    with store.transaction():
        store.conn.execute(
            "INSERT INTO result(id, input_key, stage, verdict, manifest_json, detail_json, witness_json, "
            "cpu_ms, input_tokens, output_tokens, created_at) "
            "VALUES (?, ?, 'trace', ?, ?, ?, ?, 0, NULL, NULL, ?)",
            (
                res_id,
                trace_input_key,
                verdict,
                canonical_json({"claim_id": claim_id, "version": claim_version, "trace_id": trace_id, "synthetic": synthetic}),
                canonical_json(detail),
                canonical_json(witness) if witness is not None else None,
                ts,
            ),
        )
        t_existing = store.conn.execute(
            "SELECT generation FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'trace'",
            (scope.id, claim_id, int(claim_version)),
        ).fetchone()
        gen = (int(t_existing["generation"]) + 1) if t_existing else 1
        store.conn.execute(
            "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
            "VALUES (?, ?, ?, 'trace', ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, claim_id, version, stage) DO UPDATE SET "
            "generation=excluded.generation, input_key=excluded.input_key, "
            "model_digest=excluded.model_digest, published=excluded.published",
            (scope.id, claim_id, int(claim_version), gen, trace_input_key, trow["model_digest"], res_id),
        )

    return {
        "op": "import_trace",
        "claim_id": claim_id,
        "version": int(claim_version),
        "trace_id": trace_id,
        "result_id": res_id,
        "verdict": verdict,
        "synthetic": synthetic,
        "coverage_note": cov_note,
        "issues": issues,
        "witness": witness,
        "warnings": ["synthetic_trace_cannot_establish_live_behavior"] if synthetic else [],
    }


# ── Read-only Specular Artifact Import (Section 3.2 & 8) ───────────────────


_SPECULAR_ARTIFACTS = {
    "modeling-brief.md": "brief_proposal",
    "spec/brief-coverage.md": "brief_coverage",
    "spec/base.tla": "external_tla",
    "spec/MC.tla": "external_tla",
    "spec/MC.cfg": "external_cfg",
    "spec/Trace.tla": "external_tla",
    "spec/Trace.cfg": "external_cfg",
    "spec/Update.tla": "external_tla",
    "spec/Update.cfg": "external_cfg",
    "spec/instrumentation-spec.md": "instrumentation_map",
    "harness/trace-coverage.md": "reported_trace_coverage",
    "ci-result.json": "ci_result",
    "ci-verdict.json": "ci_verdict",
}
_COV_LINE_RE = re.compile(r"Real coverage:\s*\d+\s*/\s*\d+[^\n]*")
_SRC_REF_RE = re.compile(r"`([A-Za-z0-9_./-]+\.py)(?::(\d+)|::([A-Za-z0-9_.]+))?`")


def import_specular_dir(
    store: V2Store,
    scope: Scope,
    specular_dir: Path,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Read-only import of an existing Specular output directory without installing Specular.

    Enforces Section 3.2 & 8:
    - Refuses symlinks or paths escaping `specular_dir`.
    - Never runs any imported script (e.g. `harness/run.sh`).
    - Registers external TLA+/CFG as externally owned (never round-tripped through IR).
    - Re-import is idempotent.
    """
    root_dir = Path(specular_dir).expanduser().resolve()
    if not root_dir.is_dir():
        raise ValueError(f"Specular directory not found: {root_dir}")

    repo_root = Path(scope.worktree)
    discovered: list[dict[str, Any]] = []
    rejected_escapes: list[str] = []
    resolved_anchors: list[dict[str, Any]] = []
    reported_coverage: Optional[str] = None
    ci_summary: dict[str, Any] = {}

    for rel, atype in _SPECULAR_ARTIFACTS.items():
        cand = root_dir / rel
        if not cand.exists() and not cand.is_symlink():
            continue
        # Security: strictly refuse symlinks or any path escaping root_dir!
        if cand.is_symlink():
            rejected_escapes.append(rel)
            continue
        try:
            real = cand.resolve()
            real.relative_to(root_dir)
        except ValueError:
            rejected_escapes.append(rel)
            continue
        if not real.is_file():
            continue

        text = real.read_text(encoding="utf-8", errors="replace")
        digest = sha256_text(text)
        meta: dict[str, Any] = {"externally_owned": True, "size_bytes": len(text.encode("utf-8"))}

        if atype == "reported_trace_coverage":
            m = _COV_LINE_RE.search(text)
            if m:
                reported_coverage = m.group(0).strip()
                meta["headline"] = reported_coverage
        elif atype == "instrumentation_map":
            for m in _SRC_REF_RE.finditer(text):
                src_path = m.group(1)
                norm = gitmeta.normalize_rel_path(src_path, repo_root)
                exists = bool(norm and (repo_root / norm).is_file())
                resolved_anchors.append({
                    "ref": src_path,
                    "resolved": norm if exists else None,
                    "status": "resolved" if exists else "missing_in_current_source",
                })
            meta["source_anchors"] = resolved_anchors
        elif atype in ("ci_result", "ci_verdict"):
            try:
                parsed = json.loads(text)
                if isinstance(parsed, dict):
                    meta["parsed"] = {
                        "verdict": parsed.get("verdict"),
                        "run_id": parsed.get("run_id"),
                        "source_commit": parsed.get("source_commit"),
                        "limitations": parsed.get("limitations") or parsed.get("validation_limits") or [],
                        "note": "External CI report does not independently prove every local claim.",
                    }
                    ci_summary[atype] = meta["parsed"]
            except json.JSONDecodeError:
                meta["parse_error"] = True

        discovered.append({
            "rel_path": rel,
            "artifact_type": atype,
            "digest": digest,
            "meta": meta,
        })

    if rejected_escapes:
        raise ValueError(f"Refused symlink or escaping artifact path(s) in Specular dir: {rejected_escapes}")

    if dry_run:
        return {
            "dry_run": True,
            "root_dir": str(root_dir),
            "artifacts": discovered,
            "reported_trace_coverage": reported_coverage,
            "ci_summary": ci_summary,
            "scripts_executed": 0,
        }

    imported_new = 0
    updated = 0
    ts = now_ms()
    with store.transaction():
        for art in discovered:
            ex = store.conn.execute(
                "SELECT id, digest FROM external_artifact "
                "WHERE scope_id = ? AND source_kind = 'specular' AND root_dir = ? AND rel_path = ?",
                (scope.id, str(root_dir), art["rel_path"]),
            ).fetchone()
            if ex is None:
                store.conn.execute(
                    "INSERT INTO external_artifact(id, scope_id, source_kind, root_dir, rel_path, "
                    "artifact_type, digest, meta_json, imported_at) VALUES (?, ?, 'specular', ?, ?, ?, ?, ?, ?)",
                    (
                        new_id("ext_"),
                        scope.id,
                        str(root_dir),
                        art["rel_path"],
                        art["artifact_type"],
                        art["digest"],
                        canonical_json(art["meta"]),
                        ts,
                    ),
                )
                imported_new += 1
            elif ex["digest"] != art["digest"]:
                store.conn.execute(
                    "UPDATE external_artifact SET digest = ?, meta_json = ?, imported_at = ? WHERE id = ?",
                    (art["digest"], canonical_json(art["meta"]), ts, ex["id"]),
                )
                updated += 1

        # Index modeling-brief.md as a candidate proposal (never auto-active user policy!)
        brief = next((a for a in discovered if a["rel_path"] == "modeling-brief.md"), None)
        if brief is not None:
            brief_text = (root_dir / "modeling-brief.md").read_text(encoding="utf-8", errors="replace").strip()
            cid = f"specular.brief.{sha256_text(str(root_dir))[:10]}"
            ev_id = f"ev_spec_{brief['digest'][:16]}"
            store.conn.execute(
                "INSERT OR IGNORE INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
                "VALUES (?, 'history', ?, ?, ?, ?)",
                (ev_id, f"specular:{root_dir.name}/modeling-brief.md", brief["digest"], brief_text[:240], ts),
            )
            exists_claim = store.conn.execute("SELECT 1 FROM claim WHERE id = ? AND version = 1", (cid,)).fetchone()
            if exists_claim is None:
                store.conn.execute(
                    "INSERT INTO claim(id, version, kind, wording, predicate_json, conditions_json, "
                    "authority, prior_version, created_at) VALUES (?, 1, 'observation', ?, NULL, ?, 'inferred', NULL, ?)",
                    (
                        cid,
                        f"Imported Specular modeling brief ({root_dir.name}): {brief_text.splitlines()[0][:180]}",
                        canonical_json({
                            "scope": f"external specular import: {root_dir.name}",
                            "exception": None,
                            "externally_owned": True,
                            "reported_trace_coverage": reported_coverage,
                            "ci_summary": ci_summary,
                        }),
                        ts,
                    ),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO support(claim_id, version, evidence_id, relation) VALUES (?, 1, ?, 'supports')",
                    (cid, ev_id),
                )
            # Ensure candidate claim is registered in THIS scope even if imported on another branch earlier
            store.conn.execute(
                "INSERT OR IGNORE INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, 1, 'candidate', 0)",
                (scope.id, cid),
            )

    return {
        "dry_run": False,
        "root_dir": str(root_dir),
        "artifacts_count": len(discovered),
        "imported_new": imported_new,
        "updated": updated,
        "reported_trace_coverage": reported_coverage,
        "source_anchors": resolved_anchors,
        "ci_summary": ci_summary,
        "scripts_executed": 0,
    }


def _worker_main() -> int:
    """Entry point for the short-lived detached worker process (exits after idle_seconds)."""
    import argparse

    p = argparse.ArgumentParser()
    p.add_argument("--db", required=True)
    p.add_argument("--scope-id", required=True)
    p.add_argument("--idle-seconds", type=int, default=config.DEFAULT_IDLE_WORKER_SECONDS)
    p.add_argument("--java-path", default=None)
    p.add_argument("--tla-jar", default=None)
    p.add_argument("--max-heap-mb", type=int, default=None)
    p.add_argument("--worker-seconds", type=int, default=None)
    p.add_argument("--repo-hour-seconds", type=int, default=None)
    args = p.parse_args()

    settings = config.load_settings(
        java_path=args.java_path,
        tla_jar=args.tla_jar,
        max_heap_mb=args.max_heap_mb,
        worker_job_seconds=args.worker_seconds,
        repo_hour_seconds=args.repo_hour_seconds,
    )
    idle_deadline = time.monotonic() + max(1, args.idle_seconds)
    with V2Store(Path(args.db)) as store:
        while time.monotonic() < idle_deadline:
            job = lease_next_job(store, args.scope_id, settings)
            if job is None:
                # If budget paused all jobs, exit promptly rather than spinning
                queued = store.conn.execute(
                    "SELECT COUNT(*) FROM job WHERE scope_id = ? AND state = 'queued'",
                    (args.scope_id,),
                ).fetchone()[0]
                if queued == 0:
                    time.sleep(0.25)
                continue
            execute_leased_job(store, job, settings)
            idle_deadline = time.monotonic() + max(1, args.idle_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main())
