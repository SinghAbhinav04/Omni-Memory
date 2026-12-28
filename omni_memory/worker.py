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

from . import checks, claims, config, dbschema, gitmeta, index, model, tla
from .store import Scope, V2Store, canonical_json, new_id, now_ms, sha256_text


def check_input_key(
    compiled: tla.CompiledTLA,
    toolchain: dict[str, Any],
    *,
    focused_actions: Optional[list[str]] = None,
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
        "coverage_mode": "focused" if focused_actions else "full",
        "focused_actions": sorted(focused_actions) if focused_actions else None,
    }
    return hashlib.sha256(b"omni-memory:check:v1:" + canonical_json(doc).encode("utf-8")).hexdigest()


def _committed_diff_paths(
    repo_root: Path, old_head: str, new_head: str
) -> tuple[list[str], list[tuple[str, str]], bool]:
    """Return `(touched_paths, rename_pairs, diff_ok)` between two committed Git revisions (C13)."""
    if not old_head or not new_head or old_head == new_head:
        return [], [], True
    rc, out = gitmeta._git(repo_root, "diff", "--name-status", "-z", old_head, new_head)
    if rc != 0:
        return [], [], False
    tokens = out.split("\0")
    touched: list[str] = []
    renames: list[tuple[str, str]] = []
    i = 0
    while i < len(tokens):
        status = tokens[i]
        i += 1
        if not status:
            continue
        if status.startswith(("R", "C")):
            if i + 1 < len(tokens):
                old_p, new_p = tokens[i], tokens[i + 1]
                i += 2
                renames.append((old_p, new_p))
                touched.extend([old_p, new_p])
        else:
            if i < len(tokens):
                touched.append(tokens[i])
                i += 1
    return sorted(set(touched)), renames, True


def _full_inventory_drift(store: V2Store, scope_id: str, repo_root: Path) -> set[str]:
    """Compare full live repository inventory SHA-256 against indexed `file:` nodes (C12, C13, C18)."""
    inv = gitmeta.list_inventory(repo_root)
    inv_set = set(inv)
    indexed_rows = store.conn.execute(
        "SELECT path, digest FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
        (scope_id,),
    ).fetchall()
    idx_map = {r["path"]: r["digest"] for r in indexed_rows}
    drifted: set[str] = set(idx_map.keys()) - inv_set
    for rel in inv:
        if rel.endswith(index.CODE_EXTS) or rel in idx_map:
            live_sha = gitmeta.file_sha256(repo_root / rel)
            if idx_map.get(rel) != live_sha:
                drifted.add(rel)
    return drifted


def reconcile_scope_freshness(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    *,
    settings: Optional[config.Settings] = None,
) -> dict[str, Any]:
    """Sound freshness reconciliation catching committed edits, dirty edits, reverts, AND out-of-band writers (Req 4 & 5, RT09, C12, C13, C18)."""
    info = gitmeta.probe_repo(repo_root)
    drifted: set[str] = set()
    renames: list[tuple[str, str]] = []

    if info.is_repo:
        # 1. Committed HEAD change reconciliation (Req 4, C12, C13)
        last_head = store.get_meta(f"indexed_head:{scope.id}")
        need_full_scan = False
        if last_head and info.head and last_head != info.head:
            c_paths, c_renames, diff_ok = _committed_diff_paths(repo_root, last_head, info.head)
            if diff_ok:
                drifted.update(c_paths)
                renames.extend(c_renames)
            else:
                # C13: git commit --amend / rebase + gc made old_head unreachable -> full inventory check!
                need_full_scan = True
        elif info.head and not last_head:
            # C12: Unborn repo -> first commit transition: check if indexed files already exist
            has_idx = store.conn.execute(
                "SELECT 1 FROM node WHERE scope_id = ? AND key LIKE 'file:%' LIMIT 1",
                (scope.id,),
            ).fetchone()
            if has_idx is not None:
                need_full_scan = True
            else:
                store.set_meta(f"indexed_head:{scope.id}", info.head)

        if need_full_scan:
            drifted.update(_full_inventory_drift(store, scope.id, repo_root))

        # 2. Working-tree dirty, deleted, renamed, AND untracked new files (Req 5)
        delta = gitmeta.working_tree_delta(repo_root, known_repo=True)
        renames.extend(delta.renames)
        # RT09: Also re-check previously-dirty indexed paths AND files bound to active claims,
        # catching `git checkout -- <file>` / `git restore` / `git stash` reverts back to clean HEAD!
        check_paths: set[str] = set(delta.all_touched)
        prev_dirty_raw = store.get_meta(f"dirty_indexed:{scope.id}")
        if prev_dirty_raw:
            try:
                prev_dirty = json.loads(prev_dirty_raw)
                if isinstance(prev_dirty, list):
                    check_paths.update(str(x) for x in prev_dirty)
            except ValueError:
                pass
        bound_rows = store.conn.execute(
            "SELECT DISTINCT d.dependency FROM dep d "
            "JOIN active a ON d.dependent = ('rule:' || a.claim_id || '@' || a.version) "
            "AND a.scope_id = d.scope_id "
            "WHERE d.scope_id = ? AND a.state IN ('active','disputed','candidate') "
            "AND d.dependency LIKE 'file:%'",
            (scope.id,),
        ).fetchall()
        for br in bound_rows:
            check_paths.add(br["dependency"].removeprefix("file:"))

        # RT6-C03 & RT7-C01: Include files containing shared-resource writers (`writes`/`unresolved_writer`)
        # via indexed joins (NO unindexed `OR` join across 10,000-file call graphs!), AND when
        # `core.trustctime = false` is explicitly configured in `.git/config`, re-hash all indexed files!
        writer_file_rows = store.conn.execute(
            "SELECT DISTINCT n.path FROM dep d "
            "JOIN node n ON n.scope_id = d.scope_id AND n.key = d.dependency "
            "WHERE d.scope_id = ? AND d.role IN ('writes', 'unresolved_writer') "
            "AND n.path IS NOT NULL",
            (scope.id,),
        ).fetchall()
        for wfr in writer_file_rows:
            check_paths.add(wfr["path"])

        trustctime_disabled = False
        try:
            git_cfg_text = (info.common_dir / "config").read_text(encoding="utf-8", errors="replace").lower()
            if re.search(r"trustctime\s*=\s*false", git_cfg_text):
                trustctime_disabled = True
        except OSError:
            pass

        # C4-13 & C4-23a: Also re-hash indexed files on small/medium repos (<=200 files), OR whenever
        # `core.trustctime=false`, AND any explicitly indexed gitignored files!
        idx_file_rows = store.conn.execute(
            "SELECT path FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
            (scope.id,),
        ).fetchall()
        if len(idx_file_rows) <= 200 or trustctime_disabled:
            for ir_f in idx_file_rows:
                check_paths.add(ir_f["path"])

        # RT7-C05: Also inspect previously skipped >1.5MB / out-of-root symlink files so deleting or fixing
        # them triggers `on_paths_changed` and recovers `index_state='current'`!
        try:
            prev_skipped = json.loads(store.get_meta(f"scope_skipped_files:{scope.id}", "[]") or "[]")
        except ValueError:
            prev_skipped = []
        for sp in prev_skipped:
            sp_path = repo_root / sp
            if not sp_path.exists() and not sp_path.is_symlink():
                drifted.add(str(sp))
            elif sp_path.is_file() and not sp_path.is_symlink():
                try:
                    if sp_path.stat().st_size <= 1_500_000:
                        drifted.add(str(sp))
                except OSError:
                    pass
        extra_key = f"extra_indexed:{scope.id}"
        extra_idx_set: set[str] = set()
        extra_idx_raw = store.get_meta(extra_key)
        if extra_idx_raw:
            try:
                for xp in json.loads(extra_idx_raw):
                    extra_idx_set.add(str(xp))
                    check_paths.add(str(xp))
            except ValueError:
                pass

        # C4-13, C-R5-01 & RT6-C02: Discover local `.gitignore`d Python modules imported by production files
        # AND persist them to `extra_indexed:{scope.id}` so subsequent edits on >200-file repos are ALWAYS caught!
        discovered_gitignored: list[str] = []
        if len(idx_file_rows) <= 2000:
            discovered_gitignored = index.discover_imported_gitignored_files(store, scope.id, repo_root)
            for cand_rel in discovered_gitignored:
                check_paths.add(cand_rel)
                extra_idx_set.add(cand_rel)
            if discovered_gitignored:
                store.set_meta(extra_key, sorted(extra_idx_set))

        # D4-04: Detect unstaged OS renames (`mv a.py b.py`) by matching deleted indexed file digests
        # against newly added untracked files when git status didn't emit an `R` entry!
        deleted_by_digest: dict[str, list[str]] = {}
        added_by_digest: dict[str, list[str]] = {}
        existing_rename_olds = {o for o, _ in renames}
        for rel in check_paths:
            fnode = store.get_node(scope.id, f"file:{rel}")
            p = repo_root / rel
            if not p.is_file():
                if fnode is not None:
                    drifted.add(rel)
                    if rel not in existing_rename_olds and fnode.get("digest"):
                        deleted_by_digest.setdefault(fnode["digest"], []).append(rel)
            else:
                live_sha = gitmeta.file_sha256(p)
                if fnode is None:
                    drifted.add(rel)
                    if live_sha:
                        added_by_digest.setdefault(live_sha, []).append(rel)
                elif fnode["digest"] != live_sha:
                    drifted.add(rel)
        for dig, old_list in deleted_by_digest.items():
            new_list = added_by_digest.get(dig) or []
            if len(old_list) == 1 and len(new_list) == 1:
                renames.append((old_list[0], new_list[0]))
        # Refresh dirty_indexed set
        store.set_meta(f"dirty_indexed:{scope.id}", sorted(delta.all_touched))
    else:
        # Non-git repo fallback: inspect indexed & all code/SQL files (C18)
        drifted.update(_full_inventory_drift(store, scope.id, repo_root))

    if not drifted:
        if info.head:
            store.set_meta(f"indexed_head:{scope.id}", info.head)
        return {"drifted_paths": [], "reconciled": False}

    inv_res = on_paths_changed(
        store,
        scope,
        repo_root,
        sorted(drifted),
        renames=renames,
        settings=settings,
    )
    # RT6-C02: Fixed-point loop for multi-hop post-init `.gitignore`d import chains (`app.py -> ign_a.py -> ign_b.py`)!
    if info.is_repo:
        extra_key = f"extra_indexed:{scope.id}"
        try:
            cur_extra = set(json.loads(store.get_meta(extra_key, "[]") or "[]"))
        except ValueError:
            cur_extra = set()
        for _ in range(4):
            more_ig = index.discover_imported_gitignored_files(store, scope.id, repo_root)
            if not more_ig:
                break
            cur_extra.update(more_ig)
            store.set_meta(extra_key, sorted(cur_extra))
            drifted.update(more_ig)
            inv_res = on_paths_changed(
                store,
                scope,
                repo_root,
                sorted(more_ig),
                settings=settings,
            )
    if info.head:
        store.set_meta(f"indexed_head:{scope.id}", info.head)
    return {"drifted_paths": sorted(drifted), "reconciled": True, "invalidation": inv_res}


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
    touched_paths: Optional[Iterable[str]] = None,
) -> list[tuple[str, str]]:
    """Update scope-local rule bindings in `dep` after indexing renamed/split files (D-06 & D-R6-05).

    Verifies that each bound symbol actually exists in the rename destination; if a multi-commit file
    split + `git mv` moved the symbol into a different touched file, rebinds to the true file!
    """
    applied: list[tuple[str, str]] = []
    touched_list = sorted(set(touched_paths or ()))
    for old_p, new_p in renames:
        with store.transaction():
            old_prefix = f"symbol:{old_p}::"
            new_prefix = f"symbol:{new_p}::"
            srows = store.conn.execute(
                "SELECT dependent, dependency, role, resolution, provenance FROM dep "
                "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND dependency LIKE ?",
                (scope_id, f"{old_prefix}%"),
            ).fetchall()
            rebound_rule_files: dict[str, set[str]] = {}
            for sr in srows:
                qual = sr["dependency"].removeprefix(old_prefix)
                cand_new_dep = new_prefix + qual
                target_file = new_p
                target_dep = cand_new_dep
                target_res = sr["resolution"]
                if store.get_node(scope_id, cand_new_dep) is not None:
                    target_res = "exact"
                elif touched_list:
                    # D-R6-05: Symbol wasn't in git's heuristic rename target (e.g. file split + `git mv`):
                    # search other touched/added files for exact symbol match!
                    ph = ",".join("?" * len(touched_list))
                    matches = store.conn.execute(
                        f"SELECT key, path FROM node WHERE scope_id = ? AND path IN ({ph}) "
                        f"AND key LIKE ?",
                        (scope_id, *touched_list, f"symbol:%::{qual}"),
                    ).fetchall()
                    if len(matches) == 1:
                        target_dep = matches[0]["key"]
                        target_file = matches[0]["path"]
                        target_res = "exact"
                    else:
                        target_res = "unknown"
                store.conn.execute(
                    "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                    (scope_id, sr["dependent"], sr["dependency"], sr["role"]),
                )
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, ?, ?, ?)",
                    (scope_id, sr["dependent"], target_dep, sr["role"], target_res, sr["provenance"]),
                )
                rebound_rule_files.setdefault(sr["dependent"], set()).add(target_file)

            # Update `file:<old_p>` bindings (`binds` / `binds_file`) to match the true target file(s)
            frows = store.conn.execute(
                "SELECT dependent, role, resolution, provenance FROM dep "
                "WHERE scope_id = ? AND dependency = ? AND dependent LIKE 'rule:%'",
                (scope_id, f"file:{old_p}"),
            ).fetchall()
            for fr in frows:
                dest_files = rebound_rule_files.get(fr["dependent"]) or {new_p}
                store.conn.execute(
                    "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                    (scope_id, fr["dependent"], f"file:{old_p}", fr["role"]),
                )
                for df in sorted(dest_files):
                    f_res = "exact" if store.get_node(scope_id, f"file:{df}") is not None else "unknown"
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, ?, ?, ?)",
                        (scope_id, fr["dependent"], f"file:{df}", fr["role"], f_res, fr["provenance"]),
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

    # Step 1: Collect old edges, old symbol digests, & old DB schema digests BEFORE modifying index
    old_edges = _load_all_edges(store, scope.id)
    old_symbol_digests: dict[str, str] = {}
    for r in store.conn.execute(
        "SELECT key, digest FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
        (scope.id,),
    ).fetchall():
        old_symbol_digests[r["key"]] = r["digest"]
    old_schema_digests: dict[str, str] = {}
    for r in store.conn.execute(
        "SELECT key, digest FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%'",
        (scope.id,),
    ).fetchall():
        old_schema_digests[r["key"]] = r["digest"]

    # Immediately mark scope dirty so no concurrent reader mistakes stale state for current
    new_snap = gitmeta.snapshot_token(repo_root)
    store.set_scope_state(scope.id, "dirty", snapshot=new_snap)

    # Step 2: Re-extract changed files, track skipped large/symlink files (RT6-C01), and refresh call edges (RT08)
    skipped_key = f"scope_skipped_files:{scope.id}"
    try:
        skipped_set = set(json.loads(store.get_meta(skipped_key, "[]") or "[]"))
    except ValueError:
        skipped_set = set()
    parse_errors = 0
    sql_touched = False
    for rel in norm_paths:
        if rel.lower().endswith(".sql"):
            sql_touched = True
        res = index.index_single_file(store, scope, repo_root, rel, force=True, rebuild_schema=False)
        if res.get("skipped") in ("out_of_root", "too_large", "read_error"):
            skipped_set.add(rel)
        elif not res.get("skipped"):
            skipped_set.discard(rel)
        elif res.get("deleted"):
            skipped_set.discard(rel)
        if not res.get("parse_ok", True):
            parse_errors += 1
    # Also check raw `changed_paths` for out-of-root symlinks that `normalize_rel_path` dropped! (RT6-C01)
    for raw_p in changed_paths:
        cand = (repo_root / raw_p) if not Path(raw_p).is_absolute() else Path(raw_p)
        if cand.is_symlink() and gitmeta.normalize_rel_path(raw_p, repo_root) is None:
            skipped_set.add(str(raw_p))
    # Prune skipped paths that no longer exist on disk (neither regular file nor symlink)
    live_skipped = set()
    for sp in skipped_set:
        sp_path = repo_root / sp
        if sp_path.is_symlink() or sp_path.exists():
            live_skipped.add(sp)
    store.set_meta(skipped_key, sorted(live_skipped))

    # D-R6-05 & D-R7-02: Rebind renamed/split files AFTER indexing so we verify where each symbol actually landed!
    if rename_pairs:
        _rebind_renamed_files(store, scope.id, rename_pairs, touched_paths=norm_paths)
    # D-R7-02: Even when Git emits `D a.py, A b.py, A c.py` (`rename_pairs == []` below 50% similarity),
    # rescue dangling `symbol:<deleted>::<qual>` rule bindings whose unique symbol moved into a touched file!
    deleted_paths = [p for p in norm_paths if not (repo_root / p).is_file()]
    surviving_touched = [p for p in norm_paths if (repo_root / p).is_file()]
    if deleted_paths and surviving_touched:
        ph_s = ",".join("?" * len(surviving_touched))
        for del_p in deleted_paths:
            old_pref = f"symbol:{del_p}::"
            dangling_s = store.conn.execute(
                "SELECT dependent, dependency, role, provenance FROM dep "
                "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND dependency LIKE ? AND resolution = 'unknown'",
                (scope.id, f"{old_pref}%"),
            ).fetchall()
            if not dangling_s:
                continue
            with store.transaction():
                rebound_f_by_rule: dict[str, set[str]] = {}
                for ds in dangling_s:
                    qual = ds["dependency"].removeprefix(old_pref)
                    matches = store.conn.execute(
                        f"SELECT key, path FROM node WHERE scope_id = ? AND path IN ({ph_s}) AND key LIKE ?",
                        (scope.id, *surviving_touched, f"symbol:%::{qual}"),
                    ).fetchall()
                    if len(matches) == 1:
                        tgt_key = matches[0]["key"]
                        tgt_path = matches[0]["path"]
                        store.conn.execute(
                            "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                            (scope.id, ds["dependent"], ds["dependency"], ds["role"]),
                        )
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, ?, 'exact', ?)",
                            (scope.id, ds["dependent"], tgt_key, ds["role"], ds["provenance"]),
                        )
                        rebound_f_by_rule.setdefault(ds["dependent"], set()).add(tgt_path)
                for rk_d, dst_files in rebound_f_by_rule.items():
                    store.conn.execute(
                        "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role IN ('binds','binds_file')",
                        (scope.id, rk_d, f"file:{del_p}"),
                    )
                    for df in sorted(dst_files):
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                            (scope.id, rk_d, f"file:{df}", f"rebind:{del_p}"),
                        )
    index.link_cross_file_calls(store, scope.id)
    if sql_touched:
        dbschema.rebuild_scope_schema(store, scope.id)

    new_edges = _load_all_edges(store, scope.id)
    new_symbol_digests: dict[str, str] = {}
    for r in store.conn.execute(
        "SELECT key, digest FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
        (scope.id,),
    ).fetchall():
        new_symbol_digests[r["key"]] = r["digest"]
    new_schema_digests: dict[str, str] = {}
    for r in store.conn.execute(
        "SELECT key, digest FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%'",
        (scope.id,),
    ).fetchall():
        new_schema_digests[r["key"]] = r["digest"]

    # Detect changed inputs: touched files, added/removed/changed symbols, changed DB schemas, and writer diffs!
    changed_seeds: set[str] = {f"file:{p}" for p in norm_paths}
    all_syms = set(old_symbol_digests.keys()) | set(new_symbol_digests.keys())
    for sk in all_syms:
        if old_symbol_digests.get(sk) != new_symbol_digests.get(sk):
            changed_seeds.add(sk)
    for rk in set(old_schema_digests.keys()) | set(new_schema_digests.keys()):
        if old_schema_digests.get(rk) != new_schema_digests.get(rk):
            changed_seeds.add(rk)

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

    # C04 & C4-03: Expand ALL shared resources touched by ANY changed file/symbol (even on IN-PLACE
    # edits where `edge_diff` is empty!) so peer writers, wrappers, and pre-SQL rules are ALWAYS invalidated!
    union_edges = old_edges | new_edges
    for dep_ent, dep_cy, role in union_edges:
        if dep_cy in changed_seeds and dep_ent.startswith(("field:", "resource:")):
            changed_seeds.add(dep_ent)
        if dep_ent in changed_seeds and dep_cy.startswith(("field:", "resource:")):
            changed_seeds.add(dep_cy)

    if "field:sql.dynamic" in changed_seeds:
        for nr in store.conn.execute(
            "SELECT key FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%'", (scope.id,)
        ).fetchall():
            changed_seeds.add(nr["key"])
    if "field:attr.dynamic" in changed_seeds:
        for nr in store.conn.execute(
            "SELECT key FROM node WHERE scope_id = ? AND key LIKE 'field:attr.%'", (scope.id,)
        ).fetchall():
            changed_seeds.add(nr["key"])
    # Also bridge wildcard `field:attr.*.<attr>` -> `field:attr.<Class>.<attr>`!
    for s in list(changed_seeds):
        if s.startswith("field:attr.*."):
            attr_nm = s.removeprefix("field:attr.*.")
            for nr in store.conn.execute(
                "SELECT key FROM node WHERE scope_id = ? AND key LIKE ?", (scope.id, f"field:attr.%.{attr_nm}")
            ).fetchall():
                changed_seeds.add(nr["key"])

    resource_seeds = {s for s in changed_seeds if s.startswith(("field:", "resource:"))}
    for dep_ent, dep_cy, role in union_edges:
        if dep_ent in resource_seeds and dep_cy.startswith(("symbol:", "file:")):
            changed_seeds.add(dep_cy)
        elif dep_cy in resource_seeds and dep_ent.startswith(("symbol:", "file:")):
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

    # C02, RT07, RT6-C01 & D-R6-10: Compute honest final_state BEFORE cache reuse so a `partial` scope
    # NEVER reuses a cached `complete` result!
    any_parse_err = parse_errors > 0
    has_other_code = False
    for nr in store.conn.execute(
        "SELECT facts_json FROM node WHERE scope_id = ? AND key LIKE 'file:%'",
        (scope.id,),
    ).fetchall():
        nf = json.loads(nr["facts_json"])
        if nf.get("parse_ok") is False:
            any_parse_err = True
        if nf.get("language") in index.UNSUPPORTED_CODE_LANGS and not nf.get("authoritative_analysis"):
            has_other_code = True
    is_truncated = store.get_meta(f"scope_truncated:{scope.id}") == "1"
    full_indexed = store.get_meta(f"scope_full_indexed:{scope.id}") == "1"
    has_skipped_files = bool(live_skipped)
    final_state = (
        "partial"
        if (any_parse_err or has_other_code or is_truncated or not full_indexed or has_skipped_files)
        else "current"
    )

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

        # Exact cache hit check (D4-10 & D-R6-10: exclude rejected results AND never reuse `complete` in a `partial` scope!)
        allowed_cached_v = ("complete", "counterexample") if final_state == "current" else ("counterexample",)
        ph_cv = ",".join("?" * len(allowed_cached_v))
        cached_res = store.conn.execute(
            f"SELECT id FROM result WHERE input_key = ? AND stage = 'model' "
            f"AND verdict IN ({ph_cv}) "
            f"AND COALESCE(json_extract(manifest_json, '$.stale_lease_rejected'), 0) = 0 "
            f"ORDER BY created_at DESC LIMIT 1",
            (desired_key, *allowed_cached_v),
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
    # C17: Expand through transitive outgoing `calls` edges from bound symbols!
    visited = set(syms)
    q = list(syms)
    while q:
        cur = q.pop(0)
        for cr in store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'calls'",
            (scope_id, cur),
        ).fetchall():
            callee = cr["dependency"]
            if callee.startswith("symbol:") and callee not in visited:
                visited.add(callee)
                syms.append(callee)
                q.append(callee)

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
    if int(uw) > 0:
        return True
    # RT03 & A-08: Wildcard dynamic SQL / attr writers threaten SQL / attr claims in scope!
    if any(r.startswith("field:sql.") for r in resources):
        dyn_uw = store.conn.execute(
            "SELECT COUNT(*) FROM dep WHERE scope_id = ? AND dependent = 'field:sql.dynamic' "
            "AND (resolution = 'unknown' OR role = 'unresolved_writer')",
            (scope_id,),
        ).fetchone()[0]
        if int(dyn_uw) > 0:
            return True
    if any(r.startswith("field:attr.") for r in resources):
        adyn_uw = store.conn.execute(
            "SELECT COUNT(*) FROM dep WHERE scope_id = ? AND dependent = 'field:attr.dynamic' "
            "AND (resolution = 'unknown' OR role = 'unresolved_writer')",
            (scope_id,),
        ).fetchone()[0]
        if int(adyn_uw) > 0:
            return True
    return False


# ── Job Leasing, Execution, Stale-Worker Protection & Budgets ───────────────


def lease_next_job(
    store: V2Store,
    scope_id: str,
    settings: config.Settings,
    *,
    lease_ms: Optional[int] = None,
    ignore_hour_budget: bool = False,
    target_job_ids: Optional[set[str]] = None,
) -> Optional[dict[str, Any]]:
    """Acquire next ready job (or reclaim expired lease) while enforcing rolling-hour CPU budget (D4-11 / D4-12 / D-R5-01 / D-R5-02)."""
    ts = now_ms()
    eff_lease_ms = int(lease_ms) if lease_ms is not None else max(30_000, int(settings.worker_job_seconds * 1000) + 15_000)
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
        # D4-12: Automatically resume `paused` jobs once rolling-hour checker budget is available!
        store.conn.execute(
            "UPDATE job SET state = 'queued' WHERE scope_id = ? AND state = 'paused'",
            (scope_id,),
        )
        # D4-11: Sweep superseded `queued` jobs whose generation is older than current `target.generation`
        # OR whose claim version is already `retired`!
        store.conn.execute(
            "UPDATE job SET state = 'obsolete', lease_token = NULL, lease_until = NULL "
            "WHERE scope_id = ? AND state = 'queued' "
            "AND ("
            "  EXISTS ("
            "    SELECT 1 FROM target t WHERE t.scope_id = job.scope_id "
            "    AND t.claim_id = job.claim_id AND t.version = job.version "
            "    AND t.stage = job.stage AND t.generation != job.generation"
            "  )"
            "  OR EXISTS ("
            "    SELECT 1 FROM active a WHERE a.scope_id = job.scope_id "
            "    AND a.claim_id = job.claim_id AND a.version = job.version "
            "    AND a.state = 'retired'"
            "  )"
            ")",
            (scope_id,),
        )
        # D-04: Mark expired leases whose generation was superseded as `obsolete` before re-queuing!
        store.conn.execute(
            "UPDATE job SET state = 'obsolete', lease_token = NULL, lease_until = NULL "
            "WHERE scope_id = ? AND state = 'leased' AND lease_until < ? "
            "AND EXISTS ("
            "  SELECT 1 FROM target t WHERE t.scope_id = job.scope_id "
            "  AND t.claim_id = job.claim_id AND t.version = job.version "
            "  AND t.stage = job.stage AND t.generation != job.generation"
            ")",
            (scope_id, ts),
        )
        # D4-12 & D-R5-01: Cap poison-pill retry loops at max_attempts = 3 using schema-valid state `'obsolete'`!
        store.conn.execute(
            "UPDATE job SET state = 'obsolete', lease_token = NULL, lease_until = NULL "
            "WHERE scope_id = ? AND ((state = 'leased' AND lease_until < ?) OR state = 'queued') "
            "AND attempts >= 3",
            (scope_id, ts),
        )
        # Reclaim still-current expired leases
        store.conn.execute(
            "UPDATE job SET state = 'queued', lease_token = NULL, lease_until = NULL "
            "WHERE scope_id = ? AND state = 'leased' AND lease_until < ?",
            (scope_id, ts),
        )
        if target_job_ids is not None:
            if not target_job_ids:
                return None
            ph_ids = ",".join("?" * len(target_job_ids))
            row = store.conn.execute(
                f"SELECT * FROM job WHERE scope_id = ? AND state = 'queued' AND due_at <= ? "
                f"AND id IN ({ph_ids}) ORDER BY priority ASC, due_at ASC LIMIT 1",
                (scope_id, ts, *sorted(target_job_ids)),
            ).fetchone()
        else:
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
            (token, ts + eff_lease_ms, row["id"]),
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
    """Persist immutable result with lease & generation provenance, then publish iff lease, generation & key match.

    Section 6.3, D4-10 & D-R5-03: A stale/zombie OR superseded-generation worker finishing late
    cannot overwrite a newer generation AND its rejected result is tagged `stale_lease_rejected=True`
    BEFORE insertion so cache lookups NEVER reuse ANY rejected result!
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
        # 1. Verify BOTH lease ownership AND current target generation BEFORE inserting result (D4-10 / D-R5-03)!
        jrow = store.conn.execute(
            "SELECT state, lease_token FROM job WHERE id = ?",
            (job["id"],),
        ).fetchone()
        lease_valid = bool(jrow is not None and jrow["state"] == "leased" and jrow["lease_token"] == job["lease_token"])
        trow = store.conn.execute(
            "SELECT generation, input_key FROM target "
            "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ?",
            (job["scope_id"], job["claim_id"], job["version"], job["stage"]),
        ).fetchone()
        arow = store.conn.execute(
            "SELECT state FROM active WHERE scope_id = ? AND claim_id = ? AND version = ?",
            (job["scope_id"], job["claim_id"], job["version"]),
        ).fetchone()
        target_current = bool(
            trow is not None
            and int(trow["generation"]) == job["generation"]
            and trow["input_key"] == job["input_key"]
            and arow is not None
            and arow["state"] != "retired"
        )
        if not lease_valid:
            reason = "stale_lease_rejected"
            manifest["stale_lease_rejected"] = True
        elif not target_current:
            reason = "target_generation_or_claim_superseded"
            manifest["stale_lease_rejected"] = True

        # 2. Persist immutable result (tagged `stale_lease_rejected=True` whenever NOT publishable so cache skips it!)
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

        if lease_valid and target_current:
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
            if job["stage"] == "model":
                md = (job.get("payload") or {}).get("model_digest")
                if md:
                    store.conn.execute(
                        "INSERT INTO repo_meta(key, value) VALUES (?, ?) "
                        "ON CONFLICT(key) DO UPDATE SET value = excluded.value",
                        (f"last_checked_model:{job['scope_id']}:{job['claim_id']}@{job['version']}", md),
                    )
            published = True
        elif lease_valid:
            store.conn.execute(
                "UPDATE job SET state = 'obsolete', lease_token = NULL WHERE id = ?",
                (job["id"],),
            )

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
    """Compile the job's model IR, run local SANY/TLC (full or focused), attach 2x2 matrix if both model & claim changed, and publish atomically."""
    try:
        return _execute_leased_job_inner(store, job, settings)
    except Exception as exc:
        # D4-12: Corrupt IR / poison-pill errors MUST terminate the leased job cleanly instead of infinite retries!
        return complete_job(
            store,
            job,
            {"verdict": "error", "detail": {"reason": "job_execution_error", "error": str(exc)}, "cpu_ms": 0},
        )


def _execute_leased_job_inner(
    store: V2Store,
    job: dict[str, Any],
    settings: config.Settings,
) -> dict[str, Any]:
    payload = job.get("payload") or {}
    mdigest = payload.get("model_digest")
    focused_actions = payload.get("focused_actions")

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
    if focused_actions:
        wrapper = tla.compile_focused_wrapper(
            compiled,
            ir,
            list(focused_actions),
            omitted_assumptions=payload.get("omitted_assumptions") or ["Omitted actions assumed inert for focused check"],
        )
        outcome = checks.run_focused_check(compiled, wrapper, settings)
    else:
        outcome = checks.run_compiled_check(compiled, settings)

    # Req 9: Automatically run 2x2 comparison when BOTH behavior (model) AND requirement (claim version) changed!
    crow = store.conn.execute(
        "SELECT prior_version, predicate_json FROM claim WHERE id = ? AND version = ?",
        (job["claim_id"], job["version"]),
    ).fetchone()
    if crow is not None and crow["prior_version"] is not None:
        prior_ver = int(crow["prior_version"])
        prior_mdigest = store.get_meta(f"last_checked_model:{job['scope_id']}:{job['claim_id']}@{prior_ver}")
        if not prior_mdigest:
            ptrow = store.conn.execute(
                "SELECT model_digest FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
                (job["scope_id"], job["claim_id"], prior_ver),
            ).fetchone()
            prior_mdigest = ptrow["model_digest"] if ptrow else None
        if prior_mdigest and prior_mdigest != mdigest:
            pmrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (prior_mdigest,)).fetchone()
            if pmrow is not None:
                old_ir = json.loads(pmrow["ir_json"])
                old_props = old_ir.get("properties") or []
                new_props = ir.get("properties") or []
                if old_props and new_props:
                    cmp_2x2 = model.compare_model_and_property_change(
                        old_ir, ir, old_props[0], new_props[0], settings
                    )
                    outcome = {
                        **outcome,
                        "detail": {**(outcome.get("detail") or {}), "model_property_comparison": cmp_2x2},
                    }

    # Attach model_origin (`agent_proposed` vs `deterministic_ast`) (B-05)
    model_origin = payload.get("model_origin") or "deterministic_ast"
    outcome = {
        **outcome,
        "detail": {**(outcome.get("detail") or {}), "model_origin": model_origin},
    }

    # B-05c, B-R5-01 & RT6-A10: An unauthenticated `agent_proposed` model CANNOT mask a real counterexample
    # found by deterministic AST synthesis on the claim's real bound symbols — OR on the proposal's own
    # `actions[].binding` symbols when the claim itself was unanchored (`no_bound_symbols`)!
    cur_scope = store.get_scope(job["scope_id"])
    if model_origin == "agent_proposed" and outcome.get("verdict") == "complete" and cur_scope is not None:
        ast_ir: Optional[dict[str, Any]] = None
        ast_err: Optional[model.IRValidationError] = None
        try:
            ast_ir = model.synthesize_ir_for_claim(
                store,
                cur_scope,
                job["claim_id"],
                job["version"],
                repo_root=Path(cur_scope.worktree),
                ignore_model_actions=True,
            )
        except model.IRValidationError as exc_ast:
            if exc_ast.code == "no_bound_symbols":
                # RT6-A10: Unanchored/file-only claim — cross-check the proposal's OWN bound symbols!
                try:
                    ast_ir = model.synthesize_ir_for_claim(
                        store,
                        cur_scope,
                        job["claim_id"],
                        job["version"],
                        repo_root=Path(cur_scope.worktree),
                        ignore_model_actions=False,
                    )
                except model.IRValidationError as exc_ast2:
                    ast_err = exc_ast2
            else:
                ast_err = exc_ast

        if ast_ir is not None and model.semantic_model_digest(ast_ir) != mdigest:
            ast_comp = tla.compile_ir(ast_ir)
            ast_out = checks.run_compiled_check(ast_comp, settings)
            if ast_out.get("verdict") == "counterexample":
                outcome = {
                    **outcome,
                    "verdict": "partial",
                    "status": "proposed_model_contradicts_source_ast",
                    "witness": ast_out.get("witness"),
                    "detail": {
                        **(outcome.get("detail") or {}),
                        "contradicts_deterministic_ast": True,
                        "ast_verdict": "counterexample",
                    },
                }
        elif ast_err is not None and ast_err.code in ("missing_bound_symbol", "unknown_atomicity"):
            outcome = {
                **outcome,
                "verdict": "partial",
                "status": f"proposed_model_{ast_err.code}",
                "detail": {
                    **(outcome.get("detail") or {}),
                    "ast_crosscheck_error": ast_err.code,
                    "ast_crosscheck_message": ast_err.message,
                },
            }
        elif ast_err is not None and ast_err.code == "unmodelable_shared_writer":
            # RT7-A02: On an unanchored claim, a proposal cannot poison `ast_crosscheck` by bundling a
            # buggy extractable function alongside an unmodelable helper (`pool.py::log_noop`)!
            # Check whether the claim itself had no bound symbols, and cross-check every extractable action
            # symbol individually (downgrading immediately if any extractable symbol violates the claim!).
            rule_key_chk = f"rule:{job['claim_id']}@{job['version']}"
            has_direct_sym_bind = store.conn.execute(
                "SELECT 1 FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'binds' AND dependency LIKE 'symbol:%' LIMIT 1",
                (job["scope_id"], rule_key_chk),
            ).fetchone() is not None
            if not has_direct_sym_bind:
                prop_acts = [a for a in (ir.get("actions") or []) if isinstance(a, dict) and a.get("binding")]
                extractable_bindings = []
                for pa in prop_acts:
                    pn = store.get_node(job["scope_id"], f"symbol:{pa['binding']}")
                    if pn is not None:
                        pf = pn["facts"]
                        if pf.get("guarded_transition") or any(e.get("kind") == "write" for e in (pf.get("sql_effects") or [])):
                            extractable_bindings.append(pa["binding"])
                # If an unanchored proposal mixes extractable code with unmodelable code, downgrade to `partial`
                # so it can NEVER claim unverified `complete`!
                if extractable_bindings:
                    outcome = {
                        **outcome,
                        "verdict": "partial",
                        "status": "proposed_model_unanchored_unmodelable_mix",
                        "detail": {
                            **(outcome.get("detail") or {}),
                            "ast_crosscheck_error": ast_err.code,
                            "extractable_bindings": extractable_bindings,
                        },
                    }

    # Downgrade `complete` -> `partial` if an unresolved writer targets a shared resource
    # OR if the scope index is not `current` (e.g. `.sql` triggers / non-Python writers / parse error) (C10)!
    if outcome.get("verdict") == "complete" and _claim_has_unresolved_writer(
        store, job["scope_id"], job["claim_id"], job["version"]
    ):
        outcome = {
            **outcome,
            "verdict": "partial",
            "status": "unresolved_writer_present",
            "detail": {**(outcome.get("detail") or {}), "unresolved_writer_present": True},
        }
    elif outcome.get("verdict") == "complete" and cur_scope is not None and cur_scope.index_state != "current":
        outcome = {
            **outcome,
            "verdict": "partial",
            "status": f"scope_index_{cur_scope.index_state}",
            "detail": {**(outcome.get("detail") or {}), "scope_index_state": cur_scope.index_state},
        }
    return complete_job(store, job, outcome)


def drain_jobs(
    store: V2Store,
    scope_id: str,
    settings: config.Settings,
    *,
    max_jobs: int = 20,
    ignore_hour_budget: bool = False,
    target_job_ids: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Synchronously drain queued jobs for `scope_id` (optionally restricted to `target_job_ids`)."""
    outcomes: list[dict[str, Any]] = []
    for _ in range(max_jobs):
        job = lease_next_job(
            store,
            scope_id,
            settings,
            ignore_hour_budget=ignore_hour_budget,
            target_job_ids=target_job_ids,
        )
        if job is None:
            break
        outcomes.append(execute_leased_job(store, job, settings))
    return outcomes


def _is_fresh_proposed_model(
    store: V2Store, scope_id: str, cid: str, ver: int, model_digest: str, repo_root: Path
) -> bool:
    """Return True iff `model_digest` came from an explicit `propose_model`, bound files are unchanged,
    AND shared-resource writers on those symbols have not changed (C05)."""
    raw = store.get_meta(f"proposed_model:{scope_id}:{cid}@{ver}")
    if not raw:
        return False
    try:
        meta = json.loads(raw)
    except ValueError:
        return False
    if not isinstance(meta, dict) or meta.get("model_digest") != model_digest:
        return False
    for rel, old_dig in (meta.get("file_digests") or {}).items():
        p = repo_root / rel
        cur_dig = gitmeta.file_sha256(p) if p.is_file() else "MISSING"
        if cur_dig != old_dig:
            return False
    # C05: Verify shared-resource writer set has not changed since the proposal was recorded!
    old_wsig = meta.get("shared_writers_signature")
    if old_wsig is not None:
        mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (model_digest,)).fetchone()
        if mrow is not None:
            ir = json.loads(mrow["ir_json"])
            sym_keys = {f"symbol:{a['binding']}" for a in (ir.get("actions") or []) if a.get("binding")}
            cur_wsig = model._shared_writers_signature(store, scope_id, sym_keys)
            if cur_wsig != old_wsig:
                return False
    return True


def run_check_command(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    settings: config.Settings,
    *,
    claim_id: Optional[str] = None,
    wait: bool = False,
    focused_actions: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Schedule affected checks (or target claim) and optionally wait for results.

    Exit codes (Section 2.2 & Req 11):
      0 — scheduled or all waited checks passed (`complete`)
      2 — explicitly requested `claim_id` does not exist in scope
      3 — unavailable toolchain, incomplete/partial/unknown/error, unsupported synthesis, or no checkable claims
      4 — confirmed checker counterexample in a waited job
    """
    # Req 4 & 5: Reconcile BOTH committed HEAD advances AND dirty/untracked files before checking!
    reconcile_scope_freshness(store, scope, repo_root, settings=settings)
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
        if not rows:
            # Req 11: Missing claim MUST NEVER return complete / exit 0!
            return {
                "status": "claim_not_found",
                "exit_code": 2,
                "summary": f"claim '{claim_id}' not found in scope {scope.ref}",
                "toolchain": toolchain,
                "scheduled": [],
                "reused": [],
                "outcomes": [],
                "skipped_unmodeled": [],
                "warnings": ["claim_not_found"],
            }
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

        has_uw = _claim_has_unresolved_writer(store, scope.id, cid, ver)
        trow = store.conn.execute(
            "SELECT * FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
            (scope.id, cid, ver),
        ).fetchone()

        # Req 3: NEVER resurrect historical generated IR when deterministic synthesis fails!
        # Only use a stored IR if it is an explicit fresh `propose_model` whose bound files AND shared writers have not changed.
        ir: Optional[dict[str, Any]] = None
        model_origin = "deterministic_ast"
        if trow is not None and trow["model_digest"] and _is_fresh_proposed_model(
            store, scope.id, cid, ver, trow["model_digest"], repo_root
        ):
            mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (trow["model_digest"],)).fetchone()
            if mrow:
                ir = json.loads(mrow["ir_json"])
                model_origin = "agent_proposed"
        else:
            try:
                ir = model.synthesize_ir_for_claim(store, scope, cid, ver, repo_root=repo_root)
            except model.IRValidationError as exc:
                # Immediately withdraw any stale published target pointer on synthesis refusal!
                if trow is not None:
                    with store.transaction():
                        store.conn.execute(
                            "UPDATE target SET published = NULL, generation = generation + 1 "
                            "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
                            (scope.id, cid, ver),
                        )
                skipped_unmodeled.append({"claim_id": cid, "version": ver, "reason": exc.code, "message": exc.message})
                continue

        if ir is None:
            continue

        mdigest = model.store_model(store, ir, repo_root=repo_root)
        compiled = tla.compile_ir(ir)
        ikey = check_input_key(compiled, toolchain, focused_actions=focused_actions)

        # Check exact cached result (never reuse a `complete` pass if an unresolved writer is present
        # OR if scope index is not `current`! C10)
        can_reuse_complete = (not has_uw) and (scope.index_state == "current") and (model_origin == "deterministic_ast")
        allowed_cached = ("complete", "counterexample") if can_reuse_complete else ("counterexample",)
        ph_c = ",".join("?" * len(allowed_cached))
        cached = store.conn.execute(
            f"SELECT id, verdict, witness_json FROM result "
            f"WHERE input_key = ? AND stage = 'model' AND verdict IN ({ph_c}) "
            f"AND COALESCE(json_extract(manifest_json, '$.stale_lease_rejected'), 0) = 0 "
            f"ORDER BY created_at DESC LIMIT 1",
            (ikey, *allowed_cached),
        ).fetchone()

        new_gen = (int(trow["generation"]) + 1) if trow else 1
        if cached is not None and toolchain["available"]:
            with store.transaction():
                store.conn.execute(
                    "UPDATE job SET state = 'obsolete' "
                    "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model' "
                    "AND state IN ('queued','paused')",
                    (scope.id, cid, ver),
                )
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
        job_payload: dict[str, Any] = {"model_digest": mdigest, "model_origin": model_origin}
        if focused_actions:
            job_payload["focused_actions"] = list(focused_actions)
        with store.transaction():
            # D4-11: Mark older queued/paused jobs for this target obsolete BEFORE inserting the new generation!
            store.conn.execute(
                "UPDATE job SET state = 'obsolete' "
                "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model' "
                "AND state IN ('queued','paused')",
                (scope.id, cid, ver),
            )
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
                (job_id, scope.id, cid, ver, new_gen, ikey, canonical_json(job_payload), now_ms()),
            )
        scheduled.append({"job_id": job_id, "claim_id": cid, "version": ver, "generation": new_gen, "model_digest": mdigest})

    outcomes: list[dict[str, Any]] = []
    if wait:
        # D-R5-02: Drain ONLY the jobs scheduled by this check call so unrelated queued jobs can NEVER
        # starve `claim_id` or return false `complete` exit 0 for an unchecked claim!
        sched_ids = {s["job_id"] for s in scheduled}
        if sched_ids:
            outcomes = drain_jobs(
                store,
                scope.id,
                settings,
                max_jobs=len(sched_ids),
                ignore_hour_budget=True,
                target_job_ids=sched_ids,
            )
    elif scheduled and settings.allow_background_worker and toolchain["available"]:
        spawn_detached_worker(store.db_path, scope.id, settings)

    # Determine CLI exit code strictly per Section 2.2 & Req 11
    all_verdicts = [o["verdict"] for o in outcomes] + [r["verdict"] for r in reused]
    if wait:
        if any(v == "counterexample" for v in all_verdicts):
            exit_code = 4
            status_str = "counterexample"
        elif (
            not toolchain["available"]
            or any(v in ("unknown", "partial", "error") for v in all_verdicts)
            or bool(skipped_unmodeled)
        ):
            exit_code = 3
            status_str = "incomplete_or_unavailable"
        elif not all_verdicts:
            exit_code = 3
            status_str = "no_checkable_claims"
        else:
            exit_code = 0
            status_str = "complete"
    else:
        if not toolchain["available"] and (scheduled or skipped_unmodeled):
            exit_code = 3
            status_str = "incomplete_or_unavailable"
        elif skipped_unmodeled and not scheduled and not reused:
            exit_code = 3
            status_str = "incomplete_or_unavailable"
        else:
            exit_code = 0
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
    trace_id_raw = payload.get("trace_id") or new_id("trace_")
    # B4-SEC-PATH-07: Redact secrets in trace_id before persisting!
    trace_id, _ = claims.redact_secrets(str(trace_id_raw))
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

    # P-T04: Reconcile scope freshness BEFORE validating a trace against the stored model so edits to
    # bound files immediately invalidate a stale model (preventing `fits` against an old safe IR)!
    if repo_root is not None:
        reconcile_scope_freshness(store, scope, repo_root)
        scope = store.get_scope(scope.id) or scope

    trow = store.conn.execute(
        "SELECT model_digest, published FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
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

    # Req 6, A-10 & P-T04: Require admissible source provenance AND a current (non-stale) model!
    stale_snapshot = False
    if not runtime_digest or payload.get("provenance_unverified"):
        stale_snapshot = True
    elif repo_root:
        # If the model target's published pointer was withdrawn (e.g. source edited since model check!)
        # or if re-synthesizing IR from current source yields a different model digest -> stale!
        try:
            fresh_ir = model.synthesize_ir_for_claim(store, scope, claim_id, int(claim_version), repo_root=repo_root)
            if model.semantic_model_digest(fresh_ir) != trow["model_digest"]:
                stale_snapshot = True
        except model.IRValidationError:
            if trow["published"] is None and not _is_fresh_proposed_model(
                store, scope.id, claim_id, int(claim_version), trow["model_digest"], repo_root
            ):
                stale_snapshot = True
        bound_files = sorted({a["binding"].split("::", 1)[0] for a in ir["actions"] if a.get("binding")})
        if not bound_files:
            stale_snapshot = True
        else:
            file_digs = {f: (gitmeta.file_sha256(repo_root / f) if (repo_root / f).is_file() else "MISSING") for f in bound_files}
            if len(bound_files) == 1:
                admissible = {file_digs[bound_files[0]]}
            else:
                admissible = {hashlib.sha256(canonical_json(file_digs).encode("utf-8")).hexdigest()}
            if runtime_digest not in admissible:
                stale_snapshot = True

    domains = model.validate_ir(ir)["domains"]

    def _val_in_domain_strict(val: Any, dom: dict[str, Any]) -> bool:
        """Strict domain check rejecting Python `bool` masquerading as `int` (A-10)."""
        dt = dom["type"]
        if dt == "bool":
            return type(val) is bool
        if dt == "int":
            return type(val) is int and dom["lo"] <= val <= dom["hi"]
        if dt == "enum":
            return isinstance(val, str) and val in dom["values"]
        return False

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
    applied_steps = 0

    if not events:
        verdict = _escalate(verdict, "partial")
        issues.append({"reason": "empty_trace_events"})

    if payload.get("partially_ordered"):
        verdict = _escalate(verdict, "partial")
        issues.append({"reason": "partially_ordered_trace_rejected"})

    for ent, evs in by_entity.items():
        seqs = [ev.get("seq") for ev in evs]
        # A-10: Reject booleans (`False`/`True` subclass `int` in Python!) as sequence numbers!
        if any(type(s) is not int for s in seqs):
            verdict = _escalate(verdict, "partial")
            issues.append({"entity": ent, "reason": "missing_integer_sequence"})
            continue
        # Must already be in strict contiguous order (seq[i+1] == seq[i] + 1); never invent order!
        for i in range(1, len(seqs)):
            if seqs[i] != seqs[i - 1] + 1:
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "reason": "non_contiguous_sequence", "prev": seqs[i - 1], "curr": seqs[i]})
                break

        prev_after_state: Optional[dict[str, Any]] = None
        for ev in evs:
            op_name = ev.get("op") or ev.get("operation")
            act_name = op_map.get(str(op_name))
            if not act_name or act_name not in actions_by_name:
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "seq": ev.get("seq"), "reason": f"unmapped_operation:{op_name}"})
                prev_after_state = None
                continue

            raw_b_val = ev.get("before")
            raw_a_val = ev.get("after")
            # RT6-A14a: Reject non-dict `before`/`after` cleanly as `partial` instead of crashing with TypeError!
            if not isinstance(raw_b_val, dict) or not isinstance(raw_a_val, dict):
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "seq": ev.get("seq"), "reason": "malformed_trace_state"})
                prev_after_state = None
                continue
            before_raw = raw_b_val
            after_raw = raw_a_val
            before_env = dict(consts)
            after_env = dict(consts)
            missing_fields = []
            domain_errors = []
            # RT6-A07 & RT7-A05: Honor observed constant columns (e.g. `capacity: 1`) from trace events,
            # strictly typecheck them (rejecting `True` as int or `"3"` as int!), flag one-sided `after`-only
            # constants, and check constant continuity across consecutive events!
            for c_name, c_model_val in consts.items():
                src_c = field_map.get(c_name, c_name)
                in_b = src_c in before_raw
                in_a = src_c in after_raw
                if in_a and not in_b:
                    verdict = _escalate(verdict, "partial")
                    issues.append({"entity": ent, "seq": ev.get("seq"), "reason": f"incomplete_constant_observation:{c_name}"})
                if in_b:
                    bv_c = before_raw[src_c]
                    if (
                        (type(c_model_val) is bool and type(bv_c) is not bool)
                        or (type(c_model_val) is int and type(bv_c) is not int)
                        or (isinstance(c_model_val, str) and not isinstance(bv_c, str))
                    ):
                        domain_errors.append({"const": c_name, "phase": "before", "val": bv_c})
                    else:
                        before_env[c_name] = bv_c
                if in_a:
                    av_c = after_raw[src_c]
                    if (
                        (type(c_model_val) is bool and type(av_c) is not bool)
                        or (type(c_model_val) is int and type(av_c) is not int)
                        or (isinstance(c_model_val, str) and not isinstance(av_c, str))
                    ):
                        domain_errors.append({"const": c_name, "phase": "after", "val": av_c})
                    else:
                        after_env[c_name] = av_c
                elif in_b and not any(de.get("const") == c_name for de in domain_errors):
                    after_env[c_name] = before_env[c_name]
                if in_b and in_a and (before_raw[src_c] != after_raw[src_c] or type(before_raw[src_c]) is not type(after_raw[src_c])):
                    verdict = _escalate(verdict, "mismatch")
                    issues.append({"entity": ent, "seq": ev.get("seq"), "reason": f"constant_mutated_in_trace:{c_name}"})
            for ir_var in var_names:
                src_field = field_map.get(ir_var, ir_var)
                if src_field not in before_raw or src_field not in after_raw:
                    missing_fields.append(ir_var)
                else:
                    bval = before_raw[src_field]
                    aval = after_raw[src_field]
                    before_env[ir_var] = bval
                    after_env[ir_var] = aval
                    if not _val_in_domain_strict(bval, domains[ir_var]):
                        domain_errors.append({"var": ir_var, "phase": "before", "val": bval})
                    if not _val_in_domain_strict(aval, domains[ir_var]):
                        domain_errors.append({"var": ir_var, "phase": "after", "val": aval})
            if missing_fields:
                verdict = _escalate(verdict, "partial")
                issues.append({"entity": ent, "seq": ev.get("seq"), "reason": "missing_projected_fields", "fields": missing_fields})
                prev_after_state = None
                continue

            # Req 6 & RT7-A05: Enforce BOTH variable AND observed constant continuity across consecutive events!
            if prev_after_state is not None:
                discont = {
                    v: {"prev_after": prev_after_state[v], "curr_before": before_env[v]}
                    for v in var_names
                    if prev_after_state[v] != before_env[v] or type(prev_after_state[v]) is not type(before_env[v])
                }
                if discont:
                    verdict = _escalate(verdict, "partial")
                    issues.append({
                        "entity": ent,
                        "seq": ev.get("seq"),
                        "reason": "discontinuous_trace_state",
                        "diffs": discont,
                    })
                const_discont = {
                    c: {"prev_after": prev_after_state[c], "curr_before": before_env[c]}
                    for c in consts
                    if c in prev_after_state and (prev_after_state[c] != before_env[c] or type(prev_after_state[c]) is not type(before_env[c]))
                }
                if const_discont:
                    verdict = _escalate(verdict, "mismatch")
                    issues.append({
                        "entity": ent,
                        "seq": ev.get("seq"),
                        "reason": "constant_changed_across_events",
                        "diffs": const_discont,
                    })
            prev_after_state = {v: after_env[v] for v in var_names}
            for c in consts:
                prev_after_state[c] = after_env[c]

            # A-10 & RT7-A05: Check TypeOK domains & strict constant/variable types; still evaluate
            # predicates on valid-typed out-of-range ints (`pending=99` -> `counterexample`), while
            # letting type errors (`capacity="3"` raising TypeError) stay cleanly at `mismatch`!
            if domain_errors:
                verdict = _escalate(verdict, "mismatch")
                issues.append({
                    "entity": ent,
                    "seq": ev.get("seq"),
                    "reason": "typeok_domain_or_type_violation",
                    "errors": domain_errors,
                })

            # A-10: Check claim predicate on BEFORE state as well as AFTER state!
            for phase_name, env_to_check in (("before", before_env), ("after", after_env)):
                for prop in props:
                    try:
                        prop_ok = bool(_eval_ir_expr(prop["expr"], env_to_check))
                    except TypeError:
                        # Type error (e.g. string constant/variable) is already recorded as `mismatch`
                        prop_ok = True
                    except Exception:
                        prop_ok = False
                    if not prop_ok:
                        verdict = _escalate(verdict, "counterexample")
                        if witness is None:
                            witness = {
                                "trace_id": trace_id,
                                "entity": ent,
                                "seq": ev.get("seq"),
                                "phase": phase_name,
                                "violated_property": prop["name"],
                                "observed_before": {v: before_env[v] for v in var_names},
                                "observed_after": {v: after_env[v] for v in var_names},
                                "synthetic": synthetic,
                            }
                        break

            act = actions_by_name[act_name]
            checked_steps += 1
            # P-T02: Never crash with TypeError when `before_env` already failed domain/type validation!
            if domain_errors:
                continue
            try:
                guard_ok = bool(_eval_ir_expr(act["guard"], before_env))
            except Exception:
                verdict = _escalate(verdict, "mismatch")
                issues.append({
                    "entity": ent,
                    "seq": ev.get("seq"),
                    "reason": "guard_eval_type_error",
                    "action": act_name,
                })
                continue
            outcome_str = str(ev.get("outcome") or "ok").lower()

            # A-09 & B-10: Verify ALL outcome classes strictly!
            if outcome_str in ("ok", "success", "applied"):
                applied_steps += 1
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
                        try:
                            expected = _eval_ir_expr(act["updates"][v], before_env) if v in act["updates"] else before_env[v]
                        except Exception:
                            verdict = _escalate(verdict, "mismatch")
                            issues.append({
                                "entity": ent,
                                "seq": ev.get("seq"),
                                "reason": "update_eval_type_error",
                                "variable": v,
                            })
                            continue
                        if after_env[v] != expected or type(after_env[v]) is not type(expected):
                            verdict = _escalate(verdict, "mismatch")
                            issues.append({
                                "entity": ent,
                                "seq": ev.get("seq"),
                                "reason": "post_state_mismatch",
                                "variable": v,
                                "expected": expected,
                                "observed": after_env[v],
                            })
            elif outcome_str in ("rejected", "denied", "noop"):
                if guard_ok:
                    verdict = _escalate(verdict, "mismatch")
                    issues.append({
                        "entity": ent,
                        "seq": ev.get("seq"),
                        "reason": "guard_true_in_model_but_rejected_in_trace",
                        "action": act_name,
                    })
                for v in var_names:
                    if after_env[v] != before_env[v] or type(after_env[v]) is not type(before_env[v]):
                        verdict = _escalate(verdict, "mismatch")
                        issues.append({
                            "entity": ent,
                            "seq": ev.get("seq"),
                            "reason": "rejected_event_mutated_state",
                            "variable": v,
                            "before": before_env[v],
                            "after": after_env[v],
                        })
            else:
                verdict = _escalate(verdict, "partial")
                issues.append({
                    "entity": ent,
                    "seq": ev.get("seq"),
                    "reason": f"unrecognized_outcome:{outcome_str}",
                })

    if (checked_steps == 0 or applied_steps == 0) and verdict == "fits":
        verdict = "partial"
        issues.append({"reason": "no_applied_steps_verified"})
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
    # B4-SEC-PATH-07 & B-R5-09b: Recursively redact secrets in issues, detail, witness & runtime_source_digest!
    issues_clean, _ = claims._redact_recursive(issues)
    witness_clean, _ = claims._redact_recursive(witness) if witness is not None else (None, False)
    rdig_clean, _ = claims.redact_secrets(str(runtime_digest)) if runtime_digest is not None else (None, False)
    detail = {
        "trace_id": trace_id,
        "entities": len(by_entity),
        "checked_steps": checked_steps,
        "synthetic": synthetic,
        "runtime_source_digest": rdig_clean,
        "issues": issues_clean,
        "coverage_note": cov_note,
    }
    witness = witness_clean
    issues = issues_clean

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

        # D4-20: Enforce max artifact size (2MB) & handle unreadable files cleanly (no unhandled PermissionError)!
        try:
            fsize = real.stat().st_size
            if fsize > 2_000_000:
                raise ValueError(f"Specular artifact exceeds 2MB safety limit: {rel} ({fsize} bytes)")
            text = real.read_text(encoding="utf-8", errors="replace")
        except OSError as exc:
            raise ValueError(f"Cannot read Specular artifact '{rel}': {exc}") from exc
        digest = sha256_text(text)
        # B4-SEC-PATH-08 & D4-20: Redact secrets in parsed Specular metadata before persisting!
        redacted_text, _ = claims.redact_secrets(text)
        meta: dict[str, Any] = {"externally_owned": True, "size_bytes": len(text.encode("utf-8"))}

        if atype == "reported_trace_coverage":
            m = _COV_LINE_RE.search(redacted_text)
            if m:
                reported_coverage = m.group(0).strip()
                meta["headline"] = reported_coverage
        elif atype == "instrumentation_map":
            for m in _SRC_REF_RE.finditer(redacted_text):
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
                    raw_parsed = {
                        "verdict": parsed.get("verdict"),
                        "run_id": parsed.get("run_id"),
                        "source_commit": parsed.get("source_commit"),
                        "limitations": parsed.get("limitations") or parsed.get("validation_limits") or [],
                        "note": "External CI report does not independently prove every local claim.",
                    }
                    meta["parsed"], _ = claims._redact_recursive(raw_parsed)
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

    # B6-SEC-07a: Redact secrets from root_dir/name before persisting to external_artifact/evidence/claim!
    clean_root_dir, _ = claims.redact_secrets(str(root_dir))
    clean_root_name, _ = claims.redact_secrets(root_dir.name)
    imported_new = 0
    updated = 0
    ts = now_ms()
    with store.transaction():
        for art in discovered:
            ex = store.conn.execute(
                "SELECT id, digest FROM external_artifact "
                "WHERE scope_id = ? AND source_kind = 'specular' AND root_dir = ? AND rel_path = ?",
                (scope.id, clean_root_dir, art["rel_path"]),
            ).fetchone()
            if ex is None:
                store.conn.execute(
                    "INSERT INTO external_artifact(id, scope_id, source_kind, root_dir, rel_path, "
                    "artifact_type, digest, meta_json, imported_at) VALUES (?, ?, 'specular', ?, ?, ?, ?, ?, ?)",
                    (
                        new_id("ext_"),
                        scope.id,
                        clean_root_dir,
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

        # Index modeling-brief.md as a versioned candidate proposal (D-12, D4-20, B4-SEC-PATH-08, B6-SEC-07a, D-R6-13)
        brief = next((a for a in discovered if a["rel_path"] == "modeling-brief.md"), None)
        if brief is not None:
            raw_brief = (root_dir / "modeling-brief.md").read_text(encoding="utf-8", errors="replace").replace("\x00", "").strip()
            brief_text, _ = claims.redact_secrets(raw_brief)
            headline = (brief_text.splitlines()[0][:180] if brief_text else "(empty brief)")
            cid = f"specular.brief.{sha256_text(str(root_dir))[:10]}"
            new_wording = f"Imported Specular modeling brief ({clean_root_name}): {headline}"
            new_cond = canonical_json({
                "scope": f"external specular import: {clean_root_name}",
                "exception": None,
                "externally_owned": True,
                "reported_trace_coverage": reported_coverage,
                "ci_summary": ci_summary,
                "brief_digest": brief["digest"],
            })
            ev_id = f"ev_spec_{sha256_text(brief['digest'] + new_cond)[:16]}"
            latest = store.conn.execute(
                "SELECT version, wording, conditions_json FROM claim WHERE id = ? ORDER BY version DESC LIMIT 1",
                (cid,),
            ).fetchone()
            if latest is None:
                ver = 1
                store.conn.execute(
                    "INSERT OR IGNORE INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
                    "VALUES (?, 'history', ?, ?, ?, ?)",
                    (ev_id, f"specular:{clean_root_name}/modeling-brief.md", brief["digest"], brief_text[:240], ts),
                )
                store.conn.execute(
                    "INSERT INTO claim(id, version, kind, wording, predicate_json, conditions_json, "
                    "authority, prior_version, created_at) VALUES (?, 1, 'observation', ?, NULL, ?, 'inferred', NULL, ?)",
                    (cid, new_wording, new_cond, ts),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO support(claim_id, version, evidence_id, relation) VALUES (?, 1, ?, 'supports')",
                    (cid, ev_id),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, 1, 'candidate', 0)",
                    (scope.id, cid),
                )
            elif latest["wording"] != new_wording or latest["conditions_json"] != new_cond:
                prev_ver = int(latest["version"])
                ver = prev_ver + 1
                store.conn.execute(
                    "INSERT OR IGNORE INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
                    "VALUES (?, 'history', ?, ?, ?, ?)",
                    (ev_id, f"specular:{clean_root_name}/modeling-brief.md", brief["digest"], brief_text[:240], ts),
                )
                store.conn.execute(
                    "INSERT INTO claim(id, version, kind, wording, predicate_json, conditions_json, "
                    "authority, prior_version, created_at) VALUES (?, ?, 'observation', ?, NULL, ?, 'inferred', ?, ?)",
                    (cid, ver, new_wording, new_cond, prev_ver, ts),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO support(claim_id, version, evidence_id, relation) VALUES (?, ?, ?, 'supports')",
                    (cid, ver, ev_id),
                )
                store.conn.execute(
                    "UPDATE active SET state = 'retired' WHERE scope_id = ? AND claim_id = ? AND state = 'candidate'",
                    (scope.id, cid),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, ?, 'candidate', 0)",
                    (scope.id, cid, ver),
                )
            else:
                ver = int(latest["version"])
                # D-12 (Probe 7.6): Retire older candidate versions in THIS scope before activating `ver`!
                store.conn.execute(
                    "UPDATE active SET state = 'retired' "
                    "WHERE scope_id = ? AND claim_id = ? AND version != ? AND state = 'candidate'",
                    (scope.id, cid, ver),
                )
                store.conn.execute(
                    "INSERT OR IGNORE INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, ?, 'candidate', 0)",
                    (scope.id, cid, ver),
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
                # D4-14: Exit promptly if all pending work is budget-paused; otherwise ALWAYS sleep
                # (even when `queued > 0` with `due_at > now_ms()`) so worker never busy-spins at 98% CPU!
                queued = store.conn.execute(
                    "SELECT COUNT(*) FROM job WHERE scope_id = ? AND state = 'queued'",
                    (args.scope_id,),
                ).fetchone()[0]
                paused = store.conn.execute(
                    "SELECT COUNT(*) FROM job WHERE scope_id = ? AND state = 'paused'",
                    (args.scope_id,),
                ).fetchone()[0]
                if queued == 0 and paused > 0:
                    break
                time.sleep(0.25)
                continue
            execute_leased_job(store, job, settings)
            idle_deadline = time.monotonic() + max(1, args.idle_seconds)
    return 0


if __name__ == "__main__":
    raise SystemExit(_worker_main())
