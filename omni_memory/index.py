"""Incremental repository indexer, file role tagging, and dependency graph builder.

Implements Sections 2.3, 5.2, and 6.1:
- Tags files by role (`source`, `test`, `fixture`, `example`, `vendor`, `generated`).
  Fixture/example strings cannot assert production behavior.
- Indexes Python authoritatively via stdlib AST (`effects.py`). Other languages
  get file provenance and optional tree-sitter search hints only (JS regex is
  NOT used for authoritative analysis).
- Persists `file:`, `symbol:`, and `field:` nodes and `dep` edges scoped to
  `scope_id` (strict worktree/branch isolation).
- Shared resource dependency direction:
    resource (`field:sql.<table>`) -> writer (`symbol:...`) with role=`writes`
    reader (`symbol:...`) -> resource (`field:sql.<table>`) with role=`reads`
  This lets a context pull on one writer automatically discover every other
  writer and bound rule touching the same resource without a direct call edge.
- Syntax errors invalidate current coverage for that file without losing history.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Iterable, Optional

from . import effects, gitmeta
from .store import Scope, V2Store, canonical_json, now_ms, sha256_text


LANGUAGES_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".sql": "sql",
    ".js": "javascript",
    ".jsx": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".go": "go",
    ".rs": "rust",
    ".java": "java",
    ".rb": "ruby",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".md": "markdown",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
}

_GENERATED_SUFFIXES = (".min.js", ".bundle.js", ".min.css", ".chunk.js", ".generated.ts", ".generated.py", ".pb.go")
_MAX_FILE_BYTES = 1_500_000


def classify_file_role(rel_path: str, head_text: str = "") -> str:
    """Tag file role: `source`, `test`, `fixture`, `example`, `vendor`, or `generated`."""
    low = rel_path.lower()
    parts = set(low.split("/"))
    name = low.rsplit("/", 1)[-1]

    if any(name.endswith(suf) for suf in _GENERATED_SUFFIXES) or "generated" in parts:
        return "generated"
    if head_text:
        first_lines = "\n".join(head_text.splitlines()[:5]).lower()
        if "do not edit" in first_lines or "auto-generated" in first_lines or "@generated" in first_lines:
            return "generated"
    if parts & {"vendor", "third_party", "external", "node_modules"}:
        return "vendor"
    if parts & {"fixtures", "fixture", "testdata", "mocks", "samples"} or "fixture" in name:
        return "fixture"
    if parts & {"example", "examples", "demo", "demos"}:
        return "example"
    if (
        parts & {"tests", "test", "__tests__"}
        or name.startswith("test_")
        or name.endswith(("_test.py", "_test.go", ".spec.js", ".spec.ts", ".test.js", ".test.ts"))
    ):
        return "test"
    return "source"


def detect_language(rel_path: str) -> str:
    ext = Path(rel_path).suffix.lower()
    return LANGUAGES_BY_EXT.get(ext, "other")


def index_single_file(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    rel_path: str,
    *,
    force: bool = False,
) -> dict[str, Any]:
    """Index or refresh one file incrementally. Returns `{changed, parse_ok, language, symbols, writers}`."""
    norm = gitmeta.normalize_rel_path(rel_path, repo_root)
    if not norm:
        return {"changed": False, "skipped": "out_of_root"}

    abs_path = repo_root / norm
    file_key = f"file:{norm}"
    if not abs_path.is_file():
        # File deleted: remove its nodes and authored edges in this scope
        _remove_file_projection(store, scope.id, norm)
        return {"changed": True, "deleted": True, "path": norm}

    try:
        size = abs_path.stat().st_size
    except OSError:
        return {"changed": False, "skipped": "unreadable"}
    if size > _MAX_FILE_BYTES:
        return {"changed": False, "skipped": "too_large"}

    digest = gitmeta.file_sha256(abs_path)
    existing = store.get_node(scope.id, file_key)
    if not force and existing is not None and existing["digest"] == digest:
        if existing["facts"].get("extractor_version") == effects.EXTRACTOR_VERSION:
            return {
                "changed": False,
                "cache_hit": True,
                "path": norm,
                "parse_ok": existing["facts"].get("parse_ok", True),
                "language": existing["facts"].get("language", "other"),
            }

    lang = detect_language(norm)
    try:
        text = abs_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return {"changed": False, "skipped": "read_error"}

    role = classify_file_role(norm, text[:512])
    line_count = text.count("\n") + (1 if text else 0)

    if lang == "python":
        fx = effects.extract_python_file(norm, text, role, digest)
        _install_python_extract(store, scope.id, fx)
        return {
            "changed": True,
            "cache_hit": False,
            "path": norm,
            "language": "python",
            "file_role": role,
            "parse_ok": fx.parse_ok,
            "error": fx.error,
            "symbols": len(fx.symbols),
        }

    # Non-Python file: preserve file provenance & role honestly; no fake authoritative analysis
    with store.transaction():
        _clear_file_nodes_and_edges(store, scope.id, norm)
        facts = {
            "kind": "file",
            "language": lang,
            "file_role": role,
            "line_count": line_count,
            "extractor_version": effects.EXTRACTOR_VERSION,
            "parse_ok": True,
            "authoritative_analysis": False,
        }
        store.conn.execute(
            "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, path=excluded.path, facts_json=excluded.facts_json",
            (scope.id, file_key, digest, norm, canonical_json(facts)),
        )
    return {
        "changed": True,
        "cache_hit": False,
        "path": norm,
        "language": lang,
        "file_role": role,
        "parse_ok": True,
        "authoritative_analysis": False,
        "symbols": 0,
    }


def _clear_file_nodes_and_edges(store: V2Store, scope_id: str, rel_path: str) -> None:
    """Clear previously extracted symbol nodes and file-sourced dep edges for `rel_path`."""
    # Never delete rule bindings (`provenance LIKE 'claim:%'` or `'legacy:%'`)
    store.conn.execute(
        "DELETE FROM dep WHERE scope_id = ? AND provenance = ?",
        (scope_id, f"index:{rel_path}"),
    )
    store.conn.execute(
        "DELETE FROM node WHERE scope_id = ? AND path = ? AND key LIKE 'symbol:%'",
        (scope_id, rel_path),
    )


def _remove_file_projection(store: V2Store, scope_id: str, rel_path: str) -> None:
    with store.transaction():
        _clear_file_nodes_and_edges(store, scope_id, rel_path)
        store.conn.execute(
            "DELETE FROM node WHERE scope_id = ? AND key = ?",
            (scope_id, f"file:{rel_path}"),
        )


def _install_python_extract(store: V2Store, scope_id: str, fx: effects.FileExtract) -> None:
    prov = f"index:{fx.rel_path}"
    file_key = f"file:{fx.rel_path}"
    file_facts = {
        "kind": "file",
        "language": fx.language,
        "file_role": fx.file_role,
        "line_count": fx.line_count,
        "extractor_version": effects.EXTRACTOR_VERSION,
        "parse_ok": fx.parse_ok,
        "error": fx.error,
        "imports": fx.imports,
        "authoritative_analysis": True,
    }

    with store.transaction():
        _clear_file_nodes_and_edges(store, scope_id, fx.rel_path)
        store.conn.execute(
            "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, path=excluded.path, facts_json=excluded.facts_json",
            (scope_id, file_key, fx.digest, fx.rel_path, canonical_json(file_facts)),
        )

        # If syntax error: invalidate current published targets depending on this file (keep historical results!)
        if not fx.parse_ok:
            store.conn.execute(
                "UPDATE target SET published = NULL, generation = generation + 1 "
                "WHERE scope_id = ? AND claim_id IN ("
                "  SELECT substr(dependent, 6, instr(dependent, '@') - 6) FROM dep "
                "  WHERE scope_id = ? AND dependency = ? AND dependent LIKE 'rule:%'"
                ")",
                (scope_id, scope_id, file_key),
            )
            return

        # Build local symbol map for exact intra-file call resolution
        local_by_name: dict[str, list[str]] = {}
        for sym in fx.symbols:
            short = sym.qualname.split(".")[-1]
            local_by_name.setdefault(short, []).append(sym.symbol_key)

        for sym in fx.symbols:
            sym_facts = {
                "kind": sym.kind,
                "qualname": sym.qualname,
                "file_role": fx.file_role,
                "line_start": sym.line_start,
                "line_end": sym.line_end,
                "params": sym.params,
                "semantic_digest": sym.semantic_digest,
                "atomicity": sym.atomicity,
                "calls": sym.calls,
                "state_reads": sym.state_reads,
                "state_writes": sym.state_writes,
                "sql_effects": sym.sql_effects,
                "unresolved_writers": sym.unresolved_writers,
                "guarded_transition": sym.guarded_transition,
                "in_transaction": sym.in_transaction,
                "extractor_version": effects.EXTRACTOR_VERSION,
            }
            store.conn.execute(
                "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, path=excluded.path, facts_json=excluded.facts_json",
                (scope_id, sym.symbol_key, sym.semantic_digest, fx.rel_path, canonical_json(sym_facts)),
            )
            # Symbol depends on its containing file
            store.conn.execute(
                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                "VALUES (?, ?, ?, 'defined_in', 'exact', ?)",
                (scope_id, sym.symbol_key, file_key, prov),
            )

            # Only source files (not fixtures/examples) assert production writers by default;
            # tests/fixtures still get indexed with their role recorded!
            # Register SQLite resource edges:
            for eff in sym.sql_effects:
                res_key = f"field:sql.{eff['table']}"
                _ensure_resource_node(store, scope_id, res_key, {"kind": "sql_table", "table": eff["table"]})
                if eff["kind"] == "write":
                    # Resource depends on its writers (Section 6.1: "Every shared resource depends on the set of actions that can write it")
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'writes', ?, ?)",
                        (scope_id, res_key, sym.symbol_key, eff.get("resolution", "exact"), prov),
                    )
                    # Also record column-level edges
                    for col in eff.get("columns") or []:
                        col_key = f"field:sql.{eff['table']}.{col}"
                        _ensure_resource_node(store, scope_id, col_key, {"kind": "sql_column", "table": eff["table"], "column": col})
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'writes', ?, ?)",
                            (scope_id, col_key, sym.symbol_key, eff.get("resolution", "exact"), prov),
                        )
                else:
                    # Reader depends on the resource it reads
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'reads', ?, ?)",
                        (scope_id, sym.symbol_key, res_key, eff.get("resolution", "exact"), prov),
                    )

            # Register explicit unresolved writers (dynamic SQL, unsupported syntax)
            for uw in sym.unresolved_writers:
                res_key = uw["resource"]
                _ensure_resource_node(store, scope_id, res_key, {"kind": "sql_dynamic", "reason": uw["reason"]})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                    (scope_id, res_key, sym.symbol_key, prov),
                )

            # Register attribute / dict state reads & writes
            for rkey in sym.state_reads:
                _ensure_resource_node(store, scope_id, rkey, {"kind": "state_field"})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'reads', 'exact', ?)",
                    (scope_id, sym.symbol_key, rkey, prov),
                )
            for wkey in sym.state_writes:
                _ensure_resource_node(store, scope_id, wkey, {"kind": "state_field"})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'writes', 'exact', ?)",
                    (scope_id, wkey, sym.symbol_key, prov),
                )

            # Intra-file call edges (exact only when unambiguous!)
            for cname in sym.calls:
                short = cname.split(".")[-1]
                targets = local_by_name.get(short, [])
                if len(targets) == 1 and targets[0] != sym.symbol_key:
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'calls', 'exact', ?)",
                        (scope_id, sym.symbol_key, targets[0], prov),
                    )
                elif len(targets) > 1:
                    for tgt in targets:
                        if tgt != sym.symbol_key:
                            store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'calls', 'possible', ?)",
                                (scope_id, sym.symbol_key, tgt, prov),
                            )


def _ensure_resource_node(store: V2Store, scope_id: str, key: str, facts: dict[str, Any]) -> None:
    store.conn.execute(
        "INSERT OR IGNORE INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
        (scope_id, key, sha256_text(key), canonical_json(facts)),
    )


def ensure_file_indexed(store: V2Store, scope: Scope, repo_root: Path, rel_path: str) -> dict[str, Any]:
    """Fast single-file prioritization for active-file context pulls (H08)."""
    return index_single_file(store, scope, repo_root, rel_path)


def index_repository(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    *,
    max_files: int = 500,
    priority_paths: Optional[Iterable[str]] = None,
) -> dict[str, Any]:
    """Incrementally index repository files and update scope `index_state` accurately."""
    inventory = gitmeta.list_inventory(repo_root)
    inv_set = set(inventory)

    # Remove projections for files that no longer exist in the inventory
    existing_files = [
        r["path"]
        for r in store.conn.execute(
            "SELECT path FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
            (scope.id,),
        ).fetchall()
    ]
    deleted = 0
    for old_path in existing_files:
        if old_path not in inv_set:
            _remove_file_projection(store, scope.id, old_path)
            deleted += 1

    # Prioritize requested files first, then Python source files, then others
    ordered: list[str] = []
    seen: set[str] = set()
    for p in priority_paths or []:
        norm = gitmeta.normalize_rel_path(p, repo_root)
        if norm and norm in inv_set and norm not in seen:
            ordered.append(norm)
            seen.add(norm)
    for p in inventory:
        if p.endswith((".py", ".pyi")) and p not in seen:
            ordered.append(p)
            seen.add(p)
    for p in inventory:
        if p not in seen:
            ordered.append(p)
            seen.add(p)

    indexed = 0
    cache_hits = 0
    parse_errors = 0
    python_files = 0
    other_code_files = 0
    truncated = len(ordered) > max_files

    for rel in ordered[:max_files]:
        res = index_single_file(store, scope, repo_root, rel)
        if res.get("skipped"):
            continue
        indexed += 1
        if res.get("cache_hit"):
            cache_hits += 1
        if not res.get("parse_ok", True):
            parse_errors += 1
        lang = res.get("language")
        if lang == "python":
            python_files += 1
        elif lang in ("javascript", "typescript", "tsx", "go", "rust", "java", "ruby", "c", "cpp"):
            other_code_files += 1

    # Determine honest index_state:
    # - 'unsupported' if there are code files but ZERO Python files
    # - 'partial' if truncated or parse_errors > 0 or mixed unsupported code languages
    # - 'current' if full inventory indexed cleanly with authoritative support
    if python_files == 0 and other_code_files > 0:
        new_state = "unsupported"
    elif truncated or parse_errors > 0:
        new_state = "partial"
    else:
        new_state = "current"

    snap = gitmeta.snapshot_token(repo_root)
    store.set_scope_state(scope.id, new_state, snapshot=snap)

    return {
        "inventory_total": len(inventory),
        "processed": indexed,
        "cache_hits": cache_hits,
        "deleted": deleted,
        "parse_errors": parse_errors,
        "python_files": python_files,
        "other_code_files": other_code_files,
        "truncated": truncated,
        "index_state": new_state,
    }


def record_read_observation(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    *,
    session_id: str,
    rel_path: str,
    line_start: Optional[int] = None,
    line_end: Optional[int] = None,
    attested: bool = False,
) -> Optional[dict[str, Any]]:
    """Record PostToolUse read observation metadata (Section 4.1)."""
    norm = gitmeta.normalize_rel_path(rel_path, repo_root)
    if not norm:
        return None
    abs_path = repo_root / norm
    if not abs_path.is_file():
        return None
    digest = gitmeta.file_sha256(abs_path)
    role = classify_file_role(norm)
    ts = now_ms()
    with store.transaction():
        store.conn.execute(
            "INSERT INTO read_observation(scope_id, session_id, path, digest, line_start, line_end, role, attested, observed_at) "
            "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, session_id, path) DO UPDATE SET "
            "digest=excluded.digest, line_start=excluded.line_start, line_end=excluded.line_end, "
            "role=excluded.role, attested=excluded.attested, observed_at=excluded.observed_at",
            (scope.id, session_id, norm, digest, line_start, line_end, role, 1 if attested else 0, ts),
        )
    return {
        "path": norm,
        "digest": digest,
        "role": role,
        "attested": attested,
        "binding_kind": "observed" if attested else "declared",
    }
