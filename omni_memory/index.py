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

UNSUPPORTED_CODE_LANGS = frozenset({
    "sql", "javascript", "typescript", "tsx", "go", "rust", "java", "ruby", "c", "cpp",
})
CODE_EXTS = tuple(
    ext for ext, lang in LANGUAGES_BY_EXT.items()
    if lang == "python" or lang in UNSUPPORTED_CODE_LANGS
)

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
    # C09: Keep `external/` treated as production source (not vendor) so external-sync services aren't blind!
    if parts & {"vendor", "third_party", "node_modules"}:
        return "vendor"
    if parts & {"fixtures", "fixture", "testdata", "mocks", "samples"} or "fixture" in name:
        return "fixture"
    if parts & {"example", "examples", "demo", "demos"}:
        return "example"
    # C-R5: Only classify `test_*.py` as `test` when under a test directory OR importing a test runner
    # (prevents production services like `app/test_order_service.py` from being silently dropped!)
    is_test_dir = bool(parts & {"tests", "test", "__tests__"})
    has_test_import = bool(head_text and ("import pytest" in head_text or "from pytest" in head_text or "import unittest" in head_text or "from unittest" in head_text))
    if (
        is_test_dir
        or name.endswith(("_test.py", "_test.go", ".spec.js", ".spec.ts", ".test.js", ".test.ts"))
        or (name.startswith("test_") and (not head_text or has_test_import))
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
        # C21: Prune incoming `calls` edges targeting deleted symbols in this file!
        store.conn.execute(
            "DELETE FROM dep WHERE scope_id = ? AND role = 'calls' AND dependency LIKE ?",
            (scope_id, f"symbol:{rel_path}::%"),
        )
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
                "bases": sym.bases,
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

            # Audit #7 & C09 & C-R5: Production `source`, `generated`, AND `vendor` (vendored code can
            # execute in production!) emit shared-resource writers; test, fixture, example stay isolated!
            if fx.file_role in ("source", "generated", "vendor"):
                for eff in sym.sql_effects:
                    res_key = f"field:sql.{eff['table']}"
                    _ensure_resource_node(store, scope_id, res_key, {"kind": "sql_table", "table": eff["table"]})
                    if eff["kind"] == "write":
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'writes', ?, ?)",
                            (scope_id, res_key, sym.symbol_key, eff.get("resolution", "exact"), prov),
                        )
                        for col in eff.get("columns") or []:
                            col_key = f"field:sql.{eff['table']}.{col}"
                            _ensure_resource_node(store, scope_id, col_key, {"kind": "sql_column", "table": eff["table"], "column": col})
                            store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'writes', ?, ?)",
                                (scope_id, col_key, sym.symbol_key, eff.get("resolution", "exact"), prov),
                            )
                    else:
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'reads', ?, ?)",
                            (scope_id, sym.symbol_key, res_key, eff.get("resolution", "exact"), prov),
                        )

                for uw in sym.unresolved_writers:
                    res_key = uw["resource"]
                    _ensure_resource_node(store, scope_id, res_key, {"kind": "sql_dynamic", "reason": uw["reason"]})
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                        (scope_id, res_key, sym.symbol_key, prov),
                    )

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


def _resolve_import_module_to_file(
    module_name: str,
    importer_rel_path: str,
    indexed_py_files: set[str],
) -> Optional[str]:
    """Resolve a Python import module specifier to an indexed repo-relative `.py` path (RT08)."""
    if not module_name:
        return None
    if module_name.startswith("."):
        dots = len(module_name) - len(module_name.lstrip("."))
        rest = module_name[dots:]
        base_parts = importer_rel_path.split("/")[:-1]
        up = dots - 1
        if up > len(base_parts):
            return None
        prefix_parts = base_parts[: len(base_parts) - up] if up > 0 else base_parts
        mod_parts = [p for p in rest.split(".") if p]
        rel_parts = prefix_parts + mod_parts
    else:
        rel_parts = [p for p in module_name.split(".") if p]
    if not rel_parts:
        return None
    cand1 = "/".join(rel_parts) + ".py"
    if cand1 in indexed_py_files:
        return cand1
    cand2 = "/".join(rel_parts) + "/__init__.py"
    if cand2 in indexed_py_files:
        return cand2
    # Also support `src/` layout (e.g., `from pkg.db import add` -> `src/pkg/db.py`)
    for pref in ("src/", "lib/"):
        if pref + cand1 in indexed_py_files:
            return pref + cand1
        if pref + cand2 in indexed_py_files:
            return pref + cand2
    return None


def link_cross_file_calls(
    store: V2Store,
    scope_id: str,
    target_paths: Optional[Iterable[str]] = None,
) -> int:
    """Resolve cross-file Python import/call edges, re-exports, class inheritance, and pending bindings (RT08, C07, C15, C21, D-09)."""
    file_rows = store.conn.execute(
        "SELECT path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
        (scope_id,),
    ).fetchall()
    all_indexed_files: set[str] = set()
    indexed_py_files: set[str] = set()
    file_imports: dict[str, list[dict[str, Any]]] = {}
    for r in file_rows:
        p = r["path"]
        if not p:
            continue
        all_indexed_files.add(p)
        if p.endswith((".py", ".pyi")):
            indexed_py_files.add(p)
            facts = json.loads(r["facts_json"])
            file_imports[p] = list(facts.get("imports") or [])

    if not all_indexed_files:
        return 0

    sym_rows = store.conn.execute(
        "SELECT key, path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'symbol:%' AND path IS NOT NULL",
        (scope_id,),
    ).fetchall()
    all_sym_keys: set[str] = set()
    symbols_by_file: dict[str, dict[str, str]] = {}
    sym_calls_by_file: dict[str, list[tuple[str, list[str]]]] = {}
    class_bases: dict[tuple[str, str], list[str]] = {}  # (rel_path, class_name) -> bases
    class_methods_writes: dict[tuple[str, str], list[tuple[str, list[str]]]] = {}  # (rel_path, class_name) -> [(sym_key, state_writes)]
    sym_by_short_name: dict[str, list[str]] = {}

    for sr in sym_rows:
        p = sr["path"]
        if not p:
            continue
        all_sym_keys.add(sr["key"])
        facts = json.loads(sr["facts_json"])
        qn = facts.get("qualname")
        if qn:
            symbols_by_file.setdefault(p, {})[qn] = sr["key"]
            short = qn.split(".")[-1]
            sym_by_short_name.setdefault(short, []).append(sr["key"])
            if facts.get("kind") == "class" and facts.get("bases"):
                class_bases[(p, qn)] = list(facts["bases"])
            elif "." in qn and facts.get("state_writes"):
                cls_nm = qn.split(".", 1)[0]
                class_methods_writes.setdefault((p, cls_nm), []).append((sr["key"], list(facts["state_writes"])))
        calls = facts.get("calls") or []
        if calls:
            sym_calls_by_file.setdefault(p, []).append((sr["key"], list(calls)))

    # C15: Recursive re-export resolver (`from pkg import fn` where `pkg/__init__.py` does `from .db import fn`)
    def _resolve_exported_symbol(file_path: str, name: str, seen: set[tuple[str, str]]) -> Optional[str]:
        if (file_path, name) in seen:
            return None
        seen.add((file_path, name))
        local = symbols_by_file.get(file_path, {}).get(name)
        if local:
            return local
        for imp in file_imports.get(file_path) or []:
            asname = str(imp.get("asname") or imp.get("name") or "")
            if asname != name:
                continue
            mod = str(imp.get("module") or "")
            orig_name = str(imp.get("name") or "")
            if orig_name == mod:
                continue
            tgt_f = _resolve_import_module_to_file(mod, file_path, indexed_py_files)
            if tgt_f:
                found = _resolve_exported_symbol(tgt_f, orig_name, seen)
                if found:
                    return found
        return None

    paths_to_link = set(target_paths) if target_paths is not None else indexed_py_files
    added = 0
    with store.transaction():
        # C21: Prune dangling `calls` edges whose target symbol no longer exists in `node`!
        call_edges = store.conn.execute(
            "SELECT dependent, dependency FROM dep WHERE scope_id = ? AND role = 'calls'",
            (scope_id,),
        ).fetchall()
        for ce in call_edges:
            if ce["dependency"] not in all_sym_keys:
                store.conn.execute(
                    "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = 'calls'",
                    (scope_id, ce["dependent"], ce["dependency"]),
                )

        # D-09 (Probe 7.4): Reconcile pending `pending_symbol:<short>` and `file:`/`symbol:` unknown rule bindings!
        pending_rows = store.conn.execute(
            "SELECT dependent, dependency, role, provenance FROM dep "
            "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND resolution = 'unknown'",
            (scope_id,),
        ).fetchall()
        for pr in pending_rows:
            dep_k = pr["dependency"]
            if dep_k.startswith("pending_symbol:"):
                short_nm = dep_k.removeprefix("pending_symbol:")
                matches = sym_by_short_name.get(short_nm, [])
                if len(matches) == 1:
                    tgt_sk = matches[0]
                    # Remove resolved `pending_symbol:` placeholder so it never permanently suspends assurance!
                    store.conn.execute(
                        "DELETE FROM dep WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                        (scope_id, pr["dependent"], dep_k, pr["role"]),
                    )
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'binds', 'exact', ?)",
                        (scope_id, pr["dependent"], tgt_sk, pr["provenance"]),
                    )
                    fp = tgt_sk.removeprefix("symbol:").split("::", 1)[0]
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                        (scope_id, pr["dependent"], f"file:{fp}", pr["provenance"]),
                    )
            elif dep_k.startswith("file:"):
                if dep_k.removeprefix("file:") in all_indexed_files:
                    store.conn.execute(
                        "UPDATE dep SET resolution = 'exact' "
                        "WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                        (scope_id, pr["dependent"], dep_k, pr["role"]),
                    )
            elif dep_k.startswith("symbol:"):
                if dep_k in all_sym_keys:
                    store.conn.execute(
                        "UPDATE dep SET resolution = 'exact' "
                        "WHERE scope_id = ? AND dependent = ? AND dependency = ? AND role = ?",
                        (scope_id, pr["dependent"], dep_k, pr["role"]),
                    )

        file_direct_aliases: dict[str, dict[str, str]] = {}
        file_mod_aliases: dict[str, dict[str, str]] = {}
        for rel_path in sorted(indexed_py_files):
            imports = file_imports.get(rel_path) or []
            if not imports:
                continue
            direct_alias: dict[str, str] = {}
            mod_alias: dict[str, str] = {}
            for imp in imports:
                mod = str(imp.get("module") or "")
                name = str(imp.get("name") or "")
                asname = str(imp.get("asname") or name)
                if not name:
                    continue
                if name == "*":
                    # C-R7: Expand `from db import *` to all exported symbols of `tgt_file`!
                    tgt_file = _resolve_import_module_to_file(mod, rel_path, indexed_py_files)
                    if tgt_file:
                        for qn_e, sk_e in symbols_by_file.get(tgt_file, {}).items():
                            if "." not in qn_e and not qn_e.startswith("_"):
                                direct_alias[qn_e] = sk_e
                elif name == mod:
                    tgt_file = _resolve_import_module_to_file(mod, rel_path, indexed_py_files)
                    if tgt_file:
                        mod_alias[asname] = tgt_file
                        if "." in mod and asname == mod:
                            mod_alias[mod] = tgt_file
                else:
                    tgt_file = _resolve_import_module_to_file(mod, rel_path, indexed_py_files)
                    if tgt_file:
                        sym_found = _resolve_exported_symbol(tgt_file, name, set())
                        if sym_found:
                            direct_alias[asname] = sym_found
                            continue
                    sub_mod = f"{mod}.{name}" if mod and not mod.endswith(".") else f"{mod}{name}"
                    sub_file = _resolve_import_module_to_file(sub_mod, rel_path, indexed_py_files)
                    if sub_file:
                        mod_alias[asname] = sub_file
            file_direct_aliases[rel_path] = direct_alias
            file_mod_aliases[rel_path] = mod_alias

        for rel_path in sorted(paths_to_link & indexed_py_files):
            direct_alias = file_direct_aliases.get(rel_path) or {}
            mod_alias = file_mod_aliases.get(rel_path) or {}
            if not direct_alias and not mod_alias:
                continue
            prov = f"index:{rel_path}"
            # Collect imported class method maps for C-R7 (`svc = Service(); svc.do_hold(conn)`)
            imported_class_methods: dict[str, list[str]] = {}
            for _, sk_imp in direct_alias.items():
                if "::" in sk_imp:
                    f_imp, q_imp = sk_imp.removeprefix("symbol:").split("::", 1)
                    cls_pref = f"{q_imp}."
                    for qn_c, sk_c in symbols_by_file.get(f_imp, {}).items():
                        if qn_c.startswith(cls_pref):
                            m_nm = qn_c[len(cls_pref):]
                            imported_class_methods.setdefault(m_nm, []).append(sk_c)
            for sym_key, calls in sym_calls_by_file.get(rel_path, []):
                for cname in calls:
                    tgt_key: Optional[str] = None
                    res_kind = "exact"
                    if cname in direct_alias:
                        tgt_key = direct_alias[cname]
                    elif "." in cname:
                        parts = cname.split(".")
                        for split_i in range(len(parts) - 1, 0, -1):
                            mod_prefix = ".".join(parts[:split_i])
                            tail = ".".join(parts[split_i:])
                            if mod_prefix in mod_alias:
                                tgt_f = mod_alias[mod_prefix]
                                tgt_key = _resolve_exported_symbol(tgt_f, tail, set())
                                if tgt_key:
                                    break
                        # C-R7: Instance method call `svc.do_hold` matching imported class method `Service.do_hold`
                        if tgt_key is None and len(parts) == 2 and parts[1] in imported_class_methods:
                            cands = imported_class_methods[parts[1]]
                            for cand_sk in cands:
                                if cand_sk != sym_key:
                                    store.conn.execute(
                                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                        "VALUES (?, ?, ?, 'calls', 'possible', ?)",
                                        (scope_id, sym_key, cand_sk, prov),
                                    )
                                    added += 1
                            continue
                    if tgt_key and tgt_key != sym_key:
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'calls', ?, ?)",
                            (scope_id, sym_key, tgt_key, res_kind, prov),
                        )
                        added += 1

        # C07 & C-R3: Class inheritance linking resolving imported & aliased base classes
        # (`from pool import Pool as BasePool; class AdminPool(BasePool)` -> `field:attr.Pool.pending`)!
        def _resolve_base_class_name(src_file: str, base_expr: str) -> str:
            d_al = file_direct_aliases.get(src_file) or {}
            m_al = file_mod_aliases.get(src_file) or {}
            if base_expr in d_al and "::" in d_al[base_expr]:
                return d_al[base_expr].split("::", 1)[1]
            if "." in base_expr:
                parts = base_expr.split(".")
                for split_i in range(len(parts) - 1, 0, -1):
                    mp = ".".join(parts[:split_i])
                    tl = ".".join(parts[split_i:])
                    if mp in m_al:
                        found = _resolve_exported_symbol(m_al[mp], tl, set())
                        if found and "::" in found:
                            return found.split("::", 1)[1]
            return base_expr.split(".")[-1]

        for (sub_path, sub_cls), bases in class_bases.items():
            sub_methods = class_methods_writes.get((sub_path, sub_cls)) or []
            if not sub_methods:
                continue
            prov = f"index:{sub_path}"
            ancestor_names: set[str] = set()
            q = [_resolve_base_class_name(sub_path, b) for b in bases]
            while q:
                bname = q.pop(0)
                if bname in ancestor_names or bname == sub_cls:
                    continue
                ancestor_names.add(bname)
                for (cpath, cnm), cbases in class_bases.items():
                    if cnm == bname:
                        q.extend(_resolve_base_class_name(cpath, cb) for cb in cbases)
            for sym_key, sw_list in sub_methods:
                prefix = f"field:attr.{sub_cls}."
                for wkey in sw_list:
                    if wkey.startswith(prefix):
                        attr = wkey[len(prefix):]
                        for anc in ancestor_names:
                            anc_key = f"field:attr.{anc}.{attr}"
                            _ensure_resource_node(store, scope_id, anc_key, {"kind": "state_field"})
                            store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'writes', 'exact', ?)",
                                (scope_id, anc_key, sym_key, prov),
                            )
    return added


def _ensure_resource_node(store: V2Store, scope_id: str, key: str, facts: dict[str, Any]) -> None:
    store.conn.execute(
        "INSERT OR IGNORE INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
        (scope_id, key, sha256_text(key), canonical_json(facts)),
    )


def ensure_file_indexed(store: V2Store, scope: Scope, repo_root: Path, rel_path: str) -> dict[str, Any]:
    """Fast single-file prioritization for active-file context pulls (H08 & D-09)."""
    res = index_single_file(store, scope, repo_root, rel_path)
    if res.get("changed") and res.get("path"):
        link_cross_file_calls(store, scope.id, target_paths=[res["path"]])
    return res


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

    # Resolve cross-file Python call edges after all files are indexed (RT08)
    link_cross_file_calls(store, scope.id)

    # Determine honest index_state (RT07):
    # - 'unsupported' if there are code files but ZERO Python files
    # - 'partial' if truncated, parse_errors > 0, OR mixed unsupported code languages (TS/JS/Go/SQL/etc.)!
    # - 'current' ONLY if full inventory indexed cleanly with authoritative Python support
    sql_files = sum(1 for r in ordered[:max_files] if r.endswith(".sql"))
    if python_files == 0 and (other_code_files > 0 or sql_files > 0):
        new_state = "unsupported"
    elif truncated or parse_errors > 0 or other_code_files > 0 or sql_files > 0:
        new_state = "partial"
    else:
        new_state = "current"

    snap = gitmeta.snapshot_token(repo_root)
    store.set_scope_state(scope.id, new_state, snapshot=snap)
    # C02 & C-R2: Persist full-index completion & truncation flags so single-file edits
    # NEVER promote an uninitialized or truncated scope from `partial` to `current`!
    store.set_meta(f"scope_truncated:{scope.id}", "1" if truncated else "0")
    store.set_meta(f"scope_full_indexed:{scope.id}", "0" if truncated else "1")
    info = gitmeta.probe_repo(repo_root)
    if info.head:
        store.set_meta(f"indexed_head:{scope.id}", info.head)
    if info.is_repo:
        # RT09: Track currently dirty/untracked paths so git checkout/restore back to clean HEAD is detected!
        d_now = gitmeta.working_tree_delta(repo_root, known_repo=True)
        store.set_meta(f"dirty_indexed:{scope.id}", sorted(d_now.all_touched))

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
