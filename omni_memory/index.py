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
import re
from pathlib import Path
from typing import Any, Iterable, Optional

from . import effects, gitmeta
from .store import Scope, V2Store, canonical_json, now_ms, sha256_text


LANGUAGES_BY_EXT: dict[str, str] = {
    ".py": "python",
    ".pyi": "python",
    ".pyw": "python",
    ".pyx": "cython",
    ".sql": "sql",
    ".sh": "shell",
    ".bash": "shell",
    ".zsh": "shell",
    ".ps1": "powershell",
    ".bat": "batch",
    ".cmd": "batch",
    ".js": "javascript",
    ".jsx": "javascript",
    ".mjs": "javascript",
    ".cjs": "javascript",
    ".ts": "typescript",
    ".tsx": "tsx",
    ".mts": "typescript",
    ".cts": "typescript",
    ".go": "go",
    ".rs": "rust",
    ".dart": "dart",
    ".ex": "elixir",
    ".exs": "elixir",
    ".zig": "zig",
    ".java": "java",
    ".kt": "kotlin",
    ".kts": "kotlin",
    ".rb": "ruby",
    ".php": "php",
    ".cs": "csharp",
    ".swift": "swift",
    ".scala": "scala",
    ".lua": "lua",
    ".pl": "perl",
    ".c": "c",
    ".h": "c",
    ".cpp": "cpp",
    ".cc": "cpp",
    ".cxx": "cpp",
    ".md": "markdown",
    ".json": "json",
    ".yaml": "yaml",
    ".yml": "yaml",
    ".toml": "toml",
}

UNSUPPORTED_CODE_LANGS = frozenset({
    "sql", "shell", "powershell", "batch", "makefile", "cython", "javascript", "typescript", "tsx",
    "go", "rust", "dart", "elixir", "zig", "java", "kotlin", "ruby", "php", "csharp", "swift",
    "scala", "lua", "perl", "c", "cpp",
})
_SPECIAL_CODE_FILENAMES = {
    "makefile": "makefile",
    "gnumakefile": "makefile",
    "rakefile": "ruby",
    "justfile": "makefile",
    "dockerfile": "shell",
    "vagrantfile": "ruby",
}
CODE_EXTS = tuple(
    ext for ext, lang in LANGUAGES_BY_EXT.items()
    if lang == "python" or lang in UNSUPPORTED_CODE_LANGS
)

_NON_PY_SQL_DML_RE = re.compile(
    r"\b(?:UPDATE(?:\s+OR\s+\w+)?|INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|DELETE\s+FROM)\s+"
    r"(?:[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?",
    re.IGNORECASE,
)
_NON_PY_SQL_DYN_RE = re.compile(
    r"\b(?:UPDATE(?:\s+OR\s+\w+)?|INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|DELETE\s+FROM)\s+"
    r"(?:\$\{|\{\s*[A-Za-z_]|['\"`]\s*\+|\$+[A-Za-z_]|%[sd])",
    re.IGNORECASE,
)
_NON_PY_SQL_READ_RE = re.compile(
    r"\bFROM\s+(?:[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?",
    re.IGNORECASE,
)

_GENERATED_SUFFIXES = (".min.js", ".bundle.js", ".min.css", ".chunk.js", ".generated.ts", ".generated.py", ".pb.go")
_MAX_FILE_BYTES = 1_500_000


def classify_file_role(rel_path: str, head_text: str = "") -> str:
    """Tag file role: `source`, `test`, `fixture`, `example`, `vendor`, or `generated`."""
    low = rel_path.lower()
    parts = set(low.split("/"))
    dir_parts = set(low.split("/")[:-1])
    name = low.rsplit("/", 1)[-1]

    if any(name.endswith(suf) for suf in _GENERATED_SUFFIXES) or "generated" in dir_parts:
        return "generated"
    if head_text:
        first_lines = "\n".join(head_text.splitlines()[:5]).lower()
        if "do not edit" in first_lines or "auto-generated" in first_lines or "@generated" in first_lines:
            return "generated"
    # C09: Keep `external/` treated as production source (not vendor) so external-sync services aren't blind!
    if dir_parts & {"vendor", "third_party", "node_modules"}:
        return "vendor"
    # C4-21: Only classify as `fixture` when inside an actual fixtures/testdata/mocks directory
    # (never misclassify production services like `app/fixture_sync.py`!)
    if dir_parts & {"fixtures", "fixture", "testdata", "mocks"}:
        return "fixture"
    if dir_parts & {"example", "examples"}:
        return "example"
    # C-R5: Only classify `test_*.py` as `test` when under a test directory OR importing a test runner
    is_test_dir = bool(dir_parts & {"tests", "test", "__tests__"})
    has_test_import = bool(head_text and ("import pytest" in head_text or "from pytest" in head_text or "import unittest" in head_text or "from unittest" in head_text))
    if (
        is_test_dir
        or name.endswith(("_test.py", "_test.go", ".spec.js", ".spec.ts", ".test.js", ".test.ts"))
        or (name.startswith("test_") and (not head_text or has_test_import))
    ):
        return "test"
    return "source"


def detect_language(rel_path: str, head_text: str = "") -> str:
    p = Path(rel_path)
    ext = p.suffix.lower()
    lang = LANGUAGES_BY_EXT.get(ext, "other")
    if lang == "other":
        special = _SPECIAL_CODE_FILENAMES.get(p.name.lower())
        if special:
            return special
    # C4-04: Detect shebang scripts (e.g. extensionless `#!/usr/bin/env python3` or `#!/bin/bash`)!
    if lang == "other" and head_text.startswith("#!"):
        first = head_text.splitlines()[0].lower()
        if "python" in first:
            return "python"
        if any(s in first for s in ("sh", "bash", "zsh", "dash")):
            return "shell"
        if any(s in first for s in ("node", "deno", "bun")):
            return "javascript"
        if "ruby" in first:
            return "ruby"
        if "perl" in first:
            return "perl"
        if "php" in first:
            return "php"
        return "shell"
    return lang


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

    try:
        text = abs_path.read_text(encoding="utf-8-sig", errors="replace")
    except OSError:
        return {"changed": False, "skipped": "read_error"}

    lang = detect_language(norm, text[:256])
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

    # Non-Python file: preserve file provenance & role honestly; extract non-authoritative SQL table
    # writer hints for `.sql` and unsupported code languages so context pulls & freshness catch them (C4-04 / C4-23)!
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
        if lang in UNSUPPORTED_CODE_LANGS and role in ("source", "generated", "vendor"):
            prov = f"index:{norm}"
            # C-R5-08, RT6-C13 & RT7-C08: Strip language-appropriate line comments (`//` in JS/TS/C-family
            # BEFORE SQL stripping so `// don't` never corrupts `in_sq`, plus `/* ... */` and SQL `--`)!
            if lang == "sql":
                scan_text = effects._strip_sql_comments(text)
            else:
                no_slash_line = re.sub(r"(?<!:)//[^\r\n]*", " ", text)
                no_block = re.sub(r"/\*[\s\S]*?\*/", " ", no_slash_line)
                scan_text = re.sub(r"--[^\r\n]*", " ", no_block)
            write_tbls: set[str] = set()
            for m in _NON_PY_SQL_DML_RE.finditer(scan_text):
                tbl = (m.group(1) or "").lower()
                if tbl and tbl.upper() not in effects._SQL_RESERVED:
                    write_tbls.add(tbl)
            if _NON_PY_SQL_DYN_RE.search(scan_text):
                write_tbls.add("dynamic")
            read_tbls: set[str] = set()
            if lang == "sql":
                for m in _NON_PY_SQL_READ_RE.finditer(scan_text):
                    tbl = (m.group(1) or "").lower()
                    if tbl and tbl.upper() not in effects._SQL_RESERVED and tbl not in write_tbls:
                        read_tbls.add(tbl)
            for tbl in sorted(write_tbls):
                res_key = f"field:sql.{tbl}"
                _ensure_resource_node(store, scope.id, res_key, {"kind": "sql_table", "table": tbl})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                    (scope.id, res_key, file_key, prov),
                )
            for tbl in sorted(read_tbls):
                res_key = f"field:sql.{tbl}"
                _ensure_resource_node(store, scope.id, res_key, {"kind": "sql_table", "table": tbl})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'reads', 'possible', ?)",
                    (scope.id, file_key, res_key, prov),
                )
        # RT6-C15: Re-confirm file-only rule bindings when file is indexed
        store.conn.execute(
            "UPDATE dep SET resolution = 'exact' "
            "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND role IN ('binds', 'binds_file') AND dependency = ?",
            (scope.id, file_key),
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
    # Never delete rule bindings (`provenance LIKE 'claim:%'` or `'legacy:%'`),
    # but downgrade exact symbol bindings in this file to `unknown` until re-verified (D4-04)!
    store.conn.execute(
        "UPDATE dep SET resolution = 'unknown' "
        "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND role = 'binds' "
        "AND dependency LIKE ? AND resolution = 'exact'",
        (scope_id, f"symbol:{rel_path}::%"),
    )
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
        # RT6-C15: Also downgrade file-only rule bindings (`file:<rel_path>`) to `unknown` when the file is deleted!
        store.conn.execute(
            "UPDATE dep SET resolution = 'unknown' "
            "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND role IN ('binds', 'binds_file') "
            "AND dependency = ? AND resolution = 'exact'",
            (scope_id, f"file:{rel_path}"),
        )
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
        # RT6-C15: Re-confirm file-only bindings when file exists
        store.conn.execute(
            "UPDATE dep SET resolution = 'exact' "
            "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND role IN ('binds', 'binds_file') AND dependency = ?",
            (scope_id, file_key),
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
                "referenced_names": sym.referenced_names,
                "state_reads": sym.state_reads,
                "state_writes": sym.state_writes,
                "sql_effects": sym.sql_effects,
                "unresolved_writers": sym.unresolved_writers,
                "guarded_transition": sym.guarded_transition,
                "in_transaction": sym.in_transaction,
                "bases": sym.bases,
                "class_attr_defaults": sym.class_attr_defaults,
                "self_exec_aliases": sym.self_exec_aliases,
                "property_attrs": sym.property_attrs,
                "init_attr_values": sym.init_attr_values,
                "is_pure_passthrough_wrapper": sym.is_pure_passthrough_wrapper,
                "extractor_version": effects.EXTRACTOR_VERSION,
            }
            store.conn.execute(
                "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, path=excluded.path, facts_json=excluded.facts_json",
                (scope_id, sym.symbol_key, sym.semantic_digest, fx.rel_path, canonical_json(sym_facts)),
            )
            # Re-confirm rule bindings that match this still-existing symbol (D4-04)
            store.conn.execute(
                "UPDATE dep SET resolution = 'exact' "
                "WHERE scope_id = ? AND dependent LIKE 'rule:%' AND role = 'binds' AND dependency = ?",
                (scope_id, sym.symbol_key),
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
            local_by_qual = {s.qualname: s.symbol_key for s in fx.symbols}
            local_kind_by_key = {s.symbol_key: s.kind for s in fx.symbols}
            for cname in sym.calls:
                short = cname.split(".")[-1]
                targets = local_by_name.get(short, [])
                if len(targets) == 1 and targets[0] != sym.symbol_key:
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'calls', 'exact', ?)",
                        (scope_id, sym.symbol_key, targets[0], prov),
                    )
                    # RT6-C10: Instantiating a local class links to `__init__`/`__enter__`/`__exit__`/`__call__`!
                    if local_kind_by_key.get(targets[0]) == "class":
                        cls_qn = targets[0].split("::", 1)[1]
                        for dunder in ("__init__", "__enter__", "__exit__", "__call__"):
                            dk = local_by_qual.get(f"{cls_qn}.{dunder}")
                            if dk and dk != sym.symbol_key:
                                store.conn.execute(
                                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                    "VALUES (?, ?, ?, 'calls', 'possible', ?)",
                                    (scope_id, sym.symbol_key, dk, prov),
                                )
                elif len(targets) > 1:
                    for tgt in targets:
                        if tgt != sym.symbol_key:
                            store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'calls', 'possible', ?)",
                                (scope_id, sym.symbol_key, tgt, prov),
                            )
            # RT6-C12: Intra-file callback/dispatch table references (`HANDLERS = {"go": inner_write}`)!
            for rname in sym.referenced_names:
                if "." in rname:
                    continue
                for tgt in local_by_name.get(rname, []):
                    if tgt != sym.symbol_key:
                        store.conn.execute(
                            "INSERT OR IGNORE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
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
    sym_calls_by_file: dict[str, list[tuple[str, list[str], list[str], str]]] = {}
    class_bases: dict[tuple[str, str], list[str]] = {}  # (rel_path, class_name) -> bases
    class_methods_writes: dict[tuple[str, str], list[tuple[str, list[str]]]] = {}
    class_methods_by_name: dict[str, dict[str, list[str]]] = {}  # cls_name -> method_name -> [sym_key]
    class_defaults_by_key: dict[tuple[str, str], tuple[str, dict[str, Any]]] = {}  # (rel_path, cls_name) -> (sym_key, defaults)
    class_defaults_by_name: dict[str, dict[str, Any]] = {}  # cls_name -> defaults
    class_exec_aliases_by_name: dict[str, set[str]] = {}  # cls_name -> {self_exec_alias}
    class_props_by_name: dict[str, tuple[str, set[str]]] = {}  # cls_name -> (sym_key, {prop_attr})
    sym_facts_by_key: dict[str, tuple[str, dict[str, Any]]] = {}
    sym_by_short_name: dict[str, list[str]] = {}

    for sr in sym_rows:
        p = sr["path"]
        if not p:
            continue
        all_sym_keys.add(sr["key"])
        facts = json.loads(sr["facts_json"])
        sym_facts_by_key[sr["key"]] = (p, facts)
        qn = facts.get("qualname")
        if qn:
            symbols_by_file.setdefault(p, {})[qn] = sr["key"]
            short = qn.split(".")[-1]
            sym_by_short_name.setdefault(short, []).append(sr["key"])
            if facts.get("kind") == "class":
                if facts.get("bases"):
                    class_bases[(p, qn)] = list(facts["bases"])
                if facts.get("class_attr_defaults"):
                    class_defaults_by_key[(p, qn)] = (sr["key"], dict(facts["class_attr_defaults"]))
                    class_defaults_by_name.setdefault(qn, {}).update(facts["class_attr_defaults"])
                if facts.get("self_exec_aliases"):
                    class_exec_aliases_by_name.setdefault(qn, set()).update(facts["self_exec_aliases"])
                if facts.get("property_attrs"):
                    prev_sk, prev_ps = class_props_by_name.get(qn, (sr["key"], set()))
                    class_props_by_name[qn] = (prev_sk, prev_ps | set(facts["property_attrs"]))
            elif "." in qn:
                cls_nm, meth_nm = qn.rsplit(".", 1)
                class_methods_by_name.setdefault(cls_nm, {}).setdefault(meth_nm, []).append(sr["key"])
                if facts.get("state_writes"):
                    class_methods_writes.setdefault((p, cls_nm), []).append((sr["key"], list(facts["state_writes"])))
        calls = list(facts.get("calls") or [])
        refs = list(facts.get("referenced_names") or [])
        if calls or refs:
            sym_calls_by_file.setdefault(p, []).append((sr["key"], calls, refs, str(qn or "")))

    # C15 & C4-20: Recursive re-export resolver (`from pkg import fn` & `from .db import *`)
    def _resolve_exported_symbol(file_path: str, name: str, seen: set[tuple[str, str]]) -> Optional[str]:
        if (file_path, name) in seen:
            return None
        seen.add((file_path, name))
        local = symbols_by_file.get(file_path, {}).get(name)
        if local:
            return local
        for imp in file_imports.get(file_path) or []:
            mod = str(imp.get("module") or "")
            orig_name = str(imp.get("name") or "")
            asname = str(imp.get("asname") or orig_name)
            imp_kind = str(imp.get("kind") or ("from" if orig_name != mod else "import"))
            if imp_kind == "from" and orig_name == "*":
                tgt_f = _resolve_import_module_to_file(mod, file_path, indexed_py_files)
                if tgt_f:
                    found = _resolve_exported_symbol(tgt_f, name, seen)
                    if found:
                        return found
                continue
            if asname != name:
                continue
            if imp_kind == "import":
                continue
            tgt_f = _resolve_import_module_to_file(mod, file_path, indexed_py_files)
            if tgt_f:
                found = _resolve_exported_symbol(tgt_f, orig_name, seen)
                if found:
                    return found
        return None

    # RT6-C12: Recursive aliased submodule re-export resolver (`from . import db as sub_alias` in `pkg/__init__.py`)!
    def _resolve_exported_module(file_path: str, name: str, seen: set[tuple[str, str]]) -> Optional[str]:
        if (file_path, name) in seen:
            return None
        seen.add((file_path, name))
        for imp in file_imports.get(file_path) or []:
            mod = str(imp.get("module") or "")
            orig_name = str(imp.get("name") or "")
            asname = str(imp.get("asname") or orig_name)
            imp_kind = str(imp.get("kind") or ("from" if orig_name != mod else "import"))
            if asname != name:
                continue
            if imp_kind == "import":
                tgt_f = _resolve_import_module_to_file(mod, file_path, indexed_py_files)
                if tgt_f:
                    return tgt_f
            else:
                sub_mod = f"{mod}{orig_name}" if mod.endswith(".") else (f"{mod}.{orig_name}" if mod else orig_name)
                sub_f = _resolve_import_module_to_file(sub_mod, file_path, indexed_py_files)
                if sub_f:
                    return sub_f
                tgt_f = _resolve_import_module_to_file(mod, file_path, indexed_py_files)
                if tgt_f:
                    found_m = _resolve_exported_module(tgt_f, orig_name, seen)
                    if found_m:
                        return found_m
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

        def _expand_star_exports(tgt_f: str, seen_f: set[str]) -> dict[str, str]:
            """Recursively expand `from pkg import *` including chained star re-exports (C-R5-07)."""
            if tgt_f in seen_f:
                return {}
            seen_f.add(tgt_f)
            out: dict[str, str] = {}
            for qn_e, sk_e in symbols_by_file.get(tgt_f, {}).items():
                if "." not in qn_e and not qn_e.startswith("_"):
                    out[qn_e] = sk_e
            for sub_imp in file_imports.get(tgt_f) or []:
                sub_mod = str(sub_imp.get("module") or "")
                sub_nm = str(sub_imp.get("name") or "")
                sub_as = str(sub_imp.get("asname") or sub_nm)
                sub_kind = str(sub_imp.get("kind") or ("from" if sub_nm != sub_mod else "import"))
                if sub_kind == "from" and sub_nm == "*":
                    sf = _resolve_import_module_to_file(sub_mod, tgt_f, indexed_py_files)
                    if sf:
                        for k_s, v_s in _expand_star_exports(sf, seen_f).items():
                            out.setdefault(k_s, v_s)
                elif sub_as and not sub_as.startswith("_") and sub_as not in out:
                    found_s = _resolve_exported_symbol(tgt_f, sub_as, set())
                    if found_s:
                        out[sub_as] = found_s
            return out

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
                imp_kind = str(imp.get("kind") or ("from" if name != mod else "import"))
                if not name:
                    continue
                if name == "*":
                    # C-R7, C4-20 & C-R5-07: Recursively expand `from pkg import *` -> `from .db import *`!
                    tgt_file = _resolve_import_module_to_file(mod, rel_path, indexed_py_files)
                    if tgt_file:
                        for qn_e, sk_e in _expand_star_exports(tgt_file, set()).items():
                            direct_alias.setdefault(qn_e, sk_e)
                elif imp_kind == "import":
                    tgt_file = _resolve_import_module_to_file(mod, rel_path, indexed_py_files)
                    if tgt_file:
                        mod_alias[asname] = tgt_file
                        if "." in mod and asname == mod:
                            mod_alias[mod] = tgt_file
                else:
                    # C4-17: `from hold import hold` has imp_kind == "from", so ALWAYS try symbol resolution first!
                    tgt_file = _resolve_import_module_to_file(mod, rel_path, indexed_py_files)
                    if tgt_file:
                        sym_found = _resolve_exported_symbol(tgt_file, name, set())
                        if sym_found:
                            direct_alias[asname] = sym_found
                            continue
                        # RT6-C12: Follow aliased submodule re-export (`from . import db as sub_alias`)!
                        reexp_mod = _resolve_exported_module(tgt_file, name, set())
                        if reexp_mod:
                            mod_alias[asname] = reexp_mod
                            continue
                    sub_mod = f"{mod}.{name}" if mod and not mod.endswith(".") else f"{mod}{name}"
                    sub_file = _resolve_import_module_to_file(sub_mod, rel_path, indexed_py_files)
                    if sub_file:
                        mod_alias[asname] = sub_file
            file_direct_aliases[rel_path] = direct_alias
            file_mod_aliases[rel_path] = mod_alias

        # Helper for resolving base class names (C07 / C-R3 / C4-07 / C4-19 / P-A05c)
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

        def _ancestor_classes(src_file: str, cls_name: str) -> set[str]:
            ancs: set[str] = set()
            q = [_resolve_base_class_name(src_file, b) for b in class_bases.get((src_file, cls_name), [])]
            while q:
                bname = q.pop(0)
                if bname in ancs or bname == cls_name:
                    continue
                ancs.add(bname)
                for (cpath, cnm), cbases in class_bases.items():
                    if cnm == bname:
                        q.extend(_resolve_base_class_name(cpath, cb) for cb in cbases)
            return ancs

        # Pre-index file roles so C4-21 / C-R5-05 ONLY promotes fixture/example callees when called by
        # production `source`/`generated`/`vendor` files (NEVER when called by `test` files!)
        file_roles_map: dict[str, str] = {}
        for r_fr in file_rows:
            if r_fr["path"]:
                file_roles_map[r_fr["path"]] = json.loads(r_fr["facts_json"]).get("file_role", "source")

        called_fixture_or_example_syms: set[str] = set()
        for rel_path in sorted(paths_to_link & indexed_py_files):
            caller_is_prod = file_roles_map.get(rel_path, "source") in ("source", "generated", "vendor")
            direct_alias = file_direct_aliases.get(rel_path) or {}
            mod_alias = file_mod_aliases.get(rel_path) or {}
            prov = f"index:{rel_path}"
            # C-R7 & C4-19: Collect imported class method maps from BOTH direct_alias AND mod_alias
            imported_class_methods: dict[str, list[str]] = {}
            for _, sk_imp in direct_alias.items():
                if "::" in sk_imp:
                    f_imp, q_imp = sk_imp.removeprefix("symbol:").split("::", 1)
                    cls_pref = f"{q_imp}."
                    for qn_c, sk_c in symbols_by_file.get(f_imp, {}).items():
                        if qn_c.startswith(cls_pref):
                            m_nm = qn_c[len(cls_pref):]
                            imported_class_methods.setdefault(m_nm, []).append(sk_c)
            for _, mod_f in mod_alias.items():
                for qn_c, sk_c in symbols_by_file.get(mod_f, {}).items():
                    if "." in qn_c:
                        m_nm = qn_c.rsplit(".", 1)[1]
                        if sk_c not in imported_class_methods.get(m_nm, []):
                            imported_class_methods.setdefault(m_nm, []).append(sk_c)

            for sym_key, calls, refs, sym_qn in sym_calls_by_file.get(rel_path, []):
                # C4-18 & C-R5-06: Value-referenced imported symbols — BOTH bare (`hold`) AND module-qualified
                # (`db.hold`, `@auth.require_auth`)!
                for rname in refs:
                    tgt_ref: Optional[str] = None
                    if rname in direct_alias:
                        tgt_ref = direct_alias[rname]
                    elif "." in rname:
                        rparts = rname.split(".")
                        for split_i in range(len(rparts) - 1, 0, -1):
                            mp = ".".join(rparts[:split_i])
                            tl = ".".join(rparts[split_i:])
                            if mp in mod_alias:
                                tgt_ref = _resolve_exported_symbol(mod_alias[mp], tl, set())
                                if tgt_ref:
                                    break
                    if tgt_ref and tgt_ref != sym_key:
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'calls', 'possible', ?)",
                            (scope_id, sym_key, tgt_ref, prov),
                        )
                        added += 1
                        if caller_is_prod:
                            called_fixture_or_example_syms.add(tgt_ref)

                for cname in calls:
                    tgt_key: Optional[str] = None
                    res_kind = "exact"
                    # C-R5-02: Inherited `self.<alias>(...)` where ancestor class assigned `self.<alias> = conn.execute`!
                    if cname.startswith("self.") and "." in sym_qn and caller_is_prod:
                        enclosing_cls = sym_qn.rsplit(".", 1)[0]
                        attr_called = cname.split(".", 1)[1]
                        for anc_cls in _ancestor_classes(rel_path, enclosing_cls):
                            if attr_called in class_exec_aliases_by_name.get(anc_cls, set()):
                                _ensure_resource_node(store, scope_id, "field:sql.dynamic", {"kind": "sql_dynamic", "reason": "inherited_self_exec_alias"})
                                store.conn.execute(
                                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                    "VALUES (?, 'field:sql.dynamic', ?, 'unresolved_writer', 'unknown', ?)",
                                    (scope_id, sym_key, prov),
                                )
                                break
                    # C4-19: `super().hold(...)` -> resolve against ancestor base classes of enclosing class!
                    if cname.startswith("super.") and "." in sym_qn:
                        enclosing_cls = sym_qn.rsplit(".", 1)[0]
                        meth_nm = cname.split(".", 1)[1]
                        for anc_cls in _ancestor_classes(rel_path, enclosing_cls):
                            for base_sk in class_methods_by_name.get(anc_cls, {}).get(meth_nm, []):
                                if base_sk != sym_key:
                                    store.conn.execute(
                                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                        "VALUES (?, ?, ?, 'calls', 'exact', ?)",
                                        (scope_id, sym_key, base_sk, prov),
                                    )
                                    added += 1
                                    if caller_is_prod:
                                        called_fixture_or_example_syms.add(base_sk)
                        continue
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
                        # C-R7 & C4-19: Instance method call `svc.do_hold` matching imported class method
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
                                    if caller_is_prod:
                                        called_fixture_or_example_syms.add(cand_sk)
                            continue
                    if tgt_key and tgt_key != sym_key:
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'calls', ?, ?)",
                            (scope_id, sym_key, tgt_key, res_kind, prov),
                        )
                        added += 1
                        if caller_is_prod:
                            called_fixture_or_example_syms.add(tgt_key)
                        # RT6-C10: When calling/instantiating an imported class (`with PoolGuard(conn):` or
                        # `u = PoolUpdater(conn); u()`), link `__init__`, `__enter__`, `__exit__`, `__call__`!
                        tgt_info = sym_facts_by_key.get(tgt_key)
                        if tgt_info and tgt_info[1].get("kind") == "class":
                            t_cls_file, t_cls_facts = tgt_info
                            t_cls_qn = str(t_cls_facts.get("qualname") or "")
                            cls_chain = [t_cls_qn] + sorted(_ancestor_classes(t_cls_file, t_cls_qn))
                            for c_nm in cls_chain:
                                for dunder in ("__init__", "__enter__", "__exit__", "__call__"):
                                    for d_sk in class_methods_by_name.get(c_nm, {}).get(dunder, []):
                                        if d_sk != sym_key:
                                            store.conn.execute(
                                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                                "VALUES (?, ?, ?, 'calls', 'possible', ?)",
                                                (scope_id, sym_key, d_sk, prov),
                                            )
                                            added += 1
                                            if caller_is_prod:
                                                called_fixture_or_example_syms.add(d_sk)

        # C4-21: If a production `source` file imports/calls a symbol in an `example`/`fixture` file,
        # emit that symbol's resource `writes` / `unresolved_writer` edges so it is never silently blind!
        for tgt_sk in called_fixture_or_example_syms:
            info_pair = sym_facts_by_key.get(tgt_sk)
            if not info_pair:
                continue
            tfp, tfacts = info_pair
            if tfacts.get("file_role") not in ("fixture", "example"):
                continue
            tprov = f"index:{tfp}"
            for eff in tfacts.get("sql_effects") or []:
                if eff.get("kind") == "write" and eff.get("table"):
                    res_key = f"field:sql.{eff['table']}"
                    _ensure_resource_node(store, scope_id, res_key, {"kind": "sql_table", "table": eff["table"]})
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'writes', ?, ?)",
                        (scope_id, res_key, tgt_sk, eff.get("resolution", "exact"), tprov),
                    )
            for uw in tfacts.get("unresolved_writers") or []:
                res_key = uw["resource"]
                _ensure_resource_node(store, scope_id, res_key, {"kind": "sql_dynamic", "reason": uw["reason"]})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                    (scope_id, res_key, tgt_sk, tprov),
                )
            for wkey in tfacts.get("state_writes") or []:
                _ensure_resource_node(store, scope_id, wkey, {"kind": "state_field"})
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'writes', 'exact', ?)",
                    (scope_id, wkey, tgt_sk, tprov),
                )

        # C07, C-R3, P-A05c & C4-07: Bidirectional + sibling-mixin class inheritance propagation!
        # Group methods by simple class name across files so ancestor/mixin writes propagate cleanly.
        writes_by_cls_name: dict[str, list[tuple[str, str, list[str]]]] = {}
        for (cpath, cnm), mlist in class_methods_writes.items():
            writes_by_cls_name.setdefault(cnm, []).extend((cpath, sk, sw) for sk, sw in mlist)

        for (sub_path, sub_cls), bases in class_bases.items():
            prov = f"index:{sub_path}"
            ancestor_names = _ancestor_classes(sub_path, sub_cls)
            if not ancestor_names:
                continue
            # 1) Subclass writes -> Ancestor fields
            for sym_key, sw_list in class_methods_writes.get((sub_path, sub_cls)) or []:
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
            # C-R5-04 & RT6-A09: Subclass class-body default overrides (`class AdminPool(Pool): pending = 10`
            # OR `class ZeroCapPool(BasePool): capacity = 0` when ancestor had a different default!) ->
            # flag ancestor `field:attr.<Anc>.<attr>` as an unresolved/overriding writer!
            if (sub_path, sub_cls) in class_defaults_by_key and file_roles_map.get(sub_path, "source") in ("source", "generated", "vendor"):
                sub_cls_sk, sub_defs = class_defaults_by_key[(sub_path, sub_cls)]
                for attr_nm, dval in sub_defs.items():
                    for anc in ancestor_names:
                        anc_defs = class_defaults_by_name.get(anc) or {}
                        differs_from_anc = (attr_nm in anc_defs and anc_defs[attr_nm] != dval)
                        if dval != 0 or differs_from_anc:
                            anc_key = f"field:attr.{anc}.{attr_nm}"
                            _ensure_resource_node(store, scope_id, anc_key, {"kind": "state_field"})
                            store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                                (scope_id, anc_key, sub_cls_sk, prov),
                            )
            # RT6-A05 / RT6-C04: Propagate inherited `@property`/`@setter` descriptors along class hierarchy!
            for anc in ancestor_names:
                anc_prop_entry = class_props_by_name.get(anc)
                if anc_prop_entry:
                    anc_prop_sk, anc_props = anc_prop_entry
                    for pattr in anc_props:
                        sub_pkey = f"field:attr.{sub_cls}.{pattr}"
                        _ensure_resource_node(store, scope_id, sub_pkey, {"kind": "state_field"})
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                            (scope_id, sub_pkey, anc_prop_sk, prov),
                        )
            sub_prop_entry = class_props_by_name.get(sub_cls)
            if sub_prop_entry:
                sub_prop_sk, sub_props = sub_prop_entry
                for pattr in sub_props:
                    for anc in ancestor_names:
                        anc_pkey = f"field:attr.{anc}.{pattr}"
                        _ensure_resource_node(store, scope_id, anc_pkey, {"kind": "state_field"})
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                            (scope_id, anc_pkey, sub_prop_sk, prov),
                        )
            # 2) P-A05c: Ancestor writes -> Subclass fields (catches `BasePool.bypass_confirm` mutating
            #    an attribute `ChildPool.hold` only reads!)
            # 3) C4-07: Sibling-base mixin writes (`class AdminPool(BumpMixin, Pool): pass`) -> co-inherited
            #    bases (`Pool`) AND `AdminPool`, even when `AdminPool` defines zero own methods!
            for anc in ancestor_names:
                anc_prefix = f"field:attr.{anc}."
                for anc_path, anc_sym_key, anc_sw in writes_by_cls_name.get(anc) or []:
                    for wkey in anc_sw:
                        if not wkey.startswith(anc_prefix):
                            continue
                        attr = wkey[len(anc_prefix):]
                        # Downward to subclass
                        sub_key = f"field:attr.{sub_cls}.{attr}"
                        _ensure_resource_node(store, scope_id, sub_key, {"kind": "state_field"})
                        store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'writes', 'exact', ?)",
                            (scope_id, sub_key, anc_sym_key, f"index:{anc_path}"),
                        )
                        # Crosswise to co-inherited sibling bases (mixins!)
                        for sib in ancestor_names:
                            if sib == anc:
                                continue
                            sib_key = f"field:attr.{sib}.{attr}"
                            _ensure_resource_node(store, scope_id, sib_key, {"kind": "state_field"})
                            store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'writes', 'exact', ?)",
                                (scope_id, sib_key, anc_sym_key, f"index:{anc_path}"),
                            )
    return added


def _ensure_resource_node(store: V2Store, scope_id: str, key: str, facts: dict[str, Any]) -> None:
    store.conn.execute(
        "INSERT OR IGNORE INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
        (scope_id, key, sha256_text(key), canonical_json(facts)),
    )


def ensure_file_indexed(store: V2Store, scope: Scope, repo_root: Path, rel_path: str) -> dict[str, Any]:
    """Fast single-file prioritization for active-file context pulls (H08, D-09 & C4-13)."""
    res = index_single_file(store, scope, repo_root, rel_path)
    if res.get("path"):
        # C4-13: Track explicitly indexed paths (including `.gitignore`d files) so freshness always checks them!
        key = f"extra_indexed:{scope.id}"
        try:
            cur = set(json.loads(store.get_meta(key, "[]") or "[]"))
        except ValueError:
            cur = set()
        if res["path"] not in cur:
            cur.add(res["path"])
            store.set_meta(key, sorted(cur))
    if res.get("changed") and res.get("path"):
        link_cross_file_calls(store, scope.id, target_paths=[res["path"]])
    return res


def discover_imported_gitignored_files(
    store: V2Store,
    scope_id: str,
    repo_root: Path,
) -> list[str]:
    """Find local `.gitignore`d `.py` modules imported by indexed production files (C4-13 / C-R5-01).

    Handles absolute imports, relative dot imports (`from .local_override import x`, `from . import local_override`),
    package `__init__.py` (`from plugins import x`), and `src/`/`lib/` prefixes!
    """
    rows = store.conn.execute(
        "SELECT path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
        (scope_id,),
    ).fetchall()
    indexed_set = {r["path"] for r in rows}
    discovered: set[str] = set()

    def _candidates_for(mod_spec: str, importer: str) -> list[str]:
        if not mod_spec:
            return []
        if mod_spec.startswith("."):
            dots = len(mod_spec) - len(mod_spec.lstrip("."))
            rest = mod_spec[dots:]
            base_parts = importer.split("/")[:-1]
            up = dots - 1
            if up > len(base_parts):
                return []
            prefix_parts = base_parts[: len(base_parts) - up] if up > 0 else base_parts
            mod_parts = [p for p in rest.split(".") if p]
            rel_parts = prefix_parts + mod_parts
        else:
            rel_parts = [p for p in mod_spec.split(".") if p]
        if not rel_parts:
            return []
        joined = "/".join(rel_parts)
        cands = [joined + ".py", joined + "/__init__.py"]
        for pref in ("src/", "lib/"):
            cands.append(pref + joined + ".py")
            cands.append(pref + joined + "/__init__.py")
        return cands

    for r in rows:
        imp_path = r["path"]
        if not imp_path or not imp_path.endswith((".py", ".pyi", ".pyw")):
            continue
        try:
            facts = json.loads(r["facts_json"])
        except ValueError:
            continue
        if facts.get("file_role", "source") not in ("source", "generated", "vendor"):
            continue
        for imp in facts.get("imports") or []:
            mod = str(imp.get("module") or "")
            name = str(imp.get("name") or "")
            specs: list[str] = []
            if mod:
                specs.append(mod)
            if name and name != "*" and name != mod:
                sub = f"{mod}{name}" if mod.endswith(".") else (f"{mod}.{name}" if mod else name)
                specs.append(sub)
            for sp in specs:
                for cand in _candidates_for(sp, imp_path):
                    if cand in indexed_set or cand in discovered:
                        continue
                    norm = gitmeta.normalize_rel_path(cand, repo_root)
                    if norm and norm not in indexed_set and (repo_root / norm).is_file():
                        discovered.add(norm)
    return sorted(discovered)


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
    skipped_external = 0
    skipped_paths: list[str] = []
    truncated = len(ordered) > max_files

    for rel in ordered[:max_files]:
        res = index_single_file(store, scope, repo_root, rel)
        if res.get("skipped"):
            if res.get("skipped") in ("out_of_root", "too_large", "read_error"):
                skipped_external += 1
                skipped_paths.append(rel)
            continue
        indexed += 1
        if res.get("cache_hit"):
            cache_hits += 1
        if not res.get("parse_ok", True):
            parse_errors += 1
        lang = res.get("language")
        if lang == "python":
            python_files += 1
        elif lang in UNSUPPORTED_CODE_LANGS:
            other_code_files += 1

    # RT6-C01: Persist skipped large/symlink/unreadable paths so subsequent edits NEVER promote `partial` -> `current`!
    store.set_meta(f"scope_skipped_files:{scope.id}", sorted(set(skipped_paths)))

    # C-R5-01: Discover and index local `.gitignore`d Python modules imported by production files at `init`!
    if not truncated:
        for _ in range(3):
            extra_ignored = discover_imported_gitignored_files(store, scope.id, repo_root)
            if not extra_ignored:
                break
            extra_key = f"extra_indexed:{scope.id}"
            try:
                cur_extra = set(json.loads(store.get_meta(extra_key, "[]") or "[]"))
            except ValueError:
                cur_extra = set()
            for rel_ig in extra_ignored:
                res_ig = index_single_file(store, scope, repo_root, rel_ig)
                if not res_ig.get("skipped"):
                    indexed += 1
                    python_files += 1
                    if not res_ig.get("parse_ok", True):
                        parse_errors += 1
                    cur_extra.add(rel_ig)
            store.set_meta(extra_key, sorted(cur_extra))

    # Resolve cross-file Python call edges after all files are indexed (RT08)
    link_cross_file_calls(store, scope.id)

    # Determine honest index_state (RT07 / C4-04 / C4-12):
    # - 'unsupported' if there are code files but ZERO Python files
    # - 'partial' if truncated, parse_errors > 0, external/unreadable symlinks skipped, OR unsupported code/SQL/shell files!
    # - 'current' ONLY if full inventory indexed cleanly with authoritative Python support
    if python_files == 0 and other_code_files > 0:
        new_state = "unsupported"
    elif truncated or parse_errors > 0 or other_code_files > 0 or skipped_external > 0:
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


def _coerce_opt_int(val: Any) -> Optional[int]:
    if isinstance(val, bool) or val is None:
        return None
    if isinstance(val, int):
        return val
    if isinstance(val, str) and val.strip().lstrip("-").isdigit():
        try:
            return int(val.strip())
        except ValueError:
            return None
    return None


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
    safe_start = _coerce_opt_int(line_start)
    safe_end = _coerce_opt_int(line_end)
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
            (scope.id, session_id, norm, digest, safe_start, safe_end, role, 1 if attested else 0, ts),
        )
    return {
        "path": norm,
        "digest": digest,
        "role": role,
        "attested": attested,
        "binding_kind": "observed" if attested else "declared",
    }
