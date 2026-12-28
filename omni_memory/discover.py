"""Cold-repo automatic discovery & formally-verified LLM-assisted mapping for Omni-Memory V2.

Turns a cold repository (0 prior conversation) into structured domain entities,
DB contracts, state-transition graphs, candidate invariants, and SANY/TLC-verified
models — while strictly enforcing V2 trust invariants:
- Everything auto-discovered or LLM-proposed is stored as `authority="inferred"`,
  `state="candidate"` (never forged as `user_stated` and never overwriting human rules).
- Every LLM proposal passes the Zero-Bullshit Verification Gate:
  1. Live source/symbol/table/column existence check (rejects hallucinations).
  2. Typed IR ABI 1 validation + anti-tautology + bounds-weakening guards.
  3. Real local SANY/TLC execution + instant 0ms DB schema verification.
"""
from __future__ import annotations

import ast
import json
import re
from pathlib import Path
from typing import Any, Optional

from . import checks, claims, config, dbschema, effects, gitmeta, index, model, worker
from .store import Scope, V2Store, canonical_json, now_ms, sha256_text

_ROUTE_METHODS = frozenset({"get", "post", "put", "patch", "delete", "options", "head", "route", "api_route"})


def _slug(text: str) -> str:
    s = re.sub(r"[^a-zA-Z0-9_]+", "_", (text or "").strip().lower()).strip("_")
    return s[:48] or "item"


def _extract_python_routes_and_asserts(
    repo_root: Path, rel_path: str
) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Extract FastAPI/Flask/Starlette HTTP routes and production `assert` guards via stdlib AST."""
    abs_p = repo_root / rel_path
    if not abs_p.is_file():
        return [], []
    try:
        src = abs_p.read_text(encoding="utf-8-sig", errors="replace")
        tree = ast.parse(src, filename=rel_path)
    except (OSError, SyntaxError):
        return [], []

    routes: list[dict[str, Any]] = []
    asserts: list[dict[str, Any]] = []

    def _visit_fn(fn: ast.AST, prefix: str = "") -> None:
        if not isinstance(fn, (ast.FunctionDef, ast.AsyncFunctionDef)):
            return
        qn = f"{prefix}{fn.name}" if prefix else fn.name
        sym_ref = f"{rel_path}::{qn}"
        for dec in fn.decorator_list:
            if isinstance(dec, ast.Call) and isinstance(dec.func, ast.Attribute):
                attr = dec.func.attr.lower()
                if attr in _ROUTE_METHODS:
                    route_path = ""
                    if dec.args and isinstance(dec.args[0], ast.Constant) and isinstance(dec.args[0].value, str):
                        route_path = dec.args[0].value
                    else:
                        for kw in dec.keywords:
                            if kw.arg in ("path", "rule") and isinstance(kw.value, ast.Constant) and isinstance(kw.value.value, str):
                                route_path = kw.value.value
                    methods = [attr.upper()] if attr not in ("route", "api_route") else ["GET"]
                    for kw in dec.keywords:
                        if kw.arg == "methods" and isinstance(kw.value, (ast.List, ast.Tuple, ast.Set)):
                            ms = [
                                str(e.value).upper()
                                for e in kw.value.elts
                                if isinstance(e, ast.Constant) and isinstance(e.value, str)
                            ]
                            if ms:
                                methods = ms
                    if route_path:
                        routes.append({
                            "methods": methods,
                            "path": route_path,
                            "symbol": sym_ref,
                            "file": rel_path,
                            "line": fn.lineno,
                        })
        # Extract simple `assert <cmp>` invariants referencing function parameters / self attributes
        params = [a.arg for a in fn.args.posonlyargs + fn.args.args if a.arg not in ("self", "cls")]
        allowed = set(params)
        for node in ast.walk(fn):
            if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
                allowed.add(node.attr)
        for stmt in fn.body:
            if isinstance(stmt, ast.Assert) and allowed:
                ir_pred = effects._ast_expr_to_ir(stmt.test, allowed)
                if isinstance(ir_pred, list) and ir_pred and ir_pred[0] in ("lt", "le", "gt", "ge", "eq", "ne", "and", "or"):
                    asserts.append({
                        "symbol": sym_ref,
                        "predicate": ir_pred,
                        "line": stmt.lineno,
                        "source": ast.unparse(stmt.test) if hasattr(ast, "unparse") else str(ir_pred),
                    })

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn(node)
        elif isinstance(node, ast.ClassDef):
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_fn(item, prefix=f"{node.name}.")
    return routes, asserts


def _extract_enum_state_machines(
    transitions: list[tuple[str, dict[str, Any], dict[str, Any]]]
) -> list[dict[str, Any]]:
    """Build explicit state-machine transition graphs for enum/string status variables."""
    machines: dict[str, dict[str, Any]] = {}
    for sym_ref, facts, gt in transitions:
        action_name = str(facts.get("qualname") or sym_ref).split(".")[-1]
        for br in gt.get("branches") or [gt]:
            guard = br.get("guard")
            updates = br.get("updates") or {}
            # Collect guarded equality preconditions: var == enum("draft")
            guard_eqs: dict[str, set[str]] = {}

            def _scan_guard(expr: Any) -> None:
                if not isinstance(expr, list) or not expr:
                    return
                op = expr[0]
                if op == "eq" and len(expr) == 3:
                    a, b = expr[1], expr[2]
                    if isinstance(a, str) and isinstance(b, list) and len(b) == 2 and b[0] == "enum":
                        guard_eqs.setdefault(a, set()).add(str(b[1]))
                    elif isinstance(b, str) and isinstance(a, list) and len(a) == 2 and a[0] == "enum":
                        guard_eqs.setdefault(b, set()).add(str(a[1]))
                elif op in ("and", "or"):
                    for ch in expr[1:]:
                        _scan_guard(ch)

            _scan_guard(guard)
            for var, uexpr in updates.items():
                if isinstance(uexpr, list) and len(uexpr) == 2 and uexpr[0] == "enum":
                    to_val = str(uexpr[1])
                    m = machines.setdefault(var, {"variable": var, "states": set(), "edges": []})
                    m["states"].add(to_val)
                    from_vals = sorted(guard_eqs.get(var) or ["*"])
                    for fv in from_vals:
                        if fv != "*":
                            m["states"].add(fv)
                        edge = {"from": fv, "to": to_val, "action": action_name, "binding": sym_ref}
                        if edge not in m["edges"]:
                            m["edges"].append(edge)

    out: list[dict[str, Any]] = []
    for var, m in sorted(machines.items()):
        states = sorted(m["states"])
        outgoing = {e["from"] for e in m["edges"] if e["from"] != "*"}
        incoming = {e["to"] for e in m["edges"]}
        terminal = [s for s in states if s not in outgoing]
        initial = next((s for s in ("draft", "idle", "open", "pending", "init", "created") if s in states), None)
        if initial is None:
            no_in = [s for s in states if s not in incoming]
            initial = no_in[0] if no_in else (states[0] if states else None)
        out.append({
            "variable": var,
            "states": states,
            "initial_state": initial,
            "terminal_states": terminal,
            "edges": m["edges"],
        })
    return out


def _mine_guard_predicates(
    transitions: list[tuple[str, dict[str, Any], dict[str, Any]]]
) -> list[dict[str, Any]]:
    """Deterministically propose candidate safety invariants from guarded transitions."""
    candidates: list[dict[str, Any]] = []
    seen: set[str] = set()

    def _add(pred: Any, wording: str, source_sym: str) -> None:
        key = canonical_json(pred)
        if key not in seen:
            seen.add(key)
            candidates.append({"predicate": pred, "wording": wording, "source_symbol": source_sym})

    def _expr_str(e: Any) -> str:
        if isinstance(e, (int, bool, str)):
            return str(e)
        if isinstance(e, list) and e:
            op = e[0]
            sym = {"add": "+", "sub": "-", "lt": "<", "le": "<=", "gt": ">", "ge": ">=", "eq": "==", "ne": "!="}.get(op)
            if sym and len(e) == 3:
                return f"({_expr_str(e[1])} {sym} {_expr_str(e[2])})"
            if op == "enum" and len(e) == 2:
                return repr(e[1])
            if op == "and" and len(e) == 3:
                return f"{_expr_str(e[1])} AND {_expr_str(e[2])}"
            if op == "not" and len(e) == 2:
                return f"NOT {_expr_str(e[1])}"
        return str(e)

    def _collect_clauses(expr: Any) -> list[Any]:
        if isinstance(expr, list) and len(expr) == 3 and expr[0] == "and":
            return _collect_clauses(expr[1]) + _collect_clauses(expr[2])
        return [expr]

    for sym_ref, _, gt in transitions:
        state_vars = set(gt.get("state_vars") or [])
        for br in gt.get("branches") or [gt]:
            updates = br.get("updates") or {}
            inc_vars = {
                v for v, u in updates.items()
                if isinstance(u, list) and len(u) == 3 and u[0] == "add" and u[1] == v
            }
            dec_vars = {
                v for v, u in updates.items()
                if isinstance(u, list) and len(u) == 3 and u[0] == "sub" and u[1] == v
            }
            for cl in _collect_clauses(br.get("guard")):
                if not (isinstance(cl, list) and len(cl) == 3):
                    continue
                op, lhs, rhs = cl
                lhs_ids = model._collect_expr_identifiers(lhs)
                rhs_ids = model._collect_expr_identifiers(rhs)
                if op in ("lt", "le") and (lhs_ids & inc_vars) and (lhs_ids & state_vars):
                    pred = ["le", lhs, rhs]
                    _add(pred, f"Inferred guard bound: {_expr_str(lhs)} <= {_expr_str(rhs)}.", sym_ref)
                elif op in ("gt", "ge") and (rhs_ids & inc_vars) and (rhs_ids & state_vars):
                    pred = ["le", rhs, lhs]
                    _add(pred, f"Inferred guard bound: {_expr_str(rhs)} <= {_expr_str(lhs)}.", sym_ref)
                elif op in ("gt", "ge") and isinstance(lhs, str) and lhs in dec_vars and isinstance(rhs, int) and rhs >= 0:
                    pred = ["ge", lhs, 0]
                    _add(pred, f"Inferred non-negativity bound: {lhs} >= 0.", sym_ref)
    return candidates


def _record_inferred_candidate(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    *,
    claim_id: str,
    wording: str,
    symbols: list[str],
    predicate: Optional[Any] = None,
    scope_text: Optional[str] = None,
    exception_text: Optional[str] = None,
    extra: Optional[dict[str, Any]] = None,
    requests_model: bool = True,
) -> dict[str, Any]:
    """Record a discovered/LLM-proposed rule strictly as `inferred`/`candidate` without touching human rules."""
    # Never touch an existing active `user_stated`, `project_contract`, or `pinned` claim!
    existing = store.conn.execute(
        "SELECT a.version, a.state, a.pinned, c.authority, c.predicate_json "
        "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
        "WHERE a.scope_id = ? AND a.claim_id = ? AND a.state IN ('active','disputed','candidate') "
        "ORDER BY a.version DESC LIMIT 1",
        (scope.id, claim_id),
    ).fetchone()
    if existing is not None:
        if existing["authority"] in ("user_stated", "project_contract") or int(existing["pinned"]) == 1:
            return {
                "claim_id": claim_id,
                "version": int(existing["version"]),
                "status": "skipped_protected_human_rule",
                "authority": existing["authority"],
                "state": existing["state"],
            }
        # Idempotent reuse if identical predicate already recorded as candidate
        if existing["predicate_json"] == (canonical_json(predicate) if predicate is not None else None):
            return {
                "claim_id": claim_id,
                "version": int(existing["version"]),
                "status": "existing_candidate",
                "authority": existing["authority"],
                "state": existing["state"],
            }

    ev_seed = canonical_json({"claim_id": claim_id, "wording": wording, "symbols": sorted(symbols), "predicate": predicate})
    ev_id = f"disc_{sha256_text(ev_seed)[:20]}"
    payload: dict[str, Any] = {
        "contract": 1,
        "event_id": ev_id,
        "op": "record",
        "claim_id": claim_id,
        "expected_version": int(existing["version"]) if existing is not None else 0,
        "kind": "rule",
        "wording": claims.redact_secrets(wording)[0],
        "symbols": symbols,
        "requests_model": bool(requests_model and predicate is not None),
    }
    if predicate is not None:
        payload["predicate"] = predicate
    if scope_text:
        payload["scope"] = claims.redact_secrets(scope_text)[0]
    if exception_text:
        payload["exception"] = claims.redact_secrets(exception_text)[0]
    if extra:
        payload["extra"] = extra

    rec = claims.apply_record(store, scope, payload, repo_root=repo_root, direct_user=False)
    return {
        "claim_id": rec["claim_id"],
        "version": int(rec["version"]),
        "status": "recorded_candidate",
        "authority": rec["authority"],
        "state": rec["state"],
    }


def discover_cold_repo(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    *,
    record_candidates: bool = True,
    verify: bool = False,
    settings: Optional[config.Settings] = None,
) -> dict[str, Any]:
    """Map a cold repository into domain entities, DB contracts, state machines, routes,
    and candidate invariants (optionally verified via real SANY/TLC)."""
    cfg = settings or config.load_settings()
    schemas = dbschema.load_scope_schemas(store, scope.id)
    drift = dbschema.detect_schema_drift(store, scope.id)

    # Gather production symbols, files, transitions, and SQL writers
    prod_files: list[str] = []
    unsupported_files: list[dict[str, Any]] = []
    for row in store.conn.execute(
        "SELECT path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL ORDER BY path",
        (scope.id,),
    ).fetchall():
        f = json.loads(row["facts_json"])
        role = f.get("file_role", "source")
        if role not in ("source", "generated", "vendor"):
            continue
        if f.get("language") == "python":
            prod_files.append(row["path"])
        elif f.get("language") in index.UNSUPPORTED_CODE_LANGS and not f.get("authoritative_analysis"):
            unsupported_files.append({"path": row["path"], "language": f.get("language")})

    routes: list[dict[str, Any]] = []
    prod_asserts: list[dict[str, Any]] = []
    for fp in prod_files:
        r_f, a_f = _extract_python_routes_and_asserts(repo_root, fp)
        routes.extend(r_f)
        prod_asserts.extend(a_f)

    sym_by_key: dict[str, dict[str, Any]] = {}
    class_transitions: dict[str, list[tuple[str, dict[str, Any], dict[str, Any]]]] = {}
    pure_transitions_by_file: dict[str, list[tuple[str, dict[str, Any], dict[str, Any]]]] = {}
    sql_writers_by_table: dict[str, list[str]] = {}
    sql_readers_by_table: dict[str, list[str]] = {}
    unresolved_by_resource: dict[str, list[str]] = {}

    for row in store.conn.execute(
        "SELECT key, path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'symbol:%' ORDER BY key",
        (scope.id,),
    ).fetchall():
        facts = json.loads(row["facts_json"])
        if facts.get("file_role") not in ("source", "generated", "vendor"):
            continue
        sk = row["key"]
        sym_ref = sk.removeprefix("symbol:")
        sym_by_key[sk] = {"path": row["path"], "facts": facts}
        gt = facts.get("guarded_transition")
        if gt:
            qn = str(facts.get("qualname") or "")
            if "." in qn:
                cls_key = f"{row['path']}::{qn.rsplit('.', 1)[0]}"
                class_transitions.setdefault(cls_key, []).append((sym_ref, facts, gt))
            else:
                pure_transitions_by_file.setdefault(row["path"], []).append((sym_ref, facts, gt))

    for drow in store.conn.execute(
        "SELECT dependent, dependency, role, resolution, provenance FROM dep WHERE scope_id = ?",
        (scope.id,),
    ).fetchall():
        role = drow["role"]
        dep_ent, dep_cy = drow["dependent"], drow["dependency"]
        if role == "writes" and dep_ent.startswith("field:sql."):
            tbl = dep_ent.removeprefix("field:sql.")
            if dep_cy.startswith("symbol:") and dep_cy in sym_by_key:
                sym_r = dep_cy.removeprefix("symbol:")
                if sym_r not in sql_writers_by_table.setdefault(tbl, []):
                    sql_writers_by_table[tbl].append(sym_r)
        elif role == "reads" and dep_cy.startswith("field:sql."):
            tbl = dep_cy.removeprefix("field:sql.")
            if dep_ent.startswith("symbol:") and dep_ent in sym_by_key:
                sym_r = dep_ent.removeprefix("symbol:")
                if sym_r not in sql_readers_by_table.setdefault(tbl, []):
                    sql_readers_by_table[tbl].append(sym_r)
        elif role == "unresolved_writer" or drow["resolution"] == "unknown":
            if dep_ent.startswith(("field:", "resource:")):
                unresolved_by_resource.setdefault(dep_ent, []).append(f"{dep_cy} ({drow['provenance']})")

    entities: list[dict[str, Any]] = []
    candidate_claims: list[dict[str, Any]] = []
    recorded_ids: list[tuple[str, int, str]] = []

    # 1. SQL Table Entities
    all_tables = sorted(set(schemas.keys()) | set(sql_writers_by_table.keys()))
    for tbl in all_tables:
        if tbl == "dynamic":
            continue
        sch = schemas.get(tbl)
        writers = sorted(sql_writers_by_table.get(tbl) or [])
        readers = sorted(sql_readers_by_table.get(tbl) or [])
        uw_list = sorted(set(unresolved_by_resource.get(f"field:sql.{tbl}", []) + unresolved_by_resource.get("field:sql.dynamic", [])))
        schema_checks: list[dict[str, Any]] = []
        tbl_candidates: list[dict[str, Any]] = []

        if sch:
            # Instant 0ms schema checks for UNIQUE, FK, CHECK, RLS
            for uq in sch.get("uniques") or []:
                if uq.get("columns"):
                    schema_checks.append(
                        dbschema.verify_schema_claim(store, scope.id, table=tbl, check_kind="unique", columns=uq["columns"])
                    )
            for fk in sch.get("foreign_keys") or []:
                schema_checks.append(
                    dbschema.verify_schema_claim(
                        store, scope.id, table=tbl, check_kind="foreign_key",
                        columns=fk.get("columns"), ref_table=fk.get("ref_table"),
                    )
                )
            if sch.get("rls_enabled"):
                schema_checks.append(dbschema.verify_schema_claim(store, scope.id, table=tbl, check_kind="rls"))

            # Mine candidate TLC predicates from DB CHECK (...) constraints when Python SQL writers exist
            col_set = set((sch.get("columns") or {}).keys())
            for c_idx, chk in enumerate(sch.get("checks") or []):
                expr_txt = chk.get("expr") or ""
                pred_ir, ok = model._parse_sql_where_guard(expr_txt, col_set, set())
                if ok and isinstance(pred_ir, list) and writers:
                    cid = f"discover.sql.{_slug(tbl)}.check_{c_idx + 1}"
                    wording = f"Table `{tbl}` invariant from DB CHECK: {expr_txt}."
                    cand = {
                        "claim_id": cid,
                        "entity_id": f"table:{tbl}",
                        "source": "db_check",
                        "wording": wording,
                        "predicate": pred_ir,
                        "symbols": writers,
                    }
                    tbl_candidates.append(cand)
                    candidate_claims.append(cand)

        # Also mine guard bounds from SQL UPDATE WHERE clauses on this table
        for w_sym in writers:
            w_facts = (sym_by_key.get(f"symbol:{w_sym}") or {}).get("facts") or {}
            for eff in w_facts.get("sql_effects") or []:
                if (eff.get("table") or "").lower() != tbl or eff.get("op") != "UPDATE":
                    continue
                where_txt = eff.get("where") or ""
                if not where_txt:
                    continue
                # Extract identifiers appearing in WHERE + assignments
                w_ids = {
                    t.lower()
                    for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", where_txt)
                    if t.upper() not in effects._SQL_RESERVED
                }
                assign_cols = {k.lower() for k in (eff.get("assignments") or {})}
                guard_ir, ok = model._parse_sql_where_guard(where_txt, w_ids | assign_cols, set())
                if ok and isinstance(guard_ir, list) and len(guard_ir) == 3 and guard_ir[0] in ("lt", "le"):
                    pred_ir = ["le", guard_ir[1], guard_ir[2]]
                    if not any(canonical_json(c["predicate"]) == canonical_json(pred_ir) for c in tbl_candidates):
                        cid = f"discover.sql.{_slug(tbl)}.guard_{len(tbl_candidates) + 1}"
                        cand = {
                            "claim_id": cid,
                            "entity_id": f"table:{tbl}",
                            "source": "sql_where_guard",
                            "wording": f"Inferred SQL guard invariant on `{tbl}` from `{w_sym}`: {where_txt.replace('<', '<=')}.",
                            "predicate": pred_ir,
                            "symbols": writers,
                        }
                        tbl_candidates.append(cand)
                        candidate_claims.append(cand)

        entities.append({
            "entity_id": f"table:{tbl}",
            "kind": "sql_table",
            "name": tbl,
            "schema": dbschema.summarize_table_schema(sch) if sch else None,
            "writers": writers,
            "readers": readers,
            "unresolved_writers": uw_list,
            "schema_checks": schema_checks,
            "state_machines": [],
            "candidate_claim_ids": [c["claim_id"] for c in tbl_candidates],
        })

    # 2. Stateful Class Entities
    for cls_key, trs in sorted(class_transitions.items()):
        fp, cls_name = cls_key.split("::", 1)
        syms = [t[0] for t in trs]
        state_vars = sorted({v for _, _, gt in trs for v in (gt.get("state_vars") or [])})
        const_vars = sorted({c for _, _, gt in trs for c in (gt.get("const_vars") or [])} - set(state_vars))
        sm_list = _extract_enum_state_machines(trs)
        mined = _mine_guard_predicates(trs)
        cids: list[str] = []
        for idx_m, m in enumerate(mined):
            cid = f"discover.class.{_slug(cls_name)}.inv_{idx_m + 1}"
            cids.append(cid)
            candidate_claims.append({
                "claim_id": cid,
                "entity_id": f"class:{cls_key}",
                "source": "class_guard",
                "wording": m["wording"],
                "predicate": m["predicate"],
                "symbols": syms,
            })
        entities.append({
            "entity_id": f"class:{cls_key}",
            "kind": "stateful_class",
            "name": cls_name,
            "file": fp,
            "symbols": syms,
            "state_vars": state_vars,
            "const_vars": const_vars,
            "state_machines": sm_list,
            "candidate_claim_ids": cids,
        })

    # 3. Pure Guarded-Function Module Clusters (grouped by shared state-var signature per file)
    for fp, trs in sorted(pure_transitions_by_file.items()):
        # Cluster functions that overlap on at least one state variable
        clusters: list[list[tuple[str, dict[str, Any], dict[str, Any]]]] = []
        for item in trs:
            sv = set(item[2].get("state_vars") or [])
            placed = False
            for cl in clusters:
                cl_sv = {v for _, _, gt in cl for v in (gt.get("state_vars") or [])}
                if sv & cl_sv:
                    cl.append(item)
                    placed = True
                    break
            if not placed:
                clusters.append([item])

        for cl_idx, cl in enumerate(clusters):
            syms = [t[0] for t in cl]
            state_vars = sorted({v for _, _, gt in cl for v in (gt.get("state_vars") or [])})
            const_vars = sorted({c for _, _, gt in cl for c in (gt.get("const_vars") or [])} - set(state_vars))
            sm_list = _extract_enum_state_machines(cl)
            mined = _mine_guard_predicates(cl)
            # Also include production `assert` predicates from functions in this cluster
            cl_sym_set = set(syms)
            for pa in prod_asserts:
                if pa["symbol"] in cl_sym_set:
                    if not any(canonical_json(m["predicate"]) == canonical_json(pa["predicate"]) for m in mined):
                        mined.append({
                            "predicate": pa["predicate"],
                            "wording": f"Inferred assertion invariant from `{pa['symbol']}`: {pa['source']}.",
                            "source_symbol": pa["symbol"],
                        })
            mod_slug = _slug(Path(fp).stem)
            ent_id = f"module:{fp}" if len(clusters) == 1 else f"module:{fp}#{cl_idx + 1}"
            cids = []
            for idx_m, m in enumerate(mined):
                cid = f"discover.mod.{mod_slug}.inv_{cl_idx + 1}_{idx_m + 1}"
                cids.append(cid)
                candidate_claims.append({
                    "claim_id": cid,
                    "entity_id": ent_id,
                    "source": "guard_or_assert",
                    "wording": m["wording"],
                    "predicate": m["predicate"],
                    "symbols": syms,
                })
            entities.append({
                "entity_id": ent_id,
                "kind": "transition_module",
                "name": Path(fp).stem,
                "file": fp,
                "symbols": syms,
                "state_vars": state_vars,
                "const_vars": const_vars,
                "state_machines": sm_list,
                "candidate_claim_ids": cids,
            })

    # Record candidate claims into store as strictly `inferred`/`candidate`
    if record_candidates:
        for cand in candidate_claims:
            res_rec = _record_inferred_candidate(
                store, scope, repo_root,
                claim_id=cand["claim_id"],
                wording=cand["wording"],
                symbols=cand["symbols"],
                predicate=cand["predicate"],
                scope_text=f"Auto-discovered from {cand['entity_id']} ({cand['source']})",
                requests_model=True,
            )
            cand["record_result"] = res_rec
            if res_rec["status"] in ("recorded_candidate", "existing_candidate"):
                recorded_ids.append((res_rec["claim_id"], res_rec["version"], cand["entity_id"]))

    # Optional real SANY/TLC verification pass on discovered candidates
    verification_results: dict[str, Any] = {
        "ran": False,
        "verified_holds": [],
        "legacy_violations": [],
        "incomplete": [],
    }
    if verify and recorded_ids:
        tc = checks.toolchain_status(cfg)
        verification_results["toolchain_available"] = bool(tc.get("available"))
        if tc.get("available"):
            verification_results["ran"] = True
            for cid, ver, ent_id in recorded_ids:
                chk = worker.run_check_command(store, scope, repo_root, cfg, claim_id=cid, wait=True)
                witness_obj = chk.get("witness") or next(
                    (o.get("witness") for o in (chk.get("outcomes") or []) if isinstance(o, dict) and o.get("witness")),
                    None,
                )
                entry = {
                    "claim_id": cid,
                    "version": ver,
                    "entity_id": ent_id,
                    "exit_code": chk.get("exit_code"),
                    "status": chk.get("status"),
                    "witness": witness_obj,
                    "summary": chk.get("summary"),
                }
                if chk.get("exit_code") == 0:
                    verification_results["verified_holds"].append(entry)
                elif chk.get("exit_code") == 4:
                    verification_results["legacy_violations"].append(entry)
                else:
                    verification_results["incomplete"].append(entry)

    summary = {
        "entities": entities,
        "routes": routes,
        "schema_drift": drift,
        "unsupported_files": unsupported_files,
        "candidate_claims": [
            {
                "claim_id": c["claim_id"],
                "entity_id": c["entity_id"],
                "source": c["source"],
                "wording": c["wording"],
                "predicate": c["predicate"],
                "symbols": c["symbols"],
                "record_status": (c.get("record_result") or {}).get("status"),
            }
            for c in candidate_claims
        ],
        "verification": verification_results,
        "discovered_at": now_ms(),
    }
    store.set_meta(f"discovery_summary:{scope.id}", canonical_json(summary))
    return summary


def build_discovery_brief(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    *,
    max_source_chars_per_file: int = 2400,
) -> dict[str, Any]:
    """Generate a compact, structured mapping packet for an LLM / coding agent to propose
    domain descriptions, business rules, exceptions, and candidate typed IR/predicates.

    All LLM proposals MUST be submitted back through `ingest_llm_mapping(...)`, which
    rejects hallucinations and verifies every formal claim via SANY/TLC & dbschema.
    """
    raw_sum = store.get_meta(f"discovery_summary:{scope.id}")
    summary = json.loads(raw_sum) if raw_sum else discover_cold_repo(store, scope, repo_root, record_candidates=False, verify=False)

    # Collect compact source snippets for production files referenced by discovered entities
    files_to_include: list[str] = []
    for ent in summary.get("entities") or []:
        if ent.get("file") and ent["file"] not in files_to_include:
            files_to_include.append(ent["file"])
        for sym in (ent.get("writers") or []) + (ent.get("symbols") or []):
            fp = sym.split("::", 1)[0]
            if fp not in files_to_include:
                files_to_include.append(fp)
    for rt in summary.get("routes") or []:
        if rt.get("file") and rt["file"] not in files_to_include:
            files_to_include.append(rt["file"])

    snippets: dict[str, str] = {}
    for fp in files_to_include[:25]:
        p = repo_root / fp
        if p.is_file():
            txt = p.read_text(encoding="utf-8-sig", errors="replace")
            snippets[fp] = claims.redact_secrets(txt[:max_source_chars_per_file])[0]

    return {
        "contract": 1,
        "purpose": "LLM-assisted cold-repo mapping packet. Propose domain summaries, rules, exceptions, and typed IR predicates; all proposals will be formally verified by Omni-Memory before acceptance.",
        "scope_id": scope.id,
        "ref": scope.ref,
        "index_state": scope.index_state,
        "entities": summary.get("entities") or [],
        "routes": summary.get("routes") or [],
        "schema_drift": summary.get("schema_drift") or [],
        "unsupported_files": summary.get("unsupported_files") or [],
        "source_snippets": snippets,
        "expected_response_schema": {
            "entity_notes": [{"entity_id": "table:...|class:...|module:...", "summary": "concise domain behavior", "anchors": ["file.py::sym"]}],
            "proposed_rules": [{
                "claim_id": "domain.rule_name",
                "wording": "Precise testable rule statement",
                "scope": "Optional scope qualifier",
                "exception": "Optional exception",
                "symbols": ["file.py::symbol"],
                "predicate": ["le", ["add", "confirmed", "pending"], "capacity"],
                "model_ir": "Optional Typed IR ABI 1 object (strictly validated + TLC checked)",
            }],
            "proposed_schema_checks": [{
                "table": "table_name",
                "check_kind": "unique|not_null|foreign_key|check|rls",
                "columns": ["col"],
                "ref_table": "optional_parent",
                "expr_contains": "optional_check_expr",
                "policy_command": "optional_select_insert_update_delete",
            }],
        },
    }


def ingest_llm_mapping(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    mapping_payload: dict[str, Any],
    *,
    settings: Optional[config.Settings] = None,
    verify: bool = True,
) -> dict[str, Any]:
    """Zero-Bullshit Formal Verification Gate for LLM-assisted cold-repo mapping proposals.

    Rejects:
    - Hallucinated files, symbols, SQL tables, or SQL columns.
    - Attempts to overwrite or weaken active `user_stated` / `pinned` human rules.
    - Tautological, malformed, float-containing, or bounds-weakening predicates / IRs.
    Verifies every accepted formal rule with real SANY/TLC (when `verify=True` and toolchain
    is available) and every schema check with 0ms `dbschema.verify_schema_claim`.
    """
    if not isinstance(mapping_payload, dict):
        raise ValueError("mapping_payload must be a JSON object.")
    cfg = settings or config.load_settings()

    # Load live ground-truth index sets for hallucination rejection
    live_files = {
        r["path"]
        for r in store.conn.execute(
            "SELECT path FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
            (scope.id,),
        ).fetchall()
    }
    live_symbols = {
        r["key"].removeprefix("symbol:")
        for r in store.conn.execute(
            "SELECT key FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
            (scope.id,),
        ).fetchall()
    }
    live_schemas = dbschema.load_scope_schemas(store, scope.id)
    live_tables = set(live_schemas.keys()) | {
        r["key"].removeprefix("field:sql.")
        for r in store.conn.execute(
            "SELECT key FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%'",
            (scope.id,),
        ).fetchall()
        if "." not in r["key"].removeprefix("field:sql.")
    }

    accepted_notes: list[dict[str, Any]] = []
    accepted_rules: list[dict[str, Any]] = []
    rejected_items: list[dict[str, Any]] = []
    verified_holds: list[dict[str, Any]] = []
    counterexamples: list[dict[str, Any]] = []
    incomplete: list[dict[str, Any]] = []
    schema_verifications: list[dict[str, Any]] = []

    # 1. Validate & store LLM entity descriptions (grounded in live anchors, secret-redacted!)
    notes_key = f"llm_entity_notes:{scope.id}"
    try:
        stored_notes = json.loads(store.get_meta(notes_key, "{}") or "{}")
        if not isinstance(stored_notes, dict):
            stored_notes = {}
    except ValueError:
        stored_notes = {}

    for note in mapping_payload.get("entity_notes") or []:
        if not isinstance(note, dict):
            rejected_items.append({"kind": "entity_note", "reason": "malformed_entry", "item": note})
            continue
        ent_id = str(note.get("entity_id") or "").strip()
        summary_txt = claims.redact_secrets(str(note.get("summary") or "").strip())[0]
        anchors = [str(a).strip() for a in (note.get("anchors") or []) if str(a).strip()]
        if not ent_id or not summary_txt:
            rejected_items.append({"kind": "entity_note", "entity_id": ent_id, "reason": "missing_entity_id_or_summary"})
            continue
        # Ground entity_id itself against live index
        if ent_id.startswith("table:") and ent_id.removeprefix("table:") not in live_tables:
            rejected_items.append({"kind": "entity_note", "entity_id": ent_id, "reason": "hallucinated_table"})
            continue
        if ent_id.startswith("class:") and ent_id.removeprefix("class:") not in live_symbols:
            rejected_items.append({"kind": "entity_note", "entity_id": ent_id, "reason": "hallucinated_class"})
            continue
        if ent_id.startswith("module:"):
            mod_fp = ent_id.removeprefix("module:").split("#", 1)[0]
            if mod_fp not in live_files:
                rejected_items.append({"kind": "entity_note", "entity_id": ent_id, "reason": "hallucinated_file"})
                continue
        bad_anchor = None
        for anc in anchors:
            if "::" in anc:
                if anc not in live_symbols:
                    bad_anchor = anc
                    break
            elif anc not in live_files:
                bad_anchor = anc
                break
        if bad_anchor is not None:
            rejected_items.append({"kind": "entity_note", "entity_id": ent_id, "reason": f"hallucinated_anchor:{bad_anchor}"})
            continue
        entry = {
            "entity_id": ent_id,
            "summary": summary_txt,
            "anchors": anchors,
            "provenance": "llm_inferred",
            "updated_at": now_ms(),
        }
        stored_notes[ent_id] = entry
        accepted_notes.append(entry)
    if accepted_notes:
        store.set_meta(notes_key, canonical_json(stored_notes))

    # 2. Validate, record (strictly inferred/candidate), and formally verify LLM-proposed rules!
    tc_ok = bool(checks.toolchain_status(cfg).get("available")) if verify else False
    for prop in mapping_payload.get("proposed_rules") or []:
        if not isinstance(prop, dict):
            rejected_items.append({"kind": "proposed_rule", "reason": "malformed_entry"})
            continue
        cid = str(prop.get("claim_id") or "").strip()
        wording = str(prop.get("wording") or "").strip()
        symbols = [str(s).strip() for s in (prop.get("symbols") or []) if str(s).strip()]
        files = [str(f).strip() for f in (prop.get("files") or []) if str(f).strip()]
        predicate = prop.get("predicate")
        model_ir = prop.get("model_ir")

        if not cid or not wording:
            rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": "missing_claim_id_or_wording"})
            continue
        if not symbols and not files:
            rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": "unanchored_llm_proposal"})
            continue

        # Anti-hallucination check: EVERY symbol and file MUST exist in the current index!
        missing_syms = [s for s in symbols if s not in live_symbols]
        if missing_syms:
            rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": f"hallucinated_symbol:{missing_syms}"})
            continue
        missing_files = [f for f in files if f not in live_files]
        if missing_files:
            rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": f"hallucinated_file:{missing_files}"})
            continue

        # Reject constant-only / tautological predicates immediately before recording
        if predicate is not None:
            if not isinstance(predicate, list) or not predicate:
                rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": "invalid_predicate_structure"})
                continue
            pred_ids = model._collect_expr_identifiers(predicate)
            if not pred_ids:
                rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": "tautological_constant_predicate"})
                continue

        # Pre-validate optional explicit `model_ir` before recording the claim
        if model_ir is not None:
            try:
                model.validate_ir(model_ir, repo_root=repo_root)
            except model.IRValidationError as exc:
                rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": f"invalid_model_ir:{exc.code}:{exc.message}"})
                continue

        try:
            rec_res = _record_inferred_candidate(
                store, scope, repo_root,
                claim_id=cid,
                wording=wording,
                symbols=symbols,
                predicate=predicate,
                scope_text=str(prop.get("scope") or "").strip() or None,
                exception_text=str(prop.get("exception") or "").strip() or None,
                extra={"proposed_by": "llm_assist", **({"files": files} if files else {})},
                requests_model=bool(predicate is not None or model_ir is not None),
            )
        except claims.ClaimError as exc:
            rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": f"claim_rejected:{exc.code}:{exc.message}"})
            continue

        if rec_res["status"] == "skipped_protected_human_rule":
            rejected_items.append({"kind": "proposed_rule", "claim_id": cid, "reason": "protected_human_rule"})
            continue

        ver = int(rec_res["version"])
        # If LLM supplied a custom model IR, route through `apply_model_proposal(direct_user=False)`
        if model_ir is not None:
            try:
                model.apply_model_proposal(
                    store, scope,
                    {
                        "contract": 1,
                        "event_id": f"llm_ir_{sha256_text(canonical_json({'c': cid, 'v': ver, 'ir': model_ir}))[:20]}",
                        "op": "propose_model",
                        "claim_id": cid,
                        "version": ver,
                        "base_snapshot": scope.snapshot,
                        "ir": model_ir,
                    },
                    repo_root=repo_root,
                    direct_user=False,
                )
            except claims.ClaimError as exc:
                rejected_items.append({"kind": "proposed_model_ir", "claim_id": cid, "reason": f"ir_rejected:{exc.code}:{exc.message}"})
                continue

        item_out = {
            "claim_id": cid,
            "version": ver,
            "authority": rec_res["authority"],
            "state": rec_res["state"],
        }
        # Formal SANY/TLC verification — LLM NEVER self-certifies!
        if verify and tc_ok and (predicate is not None or model_ir is not None):
            chk = worker.run_check_command(store, scope, repo_root, cfg, claim_id=cid, wait=True)
            witness_obj = chk.get("witness") or next(
                (o.get("witness") for o in (chk.get("outcomes") or []) if isinstance(o, dict) and o.get("witness")),
                None,
            )
            item_out["exit_code"] = chk.get("exit_code")
            item_out["check_status"] = chk.get("status")
            item_out["witness"] = witness_obj
            if chk.get("exit_code") == 0:
                verified_holds.append(item_out)
            elif chk.get("exit_code") == 4:
                counterexamples.append(item_out)
            else:
                incomplete.append(item_out)
        accepted_rules.append(item_out)

    # 3. Verify LLM-proposed DB schema assertions in 0ms against live folded DDL!
    for sc_req in mapping_payload.get("proposed_schema_checks") or []:
        if not isinstance(sc_req, dict):
            continue
        tbl = str(sc_req.get("table") or "").strip().lower()
        if tbl not in live_schemas:
            rejected_items.append({"kind": "schema_check", "table": tbl, "reason": "hallucinated_or_unindexed_table"})
            continue
        cols = [str(c).strip().lower() for c in (sc_req.get("columns") or []) if str(c).strip()]
        bad_cols = [c for c in cols if c not in (live_schemas[tbl].get("columns") or {})]
        if bad_cols:
            rejected_items.append({"kind": "schema_check", "table": tbl, "reason": f"hallucinated_column:{bad_cols}"})
            continue
        vres = dbschema.verify_schema_claim(
            store, scope.id,
            table=tbl,
            check_kind=str(sc_req.get("check_kind") or ""),
            columns=cols or None,
            ref_table=sc_req.get("ref_table"),
            expr_contains=sc_req.get("expr_contains"),
            policy_command=sc_req.get("policy_command"),
        )
        schema_verifications.append(vres)

    return {
        "accepted_notes": accepted_notes,
        "accepted_rules": accepted_rules,
        "rejected_items": rejected_items,
        "verified_holds": verified_holds,
        "counterexamples": counterexamples,
        "incomplete": incomplete,
        "schema_verifications": schema_verifications,
    }
