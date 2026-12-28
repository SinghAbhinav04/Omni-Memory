"""Python AST & literal SQLite effect extraction for Omni-Memory V2.

Implements Section 5.2 & 6.1:
- Qualified symbol identities (`<relpath>::<qualname>`). Short names never collide.
- Formatting-invariant semantic digest per function (strips docstrings, comments,
  and line numbers so harmless edits/renames preserve semantic action identity).
- Guarded-transition extraction for pure functions (named int/bool/enum args,
  comparisons, arithmetic, if/return, frame-preserving tuple returns).
- Literal SQLite statement analysis: SELECT, UPDATE, INSERT, INSERT OR REPLACE,
  DELETE with table, columns, WHERE guard, SET updates, and transaction scope.
- Dynamic/opaque SQL (`f-string`, `.format()`, `%`, non-literal concatenation,
  unknown helper) emits an explicit `unresolved_writer` edge with
  `resolution="unknown"` so writers are never silently missed.
- Async read-await-write boundary detection -> `atomicity="unknown_atomicity"`
  when interleaving can span an `await`.
"""
from __future__ import annotations

import ast
import hashlib
import re
from dataclasses import dataclass, field
from typing import Any, Optional

from .store import canonical_json

EXTRACTOR_VERSION = "py-ast-sqlite-v2.3"

_TBL_QUAL = r"(?:[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?\.)?[`\"'\[]?(?P<table>[A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?"
_SQL_SELECT = re.compile(
    r"^\s*SELECT\s+(?P<cols>.+?)\s+FROM\s+" + _TBL_QUAL
    + r"(?:\s+(?:AS\s+)?[A-Za-z_][A-Za-z0-9_]*)?"
    r"(?:\s+WHERE\s+(?P<where>.+?))?(?:\s+(?:ORDER|GROUP|LIMIT)\b.*)?\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SQL_UPDATE = re.compile(
    r"^\s*UPDATE\s+(?:OR\s+\w+\s+)?" + _TBL_QUAL
    + r"\s+SET\s+(?P<set>.+?)(?:\s+WHERE\s+(?P<where>.+?))?\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SQL_INSERT = re.compile(
    r"^\s*(?:INSERT\s+(?:(?P<conflict>OR\s+\w+)\s+)?INTO|(?P<replace_kw>REPLACE)\s+INTO)\s+" + _TBL_QUAL
    + r"(?:\s*\((?P<cols>[^)]+)\))?",
    re.IGNORECASE | re.DOTALL,
)
_SQL_DELETE = re.compile(
    r"^\s*DELETE\s+FROM\s+" + _TBL_QUAL
    + r"(?:\s+WHERE\s+(?P<where>.+?))?\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SQL_KEYWORDS = re.compile(r"\b(SELECT|UPDATE|INSERT|DELETE|REPLACE|ALTER|DROP|CREATE)\b", re.IGNORECASE)
_TABLE_HINT = re.compile(
    r"\b(?:FROM|INTO|UPDATE(?:\s+OR\s+\w+)?)\s+(?:(?P<schema>[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?)\.)?[`\"'\[]?(?P<tbl>[A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?",
    re.IGNORECASE,
)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_SQL_RESERVED = frozenset({
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "SET", "UPDATE", "INSERT", "INTO",
    "VALUES", "DELETE", "AS", "IS", "NULL", "TRUE", "FALSE", "IN", "COUNT", "SUM",
    "MIN", "MAX", "COALESCE", "CASE", "WHEN", "THEN", "ELSE", "END", "BY", "ORDER",
    "GROUP", "LIMIT", "OFFSET", "DISTINCT", "ALL", "HAVING", "LIKE", "BETWEEN",
    "IGNORE", "REPLACE", "ABORT", "FAIL", "ROLLBACK", "WITH", "TABLE", "INDEX",
    "TRIGGER", "VIEW", "__EXPR__",
})


def _extract_table_hint(sql_text: str) -> Optional[str]:
    """Return lowercase target table name ONLY when unambiguously static across the entire string (A-05, A-B4, C03, P-S02, A-R5-05)."""
    cleaned = " ".join(_strip_sql_comments(sql_text or "").strip().split())
    if not cleaned:
        return None
    if cleaned.upper().startswith("WITH "):
        return None
    # A-B4: Multi-statement string containing a dynamic expression -> always fall back to `field:sql.dynamic`!
    if ";" in cleaned and "__EXPR__" in cleaned:
        return None
    tables: set[str] = set()
    for m in _TABLE_HINT.finditer(cleaned):
        schema_raw = m.group("schema") or ""
        cand = m.group("tbl") or ""
        # P-S02: If schema OR table contains __EXPR__, or immediately followed by dot+__EXPR__, reject to dynamic!
        if "__EXPR__" in schema_raw or "__EXPR__" in cand:
            return None
        after = cleaned[m.end():].lstrip()
        if after.startswith(".") and "__EXPR__" in after[:20]:
            return None
        if cand.upper() in _SQL_RESERVED:
            return None
        tables.add(cand.lower())
    if len(tables) != 1:
        return None
    return next(iter(tables))


def _extract_columns(expr: str) -> list[str]:
    cols: list[str] = []
    for tok in _IDENT_RE.findall(expr or ""):
        if tok.upper() in _SQL_RESERVED:
            continue
        if tok not in cols:
            cols.append(tok)
    return cols


def _strip_sql_comments(sql_text: str) -> str:
    """Remove -- line comments and /* ... */ block comments outside quotes."""
    out: list[str] = []
    i = 0
    n = len(sql_text)
    in_sq = False
    in_dq = False
    while i < n:
        ch = sql_text[i]
        if in_sq:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and sql_text[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_sq = False
            i += 1
        elif in_dq:
            out.append(ch)
            if ch == '"':
                in_dq = False
            i += 1
        elif ch == "'":
            in_sq = True
            out.append(ch)
            i += 1
        elif ch == '"':
            in_dq = True
            out.append(ch)
            i += 1
        elif ch == "-" and i + 1 < n and sql_text[i + 1] == "-":
            nl = sql_text.find("\n", i + 2)
            if nl == -1:
                break
            out.append(" ")
            i = nl + 1
        elif ch == "/" and i + 1 < n and sql_text[i + 1] == "*":
            end = sql_text.find("*/", i + 2)
            if end == -1:
                break
            out.append(" ")
            i = end + 2
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def split_sql_statements(sql_text: str) -> list[str]:
    """Split semicolon-delimited SQL statements cleanly without breaking quoted strings."""
    cleaned = _strip_sql_comments(sql_text or "")
    stmts: list[str] = []
    buf: list[str] = []
    in_sq = False
    in_dq = False
    i = 0
    n = len(cleaned)
    while i < n:
        ch = cleaned[i]
        if in_sq:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and cleaned[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            buf.append(ch)
            if ch == '"':
                in_dq = False
        elif ch == "'":
            in_sq = True
            buf.append(ch)
        elif ch == '"':
            in_dq = True
            buf.append(ch)
        elif ch == ";":
            part = " ".join("".join(buf).strip().split())
            if part:
                stmts.append(part)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = " ".join("".join(buf).strip().split())
    if tail:
        stmts.append(tail)
    return stmts


def parse_literal_sql(sql_text: str) -> Optional[dict[str, Any]]:
    """Parse a single-table literal SQLite statement into structured effects.

    Rejects multi-statement strings, multi-table joins, CTEs, and nested subqueries
    (returns None so caller flags them as explicit `unresolved_writer`).
    """
    stmts = split_sql_statements(sql_text)
    if len(stmts) != 1:
        return None
    cleaned = stmts[0]
    if not cleaned:
        return None
    # Reject CTEs, multi-table JOINs, or nested subqueries
    upper = cleaned.upper()
    if upper.startswith("WITH ") or " JOIN " in upper:
        return None
    if not upper.startswith("SELECT ") and re.search(r"\bSELECT\b", upper):
        return None
    if upper.startswith("SELECT ") and len(re.findall(r"\bSELECT\b", upper)) > 1:
        return None

    m = _SQL_UPDATE.match(cleaned)
    if m:
        table = m.group("table").lower()
        set_clause = m.group("set").strip()
        where_clause = (m.group("where") or "").strip() or None
        assignments: dict[str, str] = {}
        for part in set_clause.split(","):
            if "=" in part:
                lhs, rhs = part.split("=", 1)
                assignments[lhs.strip().strip('`"[]').lower()] = rhs.strip()
        return {
            "op": "UPDATE",
            "table": table,
            "kind": "write",
            "columns": sorted(assignments.keys()),
            "assignments": assignments,
            "where": where_clause,
            "where_columns": [c.lower() for c in _extract_columns(where_clause or "")],
            "insert_or_replace": False,
            "resolution": "exact",
        }

    m = _SQL_INSERT.match(cleaned)
    if m:
        table = m.group("table").lower()
        conflict = (m.group("conflict") or "").upper()
        is_replace = ("REPLACE" in conflict) or bool(m.group("replace_kw"))
        cols = [c.strip().strip('`"[]').lower() for c in (m.group("cols") or "").split(",") if c.strip()]
        return {
            "op": "INSERT OR REPLACE" if is_replace else "INSERT",
            "table": table,
            "kind": "write",
            "columns": cols,
            "assignments": {},
            "where": None,
            "where_columns": [],
            "insert_or_replace": is_replace,
            "resolution": "exact",
        }

    m = _SQL_DELETE.match(cleaned)
    if m:
        table = m.group("table").lower()
        where_clause = (m.group("where") or "").strip() or None
        return {
            "op": "DELETE",
            "table": table,
            "kind": "write",
            "columns": [],
            "assignments": {},
            "where": where_clause,
            "where_columns": [c.lower() for c in _extract_columns(where_clause or "")],
            "insert_or_replace": False,
            "resolution": "exact",
        }

    m = _SQL_SELECT.match(cleaned)
    if m:
        table = m.group("table").lower()
        cols_raw = m.group("cols").strip()
        where_clause = (m.group("where") or "").strip() or None
        cols = [] if cols_raw == "*" else [c.lower() for c in _extract_columns(cols_raw)]
        return {
            "op": "SELECT",
            "table": table,
            "kind": "read",
            "columns": cols,
            "assignments": {},
            "where": where_clause,
            "where_columns": [c.lower() for c in _extract_columns(where_clause or "")],
            "insert_or_replace": False,
            "resolution": "exact",
        }

    return None


def _strip_docstring_and_dump(node: ast.AST) -> str:
    """Produce a formatting-, comment-, docstring-, and span-invariant AST dump."""
    import copy
    cloned = copy.deepcopy(node)
    for n in ast.walk(cloned):
        body = getattr(n, "body", None)
        if isinstance(body, list) and body:
            first = body[0]
            if (
                isinstance(first, ast.Expr)
                and isinstance(first.value, ast.Constant)
                and isinstance(first.value.value, str)
            ):
                body.pop(0)
    return ast.dump(cloned, include_attributes=False)


def _normalize_function_for_semantic_digest(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> str:
    """Compute a semantic digest invariant to whitespace, comments, docstrings,
    and pure local-variable renames (alpha-equivalence of bound local names).
    Parameter names and global/attribute/SQL names remain preserved because
    they bind external contracts and state variables.
    """
    import copy
    cloned = copy.deepcopy(fn)
    # Strip docstring
    if (
        cloned.body
        and isinstance(cloned.body[0], ast.Expr)
        and isinstance(cloned.body[0].value, ast.Constant)
        and isinstance(cloned.body[0].value.value, str)
    ):
        cloned.body.pop(0)

    # Identify pure local variables (assigned in body, not parameters)
    params = {a.arg for a in cloned.args.posonlyargs + cloned.args.args + cloned.args.kwonlyargs}
    if cloned.args.vararg:
        params.add(cloned.args.vararg.arg)
    if cloned.args.kwarg:
        params.add(cloned.args.kwarg.arg)

    locals_map: dict[str, str] = {}
    for n in ast.walk(cloned):
        if isinstance(n, ast.Name) and isinstance(n.ctx, ast.Store) and n.id not in params:
            if n.id not in locals_map:
                locals_map[n.id] = f"_L{len(locals_map)}"

    if locals_map:
        for n in ast.walk(cloned):
            if isinstance(n, ast.Name) and n.id in locals_map:
                n.id = locals_map[n.id]

    dump = ast.dump(cloned, include_attributes=False)
    return hashlib.sha256(f"omni-v2:fn-sem:{dump}".encode("utf-8")).hexdigest()[:32]


def _ast_expr_to_ir(
    node: ast.AST,
    allowed_vars: set[str],
    subst: Optional[dict[str, Any]] = None,
    *,
    attr_subst: Optional[dict[str, Any]] = None,
    allowed_attrs: Optional[set[str]] = None,
) -> Optional[Any]:
    """Translate a restricted Python AST expression into Typed IR ABI 1 expression.

    Keeps local/parameter namespace (`subst` / `allowed_vars`) strictly separate
    from `self.<attr>` namespace (`attr_subst` / `allowed_attrs`) (A-03).
    """
    env = subst or {}
    a_env = attr_subst if attr_subst is not None else env
    a_allowed = allowed_attrs if allowed_attrs is not None else allowed_vars
    if isinstance(node, ast.Constant):
        if isinstance(node.value, bool):
            return node.value
        if isinstance(node.value, int):
            return node.value
        if isinstance(node.value, str):
            return ["enum", node.value]
        return None
    if isinstance(node, ast.Name):
        if node.id in env:
            return env[node.id]
        if node.id in allowed_vars:
            return node.id
        return None
    if isinstance(node, ast.Attribute) and isinstance(node.value, ast.Name) and node.value.id == "self":
        if node.attr in a_env:
            return a_env[node.attr]
        if node.attr in a_allowed:
            return node.attr
        return None
    if isinstance(node, ast.UnaryOp):
        if isinstance(node.op, ast.Not):
            inner = _ast_expr_to_ir(node.operand, allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed)
            return ["not", inner] if inner is not None else None
        if isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, int):
            return -node.operand.value
        return None
    if isinstance(node, ast.BinOp):
        lhs = _ast_expr_to_ir(node.left, allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed)
        rhs = _ast_expr_to_ir(node.right, allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed)
        if lhs is None or rhs is None:
            return None
        if isinstance(node.op, ast.Add):
            return ["add", lhs, rhs]
        if isinstance(node.op, ast.Sub):
            return ["sub", lhs, rhs]
        return None
    if isinstance(node, ast.BoolOp):
        op_name = "and" if isinstance(node.op, ast.And) else "or" if isinstance(node.op, ast.Or) else None
        if not op_name:
            return None
        vals = [_ast_expr_to_ir(v, allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed) for v in node.values]
        if any(v is None for v in vals):
            return None
        acc = vals[0]
        for v in vals[1:]:
            acc = [op_name, acc, v]
        return acc
    if isinstance(node, ast.Compare):
        if len(node.ops) != 1 or len(node.comparators) != 1:
            parts = []
            left = node.left
            for op, right in zip(node.ops, node.comparators):
                sub = _ast_expr_to_ir(
                    ast.Compare(left=left, ops=[op], comparators=[right]),
                    allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed,
                )
                if sub is None:
                    return None
                parts.append(sub)
                left = right
            acc = parts[0]
            for p in parts[1:]:
                acc = ["and", acc, p]
            return acc
        op_map = {
            ast.Eq: "eq",
            ast.NotEq: "ne",
            ast.Lt: "lt",
            ast.LtE: "le",
            ast.Gt: "gt",
            ast.GtE: "ge",
        }
        op_name = op_map.get(type(node.ops[0]))
        if not op_name:
            return None
        lhs = _ast_expr_to_ir(node.left, allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed)
        rhs = _ast_expr_to_ir(node.comparators[0], allowed_vars, env, attr_subst=a_env, allowed_attrs=a_allowed)
        if lhs is None or rhs is None:
            return None
        return [op_name, lhs, rhs]
    return None


def _and_guard(g1: Any, g2: Any) -> Any:
    if g1 is True:
        return g2
    if g2 is True:
        return g1
    return ["and", g1, g2]


def _extract_method_paths(
    stmts: list[ast.stmt],
    allowed_params: set[str],
    allowed_attrs: set[str],
    path_guard: Any,
    local_subst: dict[str, Any],
    attr_subst: dict[str, Any],
    self_updates: dict[str, Any],
) -> Optional[list[tuple[Any, dict[str, Any]]]]:
    """Sound exhaustive path walker for stateful class methods mutating `self.<attr>`.

    Keeps local/parameter bindings strictly separate from `self.<attr>` (A-03).
    Returns `None` if ANY statement/expression is unsupported (sound refusal).
    """
    cur_local = dict(local_subst)
    cur_attr = dict(attr_subst)
    cur_upd = dict(self_updates)
    for idx, st in enumerate(stmts):
        rest = stmts[idx + 1 :]
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Return):
            if st.value is not None and any(
                isinstance(n, (ast.Call, ast.NamedExpr)) for n in ast.walk(st.value)
            ):
                return None
            return [(path_guard, cur_upd)]
        if isinstance(st, ast.Assign):
            if len(st.targets) != 1:
                return None
            tgt = st.targets[0]
            rhs = _ast_expr_to_ir(st.value, allowed_params, cur_local, attr_subst=cur_attr, allowed_attrs=allowed_attrs)
            if rhs is None:
                return None
            if isinstance(tgt, ast.Name):
                cur_local[tgt.id] = rhs
            elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                cur_upd[tgt.attr] = rhs
                cur_attr[tgt.attr] = rhs
            else:
                return None
        elif isinstance(st, ast.AugAssign):
            op_name = "add" if isinstance(st.op, ast.Add) else ("sub" if isinstance(st.op, ast.Sub) else None)
            if not op_name:
                return None
            rhs = _ast_expr_to_ir(st.value, allowed_params, cur_local, attr_subst=cur_attr, allowed_attrs=allowed_attrs)
            if rhs is None:
                return None
            if isinstance(st.target, ast.Name):
                cur = cur_local.get(st.target.id, st.target.id)
                cur_local[st.target.id] = [op_name, cur, rhs]
            elif isinstance(st.target, ast.Attribute) and isinstance(st.target.value, ast.Name) and st.target.value.id == "self":
                cur = cur_attr.get(st.target.attr, st.target.attr)
                val = [op_name, cur, rhs]
                cur_upd[st.target.attr] = val
                cur_attr[st.target.attr] = val
            else:
                return None
        elif isinstance(st, ast.If):
            cond_ir = _ast_expr_to_ir(st.test, allowed_params, cur_local, attr_subst=cur_attr, allowed_attrs=allowed_attrs)
            if cond_ir is None:
                return None
            then_paths = _extract_method_paths(
                list(st.body) + ([] if _branch_always_returns(st.body) else rest),
                allowed_params,
                allowed_attrs,
                _and_guard(path_guard, cond_ir),
                cur_local,
                cur_attr,
                cur_upd,
            )
            if then_paths is None:
                return None
            else_stmts = list(st.orelse) + ([] if _branch_always_returns(st.orelse) else rest)
            else_paths = _extract_method_paths(
                else_stmts,
                allowed_params,
                allowed_attrs,
                _and_guard(path_guard, ["not", cond_ir]),
                cur_local,
                cur_attr,
                cur_upd,
            )
            if else_paths is None:
                return None
            return then_paths + else_paths
        else:
            return None
    return [(path_guard, cur_upd)]


def _branch_always_returns(stmts: list[ast.stmt]) -> bool:
    for st in stmts:
        if isinstance(st, ast.Return):
            return True
        if isinstance(st, ast.If) and st.orelse:
            if _branch_always_returns(st.body) and _branch_always_returns(st.orelse):
                return True
    return False


def _expr_idents(expr: Any) -> set[str]:
    if isinstance(expr, str):
        return {expr}
    if isinstance(expr, list) and expr:
        if expr[0] == "enum":
            return set()
        out: set[str] = set()
        for ch in expr[1:]:
            out |= _expr_idents(ch)
        return out
    return set()


def _expr_uses_arith_or_order(expr: Any, var: str) -> bool:
    if isinstance(expr, list) and expr:
        if expr[0] in ("add", "sub", "lt", "le", "gt", "ge") and any(
            (c == var) or (isinstance(c, list) and var in _expr_idents(c)) for c in expr[1:]
        ):
            return True
        return any(_expr_uses_arith_or_order(c, var) for c in expr[1:])
    return False


def _extract_raw_pure_paths(
    stmts: list[ast.stmt],
    allowed: set[str],
    path_guard: Any,
    subst: dict[str, Any],
) -> Optional[list[tuple[Any, list[Any], bool]]]:
    """Exhaustive path walker returning `(guard_ir, return_ir_list, is_tuple)` for every path."""
    cur_subst = dict(subst)
    for idx, st in enumerate(stmts):
        rest = stmts[idx + 1 :]
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Return):
            if st.value is None:
                return None
            if isinstance(st.value, ast.Tuple):
                elts_ir = [_ast_expr_to_ir(e, allowed, cur_subst) for e in st.value.elts]
                if any(x is None for x in elts_ir):
                    return None
                return [(path_guard, elts_ir, True)]
            val_ir = _ast_expr_to_ir(st.value, allowed, cur_subst)
            if val_ir is None:
                return None
            return [(path_guard, [val_ir], False)]
        if isinstance(st, ast.Assign):
            if len(st.targets) != 1 or not isinstance(st.targets[0], ast.Name):
                return None
            rhs = _ast_expr_to_ir(st.value, allowed, cur_subst)
            if rhs is None:
                return None
            cur_subst[st.targets[0].id] = rhs
        elif isinstance(st, ast.AugAssign):
            if not isinstance(st.target, ast.Name):
                return None
            op_name = "add" if isinstance(st.op, ast.Add) else ("sub" if isinstance(st.op, ast.Sub) else None)
            if not op_name:
                return None
            rhs = _ast_expr_to_ir(st.value, allowed, cur_subst)
            if rhs is None:
                return None
            cur = cur_subst.get(st.target.id, st.target.id)
            cur_subst[st.target.id] = [op_name, cur, rhs]
        elif isinstance(st, ast.If):
            cond_ir = _ast_expr_to_ir(st.test, allowed, cur_subst)
            if cond_ir is None:
                return None
            then_stmts = list(st.body) + ([] if _branch_always_returns(st.body) else rest)
            else_stmts = list(st.orelse) + ([] if _branch_always_returns(st.orelse) else rest)
            then_paths = _extract_raw_pure_paths(
                then_stmts, allowed, _and_guard(path_guard, cond_ir), cur_subst
            )
            if then_paths is None:
                return None
            else_paths = _extract_raw_pure_paths(
                else_stmts, allowed, _and_guard(path_guard, ["not", cond_ir]), cur_subst
            )
            if else_paths is None:
                return None
            return then_paths + else_paths
        else:
            return None
    return None


def _infer_return_slot_vars(
    params: list[str],
    raw_paths: list[tuple[Any, list[Any], bool]],
) -> Optional[list[str]]:
    """Soundly map each returned tuple/scalar slot to its corresponding parameter (RT02).

    Prevents positional scrambling when parameter order differs (e.g. `def hold(capacity, confirmed, pending)`
    returning `(confirmed, pending + 1)`) or when a prefix status bool is returned (`return True, pending + 1`).
    Returns `None` on any ambiguity (sound refusal!).
    """
    arity = len(raw_paths[0][1])
    if arity == 0 or arity > len(params):
        return None
    if any(len(elts) != arity or is_tup != raw_paths[0][2] for _, elts, is_tup in raw_paths):
        return None

    # Identify params clearly used as ints in guards
    int_params = {
        p for p in params
        if any(_expr_uses_arith_or_order(g, p) for g, _, _ in raw_paths)
    }

    slot_vars: list[Optional[str]] = [None] * arity
    used: set[str] = set()

    # Pass 1: Anchor slots that return a bare parameter name on at least one branch
    # (RT6-A04: NEVER anchor to a bare fallback param like `return floor` when non-bare branches
    # mutate a DIFFERENT param like `return score - 1` without referencing `floor`!)
    for i in range(arity):
        bare_names = {elts[i] for _, elts, _ in raw_paths if isinstance(elts[i], str) and elts[i] in params}
        if len(bare_names) == 1:
            cand = next(iter(bare_names))
            non_bare_id_sets = [
                _expr_idents(elts[i]) & set(params)
                for _, elts, _ in raw_paths
                if not (isinstance(elts[i], str) and elts[i] in params)
            ]
            non_bare_with_params = [s for s in non_bare_id_sets if s]
            if non_bare_with_params and not all(cand in s for s in non_bare_with_params):
                continue
            if cand in used:
                return None
            slot_vars[i] = cand
            used.add(cand)

    # Pass 2: For remaining slots, check if a single unused parameter uniquely anchors all expressions
    # (or all non-bare mutating expressions, e.g. `score - 1` with fallback `return floor` -> `score`)
    for i in range(arity):
        if slot_vars[i] is not None:
            continue
        id_sets = [_expr_idents(elts[i]) & set(params) for _, elts, _ in raw_paths]
        common = set.intersection(*id_sets) if id_sets else set()
        avail = common - used
        if len(avail) == 1:
            cand = next(iter(avail))
            slot_vars[i] = cand
            used.add(cand)
            continue
        non_bare_id_sets = [
            _expr_idents(elts[i]) & set(params)
            for _, elts, _ in raw_paths
            if not (isinstance(elts[i], str) and elts[i] in params)
        ]
        non_bare_with_params = [s for s in non_bare_id_sets if s]
        if non_bare_with_params:
            nb_common = set.intersection(*non_bare_with_params)
            nb_avail = nb_common - used
            if len(nb_avail) == 1:
                cand = next(iter(nb_avail))
                slot_vars[i] = cand
                used.add(cand)
                continue
        # Pass 3: Fallback positional match ONLY when all slots are literals (e.g. enum/bool state machine
        # `def approve(status): if status == 'draft': return 'approved'`), no type clash, and arity <= len(params)
        if arity == 1 and params[0] not in used:
            cand = params[0]
            # Never assign a bool literal to an integer-arithmetic param!
            if cand in int_params and any(isinstance(elts[i], bool) for _, elts, _ in raw_paths):
                return None
            slot_vars[i] = cand
            used.add(cand)
            continue
        # If tuple slot has literal bool/enum (e.g. `return True, pending + 1`), refuse unless unambiguously matched!
        return None

    # Final type-consistency check: never map a bool/enum return expression onto an integer param!
    result = [v for v in slot_vars if v is not None]
    if len(result) != arity or len(set(result)) != arity:
        return None
    # A-04 & A-B1: Guard non-positional return-slot anchoring strictly!
    # When `arity < len(params)` and `result != params[:arity]`, ONLY allow the clean
    # leading-bound form (`result == params[1:]` where `params[0]` is a read-only bound
    # appearing on the RHS of a guard comparison against `state_vars`, e.g. `def hold(capacity, confirmed, pending)`).
    # Refuse dead leading params or arbitrary trailing-constant mutations (like B1 `confirm(pending, confirmed, capacity)`).
    referenced_params: set[str] = set()
    for g, elts, _ in raw_paths:
        referenced_params |= (_expr_idents(g) & set(params))
        for e in elts:
            referenced_params |= (_expr_idents(e) & set(params))
    # P-A03: When `len(params) == arity` and `result` is a permutation of `params` (e.g. swapped tuple
    # return `def step(confirmed, pending): return pending + 1, confirmed`), map slots POSITIONALLY to
    # `params` so the swap (`confirmed' = pending + 1, pending' = confirmed`) is faithfully modeled instead
    # of silently erased!
    if len(params) == arity and result != params:
        if set(result) == set(params):
            result = list(params)
        else:
            return None
    if len(params) > arity and result != params[:arity]:
        dead_leading = [p for p in params[:arity] if p not in referenced_params]
        if dead_leading:
            return None
        # Check whether `result` is strictly `params[len(params)-arity:]` and all skipped leading params
        # are read-only bounds compared against at least one state_var in a guard!
        if result != params[len(params) - arity :]:
            return None
        skipped_leading = set(params[: len(params) - arity])
        state_set = set(result)
        for sp in skipped_leading:
            compared_with_state = False
            for g, _, _ in raw_paths:
                g_ids = _expr_idents(g)
                if sp in g_ids and (g_ids & state_set):
                    compared_with_state = True
                    break
            if not compared_with_state:
                return None
    for i, var in enumerate(result):
        if var in int_params:
            for _, elts, _ in raw_paths:
                e = elts[i]
                if isinstance(e, bool) or (isinstance(e, list) and e and e[0] == "enum"):
                    return None
    return result


def _extract_param_defaults(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    """Extract default values for positional/kwonly parameters (A-02)."""
    defaults_map: dict[str, Any] = {}
    pos_args = [a.arg for a in fn.args.posonlyargs + fn.args.args]
    if fn.args.defaults:
        for pname, dnode in zip(pos_args[-len(fn.args.defaults):], fn.args.defaults):
            if isinstance(dnode, ast.Constant) and isinstance(dnode.value, (int, bool, str)):
                defaults_map[pname] = dnode.value
            else:
                defaults_map[pname] = "__NONCONST__"
    for kw_arg, dnode in zip(fn.args.kwonlyargs, fn.args.kw_defaults):
        if dnode is not None:
            if isinstance(dnode, ast.Constant) and isinstance(dnode.value, (int, bool, str)):
                defaults_map[kw_arg.arg] = dnode.value
            else:
                defaults_map[kw_arg.arg] = "__NONCONST__"
    return defaults_map


def _extract_init_attr_values(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> dict[str, Any]:
    """Extract constant attribute initializers (`self.pending = 0`, `self.capacity = 5`) from `__init__` (RT6-A06 / RT7-A01).

    Any conditional branch (`if`/`try`/`for`/`with`), `AugAssign` (`self.pending += 10`), or
    non-constant RHS marks `__UNSAFE_INIT__` so synthesis refuses soundly instead of dropping mutations!
    """
    vals: dict[str, Any] = {}
    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    for st in body:
        if isinstance(st, ast.Pass):
            continue
        if isinstance(st, ast.Assign):
            for t in st.targets:
                if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                    if isinstance(st.value, ast.Constant) and isinstance(st.value.value, (int, bool, str)):
                        vals[t.attr] = st.value.value
                    elif (
                        isinstance(st.value, ast.UnaryOp)
                        and isinstance(st.value.op, ast.USub)
                        and isinstance(st.value.operand, ast.Constant)
                        and isinstance(st.value.operand.value, int)
                        and not isinstance(st.value.operand.value, bool)
                    ):
                        vals[t.attr] = -st.value.operand.value
                    else:
                        vals[t.attr] = "__NONCONST__"
                        vals["__UNSAFE_INIT__"] = True
                else:
                    vals["__UNSAFE_INIT__"] = True
        elif isinstance(st, ast.AnnAssign) and st.value is not None:
            t = st.target
            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                if isinstance(st.value, ast.Constant) and isinstance(st.value.value, (int, bool, str)):
                    vals[t.attr] = st.value.value
                else:
                    vals[t.attr] = "__NONCONST__"
                    vals["__UNSAFE_INIT__"] = True
            else:
                vals["__UNSAFE_INIT__"] = True
        else:
            # RT7-A01: `if`/`for`/`while`/`try`/`with`/`AugAssign`/calls inside `__init__` cannot be silently ignored!
            vals["__UNSAFE_INIT__"] = True
            for sub in ast.walk(st):
                if isinstance(sub, ast.Attribute) and isinstance(sub.value, ast.Name) and sub.value.id == "self":
                    vals[sub.attr] = "__NONCONST__"
    return vals


def _extract_guarded_transition(
    fn: ast.FunctionDef | ast.AsyncFunctionDef,
    *,
    class_property_attrs: Optional[set[str]] = None,
) -> Optional[dict[str, Any]]:
    """Sound exhaustive guarded-transition extractor for pure Python functions and class methods.

    Accounts for EVERY reachable control-flow branch (`if`, `elif`, `else`, and
    fallthrough). Only proven identity/no-op branches (`updates == {}`) are
    omitted; ALL mutating branches are preserved in `"branches"`. Any
    unsupported expression, decorator, `@property` mutation, `__init__` constructor,
    or namespace collision causes sound refusal (`None`).
    """
    # RT6-A06: `__init__` is a constructor (folded into Init), NEVER a repeatable transition action!
    if fn.name == "__init__":
        return None
    # A-08: Arbitrary decorators can wrap/alter behavior completely -> sound refusal!
    for dec in fn.decorator_list:
        if not (isinstance(dec, ast.Name) and dec.id == "staticmethod"):
            return None
    if fn.args.vararg or fn.args.kwarg:
        return None

    raw_params = [a.arg for a in fn.args.args]
    is_method = bool(raw_params and raw_params[0] == "self")
    params = [a for a in raw_params if a not in ("self", "cls")]
    param_defaults = _extract_param_defaults(fn)

    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    if not body:
        return None

    # Stateful class method mutating `self.<attr>`
    if is_method:
        self_attrs: set[str] = set()
        for n in ast.walk(fn):
            if isinstance(n, ast.Attribute) and isinstance(n.value, ast.Name) and n.value.id == "self":
                if n.attr == "__dict__":
                    return None
                self_attrs.add(n.attr)
        if self_attrs:
            # RT6-A05 / RT6-C04: Refuse synthesis if method accesses any `@property` / `@setter` descriptor!
            if class_property_attrs and (self_attrs & class_property_attrs):
                return None
            # A-03: If a parameter shares a name with ANY `self.<attr>`, refuse cleanly to prevent collision!
            if set(params) & self_attrs:
                return None
            paths = _extract_method_paths(body, set(params), self_attrs, True, {}, {}, {})
            if paths is None:
                return None
            mutating = [(g, u) for g, u in paths if u]
            if not mutating:
                return None
            all_mut_vars = sorted({k for _, u in mutating for k in u.keys()})
            const_vars = sorted((self_attrs | set(params)) - set(all_mut_vars))
            branches = [
                {
                    "guard": g,
                    "updates": u,
                    "frame": [v for v in all_mut_vars if v not in u],
                }
                for g, u in mutating
            ]
            return {
                "state_vars": all_mut_vars,
                "const_vars": const_vars,
                "param_const_vars": [p for p in params if p in const_vars],
                "defaults": param_defaults,
                "guard": branches[0]["guard"],
                "updates": branches[0]["updates"],
                "frame": branches[0]["frame"],
                "branches": branches,
            }

    if not params:
        return None
    allowed = set(params)
    raw_paths = _extract_raw_pure_paths(body, allowed, True, {})
    if raw_paths is None:
        return None
    state_vars = _infer_return_slot_vars(params, raw_paths)
    if state_vars is None:
        return None
    const_vars = [p for p in params if p not in state_vars]
    branches: list[dict[str, Any]] = []
    for guard_ir, elts_ir, _ in raw_paths:
        updates: dict[str, Any] = {}
        frame: list[str] = []
        for var, ir_val in zip(state_vars, elts_ir):
            if ir_val == var:
                frame.append(var)
            else:
                updates[var] = ir_val
        if updates:
            branches.append({"guard": guard_ir, "updates": updates, "frame": frame})
    if not branches:
        return None
    return {
        "state_vars": state_vars,
        "const_vars": const_vars,
        "param_const_vars": list(const_vars),
        "defaults": param_defaults,
        "guard": branches[0]["guard"],
        "updates": branches[0]["updates"],
        "frame": branches[0]["frame"],
        "branches": branches,
    }


def _build_transition_from_return(
    params: list[str],
    allowed: set[str],
    guard_ir: Any,
    ret_expr: ast.AST,
    subst: Optional[dict[str, Any]] = None,
) -> Optional[dict[str, Any]]:
    if isinstance(ret_expr, ast.Tuple):
        elts = ret_expr.elts
        if len(elts) > len(params):
            return None
        state_vars = params[: len(elts)]
        const_vars = params[len(elts) :]
        updates: dict[str, Any] = {}
        frame: list[str] = []
        for var, elt in zip(state_vars, elts):
            ir_val = _ast_expr_to_ir(elt, allowed, subst)
            if ir_val is None:
                return None
            if ir_val == var:
                frame.append(var)
            else:
                updates[var] = ir_val
        return {
            "state_vars": state_vars,
            "const_vars": const_vars,
            "guard": guard_ir,
            "updates": updates,
            "frame": frame,
        }
    # Single scalar return updating first param
    ir_val = _ast_expr_to_ir(ret_expr, allowed, subst)
    if ir_val is None:
        return None
    var = params[0]
    updates = {} if ir_val == var else {var: ir_val}
    frame = [var] if ir_val == var else []
    return {
        "state_vars": [var],
        "const_vars": params[1:],
        "guard": guard_ir,
        "updates": updates,
        "frame": frame,
    }


def _resolve_sql_arg(arg: ast.AST, str_vars: dict[str, Optional[str]]) -> tuple[Optional[str], bool, Optional[str]]:
    """Inspect the SQL argument of `.execute(arg)`.

    Returns `(literal_sql_or_None, is_dynamic, table_hint)`.
    Never mistakes SQL keywords (`SET`, `VALUES`, `WHERE`) for table names when
    the table itself is interpolated (`f"UPDATE {tbl} SET ..."`) (A-05 / C03 / RT03)!
    """
    if isinstance(arg, ast.Constant) and isinstance(arg.value, str):
        return arg.value, False, None
    if isinstance(arg, ast.Name):
        if arg.id in str_vars:
            val = str_vars[arg.id]
            if val is not None:
                return val, False, None
            return None, True, None
        return None, True, None
    # f-string, %, .format, concatenation -> dynamic SQL!
    # P-S02: Inject `__EXPR__` WITHOUT extra spaces so `main.{tbl}` -> `main.__EXPR__` and `p{rest}` -> `p__EXPR__`,
    # preventing `_TABLE_HINT` from backtracking onto `"main"` or `"p"`!
    hint_text = ""
    if isinstance(arg, ast.JoinedStr):
        parts: list[str] = []
        for v in arg.values:
            if isinstance(v, ast.Constant) and isinstance(v.value, str):
                parts.append(v.value)
            else:
                parts.append("__EXPR__")
        hint_text = "".join(parts)
    elif isinstance(arg, ast.BinOp):
        def _flatten_binop(n: ast.AST) -> str:
            if isinstance(n, ast.Constant) and isinstance(n.value, str):
                return n.value
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Add):
                return _flatten_binop(n.left) + _flatten_binop(n.right)
            if isinstance(n, ast.BinOp) and isinstance(n.op, ast.Mod):
                if isinstance(n.left, ast.Constant) and isinstance(n.left.value, str):
                    return re.sub(r"%(?:\([^)]+\))?[#0\- +]?(?:\d+|\*)?(?:\.(?:\d+|\*))?[a-zA-Z%]", "__EXPR__", n.left.value)
            return "__EXPR__"
        hint_text = _flatten_binop(arg)
    elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        if isinstance(arg.func.value, ast.Constant) and isinstance(arg.func.value.value, str):
            hint_text = re.sub(r"\{[^}]*\}", "__EXPR__", arg.func.value.value)
    return None, True, _extract_table_hint(hint_text)


@dataclass
class SymbolExtract:
    qualname: str
    symbol_key: str
    kind: str  # function | async_function | method | async_method | class | module
    line_start: int
    line_end: int
    params: list[str]
    semantic_digest: str
    atomicity: str  # atomic | split_at_await | unknown_atomicity
    calls: list[str] = field(default_factory=list)
    referenced_names: list[str] = field(default_factory=list)
    state_reads: list[str] = field(default_factory=list)
    state_writes: list[str] = field(default_factory=list)
    sql_effects: list[dict[str, Any]] = field(default_factory=list)
    unresolved_writers: list[dict[str, Any]] = field(default_factory=list)
    guarded_transition: Optional[dict[str, Any]] = None
    in_transaction: bool = False
    bases: list[str] = field(default_factory=list)
    class_attr_defaults: dict[str, Any] = field(default_factory=dict)
    self_exec_aliases: list[str] = field(default_factory=list)
    property_attrs: list[str] = field(default_factory=list)
    init_attr_values: dict[str, Any] = field(default_factory=dict)
    is_pure_passthrough_wrapper: bool = False


@dataclass
class FileExtract:
    rel_path: str
    language: str
    file_role: str
    digest: str
    line_count: int
    parse_ok: bool
    error: Optional[str] = None
    imports: list[dict[str, Any]] = field(default_factory=list)
    symbols: list[SymbolExtract] = field(default_factory=list)


def _iter_assign_targets(tgt: ast.AST):
    """Flatten nested Tuple/List assignment targets (A-08)."""
    if isinstance(tgt, (ast.Tuple, ast.List)):
        for elt in tgt.elts:
            yield from _iter_assign_targets(elt)
    elif isinstance(tgt, ast.Starred):
        yield from _iter_assign_targets(tgt.value)
    else:
        yield tgt


def _extract_attr_name_str(node: ast.AST) -> Optional[str]:
    if isinstance(node, ast.Name):
        return node.id
    if isinstance(node, ast.Attribute):
        prefix = _extract_attr_name_str(node.value)
        return f"{prefix}.{node.attr}" if prefix else node.attr
    return None


def _is_pure_passthrough_wrapper(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> bool:
    """Return True ONLY if `fn` is a pure 1-to-1 pass-through delegating directly to one call with unmodified params in exact order (P-A04 / A-R5-01)."""
    for dec in fn.decorator_list:
        if not (isinstance(dec, ast.Name) and dec.id == "staticmethod"):
            return False
    if fn.args.kwonlyargs or fn.args.vararg or fn.args.kwarg:
        return False
    body = list(fn.body)
    if (
        body
        and isinstance(body[0], ast.Expr)
        and isinstance(body[0].value, ast.Constant)
        and isinstance(body[0].value.value, str)
    ):
        body = body[1:]
    # Unwrap a single `with tx:` wrapper if present
    while len(body) == 1 and isinstance(body[0], (ast.With, ast.AsyncWith)):
        body = list(body[0].body)
    if len(body) != 1:
        return False
    stmt = body[0]
    call_expr: Optional[ast.AST] = None
    if isinstance(stmt, ast.Return) and stmt.value is not None:
        call_expr = stmt.value
    elif isinstance(stmt, ast.Expr):
        call_expr = stmt.value
    if isinstance(call_expr, ast.Await):
        call_expr = call_expr.value
    if not isinstance(call_expr, ast.Call):
        return False
    if call_expr.keywords:
        return False
    pos_params = [a.arg for a in fn.args.posonlyargs + fn.args.args if a.arg not in ("self", "cls")]
    call_arg_names: list[str] = []
    for arg in call_expr.args:
        if not isinstance(arg, ast.Name):
            return False
        call_arg_names.append(arg.id)
    # Require exact 1-to-1 positional identity (rejects swapped args AND extra override params!)
    return call_arg_names == pos_params


def _collect_pattern_names(pattern: ast.AST) -> set[str]:
    names: set[str] = set()
    if hasattr(ast, "MatchAs") and isinstance(pattern, ast.MatchAs) and pattern.name:
        names.add(pattern.name)
    if hasattr(ast, "MatchStar") and isinstance(pattern, ast.MatchStar) and pattern.name:
        names.add(pattern.name)
    if hasattr(ast, "MatchMapping") and isinstance(pattern, ast.MatchMapping) and pattern.rest:
        names.add(pattern.rest)
    for ch in ast.iter_child_nodes(pattern):
        names |= _collect_pattern_names(ch)
    return names


def _collect_mutated_var_names(stmts: list[ast.stmt]) -> set[str]:
    """Collect every local variable name assigned/bound inside a loop body so loop-carried updates invalidate `local_strs` (P-S03)."""
    mutated: set[str] = set()
    stack: list[ast.AST] = list(stmts)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            mutated.add(cur.name)
            continue
        if isinstance(cur, ast.Assign):
            for t in cur.targets:
                for leaf in _iter_assign_targets(t):
                    if isinstance(leaf, ast.Name):
                        mutated.add(leaf.id)
        elif isinstance(cur, ast.AnnAssign) and isinstance(cur.target, ast.Name) and cur.value is not None:
            mutated.add(cur.target.id)
        elif isinstance(cur, ast.AugAssign) and isinstance(cur.target, ast.Name):
            mutated.add(cur.target.id)
        elif isinstance(cur, ast.NamedExpr) and isinstance(cur.target, ast.Name):
            mutated.add(cur.target.id)
        elif isinstance(cur, (ast.For, ast.AsyncFor)):
            for leaf in _iter_assign_targets(cur.target):
                if isinstance(leaf, ast.Name):
                    mutated.add(leaf.id)
        elif isinstance(cur, (ast.With, ast.AsyncWith)):
            for item in cur.items:
                if item.optional_vars is not None:
                    for leaf in _iter_assign_targets(item.optional_vars):
                        if isinstance(leaf, ast.Name):
                            mutated.add(leaf.id)
        elif isinstance(cur, ast.ExceptHandler) and cur.name:
            mutated.add(cur.name)
        elif hasattr(ast, "Match") and isinstance(cur, ast.Match):
            for c in cur.cases:
                mutated |= _collect_pattern_names(c.pattern)
        for ch in ast.iter_child_nodes(cur):
            stack.append(ch)
    return mutated


def extract_python_file(rel_path: str, source: str, file_role: str, digest: str) -> FileExtract:
    """Extract symbols, effects, literal SQL, and unresolved writers from Python source."""
    line_count = source.count("\n") + (1 if source else 0)
    try:
        tree = ast.parse(source, filename=rel_path)
    except SyntaxError as exc:
        return FileExtract(
            rel_path=rel_path,
            language="python",
            file_role=file_role,
            digest=digest,
            line_count=line_count,
            parse_ok=False,
            error=f"SyntaxError at line {exc.lineno}: {exc.msg}",
        )

    imports: list[dict[str, Any]] = []
    seen_imports: set[tuple[str, str, str, str]] = set()
    module_str_consts: dict[str, Optional[str]] = {}

    def _add_import(kind: str, mod: str, name: str, asname: str) -> None:
        key = (kind, mod, name, asname)
        if key not in seen_imports:
            seen_imports.add(key)
            imports.append({"kind": kind, "module": mod, "name": name, "asname": asname})

    # C4-20 & C-R5-07: Collect ALL imports across module body, branches, functions, classes,
    # `importlib.import_module("mod")` (both assigned & inline!), AND `__import__("mod")`!
    for node_any in ast.walk(tree):
        if isinstance(node_any, ast.Import):
            for alias in node_any.names:
                _add_import("import", alias.name, alias.name, alias.asname or alias.name)
        elif isinstance(node_any, ast.ImportFrom):
            mod = ("." * node_any.level) + (node_any.module or "")
            for alias in node_any.names:
                _add_import("from", mod, alias.name, alias.asname or alias.name)
        elif isinstance(node_any, ast.Assign) and isinstance(node_any.value, ast.Call):
            cn = _call_name(node_any.value)
            if (
                cn in ("importlib.import_module", "import_module", "__import__")
                and node_any.value.args
                and isinstance(node_any.value.args[0], ast.Constant)
                and isinstance(node_any.value.args[0].value, str)
            ):
                dyn_mod = node_any.value.args[0].value
                for tgt in node_any.targets:
                    if isinstance(tgt, ast.Name):
                        _add_import("import", dyn_mod, dyn_mod, tgt.id)
        elif isinstance(node_any, ast.Call):
            cn = _call_name(node_any)
            if (
                cn in ("importlib.import_module", "import_module", "__import__")
                and node_any.args
                and isinstance(node_any.args[0], ast.Constant)
                and isinstance(node_any.args[0].value, str)
            ):
                dyn_mod = node_any.args[0].value
                _add_import("import", dyn_mod, dyn_mod, dyn_mod)

    # A-R5-04: Any module global named in `global X` anywhere in the file can be mutated dynamically!
    global_mutated_names: set[str] = set()
    for node_any in ast.walk(tree):
        if isinstance(node_any, ast.Global):
            global_mutated_names.update(node_any.names)

    def _collect_module_consts(stmts: list[ast.stmt], in_branch: bool) -> None:
        """Path-sensitive module-level string constant collector (A-B2b, A-B2c & A-R5-04)."""
        for st in stmts:
            if isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                continue
            if isinstance(st, ast.Assign):
                for tgt in st.targets:
                    for leaf in _iter_assign_targets(tgt):
                        if isinstance(leaf, ast.Name):
                            if not in_branch and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                                module_str_consts[leaf.id] = st.value.value
                            else:
                                module_str_consts[leaf.id] = None
            elif isinstance(st, ast.AnnAssign) and isinstance(st.target, ast.Name):
                if not in_branch and isinstance(st.value, ast.Constant) and isinstance(st.value.value, str):
                    module_str_consts[st.target.id] = st.value.value
                else:
                    module_str_consts[st.target.id] = None
            elif isinstance(st, ast.AugAssign) and isinstance(st.target, ast.Name):
                module_str_consts[st.target.id] = None
            for expr, _ in _iter_shallow_exprs_with_shadow(st, include_lambdas=False):
                if isinstance(expr, ast.NamedExpr) and isinstance(expr.target, ast.Name):
                    module_str_consts[expr.target.id] = None
            is_br = isinstance(st, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try, ast.With, ast.AsyncWith)) or (
                hasattr(ast, "Match") and isinstance(st, ast.Match)
            ) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar))
            for attr in ("body", "orelse", "finalbody"):
                ch = getattr(st, attr, None)
                if isinstance(ch, list):
                    _collect_module_consts([x for x in ch if isinstance(x, ast.stmt)], in_branch or is_br)
            if isinstance(st, ast.Try) or (hasattr(ast, "TryStar") and isinstance(st, ast.TryStar)):
                for h in st.handlers:
                    _collect_module_consts(list(h.body), True)
            if hasattr(ast, "Match") and isinstance(st, ast.Match):
                for c in st.cases:
                    _collect_module_consts(list(c.body), True)

    _collect_module_consts(list(tree.body), False)
    for gname in global_mutated_names:
        module_str_consts[gname] = None

    symbols: list[SymbolExtract] = []

    def _is_exec_callable_expr_static(rhs_node: Optional[ast.AST]) -> bool:
        if rhs_node is None:
            return False
        if isinstance(rhs_node, ast.Attribute) and rhs_node.attr in ("execute", "executemany", "executescript"):
            return True
        if (
            isinstance(rhs_node, ast.Call)
            and isinstance(rhs_node.func, ast.Name)
            and rhs_node.func.id == "getattr"
            and len(rhs_node.args) >= 2
            and isinstance(rhs_node.args[1], ast.Constant)
            and rhs_node.args[1].value in ("execute", "executemany", "executescript")
        ):
            return True
        if isinstance(rhs_node, ast.Call):
            cn = _call_name(rhs_node)
            if cn in ("partial", "functools.partial") and rhs_node.args and _is_exec_callable_expr_static(rhs_node.args[0]):
                return True
        return False

    def _scan_stmts(
        stmts: list[ast.stmt],
        *,
        class_name: Optional[str],
        owner_qual: str,
        initial_strs: dict[str, Optional[str]],
        default_line: int,
        skip_top_defs: bool = False,
        initial_self_exec_aliases: Optional[set[str]] = None,
    ) -> tuple[list[str], list[str], list[str], list[str], list[dict[str, Any]], list[dict[str, Any]], bool, bool, bool, bool]:
        local_strs: dict[str, Optional[str]] = dict(initial_strs)
        # A-R5-04: Pre-scan nested functions for `nonlocal q` so closure mutations invalidate `local_strs[q]`!
        # RT6-C11: Also collect `global <name>` declarations AND imported symbol aliases (`from state import STATE as S`)!
        nonlocal_mutated: set[str] = set()
        global_vars: set[str] = set()
        for top_s in stmts:
            for sub_n in ast.walk(top_s):
                if isinstance(sub_n, ast.Nonlocal):
                    nonlocal_mutated.update(sub_n.names)
                elif isinstance(sub_n, ast.Global):
                    global_vars.update(sub_n.names)
        for nl_name in nonlocal_mutated:
            local_strs[nl_name] = None

        imported_name_map: dict[str, str] = {}
        for imp in imports:
            if imp.get("kind") == "from" and imp.get("name") and imp.get("name") != "*":
                as_nm = str(imp.get("asname") or imp.get("name"))
                imported_name_map[as_nm] = str(imp["name"])

        exec_aliases: set[str] = set()
        code_exec_aliases: set[str] = set()  # RT7-C02: `e = exec`, `e = builtins.eval`
        db_var_aliases: set[str] = set()  # RT7-C03: `with Session() as s:`
        partial_exec_args: dict[str, Optional[ast.AST]] = {}
        exec_containers: set[str] = set()
        dynamic_sql_vars: set[str] = set()
        setattr_aliases: set[str] = set()
        dunder_dict_aliases: dict[str, bool] = {}  # var_name -> is_self
        self_exec_aliases: set[str] = set(initial_self_exec_aliases or ())
        calls: list[str] = []
        referenced_names: list[str] = []
        state_reads: list[str] = []
        state_writes: list[str] = []
        sql_effects: list[dict[str, Any]] = []
        unresolved_writers: list[dict[str, Any]] = []
        has_await = False
        saw_read_before_await = False
        saw_write_after_await = False
        in_tx = False
        ever_in_tx = False

        def _add_write(key: str) -> None:
            nonlocal saw_write_after_await
            if key not in state_writes:
                state_writes.append(key)
            if has_await:
                saw_write_after_await = True

        def _is_vars_call(node: ast.AST) -> tuple[bool, bool]:
            if isinstance(node, ast.Call) and isinstance(node.func, ast.Name) and node.func.id == "vars":
                is_self = bool(node.args and isinstance(node.args[0], ast.Name) and node.args[0].id == "self")
                return True, is_self
            return False, False

        def _rhs_has_sql_dml_text(rhs_node: Optional[ast.AST]) -> bool:
            if rhs_node is None:
                return False
            raw_t = ""
            if isinstance(rhs_node, ast.Constant) and isinstance(rhs_node.value, str):
                raw_t = rhs_node.value
            elif isinstance(rhs_node, ast.JoinedStr):
                raw_t = "".join(v.value for v in rhs_node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
            elif isinstance(rhs_node, (ast.BinOp, ast.Call)):
                raw_t = ast.unparse(rhs_node) if hasattr(ast, "unparse") else ""
            return bool(raw_t and re.search(r"\b(UPDATE|INSERT|DELETE|REPLACE)\b", raw_t, re.IGNORECASE))

        def _record_dunder_dict_merge(recv_is_self: bool, rhs_node: Optional[ast.AST], line_no: int) -> None:
            """Record `obj.__dict__ |= {...}` or `obj.__dict__ = {...}` writes (A-R5-08 / C-R5-03)."""
            if isinstance(rhs_node, ast.Dict):
                all_const = True
                for k_node in rhs_node.keys:
                    if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                        if recv_is_self and class_name:
                            _add_write(f"field:attr.{class_name}.{k_node.value}")
                        _add_write(f"field:attr.*.{k_node.value}")
                    else:
                        all_const = False
                if not all_const or not rhs_node.keys:
                    unresolved_writers.append({
                        "resource": "field:attr.dynamic",
                        "reason": "dynamic_dict_merge",
                        "line": line_no,
                    })
            else:
                unresolved_writers.append({
                    "resource": "field:attr.dynamic",
                    "reason": "dynamic_dict_merge",
                    "line": line_no,
                })

        def _record_target_write(tgt: ast.AST, rhs_node: Optional[ast.AST], in_branch: bool) -> None:
            for leaf in _iter_assign_targets(tgt):
                if isinstance(leaf, ast.Name):
                    # RT6-C11 & RT7-C07: Track `global X; X = ...` module-level state mutations (bridged to `attr.*`)!
                    if leaf.id in global_vars:
                        orig_g = imported_name_map.get(leaf.id, leaf.id)
                        _add_write(f"field:state.{orig_g}")
                        _add_write(f"field:attr.*.{orig_g}")
                    # RT7-C02: Track aliased `exec`/`eval`/`compile` (`e = exec`, `e = builtins.eval`)!
                    if (
                        (isinstance(rhs_node, ast.Name) and rhs_node.id in ("exec", "eval", "compile"))
                        or (isinstance(rhs_node, ast.Attribute) and rhs_node.attr in ("exec", "eval", "compile"))
                    ):
                        code_exec_aliases.add(leaf.id)
                    # Track aliased `.execute` (`run = conn.execute`, `fn = partial(conn.execute, q)`) (A-08 / C08 / C-R5-02)
                    if _is_exec_callable_expr_static(rhs_node):
                        exec_aliases.add(leaf.id)
                        if isinstance(rhs_node, ast.Call) and _call_name(rhs_node) in ("partial", "functools.partial"):
                            pre_q = rhs_node.args[1] if len(rhs_node.args) >= 2 else None
                            if pre_q is None:
                                for kw in rhs_node.keywords:
                                    if kw.arg in ("sql", "statement", "query"):
                                        pre_q = kw.value
                                        break
                            partial_exec_args[leaf.id] = pre_q
                    # C-R5-02: Track list/tuple/dict containers holding exec callables (`fns = [conn.execute]`)!
                    if isinstance(rhs_node, (ast.List, ast.Tuple)) and any(
                        _is_exec_callable_expr_static(e) for e in rhs_node.elts
                    ):
                        exec_containers.add(leaf.id)
                    elif isinstance(rhs_node, ast.Dict) and any(
                        _is_exec_callable_expr_static(v) for v in rhs_node.values
                    ):
                        exec_containers.add(leaf.id)
                    # A-R5-08 / C-R5-03: Track `s = setattr` / `s = builtins.setattr` / `d = p.__dict__` / `d = vars(p)`!
                    if (
                        (isinstance(rhs_node, ast.Name) and rhs_node.id in ("setattr", "delattr"))
                        or (isinstance(rhs_node, ast.Attribute) and rhs_node.attr in ("setattr", "__setattr__", "delattr"))
                    ):
                        setattr_aliases.add(leaf.id)
                    if isinstance(rhs_node, ast.Attribute) and rhs_node.attr == "__dict__":
                        dunder_dict_aliases[leaf.id] = bool(
                            isinstance(rhs_node.value, ast.Name) and rhs_node.value.id == "self"
                        )
                    else:
                        is_v_rhs, is_v_self = _is_vars_call(rhs_node) if rhs_node is not None else (False, False)
                        if is_v_rhs:
                            dunder_dict_aliases[leaf.id] = is_v_self
                    # A-R5-06: Track variables holding dynamic SQL strings (`q = f"UPDATE pool ..."`)!
                    if _rhs_has_sql_dml_text(rhs_node):
                        dynamic_sql_vars.add(leaf.id)
                    # Path-sensitive local_strs (A-07 & A-R5-04): branch or nonlocal invalidates certainty!
                    if (
                        not in_branch
                        and leaf.id not in nonlocal_mutated
                        and isinstance(rhs_node, ast.Constant)
                        and isinstance(rhs_node.value, str)
                    ):
                        local_strs[leaf.id] = rhs_node.value
                    else:
                        local_strs[leaf.id] = None
                elif isinstance(leaf, ast.Attribute):
                    if leaf.attr == "__dict__":
                        recv_is_self = bool(isinstance(leaf.value, ast.Name) and leaf.value.id == "self")
                        _record_dunder_dict_merge(recv_is_self, rhs_node, getattr(leaf, "lineno", default_line))
                    elif isinstance(leaf.value, ast.Name):
                        if leaf.value.id == "self" and _is_exec_callable_expr_static(rhs_node):
                            self_exec_aliases.add(leaf.attr)
                        if leaf.value.id == "self" and class_name:
                            _add_write(f"field:attr.{class_name}.{leaf.attr}")
                        else:
                            _add_write(f"field:attr.{leaf.value.id}.{leaf.attr}")
                            _add_write(f"field:attr.*.{leaf.attr}")
                    else:
                        # P-A06 / C4-08: Chained/subscript/call attribute writes (`self.pool.pending = 99`, `pools[0].pending = 99`)!
                        _add_write(f"field:attr.*.{leaf.attr}")
                elif isinstance(leaf, ast.Subscript):
                    is_vars, vars_is_self = _is_vars_call(leaf.value)
                    is_dd_alias = isinstance(leaf.value, ast.Name) and leaf.value.id in dunder_dict_aliases
                    if is_vars or is_dd_alias:
                        # P-A07 / C-R5-03: `vars(self)['pending'] = 99` / `d = p.__dict__; d['pending'] = 99`!
                        sk = _subscript_key(leaf)
                        eff_is_self = vars_is_self if is_vars else dunder_dict_aliases[leaf.value.id]  # type: ignore[union-attr]
                        if sk == "*" or sk.startswith("*"):
                            unresolved_writers.append({
                                "resource": "field:attr.dynamic",
                                "reason": "dynamic_vars_write",
                                "line": getattr(leaf, "lineno", default_line),
                            })
                        else:
                            if eff_is_self and class_name:
                                _add_write(f"field:attr.{class_name}.{sk}")
                            _add_write(f"field:attr.*.{sk}")
                    elif isinstance(leaf.value, ast.Attribute) and leaf.value.attr == "__dict__":
                        sk = _subscript_key(leaf)
                        if sk == "*" or sk.startswith("*"):
                            unresolved_writers.append({
                                "resource": "field:attr.dynamic",
                                "reason": "dynamic_dict_attr_write",
                                "line": getattr(leaf, "lineno", default_line),
                            })
                        else:
                            if isinstance(leaf.value.value, ast.Name) and leaf.value.value.id == "self" and class_name:
                                _add_write(f"field:attr.{class_name}.{sk}")
                            _add_write(f"field:attr.*.{sk}")
                    elif isinstance(leaf.value, ast.Name):
                        sub_key = _subscript_key(leaf)
                        canon_nm = imported_name_map.get(leaf.value.id, leaf.value.id)
                        _add_write(f"field:state.{canon_nm}.{sub_key}")
                    elif isinstance(leaf.value, ast.Attribute) and leaf.value.attr != "__dict__":
                        # RT6-C11: Module-qualified subscript mutation `state.STATE['pending'] = 5`!
                        sub_key = _subscript_key(leaf)
                        _add_write(f"field:state.{leaf.value.attr}.{sub_key}")

        def _handle_sql_call(expr: ast.Call, sql_arg: ast.AST, shadowed: frozenset[str]) -> None:
            nonlocal saw_write_after_await
            eff_strs = {k: (None if k in shadowed else v) for k, v in local_strs.items()}
            lit_sql, is_dyn, tbl_hint = _resolve_sql_arg(sql_arg, eff_strs)
            if lit_sql is not None:
                stmts_list = split_sql_statements(lit_sql)
                if not stmts_list:
                    return
                for raw_stmt in stmts_list:
                    parsed = parse_literal_sql(raw_stmt)
                    if parsed is not None:
                        parsed["line"] = getattr(expr, "lineno", default_line)
                        parsed["in_transaction"] = in_tx
                        sql_effects.append(parsed)
                        if parsed["kind"] == "write" and has_await:
                            saw_write_after_await = True
                    elif _SQL_KEYWORDS.search(raw_stmt):
                        th = _extract_table_hint(raw_stmt)
                        unresolved_writers.append({
                            "resource": f"field:sql.{th or 'dynamic'}",
                            "reason": "unsupported_sql_syntax",
                            "line": getattr(expr, "lineno", default_line),
                        })
            elif is_dyn:
                unresolved_writers.append({
                    "resource": f"field:sql.{tbl_hint or 'dynamic'}",
                    "reason": "dynamic_sql_statement",
                    "line": getattr(expr, "lineno", default_line),
                })
                if has_await:
                    saw_write_after_await = True

        def _inspect_indirect_sql_arg(arg_node: ast.AST, expr: ast.Call, shadowed: frozenset[str]) -> bool:
            """Check any indirect call arg (Constant, Name, JoinedStr, BinOp, .format, List/Tuple) for SQL DML (P-S04 / C4-06)."""
            if isinstance(arg_node, (ast.List, ast.Tuple)):
                found = False
                for elt in arg_node.elts:
                    if _inspect_indirect_sql_arg(elt, expr, shadowed):
                        found = True
                return found
            eff_strs = {k: (None if k in shadowed else v) for k, v in local_strs.items()}
            # A-R5-06 / C-R5-02: If arg is a variable tracked as holding dynamic SQL (`q = f"UPDATE ..."`),
            # emit unresolved_writer immediately!
            if isinstance(arg_node, ast.Name):
                if arg_node.id in dynamic_sql_vars:
                    unresolved_writers.append({
                        "resource": "field:sql.dynamic",
                        "reason": "indirect_sql_write_call",
                        "line": getattr(expr, "lineno", default_line),
                    })
                    return True
                if arg_node.id not in eff_strs:
                    return False
            lit_sql, is_dyn, tbl_hint = _resolve_sql_arg(arg_node, eff_strs)
            if lit_sql is not None:
                for raw_s in split_sql_statements(lit_sql):
                    p_s = parse_literal_sql(raw_s)
                    if p_s is not None and p_s["kind"] == "write":
                        unresolved_writers.append({
                            "resource": f"field:sql.{p_s['table']}",
                            "reason": "indirect_sql_write_call",
                            "line": getattr(expr, "lineno", default_line),
                        })
                        return True
                    elif re.search(r"\b(UPDATE|INSERT|DELETE|REPLACE)\b", raw_s, re.IGNORECASE):
                        th = _extract_table_hint(raw_s)
                        unresolved_writers.append({
                            "resource": f"field:sql.{th or 'dynamic'}",
                            "reason": "indirect_sql_write_call",
                            "line": getattr(expr, "lineno", default_line),
                        })
                        return True
                return False
            if is_dyn:
                # Only treat dynamic expressions in non-.execute calls as SQL if they actually look like SQL DML
                # OR if it's a dynamic string built with SQL keywords!
                raw_txt = ""
                if isinstance(arg_node, ast.JoinedStr):
                    raw_txt = "".join(v.value for v in arg_node.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
                elif isinstance(arg_node, ast.BinOp):
                    raw_txt = ast.unparse(arg_node) if hasattr(ast, "unparse") else ""
                elif isinstance(arg_node, ast.Call) and isinstance(arg_node.func, ast.Attribute) and arg_node.func.attr == "format":
                    if isinstance(arg_node.func.value, ast.Constant) and isinstance(arg_node.func.value.value, str):
                        raw_txt = arg_node.func.value.value
                if raw_txt and re.search(r"\b(UPDATE|INSERT|DELETE|REPLACE)\b", raw_txt, re.IGNORECASE):
                    unresolved_writers.append({
                        "resource": f"field:sql.{tbl_hint or 'dynamic'}",
                        "reason": "indirect_sql_write_call",
                        "line": getattr(expr, "lineno", default_line),
                    })
                    return True
            return False

        def _process_expr(expr: ast.AST, shadowed: frozenset[str]) -> None:
            nonlocal has_await, saw_read_before_await, saw_write_after_await
            if isinstance(expr, ast.NamedExpr) and isinstance(expr.target, ast.Name):
                # A-B2a: Walrus assignment (`sql := ...`) invalidates literal certainty!
                local_strs[expr.target.id] = None
            elif isinstance(expr, ast.Await):
                has_await = True
                if state_reads or any(e["kind"] == "read" for e in sql_effects):
                    saw_read_before_await = True
            elif isinstance(expr, ast.Name) and isinstance(expr.ctx, ast.Load):
                if expr.id not in referenced_names:
                    referenced_names.append(expr.id)
                if expr.id in global_vars:
                    orig_g = imported_name_map.get(expr.id, expr.id)
                    for gkey in (f"field:state.{orig_g}", f"field:attr.*.{orig_g}"):
                        if gkey not in state_reads:
                            state_reads.append(gkey)
            elif isinstance(expr, ast.Attribute) and isinstance(expr.ctx, ast.Load):
                # C-R5-06: Record dotted attribute chains (`db.hold`, `auth.require_auth`) in `referenced_names`!
                full_attr = _extract_attr_name_str(expr)
                if full_attr and "." in full_attr and full_attr not in referenced_names:
                    referenced_names.append(full_attr)
                if isinstance(expr.value, ast.Name) and expr.value.id == "self" and class_name:
                    key = f"field:attr.{class_name}.{expr.attr}"
                    if key not in state_reads:
                        state_reads.append(key)
            elif isinstance(expr, ast.Subscript) and isinstance(expr.ctx, ast.Load):
                if isinstance(expr.value, ast.Name):
                    sub_key = _subscript_key(expr)
                    canon_nm = imported_name_map.get(expr.value.id, expr.value.id)
                    key = f"field:state.{canon_nm}.{sub_key}"
                    if key not in state_reads:
                        state_reads.append(key)
                elif isinstance(expr.value, ast.Attribute) and expr.value.attr != "__dict__":
                    sub_key = _subscript_key(expr)
                    key = f"field:state.{expr.value.attr}.{sub_key}"
                    if key not in state_reads:
                        state_reads.append(key)
            elif isinstance(expr, ast.Call):
                cname = _call_name(expr)
                if cname and cname not in calls:
                    calls.append(cname)
                # RT6-C05 & RT7-C02: Direct, aliased, or `getattr(..., 'exec'|'eval'|'compile')` calls!
                is_getattr_code_exec = (
                    isinstance(expr.func, ast.Call)
                    and isinstance(expr.func.func, ast.Name)
                    and expr.func.func.id == "getattr"
                    and len(expr.func.args) >= 2
                    and isinstance(expr.func.args[1], ast.Constant)
                    and expr.func.args[1].value in ("exec", "eval", "compile")
                )
                if (
                    cname in ("exec", "eval", "compile", "builtins.exec", "builtins.eval", "builtins.compile")
                    or (isinstance(expr.func, ast.Name) and expr.func.id in code_exec_aliases)
                    or is_getattr_code_exec
                ):
                    unresolved_writers.append({
                        "resource": "field:sql.dynamic",
                        "reason": "dynamic_exec_eval",
                        "line": getattr(expr, "lineno", default_line),
                    })
                    unresolved_writers.append({
                        "resource": "field:attr.dynamic",
                        "reason": "dynamic_exec_eval",
                        "line": getattr(expr, "lineno", default_line),
                    })
                # C-R5-07: Inline `importlib.import_module("db").hold(...)` -> record `db.hold` in calls!
                if isinstance(expr.func, ast.Attribute) and isinstance(expr.func.value, ast.Call):
                    inner_cn = _call_name(expr.func.value)
                    if (
                        inner_cn in ("importlib.import_module", "import_module", "__import__")
                        and expr.func.value.args
                        and isinstance(expr.func.value.args[0], ast.Constant)
                        and isinstance(expr.func.value.args[0].value, str)
                    ):
                        inline_call = f"{expr.func.value.args[0].value}.{expr.func.attr}"
                        if inline_call not in calls:
                            calls.append(inline_call)
                # P-A07 / C4-08 / A-R5-08 / C-R5-03: `setattr`, `builtins.setattr`, `object.__setattr__`,
                # aliased `s = setattr; s(...)`, AND `delattr` / `builtins.delattr`!
                is_direct_setattr = (
                    (isinstance(expr.func, ast.Name) and (expr.func.id in ("setattr", "delattr") or expr.func.id in setattr_aliases))
                    or (isinstance(expr.func, ast.Attribute) and expr.func.attr in ("setattr", "delattr"))
                ) and len(expr.args) >= 2
                is_dunder_setattr = isinstance(expr.func, ast.Attribute) and expr.func.attr == "__setattr__" and len(expr.args) >= 2
                if is_direct_setattr or is_dunder_setattr:
                    if is_direct_setattr or len(expr.args) >= 3:
                        obj_arg, attr_arg = expr.args[0], expr.args[1]
                    else:
                        obj_arg, attr_arg = expr.func.value, expr.args[0]  # type: ignore[union-attr]
                    if isinstance(attr_arg, ast.Constant) and isinstance(attr_arg.value, str):
                        attr_nm = attr_arg.value
                        if isinstance(obj_arg, ast.Name) and obj_arg.id == "self" and class_name:
                            _add_write(f"field:attr.{class_name}.{attr_nm}")
                        _add_write(f"field:attr.*.{attr_nm}")
                    else:
                        unresolved_writers.append({
                            "resource": "field:attr.dynamic",
                            "reason": "dynamic_setattr",
                            "line": getattr(expr, "lineno", default_line),
                        })
                # A-R5-08: `dict.__setitem__(self.__dict__, 'pending', 99)` / `*.__setitem__(d, ...)`!
                if isinstance(expr.func, ast.Attribute) and expr.func.attr == "__setitem__" and len(expr.args) >= 2:
                    t0, k_arg = expr.args[0], expr.args[1]
                    t0_is_dd = (
                        (isinstance(t0, ast.Attribute) and t0.attr == "__dict__")
                        or _is_vars_call(t0)[0]
                        or (isinstance(t0, ast.Name) and t0.id in dunder_dict_aliases)
                    )
                    if t0_is_dd:
                        t0_is_self = (
                            (isinstance(t0, ast.Attribute) and isinstance(t0.value, ast.Name) and t0.value.id == "self")
                            or _is_vars_call(t0)[1]
                            or (isinstance(t0, ast.Name) and dunder_dict_aliases.get(t0.id, False))
                        )
                        if isinstance(k_arg, ast.Constant) and isinstance(k_arg.value, str):
                            if t0_is_self and class_name:
                                _add_write(f"field:attr.{class_name}.{k_arg.value}")
                            _add_write(f"field:attr.*.{k_arg.value}")
                        else:
                            unresolved_writers.append({
                                "resource": "field:attr.dynamic",
                                "reason": "dynamic_dict_setitem",
                                "line": getattr(expr, "lineno", default_line),
                            })
                # P-A07 / C4-08 / C-R5-03: `obj.__dict__.update(...)`, `vars(obj).update(...)`, `d.update(...)`!
                if isinstance(expr.func, ast.Attribute) and expr.func.attr == "update":
                    recv = expr.func.value
                    is_dunder_dict = isinstance(recv, ast.Attribute) and recv.attr == "__dict__"
                    is_vars_recv, vars_is_self = _is_vars_call(recv)
                    is_dd_alias_recv = isinstance(recv, ast.Name) and recv.id in dunder_dict_aliases
                    if is_dunder_dict or is_vars_recv or is_dd_alias_recv:
                        recv_is_self = (
                            vars_is_self
                            or (is_dd_alias_recv and dunder_dict_aliases.get(recv.id, False))  # type: ignore[union-attr]
                            or (is_dunder_dict and isinstance(recv.value, ast.Name) and recv.value.id == "self")  # type: ignore[union-attr]
                        )
                        keys_recorded = False
                        if expr.args and isinstance(expr.args[0], ast.Dict):
                            all_const_keys = True
                            for k_node in expr.args[0].keys:
                                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                                    if recv_is_self and class_name:
                                        _add_write(f"field:attr.{class_name}.{k_node.value}")
                                    _add_write(f"field:attr.*.{k_node.value}")
                                    keys_recorded = True
                                else:
                                    all_const_keys = False
                            if not all_const_keys:
                                unresolved_writers.append({
                                    "resource": "field:attr.dynamic",
                                    "reason": "dynamic_dict_update",
                                    "line": getattr(expr, "lineno", default_line),
                                })
                        for kw in expr.keywords:
                            if kw.arg:
                                if recv_is_self and class_name:
                                    _add_write(f"field:attr.{class_name}.{kw.arg}")
                                _add_write(f"field:attr.*.{kw.arg}")
                                keys_recorded = True
                            else:
                                unresolved_writers.append({
                                    "resource": "field:attr.dynamic",
                                    "reason": "dynamic_dict_update",
                                    "line": getattr(expr, "lineno", default_line),
                                })
                        if not keys_recorded:
                            unresolved_writers.append({
                                "resource": "field:attr.dynamic",
                                "reason": "dynamic_dict_update",
                                "line": getattr(expr, "lineno", default_line),
                            })
                    elif isinstance(recv, ast.Name) or (isinstance(recv, ast.Attribute) and recv.attr != "__dict__"):
                        # RT6-C11: Module/imported state dict `.update({'pending': 99})` or `state.STATE.update(...)`!
                        base_nm = (
                            imported_name_map.get(recv.id, recv.id)
                            if isinstance(recv, ast.Name)
                            else recv.attr
                        )
                        rec_k = False
                        if expr.args and isinstance(expr.args[0], ast.Dict):
                            for k_node in expr.args[0].keys:
                                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                                    _add_write(f"field:state.{base_nm}.{k_node.value}")
                                    rec_k = True
                        for kw in expr.keywords:
                            if kw.arg:
                                _add_write(f"field:state.{base_nm}.{kw.arg}")
                                rec_k = True
                        if not rec_k and (expr.args or expr.keywords):
                            _add_write(f"field:state.{base_nm}.*")
                # RT7-C07: Dict mutator methods `.setdefault(k, v)`, `.pop(k, ...)`, `.popitem()`, `.clear()`!
                if isinstance(expr.func, ast.Attribute) and expr.func.attr in ("setdefault", "pop", "popitem", "clear"):
                    recv = expr.func.value
                    if isinstance(recv, ast.Name) or (isinstance(recv, ast.Attribute) and recv.attr != "__dict__"):
                        base_nm = (
                            imported_name_map.get(recv.id, recv.id)
                            if isinstance(recv, ast.Name)
                            else recv.attr
                        )
                        if expr.func.attr in ("setdefault", "pop") and expr.args and isinstance(expr.args[0], ast.Constant) and isinstance(expr.args[0].value, str):
                            _add_write(f"field:state.{base_nm}.{expr.args[0].value}")
                        else:
                            _add_write(f"field:state.{base_nm}.*")

                # Direct `.execute` / ORM driver exec (`exec_driver_sql`, `session.scalars`, `db.run`) / aliased `run(...)` /
                # `self.run(...)` / `fns[0](...)` / `getattr(conn, m)(...)` / `partial(conn.execute, ...)()` (P-S04 / RT6-A08 / RT6-C06 / RT7-C03)
                is_partial_exec = (
                    isinstance(expr.func, ast.Call)
                    and _call_name(expr.func) in ("partial", "functools.partial")
                    and bool(expr.func.args)
                    and _is_exec_callable_expr_static(expr.func.args[0])
                )
                is_container_exec = (
                    isinstance(expr.func, ast.Subscript)
                    and isinstance(expr.func.value, ast.Name)
                    and expr.func.value.id in exec_containers
                )
                is_dynamic_getattr_call = (
                    isinstance(expr.func, ast.Call)
                    and isinstance(expr.func.func, ast.Name)
                    and expr.func.func.id == "getattr"
                    and len(expr.func.args) >= 2
                )
                getattr_is_exec = False
                if is_dynamic_getattr_call and isinstance(expr.func, ast.Call):
                    m_arg = expr.func.args[1]
                    if isinstance(m_arg, ast.Constant) and m_arg.value in ("execute", "executemany", "executescript", "exec_driver_sql"):
                        getattr_is_exec = True
                    elif isinstance(m_arg, ast.Name):
                        m_val = local_strs.get(m_arg.id)
                        if m_val in ("execute", "executemany", "executescript", "exec_driver_sql") or m_val is None:
                            # Dynamic method name on a call with args: treat as potential SQL exec if arg looks SQL/unknown!
                            if expr.args and (
                                _rhs_has_sql_dml_text(expr.args[0])
                                or (isinstance(expr.args[0], ast.Name) and (expr.args[0].id in dynamic_sql_vars or local_strs.get(expr.args[0].id) is None))
                                or isinstance(expr.args[0], ast.Call)
                            ):
                                getattr_is_exec = True
                # RT6-C06 & RT7-C03: Detect DB driver / ORM SQL execution methods (`exec_driver_sql`, `scalars`,
                # `with Session() as s: s.run(...)`, `my_repo.query(...)`, etc.)
                _DB_RECV_NAMES = ("conn", "db", "cur", "cursor", "session", "sess", "tx", "engine", "sql", "sqlite", "pg", "repo")
                is_orm_db_exec = False
                if isinstance(expr.func, ast.Attribute):
                    if expr.func.attr in (
                        "execute", "executemany", "executescript", "exec_driver_sql",
                        "exec_sql", "execute_sql", "raw_sql", "run_sql", "scalars", "scalar",
                    ):
                        is_orm_db_exec = True
                    elif expr.func.attr in ("run", "raw", "exec", "query"):
                        recv_s = (_extract_attr_name_str(expr.func.value) or "").lower()
                        recv_tail = recv_s.split(".")[-1]
                        is_db_alias = isinstance(expr.func.value, ast.Name) and expr.func.value.id in db_var_aliases
                        if (is_db_alias or any(tok in recv_tail for tok in _DB_RECV_NAMES)) and (expr.args or expr.keywords):
                            is_orm_db_exec = True
                is_sql_exec = (
                    is_orm_db_exec
                    or (isinstance(expr.func, ast.Name) and expr.func.id in exec_aliases)
                    or is_container_exec
                    or (
                        isinstance(expr.func, ast.Attribute)
                        and isinstance(expr.func.value, ast.Name)
                        and expr.func.value.id == "self"
                        and expr.func.attr in self_exec_aliases
                    )
                    or getattr_is_exec
                    or is_partial_exec
                )
                if is_sql_exec:
                    sql_arg = expr.args[0] if expr.args else None
                    if sql_arg is None and isinstance(expr.func, ast.Name) and expr.func.id in partial_exec_args:
                        sql_arg = partial_exec_args[expr.func.id]
                    if sql_arg is None and is_partial_exec and isinstance(expr.func, ast.Call) and len(expr.func.args) >= 2:
                        sql_arg = expr.func.args[1]
                    if sql_arg is None:
                        for kw in expr.keywords:
                            if kw.arg in ("sql", "statement", "query"):
                                sql_arg = kw.value
                                break
                    if sql_arg is None and is_partial_exec and isinstance(expr.func, ast.Call):
                        for kw in expr.func.keywords:
                            if kw.arg in ("sql", "statement", "query"):
                                sql_arg = kw.value
                                break
                    if sql_arg is not None:
                        _handle_sql_call(expr, sql_arg, shadowed)
                    elif any(kw.arg is None for kw in expr.keywords) or any(isinstance(a, ast.Starred) for a in expr.args):
                        # RT6-A08: `db.execute(**payload)` or `db.execute(*args)` -> dynamic SQL unresolved writer!
                        unresolved_writers.append({
                            "resource": "field:sql.dynamic",
                            "reason": "dynamic_sql_kwargs",
                            "line": getattr(expr, "lineno", default_line),
                        })
                        if has_await:
                            saw_write_after_await = True
                else:
                    for call_arg in expr.args:
                        if _inspect_indirect_sql_arg(call_arg, expr, shadowed):
                            break
                    else:
                        for kw in expr.keywords:
                            if _inspect_indirect_sql_arg(kw.value, expr, shadowed):
                                break

        def _walk_stmt(stmt: ast.AST, in_branch: bool = False) -> None:
            nonlocal has_await, saw_read_before_await, saw_write_after_await, in_tx, ever_in_tx

            # Nested functions/classes inside a function body (A-08 / C08):
            if isinstance(stmt, (ast.FunctionDef, ast.AsyncFunctionDef)):
                if skip_top_defs:
                    return
                n_calls, n_refs, n_sr, n_sw, n_sql, n_uw, n_aw, n_rba, n_waa, _ = _scan_stmts(
                    list(stmt.body),
                    class_name=class_name,
                    owner_qual=f"{owner_qual}.{stmt.name}",
                    initial_strs={k: v for k, v in local_strs.items() if k not in {a.arg for a in stmt.args.args}},
                    default_line=stmt.lineno,
                    initial_self_exec_aliases=self_exec_aliases,
                )
                for x in n_calls:
                    if x not in calls:
                        calls.append(x)
                for x in n_refs:
                    if x not in referenced_names:
                        referenced_names.append(x)
                for x in n_sr:
                    if x not in state_reads:
                        state_reads.append(x)
                for x in n_sw:
                    _add_write(x)
                sql_effects.extend(n_sql)
                unresolved_writers.extend(n_uw)
                return

            if isinstance(stmt, ast.ClassDef):
                if skip_top_defs:
                    return
                c_calls, c_refs, c_sr, c_sw, c_sql, c_uw, _, _, _, _ = _scan_stmts(
                    list(stmt.body),
                    class_name=stmt.name,
                    owner_qual=f"{owner_qual}.{stmt.name}",
                    initial_strs=dict(local_strs),
                    default_line=stmt.lineno,
                )
                for x in c_calls:
                    if x not in calls:
                        calls.append(x)
                for x in c_refs:
                    if x not in referenced_names:
                        referenced_names.append(x)
                for x in c_sr:
                    if x not in state_reads:
                        state_reads.append(x)
                for x in c_sw:
                    _add_write(x)
                sql_effects.extend(c_sql)
                unresolved_writers.extend(c_uw)
                return

            if isinstance(stmt, (ast.With, ast.AsyncWith)):
                prev_tx = in_tx
                for item in stmt.items:
                    # P-S01 / C4-05: Scan `item.context_expr` BEFORE walking `stmt.body`!
                    for ex, sh in _iter_shallow_exprs_with_shadow(item.context_expr, include_lambdas=True, yield_root=True):
                        _process_expr(ex, sh)
                    txt = ast.unparse(item.context_expr) if hasattr(ast, "unparse") else ""
                    if any(k in txt.lower() for k in ("conn", "db", "tx", "transaction", "cursor", "session", "engine")):
                        in_tx = True
                        ever_in_tx = True
                        # RT7-C03: Track `with Session() as s:` variable aliases!
                        if isinstance(item.optional_vars, ast.Name):
                            db_var_aliases.add(item.optional_vars.id)
                    # P-S03: Invalidate `local_strs` and record attr writes on `item.optional_vars`!
                    if item.optional_vars is not None:
                        _record_target_write(item.optional_vars, None, in_branch)
                for child in stmt.body:
                    _walk_stmt(child, in_branch=in_branch)
                in_tx = prev_tx
                return

            # P-S03: Pre-invalidate all variables mutated inside a loop body BEFORE evaluating loop test/body!
            if isinstance(stmt, (ast.For, ast.AsyncFor, ast.While)):
                if isinstance(stmt, (ast.For, ast.AsyncFor)):
                    _record_target_write(stmt.target, None, True)
                loop_mutated = _collect_mutated_var_names(list(stmt.body) + list(stmt.orelse))
                for nm in loop_mutated:
                    local_strs[nm] = None

            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    _record_target_write(tgt, stmt.value, in_branch)
            elif isinstance(stmt, ast.AnnAssign):
                if stmt.value is not None:
                    _record_target_write(stmt.target, stmt.value, in_branch)
            elif isinstance(stmt, ast.Delete):
                # C-R5-03: `del p.pending`, `del self.pending`, `del p.__dict__['pending']`!
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Attribute):
                        if isinstance(tgt.value, ast.Name) and tgt.value.id == "self" and class_name:
                            _add_write(f"field:attr.{class_name}.{tgt.attr}")
                        _add_write(f"field:attr.*.{tgt.attr}")
                    elif isinstance(tgt, ast.Subscript):
                        _record_target_write(tgt, None, in_branch)
            elif isinstance(stmt, ast.AugAssign):
                tgt = stmt.target
                if isinstance(tgt, ast.Name):
                    # A-07: `sql += ...` invalidates literal string certainty!
                    local_strs[tgt.id] = None
                    if tgt.id in global_vars:
                        orig_g = imported_name_map.get(tgt.id, tgt.id)
                        for gkey in (f"field:state.{orig_g}", f"field:attr.*.{orig_g}"):
                            if gkey not in state_reads:
                                state_reads.append(gkey)
                            _add_write(gkey)
                    if isinstance(stmt.op, ast.BitOr) and tgt.id not in dunder_dict_aliases:
                        canon_nm = imported_name_map.get(tgt.id, tgt.id)
                        if isinstance(stmt.value, ast.Dict):
                            for k_node in stmt.value.keys:
                                if isinstance(k_node, ast.Constant) and isinstance(k_node.value, str):
                                    _add_write(f"field:state.{canon_nm}.{k_node.value}")
                        else:
                            _add_write(f"field:state.{canon_nm}.*")
                    if tgt.id in dunder_dict_aliases:
                        _record_dunder_dict_merge(dunder_dict_aliases[tgt.id], stmt.value, getattr(stmt, "lineno", default_line))
                elif isinstance(tgt, ast.Attribute):
                    if tgt.attr == "__dict__":
                        # A-R5-08 / C-R5-03: `self.__dict__ |= {'pending': 99}` / `p.__dict__ |= ...`!
                        recv_is_self = bool(isinstance(tgt.value, ast.Name) and tgt.value.id == "self")
                        _record_dunder_dict_merge(recv_is_self, stmt.value, getattr(stmt, "lineno", default_line))
                    elif isinstance(tgt.value, ast.Name):
                        if tgt.value.id == "self" and class_name:
                            key = f"field:attr.{class_name}.{tgt.attr}"
                            if key not in state_reads:
                                state_reads.append(key)
                            _add_write(key)
                        else:
                            key = f"field:attr.{tgt.value.id}.{tgt.attr}"
                            if key not in state_reads:
                                state_reads.append(key)
                            _add_write(key)
                            _add_write(f"field:attr.*.{tgt.attr}")
                    else:
                        # P-A06 / C4-08: Chained/subscript AugAssign (`self.pool.pending += 10`, `pools[0].pending += 5`)
                        _add_write(f"field:attr.*.{tgt.attr}")
                elif isinstance(tgt, ast.Subscript):
                    is_vars, vars_is_self = _is_vars_call(tgt.value)
                    is_dd_alias = isinstance(tgt.value, ast.Name) and tgt.value.id in dunder_dict_aliases
                    if is_vars or is_dd_alias:
                        sk = _subscript_key(tgt)
                        eff_is_self = vars_is_self if is_vars else dunder_dict_aliases[tgt.value.id]  # type: ignore[union-attr]
                        if eff_is_self and class_name and not sk.startswith("*"):
                            _add_write(f"field:attr.{class_name}.{sk}")
                        _add_write(f"field:attr.*.{sk}" if not sk.startswith("*") else "field:attr.dynamic")
                    elif isinstance(tgt.value, ast.Name):
                        sub_key = _subscript_key(tgt)
                        canon_nm = imported_name_map.get(tgt.value.id, tgt.value.id)
                        key = f"field:state.{canon_nm}.{sub_key}"
                        if key not in state_reads:
                            state_reads.append(key)
                        _add_write(key)
                    elif isinstance(tgt.value, ast.Attribute) and tgt.value.attr != "__dict__":
                        sub_key = _subscript_key(tgt)
                        key = f"field:state.{tgt.value.attr}.{sub_key}"
                        if key not in state_reads:
                            state_reads.append(key)
                        _add_write(key)

            # Scan expressions inside this statement in POST-ORDER with comprehension shadowing (P-S06 / P-S03 / C4-01)
            for expr, shadowed in _iter_shallow_exprs_with_shadow(stmt, include_lambdas=True):
                _process_expr(expr, shadowed)

            # Recurse into child statement blocks (if/for/while/try/trystar/match)
            is_branching = isinstance(stmt, (ast.If, ast.For, ast.AsyncFor, ast.While, ast.Try)) or (
                hasattr(ast, "Match") and isinstance(stmt, ast.Match)
            ) or (
                hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)
            )
            child_branch = in_branch or is_branching
            for child_attr in ("body", "orelse", "finalbody"):
                children = getattr(stmt, child_attr, None)
                if isinstance(children, list):
                    for ch in children:
                        if isinstance(ch, ast.stmt):
                            _walk_stmt(ch, in_branch=child_branch)
            if isinstance(stmt, ast.Try) or (hasattr(ast, "TryStar") and isinstance(stmt, ast.TryStar)):
                for h in stmt.handlers:
                    if h.name:
                        local_strs[h.name] = None
                    for ch in h.body:
                        _walk_stmt(ch, in_branch=True)
            if hasattr(ast, "Match") and isinstance(stmt, ast.Match):
                for case in stmt.cases:
                    # P-S03: Match pattern captures shadow/invalidate `local_strs`!
                    for pname in _collect_pattern_names(case.pattern):
                        local_strs[pname] = None
                    if case.guard is not None:
                        for ex, sh in _iter_shallow_exprs_with_shadow(case.guard, include_lambdas=True, yield_root=True):
                            _process_expr(ex, sh)
                    for ch in case.body:
                        _walk_stmt(ch, in_branch=True)

        for st in stmts:
            _walk_stmt(st, in_branch=False)

        return (
            calls, referenced_names, state_reads, state_writes, sql_effects, unresolved_writers,
            has_await, saw_read_before_await, saw_write_after_await, ever_in_tx,
        )

    def _visit_fn(
        fn: ast.FunctionDef | ast.AsyncFunctionDef,
        class_name: Optional[str],
        class_self_exec_aliases: Optional[set[str]] = None,
        class_property_attrs: Optional[set[str]] = None,
    ) -> None:
        qual = f"{class_name}.{fn.name}" if class_name else fn.name
        is_async = isinstance(fn, ast.AsyncFunctionDef)
        kind = ("async_method" if is_async else "method") if class_name else ("async_function" if is_async else "function")
        params = [a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs]
        sem_digest = _normalize_function_for_semantic_digest(fn)

        # A-07: Function parameters shadow module string constants!
        init_strs = {k: v for k, v in module_str_consts.items() if k not in set(params)}
        # C4-09: Prepend synthetic Expr statements for decorators & default arg expressions so they are scanned!
        extra_expr_stmts: list[ast.stmt] = [ast.Expr(value=d) for d in fn.decorator_list]
        for d in fn.args.defaults:
            extra_expr_stmts.append(ast.Expr(value=d))
        for d in fn.args.kw_defaults:
            if d is not None:
                extra_expr_stmts.append(ast.Expr(value=d))
        (
            calls, referenced_names, state_reads, state_writes, sql_effects, unresolved_writers,
            has_await, saw_read_before_await, saw_write_after_await, in_tx,
        ) = _scan_stmts(
            extra_expr_stmts + list(fn.body),
            class_name=class_name,
            owner_qual=qual,
            initial_strs=init_strs,
            default_line=fn.lineno,
            initial_self_exec_aliases=class_self_exec_aliases,
        )

        # RT6-A05 / RT6-C04: If this method writes/reads a `@property` / `@setter` on its class,
        # flag `unresolved_writer` so descriptor side-effects can NEVER produce a false safe model!
        if class_name and class_property_attrs:
            for pattr in sorted(class_property_attrs):
                pkey = f"field:attr.{class_name}.{pattr}"
                if pkey in state_writes or pkey in state_reads:
                    unresolved_writers.append({
                        "resource": pkey,
                        "reason": "property_descriptor_access",
                        "line": fn.lineno,
                    })

        # C4-10: Incorporate resolved SQL effects & unresolved writers (which reflect module-level SQL
        # string constants!) into `sem_digest` so editing `ADMIN_SQL` invalidates peer writer digest!
        if sql_effects or unresolved_writers:
            sql_sig_items = [
                {k: v for k, v in eff.items() if k != "line"} for eff in sql_effects
            ]
            uw_sig_items = [
                {k: v for k, v in uw.items() if k != "line"} for uw in unresolved_writers
            ]
            sem_digest = hashlib.sha256(
                f"{sem_digest}:{canonical_json(sql_sig_items)}:{canonical_json(uw_sig_items)}".encode("utf-8")
            ).hexdigest()[:32]

        if is_async and saw_read_before_await and saw_write_after_await:
            atomicity = "unknown_atomicity"
        elif is_async and has_await:
            atomicity = "split_at_await"
        else:
            atomicity = "atomic"

        gt = _extract_guarded_transition(fn, class_property_attrs=class_property_attrs) if not is_async else None
        init_vals = _extract_init_attr_values(fn) if (class_name and fn.name == "__init__") else {}
        symbols.append(
            SymbolExtract(
                qualname=qual,
                symbol_key=f"symbol:{rel_path}::{qual}",
                kind=kind,
                line_start=fn.lineno,
                line_end=getattr(fn, "end_lineno", fn.lineno),
                params=params,
                semantic_digest=sem_digest,
                atomicity=atomicity,
                calls=calls,
                referenced_names=referenced_names,
                state_reads=state_reads,
                state_writes=state_writes,
                sql_effects=sql_effects,
                unresolved_writers=unresolved_writers,
                guarded_transition=gt,
                in_transaction=in_tx,
                init_attr_values=init_vals,
                is_pure_passthrough_wrapper=_is_pure_passthrough_wrapper(fn),
            )
        )

    def _visit_class(cls_node: ast.ClassDef, prefix: Optional[str]) -> None:
        qual_cls = f"{prefix}.{cls_node.name}" if prefix else cls_node.name
        base_names = [b for b in (_extract_attr_name_str(bn) for bn in cls_node.bases) if b]

        # RT6-A05, RT6-C04 & RT7-A04/C04: Detect `@property`, `@cached_property`, `@functools.cached_property`,
        # `@<attr>.setter`/`.deleter`/`.getter`, and `attr = property(...)`!
        cls_property_attrs: set[str] = set()
        for item in cls_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for dec in item.decorator_list:
                    if isinstance(dec, ast.Name) and dec.id in ("property", "cached_property"):
                        cls_property_attrs.add(item.name)
                    elif isinstance(dec, ast.Attribute) and dec.attr in ("setter", "deleter", "getter", "cached_property"):
                        if dec.attr != "cached_property" and isinstance(dec.value, ast.Name):
                            cls_property_attrs.add(dec.value.id)
                        cls_property_attrs.add(item.name)
            elif isinstance(item, ast.Assign) and isinstance(item.value, ast.Call):
                fn_nm = _call_name(item.value)
                if fn_nm in ("property", "builtins.property", "cached_property", "functools.cached_property"):
                    for t in item.targets:
                        if isinstance(t, ast.Name):
                            cls_property_attrs.add(t.id)

        # P-S04 / C4-06: Pre-scan `__init__` and sibling methods for `self.<alias> = conn.execute`!
        cls_self_exec_aliases: set[str] = set()
        for item in cls_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                for sub in ast.walk(item):
                    if isinstance(sub, ast.Assign) and _is_exec_callable_expr_static(sub.value):
                        for t in sub.targets:
                            if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                                cls_self_exec_aliases.add(t.attr)
                    elif isinstance(sub, ast.AnnAssign) and sub.value is not None and _is_exec_callable_expr_static(sub.value):
                        t = sub.target
                        if isinstance(t, ast.Attribute) and isinstance(t.value, ast.Name) and t.value.id == "self":
                            cls_self_exec_aliases.add(t.attr)

        # P-A08: Collect class-body / @dataclass default attribute initializers (`pending: int = 10`, `pending = 10`)!
        class_attr_defaults: dict[str, Any] = {}
        for item in cls_node.body:
            if isinstance(item, ast.AnnAssign) and isinstance(item.target, ast.Name) and item.value is not None:
                if isinstance(item.value, ast.Constant) and isinstance(item.value.value, (int, bool, str)):
                    class_attr_defaults[item.target.id] = item.value.value
                elif (
                    isinstance(item.value, ast.UnaryOp)
                    and isinstance(item.value.op, ast.USub)
                    and isinstance(item.value.operand, ast.Constant)
                    and isinstance(item.value.operand.value, int)
                    and not isinstance(item.value.operand.value, bool)
                ):
                    class_attr_defaults[item.target.id] = -item.value.operand.value
                else:
                    class_attr_defaults[item.target.id] = "__NONCONST__"
            elif isinstance(item, ast.Assign):
                for tgt in item.targets:
                    if isinstance(tgt, ast.Name):
                        if isinstance(item.value, ast.Constant) and isinstance(item.value.value, (int, bool, str)):
                            class_attr_defaults[tgt.id] = item.value.value
                        elif (
                            isinstance(item.value, ast.UnaryOp)
                            and isinstance(item.value.op, ast.USub)
                            and isinstance(item.value.operand, ast.Constant)
                            and isinstance(item.value.operand.value, int)
                            and not isinstance(item.value.operand.value, bool)
                        ):
                            class_attr_defaults[tgt.id] = -item.value.operand.value
                        else:
                            class_attr_defaults[tgt.id] = "__NONCONST__"

        # C-R4 & C4-09: Scan class decorators + non-def executable statements inside the class body!
        cls_body_stmts: list[ast.stmt] = [ast.Expr(value=d) for d in cls_node.decorator_list]
        cls_body_stmts.extend(
            it for it in cls_node.body
            if not isinstance(it, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef))
        )
        c_calls, c_refs, c_sr, c_sw, c_sql, c_uw, _, _, _, c_tx = (
            _scan_stmts(
                cls_body_stmts,
                class_name=qual_cls,
                owner_qual=qual_cls,
                initial_strs=dict(module_str_consts),
                default_line=cls_node.lineno,
                skip_top_defs=True,
                initial_self_exec_aliases=cls_self_exec_aliases,
            )
            if cls_body_stmts
            else ([], [], [], [], [], [], False, False, False, False)
        )
        # RT6-A05 / RT6-C04: Emit unresolved_writer on the class node for every `@property`/`@setter`!
        for pattr in sorted(cls_property_attrs):
            c_uw.append({
                "resource": f"field:attr.{qual_cls}.{pattr}",
                "reason": "property_descriptor_defined",
                "line": cls_node.lineno,
            })
        symbols.append(
            SymbolExtract(
                qualname=qual_cls,
                symbol_key=f"symbol:{rel_path}::{qual_cls}",
                kind="class",
                line_start=cls_node.lineno,
                line_end=getattr(cls_node, "end_lineno", cls_node.lineno),
                params=[],
                semantic_digest=hashlib.sha256(_strip_docstring_and_dump(cls_node).encode("utf-8")).hexdigest()[:32],
                atomicity="atomic",
                calls=c_calls,
                referenced_names=c_refs,
                state_reads=c_sr,
                state_writes=c_sw,
                sql_effects=c_sql,
                unresolved_writers=c_uw,
                in_transaction=c_tx,
                bases=base_names,
                class_attr_defaults=class_attr_defaults,
                self_exec_aliases=sorted(cls_self_exec_aliases),
                property_attrs=sorted(cls_property_attrs),
            )
        )
        for item in cls_node.body:
            if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                _visit_fn(
                    item,
                    qual_cls,
                    class_self_exec_aliases=cls_self_exec_aliases,
                    class_property_attrs=cls_property_attrs,
                )
            elif isinstance(item, ast.ClassDef):
                _visit_class(item, qual_cls)

    top_level_stmts: list[ast.stmt] = []
    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn(node, None)
        elif isinstance(node, ast.ClassDef):
            _visit_class(node, None)
        else:
            top_level_stmts.append(node)

    # A-08 / C08 / C4-18: Scan top-level module executable code for SQL/state writes AND dispatch/reference tables!
    if top_level_stmts:
        (
            m_calls, m_refs, m_sr, m_sw, m_sql, m_uw, _, _, _, m_tx
        ) = _scan_stmts(
            top_level_stmts,
            class_name=None,
            owner_qual="<module>",
            initial_strs=dict(module_str_consts),
            default_line=1,
            skip_top_defs=True,
        )
        if m_sql or m_uw or m_sw or m_calls or m_refs:
            symbols.append(
                SymbolExtract(
                    qualname="<module>",
                    symbol_key=f"symbol:{rel_path}::<module>",
                    kind="module",
                    line_start=1,
                    line_end=line_count,
                    params=[],
                    semantic_digest=digest[:32],
                    atomicity="atomic",
                    calls=m_calls,
                    referenced_names=m_refs,
                    state_reads=m_sr,
                    state_writes=m_sw,
                    sql_effects=m_sql,
                    unresolved_writers=m_uw,
                    guarded_transition=None,
                    in_transaction=m_tx,
                )
            )

    return FileExtract(
        rel_path=rel_path,
        language="python",
        file_role=file_role,
        digest=digest,
        line_count=line_count,
        parse_ok=True,
        imports=imports,
        symbols=symbols,
    )


def _subscript_key(sub: ast.Subscript) -> str:
    sl = sub.slice
    if isinstance(sl, ast.Constant) and isinstance(sl.value, (str, int)):
        return str(sl.value)
    if isinstance(sl, ast.Name):
        return f"*{sl.id}"
    return "*"


def _call_name(call: ast.Call) -> str:
    """Reconstruct full dotted call chain (e.g. `pkg.db.add_pending` or `super.hold`) (C15 / C4-19)."""
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        # C4-19: `super().hold(...)` -> `"super.hold"`
        if isinstance(fn.value, ast.Call) and isinstance(fn.value.func, ast.Name) and fn.value.func.id == "super":
            return f"super.{fn.attr}"
        full = _extract_attr_name_str(fn)
        return full if full else fn.attr
    return ""


def _iter_shallow_exprs_with_shadow(
    node: ast.AST,
    *,
    include_lambdas: bool = False,
    yield_root: bool = False,
):
    """Post-order expression walker tracking comprehension target shadowing and skipping non-AST fields (C4-01 / P-A10 / P-S03 / P-S06)."""
    def _walk(cur: ast.AST, shadowed: frozenset[str], emit_self: bool) -> Any:
        if not isinstance(cur, ast.AST):
            return
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            return
        if not include_lambdas and isinstance(cur, ast.Lambda):
            return
        if isinstance(cur, (ast.ListComp, ast.SetComp, ast.DictComp, ast.GeneratorExp)):
            comp_shadow = set(shadowed)
            for gen in cur.generators:
                yield from _walk(gen.iter, frozenset(comp_shadow), True)
                for leaf in _iter_assign_targets(gen.target):
                    if isinstance(leaf, ast.Name):
                        comp_shadow.add(leaf.id)
                for if_clause in gen.ifs:
                    yield from _walk(if_clause, frozenset(comp_shadow), True)
            if isinstance(cur, ast.DictComp):
                yield from _walk(cur.key, frozenset(comp_shadow), True)
                yield from _walk(cur.value, frozenset(comp_shadow), True)
            else:
                yield from _walk(cur.elt, frozenset(comp_shadow), True)
            if emit_self:
                yield cur, frozenset(comp_shadow)
            return
        for field_name, val in ast.iter_fields(cur):
            if not emit_self and field_name in ("body", "orelse", "finalbody", "handlers", "cases"):
                continue
            if isinstance(val, list):
                for item in val:
                    if isinstance(item, ast.AST):
                        yield from _walk(item, shadowed, True)
            elif isinstance(val, ast.AST):
                yield from _walk(val, shadowed, True)
        if emit_self:
            yield cur, shadowed

    yield from _walk(node, frozenset(), yield_root)


def _iter_shallow_exprs(stmt: ast.AST, *, include_lambdas: bool = False):
    """Yield expression nodes inside `stmt` in post-order without descending into nested statement blocks."""
    for expr, _ in _iter_shallow_exprs_with_shadow(stmt, include_lambdas=include_lambdas, yield_root=False):
        yield expr
