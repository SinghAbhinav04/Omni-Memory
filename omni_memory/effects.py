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

EXTRACTOR_VERSION = "py-ast-sqlite-v2.0"

_SQL_SELECT = re.compile(
    r"^\s*SELECT\s+(?P<cols>.+?)\s+FROM\s+[`\"'\[]?(?P<table>[A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?"
    r"(?:\s+(?:AS\s+)?[A-Za-z_][A-Za-z0-9_]*)?"
    r"(?:\s+WHERE\s+(?P<where>.+?))?(?:\s+(?:ORDER|GROUP|LIMIT)\b.*)?\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SQL_UPDATE = re.compile(
    r"^\s*UPDATE\s+(?:OR\s+\w+\s+)?[`\"'\[]?(?P<table>[A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?"
    r"\s+SET\s+(?P<set>.+?)(?:\s+WHERE\s+(?P<where>.+?))?\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SQL_INSERT = re.compile(
    r"^\s*INSERT\s+(?:(?P<conflict>OR\s+\w+)\s+)?INTO\s+[`\"'\[]?(?P<table>[A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?"
    r"(?:\s*\((?P<cols>[^)]+)\))?",
    re.IGNORECASE | re.DOTALL,
)
_SQL_DELETE = re.compile(
    r"^\s*DELETE\s+FROM\s+[`\"'\[]?(?P<table>[A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?"
    r"(?:\s+WHERE\s+(?P<where>.+?))?\s*;?\s*$",
    re.IGNORECASE | re.DOTALL,
)
_SQL_KEYWORDS = re.compile(r"\b(SELECT|UPDATE|INSERT|DELETE|REPLACE|ALTER|DROP|CREATE)\b", re.IGNORECASE)
_TABLE_HINT = re.compile(r"\b(?:FROM|INTO|UPDATE)\s+[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?", re.IGNORECASE)
_IDENT_RE = re.compile(r"\b[A-Za-z_][A-Za-z0-9_]*\b")
_SQL_RESERVED = frozenset({
    "SELECT", "FROM", "WHERE", "AND", "OR", "NOT", "SET", "UPDATE", "INSERT", "INTO",
    "VALUES", "DELETE", "AS", "IS", "NULL", "TRUE", "FALSE", "IN", "COUNT", "SUM",
    "MIN", "MAX", "COALESCE", "CASE", "WHEN", "THEN", "ELSE", "END", "BY", "ORDER",
    "GROUP", "LIMIT", "OFFSET", "DISTINCT", "ALL", "HAVING", "LIKE", "BETWEEN",
})


def _extract_columns(expr: str) -> list[str]:
    cols: list[str] = []
    for tok in _IDENT_RE.findall(expr or ""):
        if tok.upper() in _SQL_RESERVED:
            continue
        if tok not in cols:
            cols.append(tok)
    return cols


def parse_literal_sql(sql_text: str) -> Optional[dict[str, Any]]:
    """Parse a single-table literal SQLite statement into structured effects.

    Rejects multi-table joins and nested subqueries (returns None so caller
    flags them as explicit `unresolved_writer`).
    """
    cleaned = " ".join((sql_text or "").strip().split())
    if not cleaned:
        return None
    # Reject multi-table JOINs or nested subqueries (e.g. `WHERE id IN (SELECT ...)` or `INSERT ... SELECT`)
    upper = cleaned.upper()
    if " JOIN " in upper:
        return None
    if not upper.startswith("SELECT ") and re.search(r"\bSELECT\b", upper):
        return None
    if upper.startswith("SELECT ") and len(re.findall(r"\bSELECT\b", upper)) > 1:
        return None

    m = _SQL_UPDATE.match(cleaned)
    if m:
        table = m.group("table")
        set_clause = m.group("set").strip()
        where_clause = (m.group("where") or "").strip() or None
        assignments: dict[str, str] = {}
        for part in set_clause.split(","):
            if "=" in part:
                lhs, rhs = part.split("=", 1)
                assignments[lhs.strip().strip('`"[]')] = rhs.strip()
        return {
            "op": "UPDATE",
            "table": table,
            "kind": "write",
            "columns": sorted(assignments.keys()),
            "assignments": assignments,
            "where": where_clause,
            "where_columns": _extract_columns(where_clause or ""),
            "insert_or_replace": False,
            "resolution": "exact",
        }

    m = _SQL_INSERT.match(cleaned)
    if m:
        table = m.group("table")
        conflict = (m.group("conflict") or "").upper()
        cols = [c.strip().strip('`"[]') for c in (m.group("cols") or "").split(",") if c.strip()]
        is_replace = "REPLACE" in conflict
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
        table = m.group("table")
        where_clause = (m.group("where") or "").strip() or None
        return {
            "op": "DELETE",
            "table": table,
            "kind": "write",
            "columns": [],
            "assignments": {},
            "where": where_clause,
            "where_columns": _extract_columns(where_clause or ""),
            "insert_or_replace": False,
            "resolution": "exact",
        }

    m = _SQL_SELECT.match(cleaned)
    if m:
        table = m.group("table")
        cols_raw = m.group("cols").strip()
        where_clause = (m.group("where") or "").strip() or None
        cols = [] if cols_raw == "*" else _extract_columns(cols_raw)
        return {
            "op": "SELECT",
            "table": table,
            "kind": "read",
            "columns": cols,
            "assignments": {},
            "where": where_clause,
            "where_columns": _extract_columns(where_clause or ""),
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
) -> Optional[Any]:
    """Translate a restricted Python AST expression into Typed IR ABI 1 expression."""
    env = subst or {}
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
        if node.attr in env:
            return env[node.attr]
        if node.attr in allowed_vars:
            return node.attr
        return None
    if isinstance(node, ast.UnaryOp):
        if isinstance(node.op, ast.Not):
            inner = _ast_expr_to_ir(node.operand, allowed_vars, env)
            return ["not", inner] if inner is not None else None
        if isinstance(node.op, ast.USub) and isinstance(node.operand, ast.Constant) and isinstance(node.operand.value, int):
            return -node.operand.value
        return None
    if isinstance(node, ast.BinOp):
        lhs = _ast_expr_to_ir(node.left, allowed_vars, env)
        rhs = _ast_expr_to_ir(node.right, allowed_vars, env)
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
        vals = [_ast_expr_to_ir(v, allowed_vars, env) for v in node.values]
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
                sub = _ast_expr_to_ir(ast.Compare(left=left, ops=[op], comparators=[right]), allowed_vars, env)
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
        lhs = _ast_expr_to_ir(node.left, allowed_vars, env)
        rhs = _ast_expr_to_ir(node.comparators[0], allowed_vars, env)
        if lhs is None or rhs is None:
            return None
        return [op_name, lhs, rhs]
    return None


def _eval_block_to_return(
    stmts: list[ast.stmt],
    allowed: set[str],
    initial_subst: Optional[dict[str, Any]] = None,
) -> tuple[Optional[ast.AST], dict[str, Any], dict[str, Any]]:
    """Symbolically execute straight-line assignments/augassigns up to Return.

    Returns `(return_expr_or_None, local_subst, self_attr_updates)`.
    """
    subst: dict[str, Any] = dict(initial_subst or {})
    self_updates: dict[str, Any] = {}
    for st in stmts:
        if isinstance(st, ast.Assign) and len(st.targets) == 1:
            tgt = st.targets[0]
            rhs = _ast_expr_to_ir(st.value, allowed, subst)
            if rhs is None:
                return None, subst, self_updates
            if isinstance(tgt, ast.Name):
                subst[tgt.id] = rhs
            elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name) and tgt.value.id == "self":
                self_updates[tgt.attr] = rhs
                subst[tgt.attr] = rhs
        elif isinstance(st, ast.AugAssign):
            op_name = "add" if isinstance(st.op, ast.Add) else ("sub" if isinstance(st.op, ast.Sub) else None)
            if not op_name:
                return None, subst, self_updates
            rhs = _ast_expr_to_ir(st.value, allowed, subst)
            if rhs is None:
                return None, subst, self_updates
            if isinstance(st.target, ast.Name):
                cur = subst.get(st.target.id, st.target.id)
                subst[st.target.id] = [op_name, cur, rhs]
            elif isinstance(st.target, ast.Attribute) and isinstance(st.target.value, ast.Name) and st.target.value.id == "self":
                cur = subst.get(st.target.attr, st.target.attr)
                val = [op_name, cur, rhs]
                self_updates[st.target.attr] = val
                subst[st.target.attr] = val
        elif isinstance(st, ast.Return):
            return st.value, subst, self_updates
    return None, subst, self_updates


def _extract_guarded_transition(fn: ast.FunctionDef | ast.AsyncFunctionDef) -> Optional[dict[str, Any]]:
    """Extract a deterministic guarded transition from a pure Python function OR stateful class method.

    Supports:
    - `if <guard>: [assigns]; return <tuple_or_val>` with optional unchanged fallback
    - Early-return guard clauses (`if <reject_guard>: return <unchanged>; [assigns]; return <updated>`)
    - Stateful class methods (`def hold(self): if self.confirmed < self.capacity: self.pending += 1`)
    - Unguarded direct return
    """
    raw_params = [a.arg for a in fn.args.args]
    is_method = bool(raw_params and raw_params[0] == "self")
    params = [a for a in raw_params if a not in ("self", "cls")]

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
                self_attrs.add(n.attr)
        allowed_m = self_attrs | set(params)
        if self_attrs and isinstance(body[0], ast.If):
            if_stmt = body[0]
            guard_ir = _ast_expr_to_ir(if_stmt.test, allowed_m)
            if guard_ir is not None:
                _, _, upd_then = _eval_block_to_return(if_stmt.body, allowed_m)
                if upd_then:
                    state_vars = sorted(upd_then.keys())
                    const_vars = sorted((self_attrs | set(params)) - set(state_vars))
                    return {
                        "state_vars": state_vars,
                        "const_vars": const_vars,
                        "guard": guard_ir,
                        "updates": upd_then,
                        "frame": [],
                    }
                # Check early-return guard on method (`if not ok: return; self.pending += 1`)
                if any(isinstance(s, ast.Return) for s in if_stmt.body) and len(body) > 1:
                    _, _, upd_fall = _eval_block_to_return(body[1:], allowed_m)
                    if upd_fall:
                        state_vars = sorted(upd_fall.keys())
                        const_vars = sorted((self_attrs | set(params)) - set(state_vars))
                        return {
                            "state_vars": state_vars,
                            "const_vars": const_vars,
                            "guard": ["not", guard_ir],
                            "updates": upd_fall,
                            "frame": [],
                        }

    if not params:
        return None
    allowed = set(params)

    # Pattern 1: `if <guard>: ...` (handles multi-statement body AND early-return guard clauses!)
    if isinstance(body[0], ast.If):
        if_stmt = body[0]
        guard_ir = _ast_expr_to_ir(if_stmt.test, allowed)
        if guard_ir is None:
            return None
        then_ret, then_subst, _ = _eval_block_to_return(if_stmt.body, allowed)
        then_tr = _build_transition_from_return(params, allowed, guard_ir, then_ret, then_subst) if then_ret is not None else None

        # If `then` branch is an early-return no-op (`updates == {}`) and there is a fallthrough body,
        # invert the guard and extract the fallthrough transition!
        if then_tr is not None and not then_tr["updates"] and len(body) > 1:
            fall_ret, fall_subst, _ = _eval_block_to_return(body[1:], allowed)
            if fall_ret is not None:
                fall_tr = _build_transition_from_return(params, allowed, ["not", guard_ir], fall_ret, fall_subst)
                if fall_tr is not None and fall_tr["updates"]:
                    return fall_tr
        return then_tr

    # Pattern 2: straight-line assignments + unguarded return (guard = True)
    ret_expr, subst, _ = _eval_block_to_return(body, allowed)
    if ret_expr is not None:
        return _build_transition_from_return(params, allowed, True, ret_expr, subst)

    return None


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
    """Inspect the first argument of `.execute(arg)`.

    Returns `(literal_sql_or_None, is_dynamic, table_hint)`.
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
    hint_text = ""
    if isinstance(arg, ast.JoinedStr):
        hint_text = " ".join(v.value for v in arg.values if isinstance(v, ast.Constant) and isinstance(v.value, str))
    elif isinstance(arg, ast.BinOp):
        parts = []
        for sub in ast.walk(arg):
            if isinstance(sub, ast.Constant) and isinstance(sub.value, str):
                parts.append(sub.value)
        hint_text = " ".join(parts)
    elif isinstance(arg, ast.Call) and isinstance(arg.func, ast.Attribute) and arg.func.attr == "format":
        if isinstance(arg.func.value, ast.Constant) and isinstance(arg.func.value.value, str):
            hint_text = arg.func.value.value
    m = _TABLE_HINT.search(hint_text)
    return None, True, (m.group(1) if m else None)


@dataclass
class SymbolExtract:
    qualname: str
    symbol_key: str
    kind: str  # function | async_function | method | async_method | class
    line_start: int
    line_end: int
    params: list[str]
    semantic_digest: str
    atomicity: str  # atomic | split_at_await | unknown_atomicity
    calls: list[str] = field(default_factory=list)
    state_reads: list[str] = field(default_factory=list)
    state_writes: list[str] = field(default_factory=list)
    sql_effects: list[dict[str, Any]] = field(default_factory=list)
    unresolved_writers: list[dict[str, Any]] = field(default_factory=list)
    guarded_transition: Optional[dict[str, Any]] = None
    in_transaction: bool = False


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
    module_str_consts: dict[str, Optional[str]] = {}
    for node in tree.body:
        if isinstance(node, ast.Import):
            for alias in node.names:
                imports.append({"module": alias.name, "name": alias.name, "asname": alias.asname or alias.name})
        elif isinstance(node, ast.ImportFrom):
            mod = ("." * node.level) + (node.module or "")
            for alias in node.names:
                imports.append({"module": mod, "name": alias.name, "asname": alias.asname or alias.name})
        elif isinstance(node, ast.Assign) and len(node.targets) == 1 and isinstance(node.targets[0], ast.Name):
            if isinstance(node.value, ast.Constant) and isinstance(node.value.value, str):
                module_str_consts[node.targets[0].id] = node.value.value
            else:
                module_str_consts[node.targets[0].id] = None

    symbols: list[SymbolExtract] = []

    def _visit_fn(fn: ast.FunctionDef | ast.AsyncFunctionDef, class_name: Optional[str]) -> None:
        qual = f"{class_name}.{fn.name}" if class_name else fn.name
        is_async = isinstance(fn, ast.AsyncFunctionDef)
        kind = ("async_method" if is_async else "method") if class_name else ("async_function" if is_async else "function")
        params = [a.arg for a in fn.args.posonlyargs + fn.args.args + fn.args.kwonlyargs]
        sem_digest = _normalize_function_for_semantic_digest(fn)

        local_strs: dict[str, Optional[str]] = dict(module_str_consts)
        calls: list[str] = []
        state_reads: list[str] = []
        state_writes: list[str] = []
        sql_effects: list[dict[str, Any]] = []
        unresolved_writers: list[dict[str, Any]] = []
        has_await = False
        saw_read_before_await = False
        saw_write_after_await = False
        in_tx = False

        # Walk statements in order to capture read-await-write interleavings & local SQL variables
        def _walk_stmt(stmt: ast.AST) -> None:
            nonlocal has_await, saw_read_before_await, saw_write_after_await, in_tx

            if isinstance(stmt, ast.With) or isinstance(stmt, ast.AsyncWith):
                prev_tx = in_tx
                for item in stmt.items:
                    txt = ast.unparse(item.context_expr) if hasattr(ast, "unparse") else ""
                    if any(k in txt.lower() for k in ("conn", "db", "tx", "transaction", "cursor")):
                        in_tx = True
                for child in stmt.body:
                    _walk_stmt(child)
                in_tx = prev_tx
                return

            if isinstance(stmt, ast.Assign):
                for tgt in stmt.targets:
                    if isinstance(tgt, ast.Name):
                        if isinstance(stmt.value, ast.Constant) and isinstance(stmt.value.value, str):
                            local_strs[tgt.id] = stmt.value.value
                        else:
                            local_strs[tgt.id] = None
                    elif isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
                        key = f"field:attr.{class_name or tgt.value.id}.{tgt.attr}"
                        if key not in state_writes:
                            state_writes.append(key)
                        if has_await:
                            saw_write_after_await = True
                    elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                        sub_key = _subscript_key(tgt)
                        key = f"field:state.{tgt.value.id}.{sub_key}"
                        if key not in state_writes:
                            state_writes.append(key)
                        if has_await:
                            saw_write_after_await = True
            elif isinstance(stmt, ast.AugAssign):
                tgt = stmt.target
                if isinstance(tgt, ast.Attribute) and isinstance(tgt.value, ast.Name):
                    key = f"field:attr.{class_name or tgt.value.id}.{tgt.attr}"
                    if key not in state_reads:
                        state_reads.append(key)
                    if key not in state_writes:
                        state_writes.append(key)
                    if has_await:
                        saw_write_after_await = True
                elif isinstance(tgt, ast.Subscript) and isinstance(tgt.value, ast.Name):
                    sub_key = _subscript_key(tgt)
                    key = f"field:state.{tgt.value.id}.{sub_key}"
                    if key not in state_reads:
                        state_reads.append(key)
                    if key not in state_writes:
                        state_writes.append(key)
                    if has_await:
                        saw_write_after_await = True

            # Scan expressions inside this statement (skipping nested def/class)
            for expr in _iter_shallow_exprs(stmt):
                if isinstance(expr, ast.Await):
                    has_await = True
                    if state_reads or any(e["kind"] == "read" for e in sql_effects):
                        saw_read_before_await = True
                elif isinstance(expr, ast.Attribute) and isinstance(expr.ctx, ast.Load) and isinstance(expr.value, ast.Name):
                    if expr.value.id == "self" and class_name:
                        key = f"field:attr.{class_name}.{expr.attr}"
                        if key not in state_reads:
                            state_reads.append(key)
                elif isinstance(expr, ast.Subscript) and isinstance(expr.ctx, ast.Load) and isinstance(expr.value, ast.Name):
                    sub_key = _subscript_key(expr)
                    key = f"field:state.{expr.value.id}.{sub_key}"
                    if key not in state_reads:
                        state_reads.append(key)
                elif isinstance(expr, ast.Call):
                    cname = _call_name(expr)
                    if cname and cname not in calls:
                        calls.append(cname)
                    if isinstance(expr.func, ast.Attribute) and expr.func.attr in ("execute", "executemany", "executescript"):
                        if expr.args:
                            lit_sql, is_dyn, tbl_hint = _resolve_sql_arg(expr.args[0], local_strs)
                            if lit_sql is not None:
                                parsed = parse_literal_sql(lit_sql)
                                if parsed is not None:
                                    parsed["line"] = getattr(expr, "lineno", fn.lineno)
                                    parsed["in_transaction"] = in_tx
                                    sql_effects.append(parsed)
                                    if parsed["kind"] == "write" and has_await:
                                        saw_write_after_await = True
                                elif _SQL_KEYWORDS.search(lit_sql):
                                    # Multi-table/complex SQL statement -> explicit unresolved risk
                                    m_tbl = _TABLE_HINT.search(lit_sql)
                                    unresolved_writers.append({
                                        "resource": f"field:sql.{m_tbl.group(1) if m_tbl else 'dynamic'}",
                                        "reason": "unsupported_sql_syntax",
                                        "line": getattr(expr, "lineno", fn.lineno),
                                    })
                            elif is_dyn:
                                unresolved_writers.append({
                                    "resource": f"field:sql.{tbl_hint or 'dynamic'}",
                                    "reason": "dynamic_sql_statement",
                                    "line": getattr(expr, "lineno", fn.lineno),
                                })
                                if has_await:
                                    saw_write_after_await = True

            # Recurse into child statement blocks (if/for/while/try)
            for child_attr in ("body", "orelse", "finalbody"):
                children = getattr(stmt, child_attr, None)
                if isinstance(children, list):
                    for ch in children:
                        if isinstance(ch, ast.stmt) and not isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            _walk_stmt(ch)
            if isinstance(stmt, ast.Try):
                for h in stmt.handlers:
                    for ch in h.body:
                        if not isinstance(ch, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                            _walk_stmt(ch)

        for st in fn.body:
            if not isinstance(st, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
                _walk_stmt(st)

        if is_async and saw_read_before_await and saw_write_after_await:
            atomicity = "unknown_atomicity"
        elif is_async and has_await:
            atomicity = "split_at_await"
        else:
            atomicity = "atomic"

        gt = _extract_guarded_transition(fn) if not is_async else None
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
                state_reads=state_reads,
                state_writes=state_writes,
                sql_effects=sql_effects,
                unresolved_writers=unresolved_writers,
                guarded_transition=gt,
                in_transaction=in_tx,
            )
        )

    for node in tree.body:
        if isinstance(node, (ast.FunctionDef, ast.AsyncFunctionDef)):
            _visit_fn(node, None)
        elif isinstance(node, ast.ClassDef):
            symbols.append(
                SymbolExtract(
                    qualname=node.name,
                    symbol_key=f"symbol:{rel_path}::{node.name}",
                    kind="class",
                    line_start=node.lineno,
                    line_end=getattr(node, "end_lineno", node.lineno),
                    params=[],
                    semantic_digest=hashlib.sha256(_strip_docstring_and_dump(node).encode("utf-8")).hexdigest()[:32],
                    atomicity="atomic",
                )
            )
            for item in node.body:
                if isinstance(item, (ast.FunctionDef, ast.AsyncFunctionDef)):
                    _visit_fn(item, node.name)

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
    fn = call.func
    if isinstance(fn, ast.Name):
        return fn.id
    if isinstance(fn, ast.Attribute):
        if isinstance(fn.value, ast.Name):
            return f"{fn.value.id}.{fn.attr}"
        return fn.attr
    return ""


def _iter_shallow_exprs(stmt: ast.AST):
    """Yield expression nodes inside `stmt` without descending into nested statement blocks."""
    stack = []
    for field_name, val in ast.iter_fields(stmt):
        if field_name in ("body", "orelse", "finalbody", "handlers"):
            continue
        if isinstance(val, list):
            stack.extend(val)
        elif isinstance(val, ast.AST):
            stack.append(val)
    while stack:
        cur = stack.pop()
        if isinstance(cur, (ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef, ast.Lambda)):
            continue
        yield cur
        for child in ast.iter_child_nodes(cur):
            stack.append(child)
