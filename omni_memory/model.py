"""Typed IR ABI 1 validation, canonical serialization, and deterministic source-to-IR synthesis.

Implements Section 5.2 & 5.3:
- Canonical JSON serialization: sorted keys, Unicode NFC normalization, rejects
  duplicate keys and floats, preserves array order, SHA-256 with domain/version
  prefix (`omni-memory:ir:v1:`).
- Strict expression whitelist (`eq ne lt le gt ge add sub and or not if enum`)
  with arity and static type checking (`int`, `bool`, `enum`).
- Rejects raw code, shell commands, arbitrary TLA+ strings, out-of-root paths,
  floats, and models exceeding 12 variables or 16 actions.
- Deterministic synthesizer builds Typed IR ABI 1 directly from extracted Python
  AST guarded transitions and literal SQLite effects while faithfully preserving
  the implementation's actual guards (even when they contradict the user rule!).
- Supports `op="propose_model"` with base-digest & snapshot CAS checks and
  forbids mutating claim properties inside a model repair.
"""
from __future__ import annotations

import hashlib
import json
import re
import unicodedata
from pathlib import Path
from typing import Any, Optional

from . import claims, dbschema, gitmeta
from .store import Scope, V2Store, canonical_json, now_ms

IR_ABI_VERSION = 1
GENERATOR_VERSION = "omni-tla-gen-v2.0"
MAX_AUTO_VARIABLES = 12
MAX_AUTO_ACTIONS = 16
MAX_INT_SPAN = 1000

_SAFE_IDENT = re.compile(r"^[A-Za-z][A-Za-z0-9_]{0,47}$")
_TLA_RESERVED = frozenset({
    "ASSUME", "ASSUMPTION", "AXIOM", "BOOLEAN", "BY", "CASE", "CHOOSE", "CONSTANT",
    "CONSTANTS", "COROLLARY", "DEF", "DEFINE", "DEFS", "DOMAIN", "ELSE", "ENABLED",
    "EXCEPT", "EXTENDS", "FALSE", "HAVE", "HIDE", "IF", "IN", "INSTANCE", "LAMBDA",
    "LEMMA", "LET", "LOCAL", "MODULE", "NEW", "OBVIOUS", "OMITTED", "ONLY", "OTHER",
    "PICK", "PROOF", "PROPOSITION", "PROVE", "QED", "RECURSIVE", "SF_", "STATE",
    "SUBSET", "SUFFICES", "TAKE", "TEMPORAL", "THEN", "THEOREM", "TRUE", "UNCHANGED",
    "UNION", "USE", "VARIABLE", "VARIABLES", "WF_", "WITH", "WITNESS",
    "Init", "Next", "Spec", "TypeOK", "vars", "steps", "state_changed",
    "StepTaken", "NoStepReached", "FocusedNext", "FocusedSpec", "StepCount", "step_count",
})


class IRValidationError(ValueError):
    def __init__(self, code: str, message: str):
        super().__init__(message)
        self.code = code
        self.message = message


def _no_dup_pairs(pairs: list[tuple[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for k, v in pairs:
        nk = unicodedata.normalize("NFC", k)
        if nk in out:
            raise IRValidationError("duplicate_key", f"Duplicate JSON key {nk!r} rejected.")
        out[nk] = v
    return out


def parse_strict_json(raw: str) -> Any:
    """Parse JSON rejecting duplicate keys and floats."""
    def _reject_float(val: str) -> Any:
        raise IRValidationError("float_rejected", f"Floating-point literal {val!r} is rejected by IR ABI 1.")
    try:
        return json.loads(raw, object_pairs_hook=_no_dup_pairs, parse_float=_reject_float)
    except json.JSONDecodeError as exc:
        raise IRValidationError("invalid_json", f"Invalid JSON: {exc}") from exc


def _normalize_unicode(obj: Any) -> Any:
    if isinstance(obj, float):
        raise IRValidationError("float_rejected", f"Floating-point value {obj!r} is rejected by IR ABI 1.")
    if isinstance(obj, str):
        return unicodedata.normalize("NFC", obj)
    if isinstance(obj, list):
        return [_normalize_unicode(x) for x in obj]
    if isinstance(obj, dict):
        return {unicodedata.normalize("NFC", str(k)): _normalize_unicode(v) for k, v in sorted(obj.items())}
    return obj


def canonical_ir_bytes(obj: Any) -> bytes:
    norm = _normalize_unicode(obj)
    return json.dumps(norm, sort_keys=True, separators=(",", ":"), ensure_ascii=False).encode("utf-8")


def _parse_domain(name: str, spec: Any) -> dict[str, Any]:
    """Validate and normalize a variable domain descriptor."""
    if spec == "bool" or spec == ["bool"]:
        return {"type": "bool"}
    if isinstance(spec, list) and len(spec) == 2 and all(isinstance(x, int) and not isinstance(x, bool) for x in spec):
        lo, hi = spec
        if lo > hi:
            raise IRValidationError("invalid_domain", f"Variable '{name}' has lo > hi ({lo} > {hi}).")
        if hi - lo > MAX_INT_SPAN:
            raise IRValidationError("domain_too_large", f"Variable '{name}' span exceeds {MAX_INT_SPAN}.")
        return {"type": "int", "lo": lo, "hi": hi}
    if isinstance(spec, dict) and isinstance(spec.get("enum"), list):
        vals = spec["enum"]
        if not vals or not all(isinstance(v, str) and _SAFE_IDENT.match(v) for v in vals):
            raise IRValidationError("invalid_enum", f"Variable '{name}' enum values must be safe strings.")
        return {"type": "enum", "values": list(dict.fromkeys(vals))}
    if isinstance(spec, list) and len(spec) >= 2 and spec[0] == "enum":
        vals = spec[1:]
        if not all(isinstance(v, str) and _SAFE_IDENT.match(v) for v in vals):
            raise IRValidationError("invalid_enum", f"Variable '{name}' enum values must be safe strings.")
        return {"type": "enum", "values": list(dict.fromkeys(vals))}
    raise IRValidationError("unsupported_domain", f"Unsupported domain for variable '{name}': {spec!r}.")


def _check_value_in_domain(name: str, val: Any, dom: dict[str, Any]) -> None:
    if isinstance(val, float):
        raise IRValidationError("float_rejected", f"Initial value for '{name}' cannot be float.")
    dt = dom["type"]
    if dt == "bool":
        if not isinstance(val, bool):
            raise IRValidationError("init_type_mismatch", f"Variable '{name}' expects bool init, got {val!r}.")
    elif dt == "int":
        if not isinstance(val, int) or isinstance(val, bool):
            raise IRValidationError("init_type_mismatch", f"Variable '{name}' expects int init, got {val!r}.")
        if not (dom["lo"] <= val <= dom["hi"]):
            raise IRValidationError("init_out_of_domain", f"Init {name}={val} outside [{dom['lo']}, {dom['hi']}].")
    elif dt == "enum":
        if isinstance(val, list) and len(val) == 2 and val[0] == "enum":
            val = val[1]
        if not isinstance(val, str) or val not in dom["values"]:
            raise IRValidationError("init_out_of_domain", f"Init {name}={val!r} not in enum {dom['values']}.")


def _typecheck_expr(expr: Any, sym_types: dict[str, str]) -> str:
    """Validate expression against whitelist and return its static type (`int`|`bool`|`enum`)."""
    if isinstance(expr, bool):
        return "bool"
    if isinstance(expr, int):
        return "int"
    if isinstance(expr, float):
        raise IRValidationError("float_rejected", f"Float {expr!r} rejected in expression.")
    if isinstance(expr, str):
        if expr in sym_types:
            return sym_types[expr]
        raise IRValidationError(
            "undeclared_identifier",
            f"Identifier {expr!r} is not a declared variable or constant (raw TLA+ strings are forbidden).",
        )
    if not isinstance(expr, list) or not expr:
        raise IRValidationError("invalid_expr", f"Invalid expression node: {expr!r}.")

    op = expr[0]
    if not isinstance(op, str):
        raise IRValidationError("invalid_operator", f"Expression operator must be string, got {op!r}.")

    if op == "enum":
        if len(expr) != 2 or not isinstance(expr[1], str) or not _SAFE_IDENT.match(expr[1]):
            raise IRValidationError("invalid_enum_literal", f"Invalid enum literal: {expr!r}.")
        return "enum"

    if op == "not":
        if len(expr) != 2:
            raise IRValidationError("arity_error", "'not' expects 1 argument.")
        t = _typecheck_expr(expr[1], sym_types)
        if t != "bool":
            raise IRValidationError("type_error", f"'not' expects bool, got {t}.")
        return "bool"

    if op in ("and", "or"):
        if len(expr) < 3:
            raise IRValidationError("arity_error", f"'{op}' expects at least 2 arguments.")
        for arg in expr[1:]:
            if _typecheck_expr(arg, sym_types) != "bool":
                raise IRValidationError("type_error", f"'{op}' arguments must be bool.")
        return "bool"

    if op in ("add", "sub"):
        if len(expr) != 3:
            raise IRValidationError("arity_error", f"'{op}' expects 2 arguments.")
        t1 = _typecheck_expr(expr[1], sym_types)
        t2 = _typecheck_expr(expr[2], sym_types)
        if t1 != "int" or t2 != "int":
            raise IRValidationError("type_error", f"'{op}' expects int operands, got ({t1}, {t2}).")
        return "int"

    if op in ("lt", "le", "gt", "ge"):
        if len(expr) != 3:
            raise IRValidationError("arity_error", f"'{op}' expects 2 arguments.")
        t1 = _typecheck_expr(expr[1], sym_types)
        t2 = _typecheck_expr(expr[2], sym_types)
        if t1 != "int" or t2 != "int":
            raise IRValidationError("type_error", f"'{op}' expects int operands, got ({t1}, {t2}).")
        return "bool"

    if op in ("eq", "ne"):
        if len(expr) != 3:
            raise IRValidationError("arity_error", f"'{op}' expects 2 arguments.")
        t1 = _typecheck_expr(expr[1], sym_types)
        t2 = _typecheck_expr(expr[2], sym_types)
        if t1 != t2:
            raise IRValidationError("type_error", f"'{op}' operands must share type, got ({t1}, {t2}).")
        return "bool"

    if op == "if":
        if len(expr) != 4:
            raise IRValidationError("arity_error", "'if' expects 3 arguments: [if, cond, then, else].")
        tc = _typecheck_expr(expr[1], sym_types)
        if tc != "bool":
            raise IRValidationError("type_error", f"'if' condition must be bool, got {tc}.")
        t_then = _typecheck_expr(expr[2], sym_types)
        t_else = _typecheck_expr(expr[3], sym_types)
        if t_then != t_else:
            raise IRValidationError("type_error", f"'if' branches must match type, got ({t_then}, {t_else}).")
        return t_then

    raise IRValidationError("unsupported_operator", f"Operator {op!r} is not in the IR ABI 1 whitelist.")


def validate_ir(ir: dict[str, Any], *, repo_root: Optional[Path] = None) -> dict[str, Any]:
    """Validate a Typed IR ABI 1 document strictly and return normalized metadata."""
    if not isinstance(ir, dict):
        raise IRValidationError("invalid_ir", "IR must be a JSON object.")
    ir = _normalize_unicode(ir)

    if ir.get("ir_version") != IR_ABI_VERSION:
        raise IRValidationError("unsupported_ir_version", f"Expected ir_version={IR_ABI_VERSION}.")

    module = ir.get("module")
    if not isinstance(module, str) or not _SAFE_IDENT.match(module) or module in _TLA_RESERVED:
        raise IRValidationError("invalid_module_name", f"Unsafe or reserved module name: {module!r}.")

    # Constants
    constants = ir.get("constants") or {}
    if not isinstance(constants, dict):
        raise IRValidationError("invalid_constants", "Field 'constants' must be an object.")
    sym_types: dict[str, str] = {}
    for cname, cval in constants.items():
        if not _SAFE_IDENT.match(cname) or cname in _TLA_RESERVED:
            raise IRValidationError("invalid_identifier", f"Unsafe constant name: {cname!r}.")
        if isinstance(cval, bool):
            sym_types[cname] = "bool"
        elif isinstance(cval, int):
            sym_types[cname] = "int"
        elif isinstance(cval, list) and len(cval) == 2 and cval[0] == "enum" and isinstance(cval[1], str) and _SAFE_IDENT.match(cval[1]):
            sym_types[cname] = "enum"
        else:
            raise IRValidationError("invalid_constant_value", f"Unsupported constant {cname}={cval!r}.")

    # Variables & domains
    variables = ir.get("variables")
    if not isinstance(variables, dict) or not variables:
        raise IRValidationError("missing_variables", "IR must declare at least one state variable.")
    if len(variables) > MAX_AUTO_VARIABLES:
        raise IRValidationError(
            "too_many_variables",
            f"IR declares {len(variables)} variables, exceeding limit {MAX_AUTO_VARIABLES}.",
        )
    domains: dict[str, dict[str, Any]] = {}
    for vname, dspec in variables.items():
        if not _SAFE_IDENT.match(vname) or vname in _TLA_RESERVED or vname in sym_types:
            raise IRValidationError("invalid_identifier", f"Unsafe or colliding variable name: {vname!r}.")
        dom = _parse_domain(vname, dspec)
        domains[vname] = dom
        sym_types[vname] = dom["type"]

    # Initial state
    init = ir.get("init")
    if not isinstance(init, dict):
        raise IRValidationError("missing_init", "IR must declare 'init' object.")
    if set(init.keys()) != set(variables.keys()):
        raise IRValidationError(
            "incomplete_init",
            f"Init variables {sorted(init.keys())} must match declared variables {sorted(variables.keys())}.",
        )
    for vname, val in init.items():
        _check_value_in_domain(vname, val, domains[vname])

    # Actions
    actions = ir.get("actions")
    if not isinstance(actions, list) or not actions:
        raise IRValidationError("missing_actions", "IR must declare at least one action.")
    if len(actions) > MAX_AUTO_ACTIONS:
        raise IRValidationError(
            "too_many_actions",
            f"IR declares {len(actions)} actions, exceeding limit {MAX_AUTO_ACTIONS}.",
        )
    seen_actions: set[str] = set()
    var_set = set(variables.keys())
    for act in actions:
        if not isinstance(act, dict):
            raise IRValidationError("invalid_action", "Each action must be an object.")
        aname = act.get("name")
        if not isinstance(aname, str) or not _SAFE_IDENT.match(aname) or aname in _TLA_RESERVED:
            raise IRValidationError("invalid_action_name", f"Unsafe action name: {aname!r}.")
        if aname in seen_actions:
            raise IRValidationError("duplicate_action", f"Duplicate action name: {aname!r}.")
        seen_actions.add(aname)

        binding = act.get("binding")
        if not isinstance(binding, str) or not binding.strip() or "\n" in binding or "\r" in binding:
            raise IRValidationError("missing_binding", f"Action '{aname}' requires a single-line source binding.")
        fp = binding.split("::", 1)[0]
        if ".." in fp.split("/") or fp.startswith("/"):
            raise IRValidationError("out_of_root_binding", f"Action '{aname}' binding escapes root: {binding!r}.")
        if repo_root is not None:
            if gitmeta.normalize_rel_path(fp, repo_root) is None:
                raise IRValidationError("out_of_root_binding", f"Action '{aname}' path escapes repo root: {fp!r}.")

        guard_type = _typecheck_expr(act.get("guard"), sym_types)
        if guard_type != "bool":
            raise IRValidationError("guard_not_bool", f"Action '{aname}' guard must be bool, got {guard_type}.")

        updates = act.get("updates")
        frame = act.get("frame")
        if not isinstance(updates, dict) or not isinstance(frame, list):
            raise IRValidationError("invalid_action_body", f"Action '{aname}' requires 'updates' dict and 'frame' list.")
        upd_keys = set(updates.keys())
        frm_keys = set(frame)
        if len(frm_keys) != len(frame):
            raise IRValidationError("duplicate_frame_var", f"Action '{aname}' has duplicate frame variable.")
        if upd_keys & frm_keys:
            raise IRValidationError("overlapping_frame", f"Action '{aname}' updates and frame overlap: {sorted(upd_keys & frm_keys)}.")
        if (upd_keys | frm_keys) != var_set:
            raise IRValidationError(
                "incomplete_frame",
                f"Action '{aname}' updates+frame {sorted(upd_keys | frm_keys)} must cover all variables {sorted(var_set)}.",
            )
        for vname, expr in updates.items():
            et = _typecheck_expr(expr, sym_types)
            if et != sym_types[vname]:
                raise IRValidationError(
                    "update_type_mismatch",
                    f"Action '{aname}' updates '{vname}' ({sym_types[vname]}) with {et}.",
                )
        # A-15: Reject pure stuttering no-op actions (every updated var syntactically equals itself)
        if not any(expr != vname for vname, expr in updates.items()):
            raise IRValidationError(
                "stuttering_noop_action",
                f"Action '{aname}' performs no state change (all updates are syntactic identities).",
            )

    # Search bounds
    search = ir.get("search") or {}
    if not isinstance(search, dict):
        raise IRValidationError("invalid_search", "Field 'search' must be an object.")
    max_steps = search.get("max_successful_actions", 2)
    if not isinstance(max_steps, int) or isinstance(max_steps, bool) or not (1 <= max_steps <= 50):
        raise IRValidationError("invalid_search_bound", "search.max_successful_actions must be integer in [1, 50].")

    # Properties
    props = ir.get("properties")
    if not isinstance(props, list) or not props:
        raise IRValidationError("missing_properties", "IR must declare at least one property.")
    seen_props: set[str] = set()
    for prop in props:
        if not isinstance(prop, dict):
            raise IRValidationError("invalid_property", "Each property must be an object.")
        pname = prop.get("name")
        if not isinstance(pname, str) or not _SAFE_IDENT.match(pname) or pname in _TLA_RESERVED or pname in seen_actions:
            raise IRValidationError("invalid_property_name", f"Unsafe or colliding property name: {pname!r}.")
        cid_val = prop.get("claim_id", "")
        if not isinstance(cid_val, str) or "\n" in cid_val or "\r" in cid_val:
            raise IRValidationError("invalid_claim_id", f"Property '{pname}' has unsafe claim_id.")
        if pname in seen_props:
            raise IRValidationError("duplicate_property", f"Duplicate property name: {pname!r}.")
        seen_props.add(pname)
        pt = _typecheck_expr(prop.get("expr"), sym_types)
        if pt != "bool":
            raise IRValidationError("property_not_bool", f"Property '{pname}' must be bool, got {pt}.")
        # B-09: Reject variable-free OR reflexive OR domain-wide tautological predicates!
        if not (_collect_expr_identifiers(prop.get("expr")) & var_set) or _has_reflexive_tautology(prop.get("expr")):
            raise IRValidationError(
                "tautological_property",
                f"Property '{pname}' is a trivial tautology.",
            )
        if _is_domain_tautology(prop.get("expr"), domains, constants):
            raise IRValidationError(
                "tautological_property",
                f"Property '{pname}' is vacuously true for every state in the declared domains.",
            )

    # Optional canaries — strictly validated so raw TLA+ can never be injected!
    canaries = ir.get("canaries")
    if canaries is not None:
        if not isinstance(canaries, list):
            raise IRValidationError("invalid_canaries", "Field 'canaries' must be a list.")
        seen_canaries: set[str] = set()
        for can in canaries:
            if not isinstance(can, dict):
                raise IRValidationError("invalid_canary", "Each canary must be an object.")
            cname = can.get("name")
            if (
                not isinstance(cname, str)
                or not _SAFE_IDENT.match(cname)
                or cname in _TLA_RESERVED
                or cname in seen_actions
                or cname in seen_props
                or cname in seen_canaries
            ):
                raise IRValidationError("invalid_canary_name", f"Unsafe or colliding canary name: {cname!r}.")
            seen_canaries.add(cname)
            ct = _typecheck_expr(can.get("expr"), sym_types)
            if ct != "bool":
                raise IRValidationError("canary_not_bool", f"Canary '{cname}' expr must be bool, got {ct}.")

    return {
        "normalized_ir": ir,
        "domains": domains,
        "sym_types": sym_types,
        "max_steps": max_steps,
    }


def semantic_model_digest(ir: dict[str, Any]) -> str:
    """Content hash of semantic model behavior + bounds + activated property versions.

    Excludes source file paths/spans and display prose so file renames and
    formatting edits preserve model identity (Section 5.3, 6.2, V07).
    """
    semantic_payload = {
        "ir_version": ir["ir_version"],
        "generator_version": GENERATOR_VERSION,
        "constants": ir.get("constants") or {},
        "variables": ir["variables"],
        "init": ir["init"],
        "actions": [
            {
                "name": a["name"],
                "guard": a["guard"],
                "updates": a["updates"],
                "frame": sorted(a["frame"]),
            }
            for a in ir["actions"]
        ],
        "assumptions": sorted(str(x) for x in (ir.get("assumptions") or [])),
        "search": ir.get("search") or {"max_successful_actions": 2},
        "properties": [
            {
                "claim_id": p.get("claim_id", ""),
                "version": p.get("version", 1),
                "name": p["name"],
                "expr": p["expr"],
            }
            for p in ir["properties"]
        ],
    }
    raw = b"omni-memory:ir:v1:" + canonical_ir_bytes(semantic_payload)
    return hashlib.sha256(raw).hexdigest()


def _safe_op_name(raw: str, used: set[str]) -> str:
    parts = re.findall(r"[A-Za-z0-9]+", raw)
    cand = "".join(p[:1].upper() + p[1:] for p in parts) if parts else "Action"
    if not cand[0].isalpha():
        cand = "A" + cand
    cand = cand[:40]
    if cand in _TLA_RESERVED or cand in used:
        i = 2
        while f"{cand}{i}" in used or f"{cand}{i}" in _TLA_RESERVED:
            i += 1
        cand = f"{cand}{i}"
    used.add(cand)
    return cand


def _parse_sql_where_guard(where: Optional[str], var_set: set[str], const_set: set[str]) -> tuple[Any, bool]:
    """Parse simple SQL WHERE comparison strictly. Returns `(guard_ir, exact_ok)`.

    Never silently drops unparsable conjuncts, OR clauses, or parameter placeholders!
    """
    if not where:
        return True, True
    if re.search(r"\bOR\b|\bIN\b|\bEXISTS\b|\bCASE\b|\bLIKE\b|\?", where, flags=re.IGNORECASE):
        return None, False
    allowed = var_set | const_set
    clauses = re.split(r"\s+AND\s+", where.strip(), flags=re.IGNORECASE)
    exprs = []
    for cl in clauses:
        m = re.match(r"^\s*(.+?)\s*(<=|>=|<>|!=|=|<|>)\s*(.+?)\s*$", cl)
        if not m:
            return None, False
        lhs = _parse_sql_arith(m.group(1), allowed)
        op_raw = m.group(2)
        rhs = _parse_sql_arith(m.group(3), allowed)
        if lhs is None or rhs is None:
            return None, False
        op_map = {"=": "eq", "!=": "ne", "<>": "ne", "<": "lt", "<=": "le", ">": "gt", ">=": "ge"}
        exprs.append([op_map[op_raw], lhs, rhs])
    if not exprs:
        return None, False
    acc = exprs[0]
    for e in exprs[1:]:
        acc = ["and", acc, e]
    return acc, True


def _parse_sql_arith(text: str, allowed: set[str]) -> Optional[Any]:
    t = text.strip()
    if re.fullmatch(r"-?\d+", t):
        return int(t)
    if t.startswith("'") and t.endswith("'") and _SAFE_IDENT.match(t[1:-1]):
        return ["enum", t[1:-1]]
    if t in allowed:
        return t
    # A-06: SQLite column identifiers are case-insensitive -> match against allowed by `.lower()`
    low_map = {a.lower(): a for a in allowed}
    if t.lower() in low_map:
        return low_map[t.lower()]
    m = re.match(r"^\s*([A-Za-z_][A-Za-z0-9_]*|\d+)\s*([+-])\s*([A-Za-z_][A-Za-z0-9_]*|\d+)\s*$", t)
    if m:
        a = _parse_sql_arith(m.group(1), allowed)
        b = _parse_sql_arith(m.group(3), allowed)
        if a is not None and b is not None:
            return ["add" if m.group(2) == "+" else "sub", a, b]
    return None


def _simplify_arith(expr: Any) -> Any:
    """Fold trivial arithmetic identities (`x + 0 -> x`, `0 + x -> x`, `x - 0 -> x`, `x - x -> 0`) (B4-PM-01)."""
    if not isinstance(expr, list) or not expr:
        return expr
    op = expr[0]
    args = [_simplify_arith(a) for a in expr[1:]]
    if op == "add" and len(args) == 2:
        if args[0] == 0 and not isinstance(args[0], bool):
            return args[1]
        if args[1] == 0 and not isinstance(args[1], bool):
            return args[0]
    elif op == "sub" and len(args) == 2:
        if args[1] == 0 and not isinstance(args[1], bool):
            return args[0]
        if args[0] == args[1]:
            return 0
    return [op, *args]


def _flatten_or(expr: Any) -> list[Any]:
    if isinstance(expr, list) and expr and expr[0] == "or":
        out: list[Any] = []
        for a in expr[1:]:
            out.extend(_flatten_or(a))
        return out
    return [expr]


def _are_complementary_atoms(a: Any, b: Any) -> bool:
    if isinstance(a, list) and a == ["not", b]:
        return True
    if isinstance(b, list) and b == ["not", a]:
        return True
    if not (isinstance(a, list) and isinstance(b, list) and len(a) == 3 and len(b) == 3):
        return False
    op_a, la, ra = a[0], a[1], a[2]
    op_b, lb, rb = b[0], b[1], b[2]
    comp_same = {("lt", "ge"), ("ge", "lt"), ("le", "gt"), ("gt", "le"), ("eq", "ne"), ("ne", "eq"), ("le", "ge"), ("ge", "le")}
    if la == lb and ra == rb and (op_a, op_b) in comp_same:
        return True
    if la == rb and ra == lb and (op_a, op_b) in {("lt", "le"), ("le", "lt"), ("gt", "ge"), ("ge", "gt"), ("eq", "ne"), ("ne", "eq")}:
        return True
    return False


def _has_reflexive_tautology(expr: Any) -> bool:
    """Detect syntactic & reflexive tautologies (`eq(x,x)`, `not(lt(x,x))`, `eq(add(x,0),x)`, `x<k \\/ x>=k`) (B-09 / B4-PM-01 / P-T06)."""
    if expr is True:
        return True
    if not isinstance(expr, list) or not expr:
        return False
    simp = _simplify_arith(expr)
    if not isinstance(simp, list) or not simp:
        return simp is True
    op = simp[0]
    if op in ("eq", "le", "ge") and len(simp) == 3 and simp[1] == simp[2]:
        return True
    if op == "not" and len(simp) == 2:
        inner = simp[1]
        if inner is False:
            return True
        if isinstance(inner, list) and len(inner) == 3 and inner[0] in ("lt", "gt", "ne") and inner[1] == inner[2]:
            return True
        return False
    if op == "and":
        return all(_has_reflexive_tautology(a) for a in simp[1:])
    if op == "or":
        disj = _flatten_or(simp)
        if any(_has_reflexive_tautology(a) for a in disj):
            return True
        for i in range(len(disj)):
            for j in range(i + 1, len(disj)):
                if _are_complementary_atoms(disj[i], disj[j]):
                    return True
        return False
    return False


def _is_pure_enum_membership_or(expr: Any, domains: dict[str, dict[str, Any]]) -> bool:
    """Return True if `expr` is strictly `v == enum(e1) \\/ v == enum(e2) ...` on a single enum variable."""
    disj = _flatten_or(expr)
    if len(disj) < 2:
        return False
    evars: set[str] = set()
    for d in disj:
        if not (isinstance(d, list) and len(d) == 3 and d[0] == "eq"):
            return False
        a, b = d[1], d[2]
        if isinstance(a, str) and a in domains and domains[a]["type"] == "enum" and isinstance(b, list) and b[:1] == ["enum"]:
            evars.add(a)
        elif isinstance(b, str) and b in domains and domains[b]["type"] == "enum" and isinstance(a, list) and a[:1] == ["enum"]:
            evars.add(b)
        else:
            return False
    return len(evars) == 1


def _is_simple_var_bound_atom(expr: Any, domains: dict[str, dict[str, Any]]) -> bool:
    """Return True if `expr` is a simple single-variable range bound (`x >= -2`, `x <= 10`, `x >= 0`)."""
    if not (isinstance(expr, list) and len(expr) == 3 and expr[0] in ("ge", "gt", "le", "lt")):
        return False
    a, b = expr[1], expr[2]
    if isinstance(a, str) and a in domains and isinstance(b, int) and not isinstance(b, bool):
        return True
    if isinstance(b, str) and b in domains and isinstance(a, int) and not isinstance(a, bool):
        return True
    return False


def _is_simple_bound_conjunction(expr: Any, domains: dict[str, dict[str, Any]]) -> bool:
    """Return True if `expr` is strictly a single-var bound or conjunction of single-var bounds (A-R5-09 / B-R5-04)."""
    if _is_simple_var_bound_atom(expr, domains):
        return True
    if isinstance(expr, list) and expr and expr[0] == "and":
        return all(_is_simple_bound_conjunction(ch, domains) for ch in expr[1:])
    return False


def _is_domain_tautology(expr: Any, domains: dict[str, dict[str, Any]], constants: dict[str, Any]) -> bool:
    """Fast falsifiability check over declared & extended domains (B-09 / B4-PM-02 / B4-PM-03 / P-T06 / A-R5-09 / B-R5-04).

    1. Rejects syntactic tautologies of any variable count.
    2. Rejects ALL in-domain tautologies (including De Morgan `not(and(...))` & disjunctions!),
       allowing ONLY simple single-variable range bounds (`x >= -2`) and pure single-enum membership
       to pass through to extended-domain testing.
    3. Rejects extended-domain tautologies even for >3 variables via compact/stratified sampling.
    """
    import random
    from itertools import product
    from .worker import _eval_ir_expr

    if _has_reflexive_tautology(expr):
        return True

    const_env = {
        k: (v[1] if isinstance(v, list) and len(v) == 2 and v[0] == "enum" else v)
        for k, v in constants.items()
    }
    var_names = sorted(_collect_expr_identifiers(expr) & set(domains.keys()))
    if not var_names:
        return True

    def _always_true(val_lists: list[list[Any]]) -> bool:
        total = 1
        for vl in val_lists:
            total *= len(vl)
        if total <= 1024:
            for combo in product(*val_lists):
                env = dict(const_env)
                for v, val in zip(var_names, combo):
                    env[v] = val
                try:
                    if not bool(_eval_ir_expr(expr, env)):
                        return False
                except Exception:
                    return False
            return True
        rng = random.Random(202604)
        for _ in range(512):
            env = dict(const_env)
            for v, vl in zip(var_names, val_lists):
                env[v] = rng.choice(vl)
            try:
                if not bool(_eval_ir_expr(expr, env)):
                    return False
            except Exception:
                return False
        return True

    # Check A (A-R5-09 / B-R5-04): Reject ANY in-domain tautology (not gated by `_contains_or`, so De Morgan
    # `not(and(...))` and `if(...)` cannot bypass!), exempting only simple atomic bounds & single-enum membership!
    if not _is_simple_bound_conjunction(expr, domains) and not _is_pure_enum_membership_or(expr, domains):
        in_lists: list[list[Any]] = []
        for v in var_names:
            d = domains[v]
            if d["type"] == "bool":
                in_lists.append([False, True])
            elif d["type"] == "enum":
                in_lists.append(list(d["values"]))
            elif d["type"] == "int":
                lo, hi = d["lo"], d["hi"]
                in_lists.append(list(range(lo, hi + 1)) if (hi - lo) <= 6 else [lo, (lo + hi) // 2, hi])
        if in_lists and _always_true(in_lists):
            return True

    # Check B: Extended-domain tautology (allows valid floor/ceiling bounds like `balance >= -2` & `x >= 0`)
    ext_lists: list[list[Any]] = []
    compact = len(var_names) >= 4
    for v in var_names:
        d = domains[v]
        if d["type"] == "bool":
            ext_lists.append([False, True])
        elif d["type"] == "enum":
            ext_lists.append(list(d["values"]) + ["__OUT_OF_DOMAIN__"])
        elif d["type"] == "int":
            lo, hi = d["lo"], d["hi"]
            if compact:
                ext_lists.append(sorted(set([lo - 10, lo, hi, hi + 10])))
            else:
                core = list(range(lo, hi + 1)) if (hi - lo) <= 6 else [lo, (lo + hi) // 2, hi]
                ext_lists.append(sorted(set([lo - 10, lo - 1, *core, hi + 1, hi + 10])))
        else:
            return False
    return _always_true(ext_lists)


def _collect_expr_identifiers(expr: Any) -> set[str]:
    out: set[str] = set()
    if isinstance(expr, str):
        out.add(expr)
    elif isinstance(expr, list) and expr:
        if expr[0] == "enum":
            return out
        for child in expr[1:]:
            out |= _collect_expr_identifiers(child)
    return out


def synthesize_ir_for_claim(
    store: V2Store,
    scope: Scope,
    claim_id: str,
    version: int,
    *,
    repo_root: Optional[Path] = None,
    ignore_model_actions: bool = False,
) -> dict[str, Any]:
    """Deterministically synthesize Typed IR ABI 1 from source AST & SQLite effects + claim predicate.

    Never reads a pre-baked example IR. Faithfully preserves each function's
    actual guard from the source AST even when it violates the claim predicate.
    """
    crow = store.conn.execute(
        "SELECT * FROM claim WHERE id = ? AND version = ?",
        (claim_id, version),
    ).fetchone()
    if crow is None:
        raise IRValidationError("claim_not_found", f"Claim {claim_id}@{version} not found.")

    conditions = json.loads(crow["conditions_json"])
    predicate = json.loads(crow["predicate_json"]) if crow["predicate_json"] else None
    if predicate is None:
        raise IRValidationError("missing_predicate", f"Claim {claim_id}@{version} has no typed predicate.")

    # Gather bound symbols (and shared-resource writers!)
    rule_key = f"rule:{claim_id}@{version}"
    dep_rows = store.conn.execute(
        "SELECT dependency, role, resolution FROM dep WHERE scope_id = ? AND dependent = ?",
        (scope.id, rule_key),
    ).fetchall()
    bound_symbol_keys: list[str] = []
    for d in dep_rows:
        if ignore_model_actions and d["role"] == "model_action":
            continue
        if d["dependency"].startswith("symbol:"):
            bound_symbol_keys.append(d["dependency"])
    # D-06: Only fall back to conditions["symbols"] when scope-local `dep` has NO symbol bindings
    # (so scope-local file renames in `dep` win over original immutable `claim.conditions_json`!)
    if not bound_symbol_keys:
        for s in conditions.get("symbols") or []:
            sk = s if s.startswith("symbol:") else f"symbol:{s}"
            if sk not in bound_symbol_keys:
                bound_symbol_keys.append(sk)

    # C17: Traverse transitive outgoing `calls` edges from bound symbols so wrapper functions
    # (e.g. api.py::reserve -> db.py::add_pending) inherit callee resources & writers!
    explicit_bound_keys = list(bound_symbol_keys)
    wrapper_symbol_keys: set[str] = set()
    queue = list(bound_symbol_keys)
    visited_syms = set(bound_symbol_keys)
    while queue:
        cur = queue.pop(0)
        crows = store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'calls'",
            (scope.id, cur),
        ).fetchall()
        if crows:
            wrapper_symbol_keys.add(cur)
        for cr in crows:
            callee = cr["dependency"]
            if callee.startswith("symbol:") and callee not in visited_syms:
                visited_syms.add(callee)
                bound_symbol_keys.append(callee)
                queue.append(callee)

    # Also include ANY additional writers sharing a SQLite table, class attribute (`field:attr.*`),
    # or state field (`field:state.*`) resource with bound symbols! (RT04 & C07 & A-08)
    resources: set[str] = set()
    has_sql_resource = False
    has_attr_resource = False
    for sk in list(bound_symbol_keys):
        rrows = store.conn.execute(
            "SELECT dependent, dependency FROM dep WHERE scope_id = ? "
            "AND (dependent = ? OR dependency = ?)",
            (scope.id, sk, sk),
        ).fetchall()
        for rr in rrows:
            for ep in (rr["dependent"], rr["dependency"]):
                if ep.startswith("field:sql.") and ep.count(".") == 1:
                    resources.add(ep)
                    has_sql_resource = True
                elif ep.startswith("field:attr."):
                    resources.add(ep)
                    has_attr_resource = True
                    # A-08 / C07 / P-A09: Link `field:attr.<Class>[.<Sub>].<attr>` to wildcard `field:attr.*.<attr>`!
                    parts = ep.split(".")
                    if len(parts) >= 3 and parts[1] != "*":
                        resources.add(f"field:attr.*.{parts[-1]}")
                elif ep.startswith("field:state."):
                    resources.add(ep)

    unresolved_writers: list[str] = []
    shared_writer_keys: set[str] = set()
    for res in sorted(resources):
        wrows = store.conn.execute(
            "SELECT dependency, role, resolution FROM dep WHERE scope_id = ? AND dependent = ?",
            (scope.id, res),
        ).fetchall()
        for wr in wrows:
            if wr["resolution"] == "unknown" or wr["role"] == "unresolved_writer":
                unresolved_writers.append(wr["dependency"])
            elif wr["role"] == "writes":
                shared_writer_keys.add(wr["dependency"])
                if wr["dependency"] not in bound_symbol_keys:
                    bound_symbol_keys.append(wr["dependency"])

    # Wildcard dynamic SQL/attr writers threaten all SQL/attr-backed claims in this scope (RT03 / A-08)!
    if has_sql_resource:
        dyn_rows = store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = 'field:sql.dynamic' "
            "AND (resolution = 'unknown' OR role = 'unresolved_writer')",
            (scope.id,),
        ).fetchall()
        for dr in dyn_rows:
            if dr["dependency"] not in unresolved_writers:
                unresolved_writers.append(dr["dependency"])
    if has_attr_resource:
        adyn_rows = store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = 'field:attr.dynamic' "
            "AND (resolution = 'unknown' OR role = 'unresolved_writer')",
            (scope.id,),
        ).fetchall()
        for dr in adyn_rows:
            if dr["dependency"] not in unresolved_writers:
                unresolved_writers.append(dr["dependency"])

    if not bound_symbol_keys:
        raise IRValidationError("no_bound_symbols", f"Claim {claim_id}@{version} has no bound source symbols.")

    # Load extracted facts for all bound symbols and shared writers — NEVER silently drop an unmodelable or missing symbol!
    transitions: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    sql_actions: list[tuple[str, dict[str, Any], dict[str, Any]]] = []
    explicit_init_values: dict[str, Any] = {}
    unmodelable_writers: list[str] = []
    missing_symbols: list[str] = []
    atomicity_issues: list[str] = []
    for sk in bound_symbol_keys:
        node = store.get_node(scope.id, sk)
        if node is None:
            # A-01 / C11: NEVER silently skip a missing/deleted/renamed bound symbol!
            missing_symbols.append(sk)
            continue
        facts = node["facts"]
        if facts.get("atomicity") == "unknown_atomicity":
            atomicity_issues.append(sk)
        if facts.get("unresolved_writers"):
            unresolved_writers.append(sk)

        has_gt = bool(facts.get("guarded_transition"))
        sql_writes = [e for e in (facts.get("sql_effects") or []) if e.get("kind") == "write"]

        # RT6-A06 & RT7-A01: `__init__` is a constructor folded into Init/Constants, EXCEPT:
        # 1. If `__init__` contains SQL writes, NEVER skip them — model/check them like any SQL writer!
        # 2. If `__init__` has conditional branches/AugAssign/calls (`__UNSAFE_INIT__`), refuse soundly!
        if str(facts.get("qualname") or "").endswith(".__init__") and not sql_writes:
            iv_map = facts.get("init_attr_values") or {}
            if iv_map.get("__UNSAFE_INIT__"):
                raise IRValidationError(
                    "unmodeled_class_init",
                    f"Constructor {sk} contains conditional or non-constant initialization that cannot be soundly folded.",
                )
            for ik, iv in iv_map.items():
                if ik in explicit_init_values and explicit_init_values[ik] != iv:
                    raise IRValidationError(
                        "conflicting_class_init",
                        f"Conflicting constructor initializers for '{ik}' across classes ({explicit_init_values[ik]!r} vs {iv!r}).",
                    )
                explicit_init_values[ik] = iv
            continue

        if has_gt and sql_writes:
            raise IRValidationError(
                "mixed_python_and_sql_unsupported",
                f"Symbol {sk} mixes Python state transitions and SQL writes; supply an explicit IR.",
            )
        if has_gt:
            transitions.append((sk, facts, facts["guarded_transition"]))
        elif sql_writes:
            # RT6-A12 & RT7-A06: Multi-statement SQL inside an atomic `with conn:` transaction MUST NOT be split
            # into independently interleaving TLA+ actions. Compose ONLY when all statements share `in_transaction`,
            # same table, same WHERE guard, disjoint columns, AND NO later statement's RHS OR WHERE clause reads a
            # column already written by an earlier statement in the transaction; otherwise refuse soundly!
            all_in_tx = all(bool(e.get("in_transaction")) for e in sql_writes)
            if len(sql_writes) > 1 and (all_in_tx or facts.get("in_transaction")):
                all_upd = all(e.get("op") == "UPDATE" and e.get("assignments") for e in sql_writes)
                tables = {e.get("table") for e in sql_writes}
                wheres = {(e.get("where") or "").strip().lower() for e in sql_writes}
                if all_upd and len(tables) == 1 and len(wheres) == 1:
                    merged_assigns: dict[str, str] = {}
                    merged_cols: list[str] = []
                    can_compose = True
                    _SQL_W_STOP = {"and", "or", "not", "true", "false", "null", "is"}
                    for eff in sql_writes:
                        written_so_far = {k.lower() for k in merged_assigns}
                        # RT7-A06: Refuse parallel composition if this statement's WHERE reads an earlier-written column!
                        w_ids = {
                            t.lower()
                            for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", str(eff.get("where") or ""))
                        } - _SQL_W_STOP
                        if w_ids & written_so_far:
                            can_compose = False
                            break
                        eff_assigns = eff.get("assignments") or {}
                        for col, rhs_txt in eff_assigns.items():
                            c_low = col.lower()
                            if c_low in written_so_far:
                                can_compose = False
                                break
                            rhs_ids = {t.lower() for t in re.findall(r"[A-Za-z_][A-Za-z0-9_]*", str(rhs_txt))}
                            if rhs_ids & written_so_far:
                                can_compose = False
                                break
                            merged_assigns[col] = rhs_txt
                            if col not in merged_cols:
                                merged_cols.append(col)
                        if not can_compose:
                            break
                    if can_compose and merged_assigns:
                        composed_eff = dict(sql_writes[0])
                        composed_eff["assignments"] = merged_assigns
                        composed_eff["columns"] = merged_cols
                        sql_actions.append((sk, facts, composed_eff))
                    else:
                        unmodelable_writers.append(f"{sk}:multi_statement_transaction")
                else:
                    unmodelable_writers.append(f"{sk}:multi_statement_transaction")
            else:
                for eff in sql_writes:
                    if eff["op"] == "UPDATE" and eff.get("assignments"):
                        sql_actions.append((sk, facts, eff))
                    else:
                        # INSERT, INSERT OR REPLACE, DELETE cannot be silently dropped! (RT01)
                        unmodelable_writers.append(f"{sk}:{eff['op']}:{eff.get('table')}")
        elif (
            sk in wrapper_symbol_keys
            and facts.get("is_pure_passthrough_wrapper")
            and not facts.get("state_writes")
            and not facts.get("sql_effects")
        ):
            # Pure pass-through delegating wrapper whose callees are already in bound_symbol_keys (P-A04)
            continue
        else:
            # A-01: ANY bound symbol or shared writer with no extractable model -> sound refusal!
            unmodelable_writers.append(f"{sk}:unmodelable_writer")

    if missing_symbols:
        raise IRValidationError(
            "missing_bound_symbol",
            f"Bound symbol(s) missing from current index: {sorted(set(missing_symbols))}",
        )
    if atomicity_issues:
        raise IRValidationError("unknown_atomicity", f"Bound symbols have unsupported async interleaving: {atomicity_issues}")
    if unmodelable_writers:
        raise IRValidationError(
            "unmodelable_shared_writer",
            f"Bound/shared writer(s) cannot be soundly represented in deterministic IR: {sorted(set(unmodelable_writers))}",
        )
    if transitions and sql_actions:
        raise IRValidationError(
            "mixed_python_and_sql_unsupported",
            "Claim mixes pure Python transitions and SQLite writers; supply an explicit IR.",
        )

    used_names: set[str] = set()
    used_modules: set[str] = set()
    mod_name = _safe_op_name(claim_id.split(".")[0], used_modules)
    prop_name = _safe_op_name(claim_id.replace(".", "_"), used_names)

    # Path A: Synthesize from pure Python guarded transitions (e.g. booking.py::hold/confirm/release)
    if transitions:
        # RT6-A06: Order-independent union of state_vars FIRST, then const_vars excluding all state_vars!
        state_vars: list[str] = []
        const_vars: list[str] = []
        for _, _, gt in transitions:
            for v in gt["state_vars"]:
                if v not in state_vars:
                    state_vars.append(v)
        for _, _, gt in transitions:
            for c in gt["const_vars"]:
                if c not in const_vars and c not in state_vars:
                    const_vars.append(c)

        # Detect enum values appearing in guards/updates/predicate for each variable
        enum_vals: dict[str, set[str]] = {}
        bool_vars: set[str] = set()
        for _, _, gt in transitions:
            for br in gt.get("branches") or [gt]:
                _collect_var_kinds(br["guard"], set(state_vars), enum_vals, bool_vars)
                for v, uexpr in br["updates"].items():
                    if isinstance(uexpr, list) and len(uexpr) == 2 and uexpr[0] == "enum":
                        enum_vals.setdefault(v, set()).add(uexpr[1])
                    elif isinstance(uexpr, bool):
                        bool_vars.add(v)
        _collect_var_kinds(predicate, set(state_vars), enum_vals, bool_vars)

        extra = (conditions.get("extra") or {}) if isinstance(conditions.get("extra"), dict) else {}
        extra_consts = extra.get("constants") if isinstance(extra.get("constants"), dict) else {}
        pred_idents = _collect_expr_identifiers(predicate)

        # P-A08, A-R5-07 & RT6-A06: Load class-body / @dataclass defaults AND `__init__` attr initializers
        # from owning class and its ancestor chain (`__init__` overrides class-body defaults!).
        owner_class_defaults: dict[str, Any] = dict(explicit_init_values)
        cls_nodes_by_name: dict[str, list[dict[str, Any]]] = {}
        for cnr in store.conn.execute(
            "SELECT key, facts_json FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
            (scope.id,),
        ).fetchall():
            cf = json.loads(cnr["facts_json"])
            if cf.get("kind") == "class" and cf.get("qualname"):
                cls_nodes_by_name.setdefault(cf["qualname"], []).append(cf)
                cls_nodes_by_name.setdefault(cf["qualname"].split(".")[-1], []).append(cf)

        for sk, facts, _ in transitions:
            qn = facts.get("qualname") or ""
            if "." in qn and "::" in sk:
                fpath = sk.removeprefix("symbol:").split("::", 1)[0]
                cls_qn = qn.rsplit(".", 1)[0]
                # Also load owning class's `__init__` initializers if present (RT7-A01: refuse unsafe `__init__`!)
                init_node = store.get_node(scope.id, f"symbol:{fpath}::{cls_qn}.__init__")
                if init_node is not None:
                    init_f = init_node["facts"]
                    if any(e.get("kind") == "write" for e in (init_f.get("sql_effects") or [])):
                        raise IRValidationError(
                            "unmodeled_class_init",
                            f"Constructor {cls_qn}.__init__ performs SQL writes that cannot be folded into static Init.",
                        )
                    iv_map = init_f.get("init_attr_values") or {}
                    if iv_map.get("__UNSAFE_INIT__"):
                        raise IRValidationError(
                            "unmodeled_class_init",
                            f"Constructor {cls_qn}.__init__ contains conditional or non-constant initialization.",
                        )
                    for ik, iv in iv_map.items():
                        owner_class_defaults.setdefault(ik, iv)
                # RT7-A01: Also check if ANY subclass of `cls_qn` in this scope overrides `__init__`!
                for cnr_sub in store.conn.execute(
                    "SELECT key, path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
                    (scope.id,),
                ).fetchall():
                    sf = json.loads(cnr_sub["facts_json"])
                    if sf.get("kind") == "class" and cls_qn.split(".")[-1] in [b.split(".")[-1] for b in (sf.get("bases") or [])]:
                        sub_init = store.get_node(scope.id, f"symbol:{cnr_sub['path']}::{sf['qualname']}.__init__")
                        if sub_init is not None:
                            s_iv = sub_init["facts"].get("init_attr_values") or {}
                            if s_iv.get("__UNSAFE_INIT__") or any(
                                k in (set(state_vars) | set(const_vars)) and s_iv[k] != owner_class_defaults.get(k)
                                for k in s_iv
                            ):
                                raise IRValidationError(
                                    "conflicting_subclass_init",
                                    f"Subclass {sf['qualname']}.__init__ overrides initialized attributes of {cls_qn}.",
                                )
                cnode = store.get_node(scope.id, f"symbol:{fpath}::{cls_qn}")
                if cnode is not None:
                    # BFS from child -> ancestors so child defaults win over parent defaults!
                    c_queue = [cnode["facts"]]
                    seen_c: set[str] = set()
                    while c_queue:
                        cur_cf = c_queue.pop(0)
                        c_nm = str(cur_cf.get("qualname") or "")
                        if c_nm in seen_c:
                            continue
                        seen_c.add(c_nm)
                        for dk, dv in (cur_cf.get("class_attr_defaults") or {}).items():
                            owner_class_defaults.setdefault(dk, dv)
                        for base_expr in cur_cf.get("bases") or []:
                            b_short = base_expr.split(".")[-1]
                            for cand_cf in cls_nodes_by_name.get(b_short) or []:
                                c_queue.append(cand_cf)

        # A-02 & A-B3: Refuse silently freezing ANY unconstrained constant (parameter OR `self.<attr>`)
        # or non-1 default to a guessed constant!
        for sk, _, gt in transitions:
            all_c = set(gt.get("const_vars") or []) | set(gt.get("param_const_vars") or [])
            defaults_map = gt.get("defaults") or {}
            for c in all_c:
                if c in extra_consts or c in owner_class_defaults:
                    continue
                if c in defaults_map:
                    dval = defaults_map[c]
                    if dval == "__NONCONST__" or dval != 1:
                        raise IRValidationError(
                            "unmodeled_default_parameter",
                            f"Parameter '{c}' in {sk} has default {dval!r} which cannot be silently frozen.",
                        )
                if c not in pred_idents:
                    raise IRValidationError(
                        "unconstrained_action_parameter",
                        f"Constant/parameter '{c}' in {sk} is not a claim invariant constant; cannot freeze.",
                    )

        # P-A01, P-A02, RT6-A01 & RT6-A02: Default constants to 1 when no positive guard offset literal
        # is present, and scale for `add/sub/lt/le/gt/ge/eq/ne` guard thresholds AND multi-step pipelines!
        def _max_guard_offset(expr: Any) -> int:
            best = 0
            if isinstance(expr, list) and expr:
                op = expr[0]
                if op in ("add", "sub", "lt", "le", "gt", "ge", "eq") and len(expr) == 3:
                    for ch in expr[1:]:
                        if isinstance(ch, int) and not isinstance(ch, bool) and ch > 0:
                            best = max(best, ch)
                elif op == "ne" and len(expr) == 3:
                    for ch in expr[1:]:
                        if isinstance(ch, int) and not isinstance(ch, bool) and ch >= 1:
                            best = max(best, ch + 1)
                for ch in expr[1:]:
                    best = max(best, _max_guard_offset(ch))
            return best

        def _max_int_literal(expr: Any) -> int:
            best = 0
            if isinstance(expr, int) and not isinstance(expr, bool):
                return abs(expr)
            if isinstance(expr, list):
                for ch in expr[1:]:
                    best = max(best, _max_int_literal(ch))
            return best

        max_guard_lit = 0
        max_upd_lit = 1
        total_branches = 0
        for _, _, gt in transitions:
            brs = gt.get("branches") or [gt]
            total_branches += len(brs)
            for br in brs:
                max_guard_lit = max(max_guard_lit, _max_guard_offset(br["guard"]))
                for uexpr in br["updates"].values():
                    max_upd_lit = max(max_upd_lit, _max_int_literal(uexpr))

        # A-R5-02: Allow guard offsets up to 8 (refuse >= 8 instead of silently creating a dead action!)
        if max_guard_lit >= 8 and not extra_consts:
            raise IRValidationError(
                "unmodelable_constant_threshold",
                f"Guard offset literal {max_guard_lit} exceeds bounded auto-synthesis threshold.",
            )
        default_const_val = max(1, min(8, max_guard_lit + 1))
        constants: dict[str, Any] = {}
        for c in const_vars:
            if c in owner_class_defaults:
                cdv = owner_class_defaults[c]
                if cdv == "__NONCONST__":
                    raise IRValidationError("unmodeled_class_default", f"Class constant '{c}' has non-constant initializer.")
                constants[c] = cdv
            else:
                constants[c] = default_const_val

        # A-R5-03: Apply `extra_consts` BEFORE computing `max_steps` and `variables` domains so explicit
        # `constants: {"capacity": 10}` scales search depth & bounds instead of masking off-by-one bugs!
        if extra_consts:
            constants.update(extra_consts)

        max_const_int = max((v for v in constants.values() if isinstance(v, int) and not isinstance(v, bool)), default=1)
        if max_const_int > 20 and not isinstance(extra.get("max_successful_actions"), int):
            raise IRValidationError(
                "bounds_exceed_auto_search_limit",
                f"Constant value {max_const_int} exceeds bounded automatic search depth; supply explicit search bounds.",
            )
        # RT6-A02 & RT7-A03: Multi-stage pipelines (`a -> b -> c -> overflow`) need up to
        # `max(2, len(state_vars)) * max_guard_lit + max_const_int` steps so downstream overflow fires!
        pipeline_steps = (
            (max(2, len(state_vars)) * max_guard_lit + max_const_int)
            if (total_branches >= 2 and max_guard_lit >= 1)
            else 4
        )
        max_steps = max(4, min(24, max(max_const_int + 2, pipeline_steps)))

        variables: dict[str, Any] = {}
        init: dict[str, Any] = {}
        for v in state_vars:
            if v in owner_class_defaults and owner_class_defaults[v] == "__NONCONST__":
                raise IRValidationError("unmodeled_class_default", f"Class state variable '{v}' has non-constant initializer.")
            if v in enum_vals:
                vals = sorted(enum_vals[v])
                pref = next((x for x in ("draft", "idle", "open", "pending", "init") if x in vals), vals[0])
                if v in owner_class_defaults and isinstance(owner_class_defaults[v], str):
                    if owner_class_defaults[v] not in vals:
                        vals = sorted(set(vals) | {owner_class_defaults[v]})
                    pref = owner_class_defaults[v]
                variables[v] = {"enum": vals}
                init[v] = pref
            elif v in bool_vars:
                variables[v] = "bool"
                init[v] = bool(owner_class_defaults[v]) if v in owner_class_defaults and isinstance(owner_class_defaults[v], bool) else False
            else:
                iv = owner_class_defaults[v] if (v in owner_class_defaults and isinstance(owner_class_defaults[v], int) and not isinstance(owner_class_defaults[v], bool)) else 0
                lo = min(0, iv)
                hi = max(4, abs(iv) + max_upd_lit + 2, max_steps + sum(cv for cv in constants.values() if isinstance(cv, int) and not isinstance(cv, bool)) + max_upd_lit)
                variables[v] = [lo, hi]
                init[v] = iv

        # Allow claim conditions to override initial state or bounds if explicitly declared
        if isinstance(extra.get("init"), dict):
            for k, val in extra["init"].items():
                if k in init:
                    init[k] = val
        if isinstance(extra.get("variables"), dict):
            for k, dom in extra["variables"].items():
                if k in variables:
                    variables[k] = dom
        if isinstance(extra.get("max_successful_actions"), int):
            max_steps = extra["max_successful_actions"]

        actions: list[dict[str, Any]] = []
        for sk, facts, gt in transitions:
            binding = sk.removeprefix("symbol:")
            branches = gt.get("branches") or [{"guard": gt["guard"], "updates": gt["updates"], "frame": gt["frame"]}]
            base_short = facts["qualname"].split(".")[-1]
            for b_idx, br in enumerate(branches):
                raw_name = base_short if b_idx == 0 else f"{base_short}Alt{b_idx + 1}"
                aname = _safe_op_name(raw_name, used_names)
                updates = dict(br["updates"])
                frame = [v for v in state_vars if v not in updates]
                actions.append({
                    "name": aname,
                    "binding": binding,
                    "guard": br["guard"],
                    "updates": updates,
                    "frame": frame,
                })

        exclusions = ["Concurrent writers", "Other stores"]
        if unresolved_writers:
            exclusions.append(f"Unresolved writers: {', '.join(unresolved_writers)}")

        ir = {
            "ir_version": IR_ABI_VERSION,
            "module": mod_name,
            "constants": constants,
            "variables": variables,
            "init": init,
            "actions": actions,
            "assumptions": [
                conditions.get("scope") or "Single bounded instance",
                "Each successful function call is atomic",
                "Rejections leave state unchanged",
            ],
            "exclusions": exclusions,
            "search": {"max_successful_actions": max_steps},
            "properties": [
                {
                    "claim_id": claim_id,
                    "version": version,
                    "name": prop_name,
                    "expr": predicate,
                }
            ],
        }
        validate_ir(ir, repo_root=repo_root)
        return ir

    # Path B: Synthesize from literal SQLite/Postgres UPDATE actions (A-06: case-insensitive SQL column matching!)
    if sql_actions:
        sql_tables = {str(eff.get("table") or "").lower() for _, _, eff in sql_actions if eff.get("table")}
        ddl_schemas = dbschema.load_scope_schemas(store, scope.id, tables=sql_tables) if sql_tables else {}
        ddl_int_defaults: dict[str, int] = {}
        ddl_check_assumptions: list[str] = []
        for tbl_s, sch_s in sorted(ddl_schemas.items()):
            for cname_s, cobj_s in (sch_s.get("columns") or {}).items():
                dval_s = cobj_s.get("default_value")
                if isinstance(dval_s, int) and not isinstance(dval_s, bool):
                    ddl_int_defaults.setdefault(cname_s.lower(), dval_s)
            for chk_s in sch_s.get("checks") or []:
                if chk_s.get("expr"):
                    ddl_check_assumptions.append(f"DB CHECK on {tbl_s}: {chk_s['expr']}")

        pred_ids = _collect_expr_identifiers(predicate)
        pred_by_lower = {i.lower(): i for i in pred_ids}
        mutated_cols: list[str] = []
        for sk_chk, _, eff in sql_actions:
            tbl_e = str(eff.get("table") or "").lower()
            declared_cols_e = set((ddl_schemas.get(tbl_e, {}).get("columns") or {}).keys())
            for col in eff.get("columns") or []:
                if declared_cols_e and col.lower() not in declared_cols_e:
                    raise IRValidationError(
                        "unknown_sql_column",
                        f"SQL UPDATE in {sk_chk} writes undeclared column '{tbl_e}.{col}' (declared: {sorted(declared_cols_e)}).",
                    )
                canon_col = pred_by_lower.get(col.lower(), col.lower())
                if canon_col not in mutated_cols:
                    mutated_cols.append(canon_col)
        state_vars = list(dict.fromkeys(mutated_cols + [i for i in sorted(pred_ids) if i in mutated_cols]))
        if not state_vars:
            raise IRValidationError("no_state_variables", "Could not derive state variables from SQLite effects.")
        const_vars = [i for i in sorted(pred_ids) if i not in state_vars]
        # P-S05, A-R5-02 & A-R5-03: Parse SQL actions FIRST so we scale constants for guard offsets
        # (`WHERE pending + 1 < capacity` -> `capacity = 2`) and scale `max_steps` for `extra_consts` (`capacity = 10` -> `max_steps = 12`)!
        actions = []
        max_sql_guard_lit = 0
        max_sql_upd_lit = 1

        def _sql_max_guard_offset(expr: Any) -> int:
            best = 0
            if isinstance(expr, list) and expr:
                op = expr[0]
                if op in ("add", "sub", "lt", "le", "gt", "ge", "eq") and len(expr) == 3:
                    for ch in expr[1:]:
                        if isinstance(ch, int) and not isinstance(ch, bool) and ch > 0:
                            best = max(best, ch)
                elif op == "ne" and len(expr) == 3:
                    for ch in expr[1:]:
                        if isinstance(ch, int) and not isinstance(ch, bool) and ch >= 1:
                            best = max(best, ch + 1)
                for ch in expr[1:]:
                    best = max(best, _sql_max_guard_offset(ch))
            return best

        def _sql_max_int_lit(expr: Any) -> int:
            if isinstance(expr, int) and not isinstance(expr, bool):
                return abs(expr)
            if isinstance(expr, list):
                return max((_sql_max_int_lit(c) for c in expr[1:]), default=0)
            return 0

        for sk, facts, eff in sql_actions:
            binding = sk.removeprefix("symbol:")
            aname = _safe_op_name(facts["qualname"].split(".")[-1], used_names)
            guard, where_ok = _parse_sql_where_guard(eff.get("where"), set(state_vars), set(const_vars))
            if not where_ok:
                raise IRValidationError(
                    "unparsable_sql_where_guard",
                    f"SQL WHERE guard in {binding} cannot be soundly translated: {eff.get('where')!r}",
                )
            max_sql_guard_lit = max(max_sql_guard_lit, _sql_max_guard_offset(guard))
            updates: dict[str, Any] = {}
            for col, rhs_txt in (eff.get("assignments") or {}).items():
                canon_col = pred_by_lower.get(col.lower(), col.lower())
                if canon_col in state_vars:
                    parsed_rhs = _parse_sql_arith(rhs_txt, set(state_vars) | set(const_vars))
                    if parsed_rhs is None:
                        raise IRValidationError(
                            "unparsable_sql_assignment",
                            f"SQL SET expression in {binding} for {canon_col} cannot be soundly translated: {rhs_txt!r}",
                        )
                    max_sql_upd_lit = max(max_sql_upd_lit, _sql_max_int_lit(parsed_rhs))
                    updates[canon_col] = parsed_rhs
            if not updates:
                raise IRValidationError(
                    "unmodelable_sql_writer",
                    f"SQL UPDATE in {binding} has no extractable state updates.",
                )
            frame = [v for v in state_vars if v not in updates]
            actions.append({
                "name": aname,
                "binding": binding,
                "guard": guard,
                "updates": updates,
                "frame": frame,
            })
        if not actions:
            raise IRValidationError("no_extractable_sql_actions", "SQLite effects could not be expressed in Typed IR ABI 1.")

        extra = (conditions.get("extra") or {}) if isinstance(conditions.get("extra"), dict) else {}
        extra_consts = extra.get("constants") if isinstance(extra.get("constants"), dict) else {}
        if max_sql_guard_lit >= 8 and not extra_consts:
            raise IRValidationError(
                "unmodelable_constant_threshold",
                f"SQL guard offset literal {max_sql_guard_lit} exceeds bounded auto-synthesis threshold.",
            )
        sql_default_const = max(1, min(8, max_sql_guard_lit + 1))
        constants = {
            c: (
                ddl_int_defaults[c.lower()]
                if (c.lower() in ddl_int_defaults and ddl_int_defaults[c.lower()] >= max(1, max_sql_guard_lit + 1))
                else sql_default_const
            )
            for c in const_vars
        }
        if extra_consts:
            constants.update(extra_consts)
        max_const_int = max((v for v in constants.values() if isinstance(v, int) and not isinstance(v, bool)), default=1)
        if max_const_int > 20 and not isinstance(extra.get("max_successful_actions"), int):
            raise IRValidationError(
                "bounds_exceed_auto_search_limit",
                f"SQL constant value {max_const_int} exceeds bounded automatic search depth; supply explicit search bounds.",
            )
        max_steps = max(4, min(24, max_const_int + 2))
        init = {v: ddl_int_defaults.get(v.lower(), 0) for v in state_vars}
        lo_sql = min(0, *(iv for iv in init.values() if isinstance(iv, int)))
        hi_sql = max(
            4,
            max((abs(iv) for iv in init.values() if isinstance(iv, int)), default=0)
            + max_steps
            + sum(cv for cv in constants.values() if isinstance(cv, int) and not isinstance(cv, bool))
            + max_sql_upd_lit
            + 2,
        )
        variables = {v: [lo_sql, hi_sql] for v in state_vars}
        if isinstance(extra.get("init"), dict):
            for k, val in extra["init"].items():
                if k in init:
                    init[k] = val
        if isinstance(extra.get("variables"), dict):
            for k, dom in extra["variables"].items():
                if k in variables:
                    variables[k] = dom
        if isinstance(extra.get("max_successful_actions"), int):
            max_steps = extra["max_successful_actions"]
        ir = {
            "ir_version": IR_ABI_VERSION,
            "module": mod_name,
            "constants": constants,
            "variables": variables,
            "init": init,
            "actions": actions,
            "assumptions": [
                conditions.get("scope") or "Single SQLite row/pool",
                "Each SQL UPDATE statement executes atomically",
                *ddl_check_assumptions,
            ],
            "exclusions": [
                "Concurrent database transactions",
                *(["Unresolved writers: " + ", ".join(unresolved_writers)] if unresolved_writers else []),
            ],
            "search": {"max_successful_actions": max_steps},
            "properties": [
                {
                    "claim_id": claim_id,
                    "version": version,
                    "name": prop_name,
                    "expr": predicate,
                }
            ],
        }
        validate_ir(ir, repo_root=repo_root)
        return ir

    raise IRValidationError(
        "deterministic_extraction_insufficient",
        f"Bound symbols for {claim_id}@{version} do not match a supported deterministic template; "
        "host agent may supply a typed IR via `op=propose_model`.",
    )


def _collect_var_kinds(expr: Any, var_set: set[str], enum_vals: dict[str, set[str]], bool_vars: set[str]) -> None:
    if not isinstance(expr, list) or not expr:
        return
    op = expr[0]
    if op in ("eq", "ne") and len(expr) == 3:
        a, b = expr[1], expr[2]
        if isinstance(a, str) and a in var_set:
            if isinstance(b, list) and len(b) == 2 and b[0] == "enum":
                enum_vals.setdefault(a, set()).add(b[1])
            elif isinstance(b, bool):
                bool_vars.add(a)
        if isinstance(b, str) and b in var_set:
            if isinstance(a, list) and len(a) == 2 and a[0] == "enum":
                enum_vals.setdefault(b, set()).add(a[1])
            elif isinstance(a, bool):
                bool_vars.add(b)
    if op in ("not", "and", "or"):
        for ch in expr[1:]:
            if isinstance(ch, str) and ch in var_set:
                bool_vars.add(ch)
            else:
                _collect_var_kinds(ch, var_set, enum_vals, bool_vars)
    else:
        for ch in expr[1:]:
            _collect_var_kinds(ch, var_set, enum_vals, bool_vars)


def store_model(store: V2Store, ir: dict[str, Any], *, repo_root: Optional[Path] = None) -> str:
    """Validate and persist a content-addressed IR model in the `model` table."""
    validate_ir(ir, repo_root=repo_root)
    digest = semantic_model_digest(ir)
    bounds = {
        "constants": ir.get("constants") or {},
        "variables": ir["variables"],
        "search": ir.get("search") or {"max_successful_actions": 2},
    }
    with store.transaction():
        store.conn.execute(
            "INSERT OR IGNORE INTO model(digest, ir_json, generator_version, bounds_json, created_at) "
            "VALUES (?, ?, ?, ?, ?)",
            (digest, canonical_json(ir), GENERATOR_VERSION, canonical_json(bounds), now_ms()),
        )
    return digest


def apply_model_proposal(
    store: V2Store,
    scope: Scope,
    payload: dict[str, Any],
    *,
    repo_root: Optional[Path] = None,
    direct_user: bool = False,
) -> dict[str, Any]:
    """Handle `record --stdin` with `op='propose_model'` (Section 4.3, B-05, B-11, C05).

    Enforces:
    - Required `claim_id`, `claim_version`, `snapshot`, `prior_model_digest` (or null), and `ir` (or `patch`).
    - Rejects stale snapshot or stale `prior_model_digest`.
    - Requires a typed claim predicate (B-11) and forbids mutating or dropping it.
    - Forbids unauthenticated bounds weakening (reducing search depth or inflating constants) (B-05).
    - Records shared-resource writer digests so newly added external writers invalidate proposals (C05).
    """
    claim_id = payload.get("claim_id")
    claim_version = payload.get("claim_version")
    req_snapshot = payload.get("snapshot")
    prior_digest = payload.get("prior_model_digest")

    if not isinstance(claim_id, str) or not claim_id.strip():
        raise claims.ClaimError("missing_claim_id", "propose_model requires 'claim_id'.")
    if not isinstance(claim_version, int) or claim_version < 1:
        raise claims.ClaimError("missing_claim_version", "propose_model requires positive integer 'claim_version'.")
    if not isinstance(req_snapshot, str) or not req_snapshot.strip():
        raise claims.ClaimError("missing_snapshot", "propose_model requires current 'snapshot'.")
    if req_snapshot != scope.snapshot:
        raise claims.ClaimError(
            "stale_snapshot",
            f"Proposal snapshot {req_snapshot} does not match current scope snapshot {scope.snapshot}.",
        )

    arow = store.conn.execute(
        "SELECT state FROM active WHERE scope_id = ? AND claim_id = ? AND version = ?",
        (scope.id, claim_id, claim_version),
    ).fetchone()
    if arow is None:
        raise claims.ClaimError("claim_not_found", f"Claim {claim_id}@{claim_version} not active in scope.")

    crow = store.conn.execute(
        "SELECT predicate_json FROM claim WHERE id = ? AND version = ?",
        (claim_id, claim_version),
    ).fetchone()
    claim_pred = json.loads(crow["predicate_json"]) if (crow and crow["predicate_json"]) else None
    # B-11: Prose-only claims without an approved typed predicate cannot earn model verification via unauthenticated propose_model!
    if claim_pred is None and not direct_user:
        raise claims.ClaimError(
            "missing_claim_predicate",
            f"Claim {claim_id}@{claim_version} has no typed predicate; record a typed claim version first.",
        )

    trow = store.conn.execute(
        "SELECT generation, model_digest FROM target "
        "WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = 'model'",
        (scope.id, claim_id, claim_version),
    ).fetchone()
    cur_digest = trow["model_digest"] if trow else None
    if prior_digest != cur_digest:
        raise claims.ClaimError(
            "stale_model_base",
            f"prior_model_digest {prior_digest!r} does not match current model_digest {cur_digest!r}.",
        )

    base_ir: Optional[dict[str, Any]] = None
    if cur_digest is not None:
        mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (cur_digest,)).fetchone()
        if mrow is not None:
            base_ir = json.loads(mrow["ir_json"])

    ir = payload.get("ir")
    patch = payload.get("patch")
    if ir is None and isinstance(patch, dict):
        if base_ir is None:
            raise claims.ClaimError("missing_base_model", "Cannot apply patch without an existing base model.")
        # Restrict patches to named actions, state domains, bindings, and assumptions (NEVER properties!)
        allowed_patch_keys = {"actions", "variables", "constants", "init", "assumptions", "exclusions", "search"}
        forbidden = set(patch.keys()) - allowed_patch_keys
        if forbidden:
            raise claims.ClaimError(
                "forbidden_patch_fields",
                f"Model patch cannot edit fields {sorted(forbidden)}; property edits require a new claim version.",
            )
        ir = {**base_ir, **patch}

    if not isinstance(ir, dict):
        raise claims.ClaimError("missing_ir", "propose_model requires 'ir' or 'patch'.")

    # B4-SEC-PATH-06 & B6-SEC-01a..d / 02: Strip extra top-level IR keys, redact assumptions/exclusions,
    # and reject ANY embedded secret inside identifiers, enums, init values, properties, or action bindings!
    _ALLOWED_IR_KEYS = frozenset({
        "ir_version", "module", "constants", "variables", "init", "actions",
        "assumptions", "exclusions", "search", "properties", "canaries",
    })
    extra_ir_keys = set(ir.keys()) - _ALLOWED_IR_KEYS
    ir = {k: v for k, v in ir.items() if k in _ALLOWED_IR_KEYS}
    if isinstance(ir.get("assumptions"), list):
        ir["assumptions"] = [claims.redact_secrets(str(x))[0] for x in ir["assumptions"]]
    if isinstance(ir.get("exclusions"), list):
        ir["exclusions"] = [claims.redact_secrets(str(x))[0] for x in ir["exclusions"]]
    _, had_ir_secret = claims._redact_recursive(ir)
    if had_ir_secret:
        raise claims.ClaimError(
            "secret_in_model_ir",
            "Model IR contains a secret-like credential inside identifiers, values, or bindings; rejected before persistence.",
        )
    if extra_ir_keys:
        raise claims.ClaimError(
            "unsupported_ir_fields",
            f"Model IR contains unsupported top-level fields: {sorted(extra_ir_keys)}",
        )

    # Ensure model proposal preserves the claim's stated predicate unmodified BEFORE validate_ir
    # so property stripping/mutation always reports `property_mutation_forbidden`!
    if claim_pred is not None:
        props_list = ir.get("properties") or []
        matching_props = [p for p in props_list if isinstance(p, dict) and p.get("claim_id") == claim_id]
        if not matching_props:
            raise claims.ClaimError(
                "property_mutation_forbidden",
                f"Model proposal must include the stated property for claim '{claim_id}' without dropping or renaming it.",
            )
        for prop in matching_props:
            if prop.get("expr") != claim_pred:
                raise claims.ClaimError(
                    "property_mutation_forbidden",
                    "A model repair cannot change the claim's stated property predicate. Create a new claim version instead.",
                )

    # B4-PM-04, B4-PM-06, B-R5-02 & B-R5-03: Unauthenticated model proposals cannot bind nonexistent
    # symbols, cannot use domain-unsatisfiable guards (`pending < 0 /\ dummy_tick`), cannot use
    # disconnected dummy actions, and cannot inflate constants via dead `if(0==1, 100, ...)` literals!
    if not direct_user:
        try:
            checked_prop_ir = validate_ir(ir, repo_root=repo_root)
        except IRValidationError as exc:
            raise claims.ClaimError(exc.code, exc.message) from exc
        prop_domains = checked_prop_ir["domains"]
        prop_consts_env = {
            k: (v[1] if isinstance(v, list) and len(v) == 2 and v[0] == "enum" else v)
            for k, v in (ir.get("constants") or {}).items()
        }
        has_indexed_syms = store.conn.execute(
            "SELECT 1 FROM node WHERE scope_id = ? AND key LIKE 'symbol:%' LIMIT 1",
            (scope.id,),
        ).fetchone() is not None
        prop_var_ids: set[str] = set()
        for prop in (ir.get("properties") or []):
            if isinstance(prop, dict) and "expr" in prop:
                prop_var_ids |= (_collect_expr_identifiers(prop["expr"]) & set(prop_domains.keys()))
        ir_actions = [a for a in (ir.get("actions") or []) if isinstance(a, dict)]

        # Helper: sample domain states to test guard satisfiability & true single-step deltas (B-R5-02 / B-R5-03)
        from itertools import product as _iter_product
        import random as _random
        from .worker import _eval_ir_expr as _eval_expr_for_prop

        def _sample_envs(var_list: list[str]) -> list[dict[str, Any]]:
            if not var_list:
                return [dict(prop_consts_env)]
            # RT6-A14b: Always include concrete `ir["init"]` so multi-variable guards satisfied at `init`
            # (like `a==3 /\ b==3 /\ c==3 /\ d==3` on `[0,10]`) are never falsely rejected as deadlocked!
            init_map = ir.get("init") or {}
            init_env = dict(prop_consts_env)
            for vn in var_list:
                if vn in init_map:
                    iv = init_map[vn]
                    init_env[vn] = iv[1] if (isinstance(iv, list) and len(iv) == 2 and iv[0] == "enum") else iv
            vlists: list[list[Any]] = []
            total = 1
            for vn in var_list:
                d = prop_domains[vn]
                if d["type"] == "bool":
                    vals = [False, True]
                elif d["type"] == "enum":
                    vals = list(d["values"])
                else:
                    lo, hi = d["lo"], d["hi"]
                    vals = list(range(lo, hi + 1)) if (hi - lo) <= 6 else [lo, lo + 1, (lo + hi) // 2, hi - 1, hi]
                    if vn in init_env and init_env[vn] not in vals:
                        vals.append(init_env[vn])
                total *= len(vals)
                vlists.append(vals)
            envs: list[dict[str, Any]] = [init_env]
            if total <= 512:
                for combo in _iter_product(*vlists):
                    e = dict(prop_consts_env)
                    for vn, vv in zip(var_list, combo):
                        e[vn] = vv
                    envs.append(e)
            else:
                rng = _random.Random(202605)
                for _ in range(256):
                    e = dict(prop_consts_env)
                    for vn, vl in zip(var_list, vlists):
                        e[vn] = rng.choice(vl)
                    envs.append(e)
            return envs

        any_prop_mutating_sat = False
        for act in ir_actions:
            if act.get("guard") is False:
                raise claims.ClaimError(
                    "deadlocked_action_forbidden",
                    f"Proposed action '{act.get('name')}' has constant False guard.",
                )
            if has_indexed_syms and isinstance(act.get("binding"), str) and "::" in act["binding"]:
                bkey = f"symbol:{act['binding']}"
                if store.get_node(scope.id, bkey) is None:
                    raise claims.ClaimError(
                        "missing_bound_symbol",
                        f"Proposed action binds nonexistent symbol '{act['binding']}'.",
                    )
            g_vars = sorted(_collect_expr_identifiers(act.get("guard")) & set(prop_domains.keys()))
            u_vars: set[str] = set()
            for uk, ue in (act.get("updates") or {}).items():
                if uk in prop_domains:
                    u_vars.add(uk)
                u_vars |= (_collect_expr_identifiers(ue) & set(prop_domains.keys()))
            sample_vars = sorted(set(g_vars) | u_vars)
            sat_envs: list[dict[str, Any]] = []
            for env in _sample_envs(sample_vars):
                try:
                    if bool(_eval_expr_for_prop(act.get("guard"), env)):
                        sat_envs.append(env)
                except Exception:
                    pass
            if not sat_envs:
                raise claims.ClaimError(
                    "deadlocked_action_forbidden",
                    f"Proposed action '{act.get('name')}' guard is unsatisfiable over declared variable domains.",
                )
            # Check whether this satisfiable action genuinely mutates a property-relevant variable
            upd_map = act.get("updates") or {}
            for env in sat_envs:
                for uk, ue in upd_map.items():
                    try:
                        nv = _eval_expr_for_prop(ue, env)
                    except Exception:
                        continue
                    if uk in prop_var_ids and nv != env.get(uk):
                        any_prop_mutating_sat = True

        # RT6-A11 & RT7-A07: Compute BOTH `max_pos_step_delta` (upward only — never fooled by negative jumps
        # `0 -> -50`!) AND `max_reached_int` STRICTLY over states REACHABLE from `ir["init"]` within `new_steps`!
        max_pos_step_delta = 1
        prop_var_order = sorted(prop_domains.keys())
        init_state_map = dict(prop_consts_env)
        max_reached_int = 0
        for vn in prop_var_order:
            iv = (ir.get("init") or {}).get(vn)
            val_i = iv[1] if (isinstance(iv, list) and len(iv) == 2 and iv[0] == "enum") else iv
            init_state_map[vn] = val_i
            if isinstance(val_i, int) and not isinstance(val_i, bool):
                max_reached_int = max(max_reached_int, val_i)
        bfs_steps = int((ir.get("search") or {}).get("max_successful_actions", 2))
        bfs_q: list[tuple[dict[str, Any], int]] = [(init_state_map, 0)]
        bfs_seen: set[tuple[Any, ...]] = {tuple(init_state_map.get(v) for v in prop_var_order)}
        while bfs_q and len(bfs_seen) <= 512:
            cur_st, depth = bfs_q.pop(0)
            if depth >= bfs_steps:
                continue
            for act in ir_actions:
                try:
                    if not bool(_eval_expr_for_prop(act.get("guard"), cur_st)):
                        continue
                except Exception:
                    continue
                nxt_st = dict(cur_st)
                in_dom = True
                for uk, ue in (act.get("updates") or {}).items():
                    try:
                        nv = _eval_expr_for_prop(ue, cur_st)
                    except Exception:
                        in_dom = False
                        break
                    if isinstance(nv, int) and not isinstance(nv, bool) and isinstance(cur_st.get(uk), int) and not isinstance(cur_st.get(uk), bool):
                        pos_diff = nv - cur_st[uk]
                        if pos_diff > 0:
                            max_pos_step_delta = max(max_pos_step_delta, pos_diff)
                        max_reached_int = max(max_reached_int, nv)
                    d = prop_domains.get(uk)
                    if d and d["type"] == "int" and (not isinstance(nv, int) or isinstance(nv, bool) or not (d["lo"] <= nv <= d["hi"])):
                        in_dom = False
                    nxt_st[uk] = nv
                if in_dom:
                    sig = tuple(nxt_st.get(v) for v in prop_var_order)
                    if sig not in bfs_seen:
                        bfs_seen.add(sig)
                        bfs_q.append((nxt_st, depth + 1))
        if prop_var_ids and not any_prop_mutating_sat:
            raise claims.ClaimError(
                "deadlocked_action_forbidden",
                "Proposed model has no satisfiable action that mutates any property-relevant variable.",
            )
        # Reject disconnected dummy actions mutating only variables outside property dependency closure
        prop_connected_vars = set(prop_var_ids)
        changed = True
        while changed:
            changed = False
            for act in ir_actions:
                upd_keys = set((act.get("updates") or {}).keys())
                if upd_keys & prop_connected_vars:
                    g_ids = _collect_expr_identifiers(act.get("guard"))
                    u_ids: set[str] = set()
                    for ue in (act.get("updates") or {}).values():
                        u_ids |= _collect_expr_identifiers(ue)
                    before = len(prop_connected_vars)
                    prop_connected_vars |= g_ids | u_ids
                    if len(prop_connected_vars) > before:
                        changed = True
        ir_vars = set((ir.get("variables") or {}).keys())
        if prop_var_ids and (ir_vars - prop_connected_vars):
            for act in ir_actions:
                upd_keys = set((act.get("updates") or {}).keys())
                if upd_keys and not (upd_keys & prop_connected_vars):
                    raise claims.ClaimError(
                        "disconnected_dummy_action_forbidden",
                        f"Proposed action '{act.get('name')}' mutates only variables {sorted(upd_keys)} unrelated to the claim property.",
                    )

    # B-05 & B4-PM-05: Forbid unauthenticated bounds/constants/init sabotage (even when prior_model_digest is None!)
    if not direct_user:
        ref_ir = base_ir
        from_synth = False
        if ref_ir is None:
            try:
                ref_ir = synthesize_ir_for_claim(store, scope, claim_id, claim_version, repo_root=repo_root)
                from_synth = True
            except IRValidationError:
                ref_ir = None
        new_steps = int((ir.get("search") or {}).get("max_successful_actions", 2))
        if ref_ir is not None:
            ref_steps = int((ref_ir.get("search") or {}).get("max_successful_actions", 2))
            min_allowed_steps = min(2, ref_steps) if from_synth else ref_steps
            if new_steps < min_allowed_steps:
                raise claims.ClaimError(
                    "bounds_weakening_forbidden",
                    f"Model proposal cannot reduce search.max_successful_actions ({min_allowed_steps} -> {new_steps}) without direct user approval.",
                )
            if ir.get("init") != ref_ir.get("init"):
                raise claims.ClaimError(
                    "bounds_weakening_forbidden",
                    "Model proposal cannot alter initial state `init` without direct user approval.",
                )
            ref_consts = ref_ir.get("constants") or {}
            new_consts = ir.get("constants") or {}
            for ck, bv in ref_consts.items():
                if isinstance(bv, int) and not isinstance(bv, bool) and ck in new_consts:
                    nv = new_consts[ck]
                    if isinstance(nv, int) and not isinstance(nv, bool):
                        # When updating an existing model (`base_ir`), forbid ANY constant mutation;
                        # when proposing initially against synthesized `ref_ir`, forbid inflating constants above `bv`!
                        if (not from_synth and nv != bv) or (from_synth and nv > bv):
                            raise claims.ClaimError(
                                "bounds_weakening_forbidden",
                                f"Model proposal cannot alter constant '{ck}' ({bv} -> {nv}) without direct user approval.",
                            )
        else:
            if new_steps < 2:
                raise claims.ClaimError(
                    "bounds_weakening_forbidden",
                    f"Unauthenticated model proposal requires search.max_successful_actions >= 2 (got {new_steps}).",
                )
            # B4-PM-05, B-R5-03 & RT7-A07: Reject inflated constants using upward reachable BFS bounds!
            new_consts = ir.get("constants") or {}
            new_init = ir.get("init") or {}
            max_init = max((v for v in new_init.values() if isinstance(v, int) and not isinstance(v, bool)), default=0)
            max_allowed_const = max(max_reached_int + 1, max_init + new_steps * max_pos_step_delta + 1)
            for ck, nv in new_consts.items():
                if isinstance(nv, int) and not isinstance(nv, bool) and nv > max_allowed_const:
                    raise claims.ClaimError(
                        "bounds_weakening_forbidden",
                        f"Constant '{ck}={nv}' exceeds reachable bound within max_successful_actions={new_steps}; cannot falsify invariant.",
                    )

    try:
        digest = store_model(store, ir, repo_root=repo_root)
    except IRValidationError as exc:
        raise claims.ClaimError(exc.code, exc.message) from exc

    new_gen = (int(trow["generation"]) + 1) if trow else 1
    input_key = hashlib.sha256(f"model:{digest}:gen:{GENERATOR_VERSION}".encode("utf-8")).hexdigest()

    with store.transaction():
        store.conn.execute(
            "INSERT INTO target(scope_id, claim_id, version, stage, generation, input_key, model_digest, published) "
            "VALUES (?, ?, ?, 'model', ?, ?, ?, NULL) "
            "ON CONFLICT(scope_id, claim_id, version, stage) DO UPDATE SET "
            "generation=excluded.generation, input_key=excluded.input_key, "
            "model_digest=excluded.model_digest, published=NULL",
            (scope.id, claim_id, claim_version, new_gen, input_key, digest),
        )
        # Mark that this target carries an explicit host proposal along with bound file digests
        # AND shared-resource writer digests so new external writers ALWAYS invalidate it (C05)!
        bound_digests: dict[str, str] = {}
        bound_sym_keys: set[str] = set()
        if repo_root is not None:
            for act in ir["actions"]:
                b = act["binding"]
                bound_sym_keys.add(f"symbol:{b}")
                fp = b.split("::", 1)[0]
                norm = gitmeta.normalize_rel_path(fp, repo_root)
                if norm:
                    p = repo_root / norm
                    bound_digests[norm] = gitmeta.file_sha256(p) if p.is_file() else "MISSING"
        shared_writers_sig = _shared_writers_signature(store, scope.id, bound_sym_keys)
        store.set_meta(
            f"proposed_model:{scope.id}:{claim_id}@{claim_version}",
            canonical_json({
                "model_digest": digest,
                "file_digests": bound_digests,
                "shared_writers_signature": shared_writers_sig,
                "direct_user": bool(direct_user),
            }),
        )
        # Register action bindings in dep graph
        rule_key = f"rule:{claim_id}@{claim_version}"
        for act in ir["actions"]:
            b = act["binding"]
            sym_key = f"symbol:{b}"
            store.conn.execute(
                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                "VALUES (?, ?, ?, 'model_action', 'exact', ?)",
                (scope.id, rule_key, sym_key, f"model:{digest[:12]}"),
            )
            if "::" in b:
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                    (scope.id, rule_key, f"file:{b.split('::', 1)[0]}", f"model:{digest[:12]}"),
                )

    return {
        "op": "propose_model",
        "claim_id": claim_id,
        "version": claim_version,
        "model_digest": digest,
        "generation": new_gen,
        "input_key": input_key,
        "warnings": [],
        "idempotent_replay": False,
    }


def _shared_writers_signature(store: V2Store, scope_id: str, sym_keys: set[str]) -> str:
    """Compute a digest over ALL writers touching shared resources of `sym_keys` and their transitive callees (C05, C-R6)."""
    if not sym_keys:
        return ""
    expanded = set(sym_keys)
    q = list(sym_keys)
    while q:
        cur = q.pop(0)
        for cr in store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'calls'",
            (scope_id, cur),
        ).fetchall():
            callee = cr["dependency"]
            if callee.startswith("symbol:") and callee not in expanded:
                expanded.add(callee)
                q.append(callee)
    ph = ",".join("?" * len(expanded))
    rrows = store.conn.execute(
        f"SELECT dependent, dependency FROM dep WHERE scope_id = ? "
        f"AND (dependent IN ({ph}) OR dependency IN ({ph}))",
        (scope_id, *expanded, *expanded),
    ).fetchall()
    resources = {
        ep for r in rrows for ep in (r["dependent"], r["dependency"])
        if ep.startswith(("field:", "resource:"))
    }
    if any(r.startswith("field:sql.") for r in resources):
        resources.add("field:sql.dynamic")
    for r in list(resources):
        if r.startswith("field:attr."):
            resources.add("field:attr.dynamic")
            parts = r.split(".")
            if len(parts) >= 3 and parts[1] != "*":
                resources.add(f"field:attr.*.{parts[-1]}")
    if not resources:
        return "no_shared_resources"
    rph = ",".join("?" * len(resources))
    wrows = store.conn.execute(
        f"SELECT d.dependent, d.dependency, d.role, d.resolution, COALESCE(n.digest, '') AS dig, "
        f"COALESCE(fn.digest, '') AS fdig "
        f"FROM dep d LEFT JOIN node n ON n.scope_id = d.scope_id AND n.key = d.dependency "
        f"LEFT JOIN node fn ON fn.scope_id = d.scope_id AND fn.key = ('file:' || n.path) "
        f"WHERE d.scope_id = ? AND d.dependent IN ({rph}) "
        f"AND d.role IN ('writes', 'unresolved_writer') "
        f"ORDER BY d.dependent, d.dependency, d.role",
        (scope_id, *resources),
    ).fetchall()
    sig_items = [(r["dependent"], r["dependency"], r["role"], r["resolution"], r["dig"], r["fdig"]) for r in wrows]
    return hashlib.sha256(canonical_json(sig_items).encode("utf-8")).hexdigest()[:32]


def build_modeling_brief(
    ir: dict[str, Any],
    *,
    claim_wording: str = "",
    claim_scope: str = "",
    claim_exception: Optional[str] = None,
    unresolved_writers: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Build a structured Specular-style modeling brief per behavior (Section 3.1)."""
    return {
        "goal": claim_wording or f"Verify properties of module {ir.get('module')}",
        "boundary": {
            "scope": claim_scope or "Bounded finite-state abstraction",
            "constants": ir.get("constants") or {},
            "variables": ir.get("variables") or {},
            "max_successful_actions": (ir.get("search") or {}).get("max_successful_actions", 2),
        },
        "exception": claim_exception,
        "actors": [{"name": a["name"], "binding": a["binding"]} for a in ir.get("actions") or []],
        "assumptions": list(ir.get("assumptions") or []),
        "exclusions": list(ir.get("exclusions") or []),
        "omissions": list(unresolved_writers or []),
        "properties": [
            {"claim_id": p.get("claim_id"), "version": p.get("version"), "name": p.get("name")}
            for p in ir.get("properties") or []
        ],
    }


def compare_model_and_property_change(
    old_ir: dict[str, Any],
    new_ir: dict[str, Any],
    old_prop: dict[str, Any],
    new_prop: dict[str, Any],
    settings: Any,
) -> dict[str, Any]:
    """Compare old/new models against old/new properties under aligned bounds (Section 7).

    Returns a 2x2 verdict matrix `(old_model, new_model) x (old_prop, new_prop)`.
    If bounds/variables do not align, reports `comparable=False` (`incomparable_scopes`).
    """
    from . import checks, tla

    old_v = validate_ir(old_ir)["normalized_ir"]
    new_v = validate_ir(new_ir)["normalized_ir"]
    if (
        old_v["variables"] != new_v["variables"]
        or old_v["init"] != new_v["init"]
        or (old_v.get("constants") or {}) != (new_v.get("constants") or {})
        or (old_v.get("search") or {}) != (new_v.get("search") or {})
    ):
        return {
            "comparable": False,
            "reason": "incomparable_scopes",
            "detail": "Variables, initial state, constants, or search bounds differ between old and new models.",
        }

    def _run_pair(base_ir: dict[str, Any], prop: dict[str, Any]) -> dict[str, Any]:
        pair_ir = {**base_ir, "properties": [prop]}
        comp = tla.compile_ir(pair_ir)
        res = checks.run_compiled_check(comp, settings)
        return {"verdict": res["verdict"], "witness": res.get("witness")}

    matrix = {
        "old_model_old_prop": _run_pair(old_v, old_prop),
        "old_model_new_prop": _run_pair(old_v, new_prop),
        "new_model_old_prop": _run_pair(new_v, old_prop),
        "new_model_new_prop": _run_pair(new_v, new_prop),
    }
    v_oo = matrix["old_model_old_prop"]["verdict"]
    v_on = matrix["old_model_new_prop"]["verdict"]
    v_no = matrix["new_model_old_prop"]["verdict"]
    v_nn = matrix["new_model_new_prop"]["verdict"]

    # RT6-A13: A `TypeOK` domain overflow is NOT a property verdict — treat any cell that failed `TypeOK`
    # as non-decisive (`inconclusive`, `requires_independent_intent_evidence = True`) so `old_model` overflowing
    # `TypeOK` can NEVER mask a weakened `new_prop` as `behavior_fixed_for_new_property`!
    def _is_typeok_fail(cell: dict[str, Any]) -> bool:
        w = cell.get("witness")
        return cell.get("verdict") == "counterexample" and isinstance(w, dict) and w.get("violated_property") == "TypeOK"

    any_typeok_overflow = any(_is_typeok_fail(c) for c in matrix.values())

    # Exact 4-cell classification (Req 9, A-12 & RT6-A13):
    only_new_passes = (
        not any_typeok_overflow
        and v_nn == "complete"
        and v_oo == "counterexample"
        and v_on == "counterexample"
        and v_no == "counterexample"
    )
    both_original_pass = (
        not any_typeok_overflow
        and v_oo == "complete"
        and v_nn == "complete"
        and v_on == "counterexample"
        and v_no == "counterexample"
    )
    property_weakened = (
        not any_typeok_overflow
        and v_nn == "complete"
        and v_on == "complete"
        and v_no == "counterexample"
        and v_oo in ("complete", "counterexample")
    )
    decisive_cells = (not any_typeok_overflow) and all(v in ("complete", "counterexample") for v in (v_oo, v_on, v_no, v_nn))
    if not decisive_cells:
        classification = "inconclusive"
    elif both_original_pass:
        classification = "paired_shift_both_aligned"
    elif only_new_passes:
        classification = "only_new_pair_passes"
    elif property_weakened:
        classification = "property_weakening_suspect"
    elif v_nn == "complete" and v_on == "counterexample" and v_no == "complete" and v_oo in ("complete", "counterexample"):
        classification = "behavior_fixed_for_new_property"
    elif v_nn == "counterexample":
        classification = "new_pair_fails"
    else:
        classification = "aligned_or_inconclusive"

    return {
        "comparable": True,
        "classification": classification,
        "only_new_pair_passes": only_new_passes,
        "both_original_pairs_pass": both_original_pass,
        "property_weakening_suspect": property_weakened,
        "typeok_overflow_detected": any_typeok_overflow,
        "matrix": matrix,
        "distinguishing_witness": (
            matrix["new_model_old_prop"]["witness"]
            or matrix["old_model_new_prop"]["witness"]
            or matrix["old_model_old_prop"]["witness"]
        ),
        "requires_independent_intent_evidence": bool(
            (not decisive_cells) or both_original_pass or only_new_passes or property_weakened
        ),
    }
