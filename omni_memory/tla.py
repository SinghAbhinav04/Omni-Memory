"""Deterministic Typed IR ABI 1 -> TLA+ & TLC configuration compiler.

Implements Section 5.3:
- Deterministic emission of variables, Init, one operator per action, Next with
  step bound, TypeOK, separate properties, and separate reachability/non-vacuity
  check config (`NoStepReached`).
- Reversible source map linking every TLA+ action operator back to its qualified
  symbol binding.
- Never silently suppresses out-of-range successors; `TypeOK` detects domain
  overflow explicitly.
- Never accepts raw TLA+ fragments from chat.
"""
from __future__ import annotations

from dataclasses import dataclass
from typing import Any, Optional

from . import model


@dataclass(frozen=True)
class CompiledTLA:
    module_name: str
    tla_source: str
    cfg_source: str
    reachability_cfg_source: str
    canary_cfgs: dict[str, str]
    source_map: dict[str, dict[str, Any]]
    property_names: list[str]
    model_digest: str
    action_reach_cfgs: dict[str, str] = ()  # type: ignore[assignment]


def _emit_expr(expr: Any) -> str:
    if isinstance(expr, bool):
        return "TRUE" if expr else "FALSE"
    if isinstance(expr, int):
        return str(expr)
    if isinstance(expr, str):
        return expr
    op = expr[0]
    if op == "enum":
        return f'"{expr[1]}"'
    if op == "not":
        return f"~({_emit_expr(expr[1])})"
    if op == "and":
        return "(" + " /\\ ".join(_emit_expr(a) for a in expr[1:]) + ")"
    if op == "or":
        return "(" + " \\/ ".join(_emit_expr(a) for a in expr[1:]) + ")"
    if op == "add":
        return f"({_emit_expr(expr[1])} + {_emit_expr(expr[2])})"
    if op == "sub":
        return f"({_emit_expr(expr[1])} - {_emit_expr(expr[2])})"
    if op == "eq":
        return f"({_emit_expr(expr[1])} = {_emit_expr(expr[2])})"
    if op == "ne":
        return f"({_emit_expr(expr[1])} # {_emit_expr(expr[2])})"
    if op == "lt":
        return f"({_emit_expr(expr[1])} < {_emit_expr(expr[2])})"
    if op == "le":
        return f"({_emit_expr(expr[1])} <= {_emit_expr(expr[2])})"
    if op == "gt":
        return f"({_emit_expr(expr[1])} > {_emit_expr(expr[2])})"
    if op == "ge":
        return f"({_emit_expr(expr[1])} >= {_emit_expr(expr[2])})"
    if op == "if":
        return f"(IF {_emit_expr(expr[1])} THEN {_emit_expr(expr[2])} ELSE {_emit_expr(expr[3])})"
    raise model.IRValidationError("unsupported_operator", f"Cannot emit operator {op!r}")


def _emit_init_val(val: Any, dom: dict[str, Any]) -> str:
    if dom["type"] == "bool":
        return "TRUE" if val else "FALSE"
    if dom["type"] == "int":
        return str(val)
    if dom["type"] == "enum":
        raw = val[1] if (isinstance(val, list) and len(val) == 2 and val[0] == "enum") else val
        return f'"{raw}"'
    raise model.IRValidationError("unsupported_domain", f"Cannot emit init value for {dom}")


def _emit_const_val(val: Any) -> str:
    if isinstance(val, bool):
        return "TRUE" if val else "FALSE"
    if isinstance(val, int):
        return str(val)
    if isinstance(val, list) and len(val) == 2 and val[0] == "enum":
        return f'"{val[1]}"'
    raise model.IRValidationError("invalid_constant_value", f"Cannot emit constant {val!r}")


def _emit_domain(dom: dict[str, Any]) -> str:
    if dom["type"] == "bool":
        return "BOOLEAN"
    if dom["type"] == "int":
        return f"{dom['lo']}..{dom['hi']}"
    if dom["type"] == "enum":
        items = ", ".join(f'"{v}"' for v in dom["values"])
        return "{" + items + "}"
    raise model.IRValidationError("unsupported_domain", f"Cannot emit domain {dom}")


def _expr_has_negative_int(expr: Any) -> bool:
    if isinstance(expr, bool):
        return False
    if isinstance(expr, int):
        return expr < 0
    if isinstance(expr, list):
        return any(_expr_has_negative_int(c) for c in expr[1:])
    return False


def _sanitize_comment(text: str) -> str:
    return str(text).replace("\r", " ").replace("\n", " ")


def compile_ir(ir: dict[str, Any]) -> CompiledTLA:
    """Validate and deterministically compile Typed IR ABI 1 into TLA+ and TLC configs."""
    checked = model.validate_ir(ir)
    nir = checked["normalized_ir"]
    domains: dict[str, dict[str, Any]] = checked["domains"]
    max_steps: int = checked["max_steps"]

    mod = nir["module"]
    constants: dict[str, Any] = nir.get("constants") or {}
    var_names = list(nir["variables"].keys())
    all_vars = [*var_names, "steps", "state_changed"]

    uses_neg = (
        any((d["type"] == "int" and d["lo"] < 0) for d in domains.values())
        or any(isinstance(v, int) and not isinstance(v, bool) and v < 0 for v in constants.values())
        or any(
            _expr_has_negative_int(a["guard"]) or any(_expr_has_negative_int(u) for u in a["updates"].values())
            for a in nir["actions"]
        )
        or any(_expr_has_negative_int(p["expr"]) for p in nir["properties"])
        or any(_expr_has_negative_int(c["expr"]) for c in (nir.get("canaries") or []))
    )
    extends_mod = "Integers" if uses_neg else "Naturals"

    # TLC's .cfg parser rejects negative integers in `CONSTANT c = -2` (exit 151).
    # Emit negative integer constants as TLA+ definitions in the module body instead!
    cfg_constants = {
        k: v for k, v in constants.items()
        if not (isinstance(v, int) and not isinstance(v, bool) and v < 0)
    }
    inline_neg_constants = {
        k: v for k, v in constants.items()
        if isinstance(v, int) and not isinstance(v, bool) and v < 0
    }

    lines: list[str] = []
    header = f"---------------------------- MODULE {mod} ----------------------------"
    lines.append(header)
    lines.append(f"EXTENDS {extends_mod}")
    if cfg_constants:
        lines.append("CONSTANTS " + ", ".join(cfg_constants.keys()))
    for k, v in inline_neg_constants.items():
        lines.append(f"{k} == {v}")
    lines.append("VARIABLES " + ", ".join(all_vars))
    lines.append("vars == <<" + ", ".join(all_vars) + ">>")
    lines.append("")

    # Init
    init_conj = [f"{v} = {_emit_init_val(nir['init'][v], domains[v])}" for v in var_names]
    init_conj.append("steps = 0")
    init_conj.append("state_changed = FALSE")
    lines.append("Init ==")
    for c in init_conj:
        lines.append(f"    /\\ {c}")
    lines.append("")

    # Action operators + reversible source map
    source_map: dict[str, dict[str, Any]] = {}
    action_names: list[str] = []
    for act in nir["actions"]:
        aname = act["name"]
        action_names.append(aname)
        source_map[aname] = {
            "action": aname,
            "binding": act["binding"],
            "path": act["binding"].split("::", 1)[0] if "::" in act["binding"] else act["binding"],
        }
        lines.append(f"\\* binding: {_sanitize_comment(act['binding'])}")
        lines.append(f"{aname} ==")
        lines.append(f"    /\\ {_emit_expr(act['guard'])}")
        for v in var_names:
            if v in act["updates"]:
                lines.append(f"    /\\ {v}' = {_emit_expr(act['updates'][v])}")
        if act["frame"]:
            if len(act["frame"]) == 1:
                lines.append(f"    /\\ UNCHANGED {act['frame'][0]}")
            else:
                lines.append("    /\\ UNCHANGED <<" + ", ".join(act["frame"]) + ">>")
        lines.append("")

    # Next with step bound & non-stuttering state_changed tracking (A-15)
    act_disj = " \\/ ".join(action_names)
    diff_disj = " \\/ ".join(f"{v}' # {v}" for v in var_names)
    lines.append("Next ==")
    lines.append(f"    \\/ /\\ steps < {max_steps}")
    lines.append(f"       /\\ ({act_disj})")
    lines.append("       /\\ steps' = steps + 1")
    lines.append(f"       /\\ state_changed' = (state_changed \\/ ({diff_disj}))")
    lines.append("    \\/ UNCHANGED vars")
    lines.append("")

    # TypeOK
    lines.append("TypeOK ==")
    for v in var_names:
        lines.append(f"    /\\ {v} \\in {_emit_domain(domains[v])}")
    lines.append(f"    /\\ steps \\in 0..{max_steps}")
    lines.append("    /\\ state_changed \\in BOOLEAN")
    lines.append("")

    # Properties (kept strictly separate from action definitions!)
    prop_names: list[str] = []
    for prop in nir["properties"]:
        pname = prop["name"]
        prop_names.append(pname)
        lines.append(f"\\* claim: {_sanitize_comment(prop.get('claim_id', ''))} v{prop.get('version', 1)}")
        lines.append(f"{pname} == {_emit_expr(prop['expr'])}")
    lines.append("")

    # Positive-control non-vacuity predicate (A-15): requires at least one REAL domain state change,
    # so pure stuttering no-op actions (`x' = x`) can NEVER fool non-vacuity!
    lines.append("StepTaken == state_changed")
    lines.append("NoStepReached == ~StepTaken")
    lines.append("")

    # RT6-A02 / RT6-A03: Per-action reachability predicates for multi-action models so a single firing
    # action (`touch`, `hold_inactive`, `archive`) can NEVER mask dead/unreachable actions (`vip_hold`,
    # `shrink_capacity`, `hold_active`, `process_buggy`) into a false `complete` verdict!
    action_reach_cfgs: dict[str, str] = {}
    if len(nir["actions"]) >= 2:
        for act in nir["actions"]:
            aname = act["name"]
            inv_name = f"ActionUnreached_{aname}"
            lines.append(f"{inv_name} == ~(steps < {max_steps} /\\ ({_emit_expr(act['guard'])}))")
            action_reach_cfgs[aname] = _emit_cfg(cfg_constants, ["TypeOK", inv_name])
        lines.append("")

    # Optional canaries declared in IR
    canary_cfgs: dict[str, str] = {}
    for canary in nir.get("canaries") or []:
        cname = canary.get("name")
        cexpr = canary.get("expr")
        if cname and cexpr is not None:
            lines.append(f"{cname} == ~({_emit_expr(cexpr)})")
            canary_cfgs[cname] = _emit_cfg(cfg_constants, ["TypeOK", cname])

    lines.append("Spec == Init /\\ [][Next]_vars")
    lines.append("=" * len(header))
    tla_source = "\n".join(lines) + "\n"

    cfg_source = _emit_cfg(cfg_constants, ["TypeOK", *prop_names])
    reach_cfg = _emit_cfg(cfg_constants, ["TypeOK", "NoStepReached"])

    return CompiledTLA(
        module_name=mod,
        tla_source=tla_source,
        cfg_source=cfg_source,
        reachability_cfg_source=reach_cfg,
        canary_cfgs=canary_cfgs,
        source_map=source_map,
        property_names=prop_names,
        model_digest=model.semantic_model_digest(nir),
        action_reach_cfgs=action_reach_cfgs,
    )


def _emit_cfg(constants: dict[str, Any], invariants: list[str]) -> str:
    cfg_lines: list[str] = []
    for k, v in constants.items():
        cfg_lines.append(f"CONSTANT {k} = {_emit_const_val(v)}")
    cfg_lines.append("SPECIFICATION Spec")
    cfg_lines.append("INVARIANTS " + " ".join(invariants))
    return "\n".join(cfg_lines) + "\n"


def compile_focused_wrapper(
    base: CompiledTLA,
    ir: dict[str, Any],
    selected_actions: list[str],
    omitted_assumptions: Optional[list[str]] = None,
) -> dict[str, Any]:
    """Emit a thin EXTENDS wrapper selecting a focused subset of actions without duplicating bodies (Section 3.1 & 5.3)."""
    checked = model.validate_ir(ir)
    nir = checked["normalized_ir"]
    valid_names = {a["name"] for a in nir["actions"]}
    chosen = [a for a in selected_actions if a in valid_names]
    if not chosen:
        raise model.IRValidationError("empty_focused_slice", "Focused view must select at least one valid action.")
    omitted = sorted(valid_names - set(chosen))
    # Dependency-completeness analysis (RT05 & A-11): detect omitted actions that mutate
    # any state variable read by checked properties, selected actions, OR TypeOK!
    state_var_set = set(nir["variables"].keys())
    relevant_vars: set[str] = set()
    for p in nir["properties"]:
        relevant_vars |= (model._collect_expr_identifiers(p["expr"]) & state_var_set)
    for act in nir["actions"]:
        if act["name"] in chosen:
            relevant_vars |= (model._collect_expr_identifiers(act["guard"]) & state_var_set)
            for uexpr in act["updates"].values():
                relevant_vars |= (model._collect_expr_identifiers(uexpr) & state_var_set)
    omitted_property_writers = sorted(
        act["name"]
        for act in nir["actions"]
        if act["name"] in omitted and (set(act["updates"].keys()) & relevant_vars)
    )
    omitted_typeok_writers = sorted(
        act["name"]
        for act in nir["actions"]
        if act["name"] in omitted and bool(set(act["updates"].keys()) & state_var_set)
    )
    dependency_complete = (len(omitted_property_writers) == 0 and len(omitted_typeok_writers) == 0)
    max_steps = checked["max_steps"]
    wrap_mod = f"{base.module_name}_Focused"
    header = f"---------------------------- MODULE {wrap_mod} ----------------------------"
    diff_disj = " \\/ ".join(f"{v}' # {v}" for v in nir["variables"].keys())
    lines = [
        header,
        f"EXTENDS {base.module_name}",
        f"\\* Focused check slice. Omitted actions assumed inert: {', '.join(omitted) or 'none'}",
    ]
    for a in omitted_assumptions or []:
        lines.append(f"\\* Assumption: {_sanitize_comment(a)}")
    lines += [
        "FocusedNext ==",
        f"    \\/ /\\ steps < {max_steps}",
        "       /\\ (" + " \\/ ".join(chosen) + ")",
        "       /\\ steps' = steps + 1",
        f"       /\\ state_changed' = (state_changed \\/ ({diff_disj}))",
        "    \\/ UNCHANGED vars",
        "FocusedSpec == Init /\\ [][FocusedNext]_vars",
        "=" * len(header),
    ]
    cfg_lines = []
    for k, v in (nir.get("constants") or {}).items():
        if isinstance(v, int) and not isinstance(v, bool) and v < 0:
            continue
        cfg_lines.append(f"CONSTANT {k} = {_emit_const_val(v)}")
    cfg_lines.append("SPECIFICATION FocusedSpec")
    cfg_lines.append("INVARIANTS TypeOK " + " ".join(base.property_names))
    return {
        "wrapper_module": wrap_mod,
        "wrapper_tla": "\n".join(lines) + "\n",
        "wrapper_cfg": "\n".join(cfg_lines) + "\n",
        "selected_actions": chosen,
        "omitted_actions": omitted,
        "omitted_property_writers": omitted_property_writers,
        "omitted_typeok_writers": omitted_typeok_writers,
        "dependency_complete": dependency_complete,
        "coverage_mode": "focused",
    }
