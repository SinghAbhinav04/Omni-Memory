"""Portable, language-agnostic Rewrite Spec Blueprint exporter for Omni-Memory V2.

Exports everything known about a repository scope into a clean, self-contained,
secret-redacted directory suitable for rewriting the system in any language
(Go, Rust, TypeScript, Python, etc.) without losing business rules, edge cases,
DB constraints, or formal invariants:

  <spec-dir>/
    SPEC.md                   Human & coding-agent master blueprint (with Mermaid diagrams)
    spec.json                 Canonical machine-readable blueprint + SHA-256 spec_digest
    schema.sql                Chronologically folded canonical SQL DDL (SQLite/Postgres/Supabase)
    models/<name>.tla         Standalone SANY/TLC-checkable TLA+ specs
    models/<name>.cfg         Matching TLC configuration files
    conformance/traces.ndjson Language-agnostic state-transition & legacy-bug test vectors
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

from . import claims, context, dbschema, discover, model, tla
from .store import Scope, V2Store, canonical_json, sha256_text

BLUEPRINT_VERSION = 1


def _fmt_expr(expr: Any) -> str:
    if isinstance(expr, bool):
        return "true" if expr else "false"
    if isinstance(expr, (int, str)):
        return str(expr)
    if isinstance(expr, list) and expr:
        op = expr[0]
        if op == "enum" and len(expr) == 2:
            return f'"{expr[1]}"'
        bin_map = {
            "add": "+", "sub": "-", "eq": "==", "ne": "!=",
            "lt": "<", "le": "<=", "gt": ">", "ge": ">=",
            "and": "AND", "or": "OR",
        }
        if op in bin_map and len(expr) == 3:
            return f"({_fmt_expr(expr[1])} {bin_map[op]} {_fmt_expr(expr[2])})"
        if op == "not" and len(expr) == 2:
            return f"NOT ({_fmt_expr(expr[1])})"
        if op == "if" and len(expr) == 4:
            return f"(if {_fmt_expr(expr[1])} then {_fmt_expr(expr[2])} else {_fmt_expr(expr[3])})"
    return str(expr)


def render_folded_schema_sql(schemas: dict[str, dict[str, Any]]) -> str:
    """Render chronologically folded effective DB schemas into clean, re-parsable SQL DDL."""
    lines: list[str] = [
        "-- Omni-Memory V2 Folded Canonical DB Schema",
        "-- Effective schema folded chronologically from repository SQL migrations.",
        "",
    ]
    for tbl in sorted(schemas):
        sch = schemas[tbl]
        pg_s = sch.get("pg_schema")
        qual_tbl = f"{pg_s}.{tbl}" if (pg_s and "." not in tbl) else tbl
        defs = ", ".join(sch.get("defined_in") or [])
        lines.append(f"-- Table: {qual_tbl} (defined in: {defs})")
        col_lines: list[str] = []
        pk_cols = list(sch.get("primary_key") or [])
        single_pk = pk_cols[0] if len(pk_cols) == 1 else None
        for cname in sch.get("column_order") or sorted((sch.get("columns") or {}).keys()):
            c = sch["columns"][cname]
            parts = [f"    {cname} {c.get('type') or 'text'}"]
            if cname == single_pk:
                parts.append("PRIMARY KEY")
            elif c.get("not_null"):
                parts.append("NOT NULL")
            if c.get("has_default") and c.get("default") is not None:
                parts.append(f"DEFAULT {c['default']}")
            col_lines.append(" ".join(parts))
        if len(pk_cols) > 1:
            col_lines.append(f"    PRIMARY KEY ({', '.join(pk_cols)})")
        # Table-level non-index UNIQUE constraints
        idx_names = {ix.get("name") for ix in (sch.get("indexes") or []) if ix.get("name")}
        for uq in sch.get("uniques") or []:
            if uq.get("partial") or (uq.get("name") and uq["name"] in idx_names):
                continue
            cols_u = uq.get("columns") or []
            if cols_u and cols_u != pk_cols:
                cname_u = f"CONSTRAINT {uq['name']} " if uq.get("name") else ""
                col_lines.append(f"    {cname_u}UNIQUE ({', '.join(cols_u)})")
        for chk in sch.get("checks") or []:
            cname_c = f"CONSTRAINT {chk['name']} " if chk.get("name") else ""
            col_lines.append(f"    {cname_c}CHECK ({chk['expr']})")
        for fk in sch.get("foreign_keys") or []:
            cname_f = f"CONSTRAINT {fk['name']} " if fk.get("name") else ""
            ref_t = fk["ref_table"]
            ref_c = f"({', '.join(fk['ref_columns'])})" if fk.get("ref_columns") else ""
            actions = ""
            if fk.get("on_delete") and fk["on_delete"] != "no action":
                actions += f" ON DELETE {fk['on_delete'].upper()}"
            if fk.get("on_update") and fk["on_update"] != "no action":
                actions += f" ON UPDATE {fk['on_update'].upper()}"
            col_lines.append(f"    {cname_f}FOREIGN KEY ({', '.join(fk['columns'])}) REFERENCES {ref_t}{ref_c}{actions}")

        lines.append(f"CREATE TABLE {qual_tbl} (")
        lines.append(",\n".join(col_lines))
        lines.append(");")

        for ix in sch.get("indexes") or []:
            uq_kw = "UNIQUE " if ix.get("unique") else ""
            iname = ix.get("name") or f"idx_{tbl.replace('.', '_')}_{'_'.join(ix.get('columns') or ['c'])}"
            where_s = f" WHERE {ix['where']}" if ix.get("where") else ""
            lines.append(f"CREATE {uq_kw}INDEX {iname} ON {qual_tbl} ({', '.join(ix.get('columns') or [])}){where_s};")

        if sch.get("rls_enabled"):
            lines.append(f"ALTER TABLE {qual_tbl} ENABLE ROW LEVEL SECURITY;")
        if sch.get("rls_forced"):
            lines.append(f"ALTER TABLE {qual_tbl} FORCE ROW LEVEL SECURITY;")
        for pol in sch.get("policies") or []:
            mode_s = f" AS {pol['mode'].upper()}" if pol.get("mode") and pol["mode"] != "permissive" else ""
            cmd_s = f" FOR {pol['command'].upper()}" if pol.get("command") else ""
            roles_s = f" TO {', '.join(pol['roles'])}" if pol.get("roles") else ""
            using_s = f" USING ({pol['using']})" if pol.get("using") else ""
            wc_s = f" WITH CHECK ({pol['with_check']})" if pol.get("with_check") else ""
            lines.append(f'CREATE POLICY "{pol["name"]}" ON {qual_tbl}{mode_s}{cmd_s}{roles_s}{using_s}{wc_s};')

        for tr in sch.get("triggers") or []:
            lines.append(
                f"-- UNMODELED DB TRIGGER on {qual_tbl}: {tr['name']} "
                f"({tr['timing']} {tr['events']}) defined in {tr.get('defined_in')} — inspect manually before rewriting!"
            )
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def generate_conformance_traces(
    ir: dict[str, Any],
    *,
    claim_id: str,
    version: int,
    witness: Optional[dict[str, Any]] = None,
    max_traces: int = 8,
) -> list[dict[str, Any]]:
    """Generate deterministic, language-agnostic conformance test vectors from a Typed IR ABI 1 spec."""
    traces: list[dict[str, Any]] = []
    constants = dict(ir.get("constants") or {})
    init_state = dict(ir.get("init") or {})
    actions = list(ir.get("actions") or [])
    props = list(ir.get("properties") or [])
    prop_expr = props[0]["expr"] if props else True

    def _eval_prop(st: dict[str, Any]) -> bool:
        try:
            return bool(model._eval_ir_expr(prop_expr, {**constants, **st}))
        except Exception:
            return False

    # Bounded BFS exploring reachable valid action transitions + guard-blocked rejection cases
    queue: list[tuple[dict[str, Any], list[dict[str, Any]]]] = [(init_state, [])]
    visited: set[str] = {canonical_json(init_state)}
    rejection_recorded: set[str] = set()

    while queue and len(traces) < max_traces:
        cur_state, steps = queue.pop(0)
        if len(steps) >= 3:
            continue
        env = {**constants, **cur_state}
        for act in actions:
            aname = act["name"]
            try:
                guard_ok = bool(model._eval_ir_expr(act["guard"], env))
            except Exception:
                continue
            if not guard_ok:
                rej_key = f"{aname}:{canonical_json(cur_state)}"
                if aname not in rejection_recorded and len(traces) < max_traces:
                    rejection_recorded.add(aname)
                    traces.append({
                        "kind": "guard_rejection",
                        "claim_id": claim_id,
                        "version": version,
                        "module": ir["module"],
                        "constants": constants,
                        "initial_state": cur_state,
                        "action": aname,
                        "binding": act.get("binding"),
                        "expected_outcome": "reject_no_state_change",
                        "expected_state": cur_state,
                    })
                continue
            next_state = dict(cur_state)
            ok_upd = True
            for v, uexpr in (act.get("updates") or {}).items():
                try:
                    next_state[v] = model._eval_ir_expr(uexpr, env)
                except Exception:
                    ok_upd = False
                    break
            if not ok_upd:
                continue
            inv_ok = _eval_prop(next_state)
            new_steps = steps + [{
                "action": aname,
                "binding": act.get("binding"),
                "state_after": next_state,
                "invariant_holds": inv_ok,
            }]
            if len(traces) < max_traces:
                traces.append({
                    "kind": "valid_transition" if inv_ok else "invariant_violation_transition",
                    "claim_id": claim_id,
                    "version": version,
                    "module": ir["module"],
                    "constants": constants,
                    "initial_state": init_state,
                    "steps": new_steps,
                    "expected_invariant_holds": inv_ok,
                })
            sig = canonical_json(next_state)
            if sig not in visited:
                visited.add(sig)
                queue.append((next_state, new_steps))

    if isinstance(witness, dict):
        traces.append({
            "kind": "legacy_violation_do_not_port",
            "claim_id": claim_id,
            "version": version,
            "module": ir["module"],
            "constants": constants,
            "violated_property": witness.get("violated_property") or witness.get("property"),
            "witness_steps": witness.get("steps") or [],
            "expected_in_rewrite": "must_prevent_or_reject_violation",
        })

    return traces


def export_spec_blueprint(
    store: V2Store,
    scope: Scope,
    repo_root: Path,
    out_dir: Path,
) -> dict[str, Any]:
    """Export a clean, portable, verified Spec Blueprint directory for rewriting the repo in any language."""
    out_dir = Path(out_dir)
    out_dir.mkdir(parents=True, exist_ok=True)
    models_dir = out_dir / "models"
    conf_dir = out_dir / "conformance"
    models_dir.mkdir(parents=True, exist_ok=True)
    conf_dir.mkdir(parents=True, exist_ok=True)

    # Load discovery summary (run lightweight non-writing discovery if never run)
    raw_disc = store.get_meta(f"discovery_summary:{scope.id}")
    disc = json.loads(raw_disc) if raw_disc else discover.discover_cold_repo(
        store, scope, repo_root, record_candidates=False, verify=False
    )
    raw_notes = store.get_meta(f"llm_entity_notes:{scope.id}", "{}")
    try:
        llm_notes = json.loads(raw_notes or "{}")
        if not isinstance(llm_notes, dict):
            llm_notes = {}
    except ValueError:
        llm_notes = {}

    schemas = dbschema.load_scope_schemas(store, scope.id)
    drift = dbschema.detect_schema_drift(store, scope.id)

    # Load all non-retired active/disputed/candidate claims + their models/TLA+/witnesses
    active_rows = store.conn.execute(
        "SELECT claim_id, version, state, pinned FROM active "
        "WHERE scope_id = ? AND state IN ('active','disputed','candidate') "
        "ORDER BY pinned DESC, claim_id ASC, version DESC",
        (scope.id,),
    ).fetchall()

    confirmed_rules: list[dict[str, Any]] = []
    candidate_rules: list[dict[str, Any]] = []
    legacy_bugs: list[dict[str, Any]] = []
    exported_models: list[dict[str, Any]] = []
    all_traces: list[dict[str, Any]] = []
    used_tla_files: set[str] = set()
    files_written: list[str] = []

    for ar in active_rows:
        cid = ar["claim_id"]
        ver = int(ar["version"])
        det = context.get_claim_detail(store, scope, cid)
        if not det:
            continue
        m_st = det.get("model_status") or {}
        t_st = det.get("trace_status") or {}
        verdict = m_st.get("verdict") if isinstance(m_st, dict) else None
        witness = det.get("witness")
        ir_obj: Optional[dict[str, Any]] = None
        tla_file_rel: Optional[str] = None
        cfg_file_rel: Optional[str] = None

        # Load stored model IR or synthesize deterministically if predicate exists
        m_dig = m_st.get("model_digest") if isinstance(m_st, dict) else None
        if m_dig:
            mrow = store.conn.execute("SELECT ir_json FROM model WHERE digest = ?", (m_dig,)).fetchone()
            if mrow is not None:
                ir_obj = json.loads(mrow["ir_json"])
        if ir_obj is None and det.get("predicate"):
            try:
                ir_obj = model.synthesize_ir_for_claim(store, scope, cid, ver, repo_root=repo_root)
            except model.IRValidationError:
                ir_obj = None

        if ir_obj is not None:
            compiled = tla.compile_ir(ir_obj)
            base_name = re.sub(r"[^A-Za-z0-9_]+", "_", f"{compiled.module_name}_{cid.replace('.', '_')}").strip("_")
            cand_name = base_name
            suffix = 2
            while f"{cand_name}.tla" in used_tla_files:
                cand_name = f"{base_name}_{suffix}"
                suffix += 1
            used_tla_files.add(f"{cand_name}.tla")
            # Keep module header matching filename so `java -cp tla2tools.jar tlc2.TLC <file>.tla` works standalone!
            tla_text = re.sub(
                rf"^(\-+ MODULE ){re.escape(compiled.module_name)}( \-+)",
                rf"\g<1>{cand_name}\g<2>",
                compiled.tla_source,
                count=1,
            )
            (models_dir / f"{cand_name}.tla").write_text(tla_text, encoding="utf-8")
            (models_dir / f"{cand_name}.cfg").write_text(compiled.cfg_source, encoding="utf-8")
            tla_file_rel = f"models/{cand_name}.tla"
            cfg_file_rel = f"models/{cand_name}.cfg"
            files_written.extend([tla_file_rel, cfg_file_rel])

            exported_models.append({
                "claim_id": cid,
                "version": ver,
                "module": cand_name,
                "tla_file": tla_file_rel,
                "cfg_file": cfg_file_rel,
                "verdict": verdict,
                "current": bool(m_st.get("current")) if isinstance(m_st, dict) else False,
                "constants": ir_obj.get("constants"),
                "variables": ir_obj.get("variables"),
                "init": ir_obj.get("init"),
                "actions": ir_obj.get("actions"),
                "assumptions": ir_obj.get("assumptions"),
                "exclusions": ir_obj.get("exclusions"),
                "properties": ir_obj.get("properties"),
            })
            all_traces.extend(
                generate_conformance_traces(ir_obj, claim_id=cid, version=ver, witness=witness)
            )

        rule_entry = {
            "claim_id": cid,
            "version": ver,
            "kind": det["kind"],
            "authority": det["authority"],
            "state": det["state"],
            "pinned": bool(det["pinned"]),
            "wording": claims.redact_secrets(str(det["wording"]))[0],
            "scope": claims.redact_secrets(str(det.get("scope") or ""))[0] or None,
            "exception": claims.redact_secrets(str(det.get("exception") or ""))[0] or None,
            "symbols": det.get("symbols") or [],
            "predicate": det.get("predicate"),
            "model_verdict": verdict,
            "model_current": bool(m_st.get("current")) if isinstance(m_st, dict) else False,
            "trace_verdict": t_st.get("verdict") if isinstance(t_st, dict) else None,
            "establishes_impl_behavior": bool(det.get("establishes_impl_behavior")),
            "evidence_summary": det.get("evidence_summary"),
            "tla_file": tla_file_rel,
            "disputes": det.get("disputes") or [],
            "unresolved_writers": det.get("unresolved_writers") or [],
            "witness": witness,
        }
        if det["authority"] in ("user_stated", "project_contract") or det["pinned"]:
            confirmed_rules.append(rule_entry)
        else:
            candidate_rules.append(rule_entry)

        if verdict == "counterexample" and isinstance(witness, dict):
            legacy_bugs.append({
                "claim_id": cid,
                "version": ver,
                "authority": det["authority"],
                "wording": rule_entry["wording"],
                "tla_file": tla_file_rel,
                "witness": witness,
            })

    # Write canonical folded schema.sql if any DB schema exists
    schema_sql_rel: Optional[str] = None
    if schemas:
        schema_sql_txt = render_folded_schema_sql(schemas)
        (out_dir / "schema.sql").write_text(schema_sql_txt, encoding="utf-8")
        schema_sql_rel = "schema.sql"
        files_written.append(schema_sql_rel)

    # Write language-agnostic conformance/traces.ndjson
    traces_rel = "conformance/traces.ndjson"
    traces_txt = "\n".join(json.dumps(t, ensure_ascii=False, sort_keys=True) for t in all_traces) + ("\n" if all_traces else "")
    (out_dir / traces_rel).write_text(traces_txt, encoding="utf-8")
    files_written.append(traces_rel)

    # Assemble coverage gaps & manual inspection checklist
    gaps: list[str] = []
    if scope.index_state != "current":
        gaps.append(f"index_state:{scope.index_state}")
    for d in drift:
        gaps.append(f"schema_drift:{d['kind']}:{d['table']}:{d['detail']}")
    for uf in disc.get("unsupported_files") or []:
        gaps.append(f"unsupported_language_file:{uf['path']} ({uf['language']})")
    for ent in disc.get("entities") or []:
        for uw in ent.get("unresolved_writers") or []:
            g = f"unresolved_writer:{ent['entity_id']}<-{uw}"
            if g not in gaps:
                gaps.append(g)

    # Assemble canonical spec.json
    spec_doc: dict[str, Any] = {
        "blueprint_version": BLUEPRINT_VERSION,
        "scope": {
            "ref": scope.ref,
            "snapshot": scope.snapshot,
            "index_state": scope.index_state,
        },
        "entities": [
            {
                **ent,
                **({"llm_note": llm_notes[ent["entity_id"]]} if ent["entity_id"] in llm_notes else {}),
            }
            for ent in (disc.get("entities") or [])
        ],
        "routes": disc.get("routes") or [],
        "db_schemas": {t: dbschema.summarize_table_schema(schemas[t]) for t in sorted(schemas)},
        "schema_sql_file": schema_sql_rel,
        "confirmed_rules": confirmed_rules,
        "candidate_rules": candidate_rules,
        "legacy_bugs": legacy_bugs,
        "models": exported_models,
        "conformance_traces_file": traces_rel,
        "conformance_trace_count": len(all_traces),
        "gaps": sorted(set(gaps)),
    }
    spec_digest = sha256_text(canonical_json(spec_doc))
    spec_doc["spec_digest"] = spec_digest
    (out_dir / "spec.json").write_text(json.dumps(spec_doc, indent=2, ensure_ascii=False) + "\n", encoding="utf-8")
    files_written.append("spec.json")

    # Render clean, human & coding-agent readable SPEC.md
    md: list[str] = [
        "# Portable Behavioral Specification & Rewrite Blueprint",
        "",
        f"- **Blueprint version**: `{BLUEPRINT_VERSION}`",
        f"- **Spec digest**: `{spec_digest[:24]}...`",
        f"- **Repository ref / snapshot**: `{scope.ref}` / `{scope.snapshot}`",
        f"- **Index coverage state**: `{scope.index_state}`",
        f"- **Confirmed human rules**: `{len(confirmed_rules)}` | **Inferred candidate rules**: `{len(candidate_rules)}` | **TLA+ models exported**: `{len(exported_models)}` | **Legacy bugs caught by TLC**: `{len(legacy_bugs)}`",
        "",
        "> **Rewrite Usage Guide:** Treat **Confirmed Human Requirements** and **Folded DB Schema** as authoritative contracts. Review **Inferred Candidates** before pinning. **Never port behaviors listed under Divergences / Legacy Bugs.** Inspect every item in the **Manual Inspection Checklist**.",
        "",
    ]

    if schemas:
        md += ["## 1. Database Schema & Contracts (`schema.sql`)", ""]
        for tbl in sorted(schemas):
            s = dbschema.summarize_table_schema(schemas[tbl])
            md.append(f"### Table `{tbl}`")
            md.append(f"- **Defined in**: `{', '.join(s.get('defined_in') or [])}`")
            md.append(f"- **Columns**: {', '.join(f'`{c}`' for c in (s.get('columns') or []))}")
            if s.get("uniques"):
                md.append(f"- **Uniques**: `{json.dumps(s['uniques'])}`")
            if s.get("checks"):
                md.append(f"- **CHECK constraints**: {', '.join(f'`{c}`' for c in s['checks'])}")
            if s.get("foreign_keys"):
                md.append(f"- **Foreign keys**: `{json.dumps(s['foreign_keys'])}`")
            if s.get("triggers"):
                md.append(f"- **Triggers (soundness warning)**: {', '.join(f'`{t}`' for t in s['triggers'])}")
            if s.get("rls_enabled"):
                md.append(f"- **Row Level Security**: enabled (`{len(s.get('policies') or [])}` policies)")
                for pol in s.get("policies") or []:
                    md.append(f"  - Policy `{pol['name']}` (`FOR {pol['command']}`): USING=`{pol.get('using')}` WITH CHECK=`{pol.get('with_check')}`")
            if f"table:{tbl}" in llm_notes:
                md.append(f"- **Domain note (`llm_inferred`)**: {llm_notes[f'table:{tbl}']['summary']}")
            md.append("")

    md += ["## 2. Domain Entities & State Machines", ""]
    if not spec_doc["entities"]:
        md.append("_No stateful entities discovered._\n")
    for ent in spec_doc["entities"]:
        md.append(f"### `{ent['entity_id']}` ({ent['kind']})")
        if ent.get("llm_note"):
            md.append(f"> **LLM-assisted summary (`inferred`)**: {ent['llm_note']['summary']}")
            md.append("")
        if ent.get("writers"):
            md.append(f"- **Writers**: {', '.join(f'`{w}`' for w in ent['writers'])}")
        if ent.get("symbols"):
            md.append(f"- **Symbols**: {', '.join(f'`{s}`' for s in ent['symbols'])}")
        if ent.get("state_vars"):
            md.append(f"- **State variables**: {', '.join(f'`{v}`' for v in ent['state_vars'])}")
        if ent.get("const_vars"):
            md.append(f"- **Constants**: {', '.join(f'`{c}`' for c in ent['const_vars'])}")
        for sm in ent.get("state_machines") or []:
            md.append(f"\n**State Machine (`{sm['variable']}`)** — initial: `{sm.get('initial_state')}`, terminal: `{sm.get('terminal_states')}`")
            md.append("```mermaid")
            md.append("stateDiagram-v2")
            if sm.get("initial_state"):
                md.append(f"    [*] --> {sm['initial_state']}")
            for e in sm.get("edges") or []:
                src_s = "[*]" if e["from"] == "*" else e["from"]
                md.append(f"    {src_s} --> {e['to']}: {e['action']}")
            md.append("```")
        md.append("")

    if spec_doc["routes"]:
        md += ["## 3. HTTP / API Entrypoints", "", "| Methods | Path | Handler |", "|---|---|---|"]
        for rt in spec_doc["routes"]:
            md.append(f"| `{','.join(rt['methods'])}` | `{rt['path']}` | `{rt['symbol']}` |")
        md.append("")

    md += ["## 4. Confirmed Human Requirements (`user_stated` / `pinned`)", ""]
    if not confirmed_rules:
        md.append("_None recorded yet — review and promote candidate rules below before rewriting._\n")
    for r in confirmed_rules:
        exc_s = f" | **Exception**: {r['exception']}" if r.get("exception") else ""
        tla_s = f" | **Model**: `{r['tla_file']}` (`{r['model_verdict']}`)" if r.get("tla_file") else ""
        md.append(f"- **`{r['claim_id']}` v{r['version']}** (`{r['authority']}/{r['state']}`): {r['wording']}{exc_s}{tla_s}")
        md.append(f"  - Evidence: {r['evidence_summary']}")
    md.append("")

    md += ["## 5. Auto-Discovered & LLM-Proposed Candidates (`inferred` — Review Before Pinning)", ""]
    if not candidate_rules:
        md.append("_None._\n")
    for r in candidate_rules:
        tla_s = f" | **Model**: `{r['tla_file']}` (`{r['model_verdict']}`)" if r.get("tla_file") else ""
        md.append(f"- **`{r['claim_id']}` v{r['version']}** (`{r['authority']}/{r['state']}`): {r['wording']}{tla_s}")
        md.append(f"  - Evidence: {r['evidence_summary']}")
    md.append("")

    md += ["## 6. Formal Models & Action Semantics (`models/*.tla`)", ""]
    if not exported_models:
        md.append("_No formal models exported._\n")
    for m in exported_models:
        md.append(f"### `{m['module']}` (`{m['tla_file']}`, verdict: `{m['verdict']}`)")
        md.append(f"- **Constants**: `{json.dumps(m['constants'])}` | **Init**: `{json.dumps(m['init'])}`")
        md.append("")
        md.append("| Action | Source Anchor | Precondition (Guard) | Updates |")
        md.append("|---|---|---|---|")
        for act in m.get("actions") or []:
            upds = ", ".join(f"{k}' = {_fmt_expr(v)}" for k, v in (act.get("updates") or {}).items()) or "no-op"
            md.append(f"| `{act['name']}` | `{act.get('binding')}` | `{_fmt_expr(act.get('guard'))}` | `{upds}` |")
        md.append("")

    md += ["## 7. Divergences & Legacy Bugs Found by TLC (DO NOT PORT)", ""]
    if not legacy_bugs:
        md.append("_No TLC counterexamples recorded._\n")
    for b in legacy_bugs:
        md.append(f"### `{b['claim_id']}` v{b['version']} (`{b['tla_file']}`)")
        md.append(f"- **Rule**: {b['wording']}")
        md.append("```json")
        md.append(json.dumps(b["witness"], indent=2, ensure_ascii=False))
        md.append("```")
        md.append("")

    md += ["## 8. Coverage Gaps & Manual Inspection Checklist", ""]
    if not spec_doc["gaps"]:
        md.append("- None (full authoritative coverage across indexed files and schemas).\n")
    else:
        for g in spec_doc["gaps"]:
            md.append(f"- `{g}`")
        md.append("")

    md += [
        "## 9. Conformance Test Vectors",
        f"- Exported `{len(all_traces)}` language-agnostic state-transition & legacy-bug vectors to `{traces_rel}`.",
        "",
    ]

    (out_dir / "SPEC.md").write_text("\n".join(md), encoding="utf-8")
    files_written.append("SPEC.md")

    return {
        "out_dir": str(out_dir),
        "spec_digest": spec_digest,
        "files_written": sorted(files_written),
        "counts": {
            "entities": len(spec_doc["entities"]),
            "db_tables": len(schemas),
            "routes": len(spec_doc["routes"]),
            "confirmed_rules": len(confirmed_rules),
            "candidate_rules": len(candidate_rules),
            "models": len(exported_models),
            "legacy_bugs": len(legacy_bugs),
            "conformance_traces": len(all_traces),
            "gaps": len(spec_doc["gaps"]),
        },
    }
