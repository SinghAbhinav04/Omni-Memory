"""Context retrieval, evidence rendering, overflow cursors, and receipts.

Enforces Section 5.4 & Section 7 rules:
- Exact file, symbol, and shared-resource bindings first, plus exceptions,
  disputes, and active counterexamples.
- Remaining budget filled with lexical matches for rationale/observations.
- Drop unrelated results (never widen to unrelated recent memories).
- Never truncate negation or exceptions: if a mandatory rule exceeds the
  remaining character budget, return its ID with `expand_before_relying=True`
  and an explicit overflow cursor.
- Never render stale, unsupported, disputed, partial, or model-only results as
  currently established implementation behavior.
- Never start a JVM or scan the entire repository on a context pull.
"""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any, Optional

from . import config, dbschema, gitmeta, rank
from .store import Scope, V2Store, canonical_json, sha256_text


def render_evidence_summary(
    model_status: Optional[dict[str, Any]],
    trace_status: Optional[dict[str, Any]],
    *,
    claim_state: str,
    index_state: str,
    unresolved_writers: list[str],
    claim_kind: str = "rule",
    authority: str = "user_stated",
) -> tuple[str, bool]:
    """Return `(honest_rendering, establishes_impl_behavior)`.

    Implements the Section 5.4 rendering matrix strictly so false assurance is
    structurally impossible (H01, B-05, B-07).
    """
    if claim_state == "disputed":
        return ("Disputed interpretation — multiple versions conflict; resolve before relying.", False)
    if claim_state == "candidate":
        return ("Candidate / unconfirmed statement — not yet an accepted requirement.", False)
    if index_state in ("dirty", "partial", "unsupported"):
        suffix = f" (index={index_state})"
    else:
        suffix = ""
    if unresolved_writers:
        return (
            f"Incomplete writer coverage ({len(unresolved_writers)} unresolved){suffix}. Current model assurance suspended.",
            False,
        )

    m_verdict = (model_status or {}).get("verdict") if (model_status or {}).get("current") else None
    t_verdict = (trace_status or {}).get("verdict") if (trace_status or {}).get("current") else None
    t_synthetic = bool(((trace_status or {}).get("detail") or {}).get("synthetic", False))

    if t_verdict == "mismatch":
        return ("Implementation and model disagree (trace mismatch).", False)
    if t_verdict == "counterexample":
        if t_synthetic:
            return ("Synthetic fixture trace triggered a violation (not a live runtime observation).", False)
        return ("Observed violation with trace provenance and scope.", False)
    if m_verdict is None:
        # B-07: Unauthenticated inferred observations/reasons must NOT render as "Requirement recorded"!
        if authority == "inferred" and claim_kind != "rule":
            return (f"Unverified agent {claim_kind} (inferred){suffix}.", False)
        return (f"Requirement recorded. Current model unchecked{suffix}.", False)
    if m_verdict == "counterexample":
        return ("Model permits this sequence. Check these code bindings (unconfirmed in runtime).", False)
    if m_verdict in ("partial", "unknown", "error"):
        return (f"Model check incomplete ({m_verdict}){suffix}. Historical evidence shown separately.", False)
    if m_verdict == "complete":
        m_det = (model_status or {}).get("detail") or {}
        m_mode = m_det.get("coverage_mode", "full")
        if m_mode == "focused":
            omitted = m_det.get("omitted_actions") or []
            return (
                f"Focused model slice passed under declared bounds (omitted actions assumed inert: {', '.join(omitted) or 'none'}). Implementation unobserved.",
                False,
            )
        if m_det.get("model_origin") == "agent_proposed":
            return (
                "Agent-proposed model passed under declared bounds (not deterministically extracted from source). Implementation unobserved.",
                False,
            )
        if t_verdict == "fits" and not t_synthetic:
            cov = (trace_status or {}).get("coverage_note") or "sampled subset"
            return (f"Model passed. Observed executions fit ({cov}).", True)
        return ("Model passed under declared bounds. Implementation unobserved.", False)
    return ("Requirement recorded. Current model unchecked.", False)


def _load_claim_record(
    store: V2Store,
    scope: Scope,
    claim_id: str,
    version: int,
    state: str,
    pinned: int,
) -> dict[str, Any]:
    row = store.conn.execute(
        "SELECT * FROM claim WHERE id = ? AND version = ?",
        (claim_id, version),
    ).fetchone()
    if row is None:
        return {}
    conditions = json.loads(row["conditions_json"])
    predicate = json.loads(row["predicate_json"]) if row["predicate_json"] else None

    # Load supporting evidence
    ev_rows = store.conn.execute(
        "SELECT e.id, e.kind, e.origin, e.source_digest, e.excerpt, e.observed_at, s.relation "
        "FROM support s JOIN evidence e ON e.id = s.evidence_id "
        "WHERE s.claim_id = ? AND s.version = ? ORDER BY e.observed_at ASC",
        (claim_id, version),
    ).fetchall()
    evidence = [
        {
            "id": r["id"],
            "kind": r["kind"],
            "origin": r["origin"],
            "source_digest": r["source_digest"],
            "excerpt": r["excerpt"],
            "relation": r["relation"],
        }
        for r in ev_rows
    ]

    # Load bindings from dep table
    rule_key = f"rule:{claim_id}@{version}"
    dep_rows = store.conn.execute(
        "SELECT dependency, role, resolution, provenance FROM dep "
        "WHERE scope_id = ? AND dependent = ?",
        (scope.id, rule_key),
    ).fetchall()
    symbols: list[str] = []
    files: list[str] = []
    resources: list[str] = []
    unresolved_writers: list[str] = []
    for d in dep_rows:
        dep_key = d["dependency"]
        if dep_key.startswith("symbol:"):
            sym = dep_key.removeprefix("symbol:")
            symbols.append(sym)
            if "::" in sym:
                files.append(sym.split("::", 1)[0])
        elif dep_key.startswith("file:"):
            files.append(dep_key.removeprefix("file:"))
        elif dep_key.startswith("field:") or dep_key.startswith("resource:"):
            resources.append(dep_key)
        if d["resolution"] == "unknown" or d["role"] == "unresolved_writer":
            unresolved_writers.append(dep_key)

    # D-06: Only fall back to conditions["symbols"] when scope-local `dep` has NO symbol bindings
    # (so scope-local renames in `dep` win without mutating immutable `claim.conditions_json`!)
    if not symbols:
        for s in conditions.get("symbols") or []:
            if s not in symbols:
                symbols.append(s)
                if "::" in s:
                    fpart = s.split("::", 1)[0]
                    if fpart not in files:
                        files.append(fpart)

    # Audit #5 & C17: Check resource-level `unresolved_writer` edges across bound symbols AND transitive callees!
    if symbols:
        sym_keys = [f"symbol:{s}" for s in symbols]
        visited_s = set(sym_keys)
        q_s = list(sym_keys)
        while q_s:
            cur = q_s.pop(0)
            for cr in store.conn.execute(
                "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'calls'",
                (scope.id, cur),
            ).fetchall():
                callee = cr["dependency"]
                if callee.startswith("symbol:") and callee not in visited_s:
                    visited_s.add(callee)
                    sym_keys.append(callee)
                    q_s.append(callee)
        ph = ",".join("?" * len(sym_keys))
        r_rows = store.conn.execute(
            f"SELECT dependent, dependency FROM dep WHERE scope_id = ? "
            f"AND (dependent IN ({ph}) OR dependency IN ({ph}))",
            (scope.id, *sym_keys, *sym_keys),
        ).fetchall()
        shared_res = {
            ep for rr in r_rows for ep in (rr["dependent"], rr["dependency"])
            if ep.startswith(("field:", "resource:"))
        }
        for sr in sorted(shared_res):
            if sr not in resources:
                resources.append(sr)
        if shared_res:
            rph = ",".join("?" * len(shared_res))
            uw_rows = store.conn.execute(
                f"SELECT dependent, dependency FROM dep WHERE scope_id = ? "
                f"AND dependent IN ({rph}) AND (resolution = 'unknown' OR role = 'unresolved_writer')",
                (scope.id, *shared_res),
            ).fetchall()
            for uw in uw_rows:
                tag = f"{uw['dependency']}->{uw['dependent']}"
                if tag not in unresolved_writers:
                    unresolved_writers.append(tag)
            # RT03 & C-R8: Wildcard dynamic SQL / attr writers threaten SQL / attr claims in scope!
            if any(sr.startswith("field:sql.") for sr in shared_res):
                dyn_rows = store.conn.execute(
                    "SELECT dependent, dependency FROM dep WHERE scope_id = ? "
                    "AND dependent = 'field:sql.dynamic' AND (resolution = 'unknown' OR role = 'unresolved_writer')",
                    (scope.id,),
                ).fetchall()
                for duw in dyn_rows:
                    tag = f"{duw['dependency']}->{duw['dependent']}"
                    if tag not in unresolved_writers:
                        unresolved_writers.append(tag)
            if any(sr.startswith("field:attr.") for sr in shared_res):
                adyn_rows = store.conn.execute(
                    "SELECT dependent, dependency FROM dep WHERE scope_id = ? "
                    "AND dependent = 'field:attr.dynamic' AND (resolution = 'unknown' OR role = 'unresolved_writer')",
                    (scope.id,),
                ).fetchall()
                for aduw in adyn_rows:
                    tag = f"{aduw['dependency']}->{aduw['dependent']}"
                    if tag not in unresolved_writers:
                        unresolved_writers.append(tag)

    # Load current target + published result for model and trace stages
    stage_info: dict[str, Optional[dict[str, Any]]] = {"model": None, "trace": None}
    historical_witnesses: list[dict[str, Any]] = []
    for stage in ("model", "trace"):
        trow = store.conn.execute(
            "SELECT * FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ?",
            (scope.id, claim_id, version, stage),
        ).fetchone()
        if trow is not None:
            info: dict[str, Any] = {
                "stage": stage,
                "generation": trow["generation"],
                "input_key": trow["input_key"],
                "model_digest": trow["model_digest"],
                "published": trow["published"],
                "current": False,
                "verdict": None,
                "witness": None,
                "detail": None,
            }
            if trow["published"]:
                rrow = store.conn.execute(
                    "SELECT * FROM result WHERE id = ? AND input_key = ? AND stage = ?",
                    (trow["published"], trow["input_key"], stage),
                ).fetchone()
                if rrow is not None:
                    detail = json.loads(rrow["detail_json"])
                    witness = json.loads(rrow["witness_json"]) if rrow["witness_json"] else None
                    # C04: Never report `current: true` alongside unresolved writers!
                    info["current"] = (scope.index_state == "current" and not unresolved_writers)
                    info["verdict"] = rrow["verdict"]
                    info["detail"] = detail
                    info["witness"] = witness
                    info["coverage_note"] = detail.get("coverage_note")
                    info["created_at"] = rrow["created_at"]
            stage_info[stage] = info
            # Audit #6: Filter historical witnesses strictly by scope_id AND exact claim_id!
            if info["verdict"] != "counterexample" and trow["model_digest"]:
                hrows = store.conn.execute(
                    "SELECT id, verdict, manifest_json, witness_json, created_at FROM result "
                    "WHERE stage = ? AND verdict = 'counterexample' "
                    "AND manifest_json LIKE ? ORDER BY created_at DESC LIMIT 10",
                    (stage, f'%"{scope.id}"%'),
                ).fetchall()
                for hrow in hrows:
                    if not hrow["witness_json"]:
                        continue
                    try:
                        man = json.loads(hrow["manifest_json"])
                    except ValueError:
                        continue
                    if man.get("scope_id") == scope.id and man.get("claim_id") == claim_id:
                        historical_witnesses.append({
                            "result_id": hrow["id"],
                            "stage": stage,
                            "verdict": hrow["verdict"],
                            "historical": True,
                            "witness": json.loads(hrow["witness_json"]),
                        })
                        break

    # Load disputes / conflicts involving this claim
    crows = store.conn.execute(
        "SELECT * FROM conflict_pair WHERE scope_id = ? AND resolved = 0 "
        "AND ((claim_a = ? AND version_a = ?) OR (claim_b = ? AND version_b = ?))",
        (scope.id, claim_id, version, claim_id, version),
    ).fetchall()
    disputes = [dict(r) for r in crows]

    rendering, impl_established = render_evidence_summary(
        stage_info["model"],
        stage_info["trace"],
        claim_state=state,
        index_state=scope.index_state,
        unresolved_writers=unresolved_writers,
        claim_kind=row["kind"],
        authority=row["authority"],
    )

    witness = None
    if stage_info["model"] and stage_info["model"].get("witness"):
        witness = stage_info["model"]["witness"]
    elif stage_info["trace"] and stage_info["trace"].get("witness"):
        witness = stage_info["trace"]["witness"]

    return {
        "claim_id": claim_id,
        "version": version,
        "kind": row["kind"],
        "wording": row["wording"],
        "predicate": predicate,
        "scope": conditions.get("scope") or "",
        "exception": conditions.get("exception"),
        "conditions": conditions,
        "authority": row["authority"],
        "state": state,
        "pinned": bool(pinned),
        "prior_version": row["prior_version"],
        "created_at": row["created_at"],
        "symbols": sorted(set(symbols)),
        "files": sorted(set(files)),
        "resources": sorted(set(resources)),
        "evidence": evidence,
        "model_status": stage_info["model"],
        "trace_status": stage_info["trace"],
        "evidence_summary": rendering,
        "establishes_impl_behavior": impl_established,
        "witness": witness,
        "historical_witnesses": historical_witnesses[:1],
        "disputes": disputes,
        "unresolved_writers": unresolved_writers,
        "snapshot": scope.snapshot,
    }


def _find_related_keys(
    store: V2Store,
    scope: Scope,
    target_file: Optional[str],
    target_symbol: Optional[str],
) -> tuple[set[str], set[str], list[dict[str, Any]]]:
    """Traverse exact file, symbol, and shared-resource dependency edges.

    Returns `(direct_keys, resource_linked_keys, shared_writers)`.
    A writer to the same resource (e.g. SQL table or state field) links claims
    even without a direct call edge!
    """
    direct_keys: set[str] = set()
    if target_file:
        direct_keys.add(f"file:{target_file}")
        # D-09: Match enclosing directory bindings (`dir:payments` for `payments/charge.py`)!
        parts = target_file.split("/")[:-1]
        for i in range(1, len(parts) + 1):
            direct_keys.add("dir:" + "/".join(parts[:i]))
        # Include all symbols defined in target_file
        rows = store.conn.execute(
            "SELECT key FROM node WHERE scope_id = ? AND path = ?",
            (scope.id, target_file),
        ).fetchall()
        for r in rows:
            direct_keys.add(r["key"])
    if target_symbol:
        key = target_symbol if target_symbol.startswith("symbol:") else f"symbol:{target_symbol}"
        direct_keys.add(key)

    # C14: Transitive BFS over BOTH outgoing callees AND incoming callers (`role = 'calls'`)!
    resources: set[str] = set()
    expanded_actors: set[str] = set(direct_keys)
    if direct_keys:
        frontier = set(direct_keys)
        for _ in range(12):  # bounded depth prevents pathological cycles
            if not frontier:
                break
            ph = ",".join("?" * len(frontier))
            c_rows = store.conn.execute(
                f"SELECT dependent, dependency FROM dep WHERE scope_id = ? "
                f"AND role = 'calls' AND (dependent IN ({ph}) OR dependency IN ({ph}))",
                (scope.id, *frontier, *frontier),
            ).fetchall()
            nxt: set[str] = set()
            for cr in c_rows:
                for ep in (cr["dependent"], cr["dependency"]):
                    if ep not in expanded_actors:
                        expanded_actors.add(ep)
                        nxt.add(ep)
            frontier = nxt

    if expanded_actors:
        placeholders = ",".join("?" * len(expanded_actors))
        # Direct/called keys depend on resources, OR resources depend on writers
        dep_rows = store.conn.execute(
            f"SELECT dependent, dependency, role FROM dep WHERE scope_id = ? "
            f"AND (dependent IN ({placeholders}) OR dependency IN ({placeholders}))",
            (scope.id, *expanded_actors, *expanded_actors),
        ).fetchall()
        for r in dep_rows:
            for endpoint in (r["dependent"], r["dependency"]):
                if endpoint.startswith("field:") or endpoint.startswith("resource:"):
                    resources.add(endpoint)

    # RT6-C09 & RT7-C07: Bridge `field:attr.<Class>.<attr>` <-> `field:attr.*.<attr>` AND
    # `field:state.<NAME>` <-> `field:attr.*.<NAME>` / `field:state.<NAME>.*` so external attribute
    # mutators, module globals (`state.PENDING += 1`), and dict `.setdefault`/`.pop` link bidirectionally!
    for ep in list(resources):
        if ep.startswith("field:attr."):
            parts = ep.split(".")
            if len(parts) >= 3:
                attr_nm = parts[-1]
                if parts[1] == "*":
                    for cr in store.conn.execute(
                        "SELECT key FROM node WHERE scope_id = ? AND key LIKE ?",
                        (scope.id, f"field:attr.%.{attr_nm}"),
                    ).fetchall():
                        resources.add(cr["key"])
                    resources.add(f"field:state.{attr_nm}")
                else:
                    resources.add(f"field:attr.*.{attr_nm}")
                    resources.add(f"field:state.{attr_nm}")
        elif ep.startswith("field:state."):
            sparts = ep.split(".")
            if len(sparts) == 2:
                resources.add(f"field:attr.*.{sparts[1]}")
            elif len(sparts) == 3:
                if sparts[2] == "*":
                    for cr in store.conn.execute(
                        "SELECT key FROM node WHERE scope_id = ? AND key LIKE ?",
                        (scope.id, f"field:state.{sparts[1]}.%"),
                    ).fetchall():
                        resources.add(cr["key"])
                else:
                    resources.add(f"field:state.{sparts[1]}.*")

    resource_linked_keys: set[str] = set(resources) | (expanded_actors - direct_keys)
    shared_writers: list[dict[str, Any]] = []
    if resources:
        placeholders = ",".join("?" * len(resources))
        w_rows = store.conn.execute(
            f"SELECT dependent, dependency, role, resolution, provenance FROM dep "
            f"WHERE scope_id = ? AND (dependent IN ({placeholders}) OR dependency IN ({placeholders}))",
            (scope.id, *resources, *resources),
        ).fetchall()
        for r in w_rows:
            for ep in (r["dependent"], r["dependency"]):
                resource_linked_keys.add(ep)
                if ep.startswith("symbol:") and "::" in ep:
                    resource_linked_keys.add(f"file:{ep.removeprefix('symbol:').split('::', 1)[0]}")
            if r["role"] in ("writes", "mutates", "unresolved_writer", "reads"):
                shared_writers.append({
                    "resource": r["dependent"] if r["dependent"].startswith(("field:", "resource:")) else r["dependency"],
                    "actor": r["dependency"] if r["dependent"].startswith(("field:", "resource:")) else r["dependent"],
                    "role": r["role"],
                    "resolution": r["resolution"],
                    "provenance": r["provenance"],
                })

    return direct_keys, resource_linked_keys, shared_writers


def _extract_custom_conditions(item: dict[str, Any]) -> dict[str, Any]:
    """Preserve non-empty custom activation/condition metadata (e.g. `extra`, `activation_scope`, `reason`) in compact items."""
    raw = item.get("conditions")
    if not isinstance(raw, dict):
        return {}
    out: dict[str, Any] = {}
    if isinstance(raw.get("extra"), dict) and raw["extra"]:
        out.update(raw["extra"])
    elif raw.get("extra") not in (None, "", [], {}):
        out["extra"] = raw["extra"]
    for k in ("activation_scope", "reason", "distinguishing_case"):
        v = raw.get(k)
        if v not in (None, "", [], {}):
            out[k] = v
    return out


def _compact_item(item: dict[str, Any], *, expand_required: bool = False) -> dict[str, Any]:
    """Never truncate negation, exceptions, or activation conditions. If over budget, emit compact pointer (D4-09)."""
    custom_conds = _extract_custom_conditions(item)
    if expand_required:
        out_c: dict[str, Any] = {
            "claim_id": item["claim_id"],
            "version": item["version"],
            "kind": item["kind"],
            "authority": item["authority"],
            "state": item["state"],
            "pinned": item["pinned"],
            "expand_before_relying": True,
            "has_exception": bool(item.get("exception")),
            "has_conditions": bool(custom_conds),
            "has_witness": bool(item.get("witness")),
            "disputes_count": len(item.get("disputes") or []),
            "notice": "Mandatory rule exceeds context budget; run `omni-memory context --claim "
            f"{item['claim_id']} --json` before relying.",
            "evidence_summary": item["evidence_summary"],
            "snapshot": item["snapshot"],
        }
        if isinstance(item.get("witness"), dict):
            w = item["witness"]
            steps = [str(s.get("action") or "") for s in (w.get("steps") or []) if isinstance(s, dict) and s.get("action")]
            out_c["witness_summary"] = {
                "violated_property": w.get("violated_property") or w.get("property"),
                "actions": steps[:6],
            }
        return out_c
    slim_ev = [
        {k: ev[k] for k in ("id", "kind", "origin", "excerpt") if k in ev and ev[k] is not None}
        for ev in (item.get("evidence") or [])[:2]
        if isinstance(ev, dict)
    ]
    out: dict[str, Any] = {
        "claim_id": item["claim_id"],
        "version": item["version"],
        "kind": item["kind"],
        "wording": item["wording"],
        "scope": item["scope"],
        "exception": item["exception"],
        "authority": item["authority"],
        "state": item["state"],
        "pinned": item["pinned"],
        "symbols": item["symbols"],
        "files": item["files"],
        "evidence": slim_ev,
        "model_status": _slim_stage(item["model_status"]),
        "trace_status": _slim_stage(item["trace_status"]),
        "evidence_summary": item["evidence_summary"],
        "establishes_impl_behavior": item["establishes_impl_behavior"],
        "witness": item["witness"],
        "disputes": item["disputes"],
        "unresolved_writers": item["unresolved_writers"],
        "snapshot": item["snapshot"],
    }
    if custom_conds:
        out["conditions"] = custom_conds
    return out


def _slim_stage(st: Optional[dict[str, Any]]) -> Optional[dict[str, Any]]:
    if not st:
        return None
    det = st.get("detail") or {}
    out = {
        "stage": st["stage"],
        "generation": st["generation"],
        "current": st["current"],
        "verdict": st["verdict"],
        "model_digest": st["model_digest"],
    }
    if det.get("coverage_mode"):
        out["coverage_mode"] = det["coverage_mode"]
    return out


def _applicable_signature(
    items: list[dict[str, Any]],
    shared_writers: list[dict[str, Any]],
) -> str:
    """Digest over all applicable obligations, verdicts, dispute identities, and shared writers (Req 8 / D-R6-09)."""
    sig_doc = {
        "items": sorted(
            (
                it["claim_id"],
                int(it["version"]),
                it["state"],
                (it.get("model_status") or {}).get("published") if isinstance(it.get("model_status"), dict) else None,
                (it.get("trace_status") or {}).get("published") if isinstance(it.get("trace_status"), dict) else None,
                tuple(
                    sorted(
                        (
                            str(d.get("claim_a") or ""),
                            int(d.get("version_a") or 0),
                            str(d.get("claim_b") or ""),
                            int(d.get("version_b") or 0),
                            str(d.get("reason") or ""),
                        )
                        for d in (it.get("disputes") or [])
                        if isinstance(d, dict)
                    )
                ),
                tuple(sorted(it.get("unresolved_writers") or [])),
            )
            for it in items
        ),
        "writers": sorted(
            (w.get("resource"), w.get("actor"), w.get("role"), w.get("resolution"))
            for w in shared_writers
        ),
    }
    return sha256_text(canonical_json(sig_doc))


def _input_digests_for_receipt(
    store: V2Store,
    scope: Scope,
    items: list[dict[str, Any]],
    target_file: Optional[str],
    repo_root: Optional[Path],
) -> dict[str, str]:
    files: set[str] = set()
    if target_file:
        files.add(target_file)
    for it in items:
        for f in it.get("files") or []:
            files.add(f)
    digests: dict[str, str] = {}
    if repo_root:
        for f in sorted(files):
            p = repo_root / f
            digests[f] = gitmeta.file_sha256(p) if p.is_file() else "MISSING"
    else:
        for f in sorted(files):
            node = store.get_node(scope.id, f"file:{f}")
            digests[f] = node["digest"] if node else "UNINDEXED"
    return digests


def query_context(
    store: V2Store,
    scope: Scope,
    *,
    repo_root: Optional[Path] = None,
    file_path: Optional[str] = None,
    symbol: Optional[str] = None,
    query: Optional[str] = None,
    budget_chars: int = config.DEFAULT_CONTEXT_CHARS,
    max_items: int = 5,
) -> dict[str, Any]:
    """Select applicable obligations, exceptions, disputes, witnesses, and rationale."""
    norm_file = gitmeta.normalize_rel_path(file_path, repo_root) if (file_path and repo_root) else file_path
    norm_symbol = symbol.strip() if symbol else None
    if norm_symbol and "::" in norm_symbol and repo_root:
        fp, qn = norm_symbol.split("::", 1)
        nfp = gitmeta.normalize_rel_path(fp, repo_root)
        if nfp:
            norm_symbol = f"{nfp}::{qn}"

    direct_keys, resource_keys, shared_writers = _find_related_keys(store, scope, norm_file, norm_symbol)

    def _rule_keys_for_deps(keys: set[str]) -> set[tuple[str, int]]:
        if not keys:
            return set()
        ph = ",".join("?" * len(keys))
        r_rows = store.conn.execute(
            f"SELECT DISTINCT dependent FROM dep WHERE scope_id = ? "
            f"AND dependency IN ({ph}) AND dependent LIKE 'rule:%'",
            (scope.id, *keys),
        ).fetchall()
        out: set[tuple[str, int]] = set()
        for rr in r_rows:
            dep_k = rr["dependent"].removeprefix("rule:")
            if "@" in dep_k:
                cid, vs = dep_k.rsplit("@", 1)
                try:
                    out.add((cid, int(vs)))
                except ValueError:
                    pass
        return out

    direct_pairs = _rule_keys_for_deps(direct_keys)
    resource_pairs = _rule_keys_for_deps(resource_keys) - direct_pairs

    def _load_active_pairs(pairs: set[tuple[str, int]], tier: str) -> list[dict[str, Any]]:
        if not pairs:
            return []
        loaded_list: list[dict[str, Any]] = []
        for cid, ver in sorted(pairs):
            arow = store.conn.execute(
                "SELECT state, pinned FROM active WHERE scope_id = ? AND claim_id = ? AND version = ? "
                "AND state IN ('active','disputed','candidate')",
                (scope.id, cid, ver),
            ).fetchone()
            if arow is None:
                continue
            item = _load_claim_record(store, scope, cid, ver, arow["state"], int(arow["pinned"]))
            if item:
                item["_match_tier"] = tier
                loaded_list.append(item)
        return loaded_list

    # Tier 1 & Tier 2: O(bound claims) via reverse_dep index — avoids O(N) full scan on 1,000+ claims!
    direct_hits: list[dict[str, Any]] = _load_active_pairs(direct_pairs, "direct")
    resource_hits: list[dict[str, Any]] = _load_active_pairs(resource_pairs, "resource")
    already_seen = {(it["claim_id"], it["version"]) for it in direct_hits + resource_hits}

    # D-02 (incl. Probe 7.3): Tier 2.5 — Repo-wide unanchored mandatory rules AND `pinned=1`
    # legacy/candidate claims MUST be visible even on file-focused `context --file X` and `PreToolUse` hooks!
    global_mandatory_hits: list[dict[str, Any]] = []
    if norm_file or norm_symbol:
        gm_rows = store.conn.execute(
            "SELECT a.claim_id, a.version, a.state, a.pinned, c.conditions_json "
            "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
            "WHERE a.scope_id = ? "
            "AND ("
            "  (a.state IN ('active','disputed') AND c.kind = 'rule' AND c.authority IN ('user_stated','project_contract')) "
            "  OR (a.pinned = 1 AND a.state IN ('active','disputed','candidate'))"
            ") "
            "AND NOT EXISTS ("
            "  SELECT 1 FROM dep d WHERE d.scope_id = a.scope_id "
            "  AND d.dependent = ('rule:' || a.claim_id || '@' || a.version) "
            "  AND d.role IN ('binds','binds_file','binds_resource','model_action')"
            ") "
            "ORDER BY a.pinned DESC, a.claim_id ASC, a.version DESC",
            (scope.id,),
        ).fetchall()
        for gr in gm_rows:
            pair = (gr["claim_id"], int(gr["version"]))
            if pair in already_seen:
                continue
            cond = json.loads(gr["conditions_json"])
            if (cond.get("symbols") or []) or (cond.get("files") or []):
                continue
            full = _load_claim_record(store, scope, gr["claim_id"], int(gr["version"]), gr["state"], int(gr["pinned"]))
            if full:
                full["_match_tier"] = "global"
                global_mandatory_hits.append(full)
                already_seen.add(pair)

    def _priority_key(it: dict[str, Any]) -> tuple:
        # D4-02, B4-LC-07 & D-R5-08: Rank BOTH model AND trace counterexamples/mismatches first,
        # then authenticated pinned/user_stated rules & real disputes ahead of inferred spam,
        # while preserving lexical relevance score (`-_lexical_score`) within equal priority tiers!
        m_verd = (it.get("model_status") or {}).get("verdict")
        t_verd = (it.get("trace_status") or {}).get("verdict")
        is_violation = 0 if (m_verd == "counterexample" or t_verd in ("counterexample", "mismatch")) else 1
        is_auth_user = 0 if (it["pinned"] or it["authority"] in ("user_stated", "project_contract", "legacy")) else 1
        is_rule = 0 if it["kind"] == "rule" else 1
        is_disputed = 0 if (it["state"] == "disputed" or it["disputes"]) else 1
        is_pinned = 0 if it["pinned"] else 1
        lex_neg = -float(it.get("_lexical_score") or 0.0)
        tier_rank = {"direct": 0, "resource": 1, "global": 2, "lexical": 3, "scope": 3}.get(
            it.get("_match_tier") or "scope", 3
        )
        return (is_violation, is_auth_user, is_rule, is_disputed, is_pinned, lex_neg, tier_rank, it["claim_id"], -it["version"])

    # Tier 3 (D4-01): ALWAYS run lexical search when `query` is given (even when direct_hits >= max_items!)
    # so matching unanchored reasons/observations are never silently dropped from pagination!
    lexical_hits: list[dict[str, Any]] = []
    need_lexical = bool(query) or (not norm_file and not norm_symbol)
    if need_lexical:
        if query and (norm_file or norm_symbol):
            light_rows = store.conn.execute(
                "SELECT a.claim_id, a.version, a.state, a.pinned, c.kind, c.wording, c.conditions_json "
                "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
                "WHERE a.scope_id = ? AND a.state IN ('active','disputed','candidate') "
                "AND NOT EXISTS ("
                "  SELECT 1 FROM dep d WHERE d.scope_id = a.scope_id "
                "  AND d.dependent = ('rule:' || a.claim_id || '@' || a.version) "
                "  AND d.role IN ('binds','binds_file','model_action')"
                ") "
                "ORDER BY a.pinned DESC, a.claim_id ASC, a.version DESC",
                (scope.id,),
            ).fetchall()
        else:
            light_rows = store.conn.execute(
                "SELECT a.claim_id, a.version, a.state, a.pinned, c.kind, c.wording, c.conditions_json "
                "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
                "WHERE a.scope_id = ? AND a.state IN ('active','disputed','candidate') "
                "ORDER BY a.pinned DESC, a.claim_id ASC, a.version DESC",
                (scope.id,),
            ).fetchall()
        light_candidates: list[dict[str, Any]] = []
        for lr in light_rows:
            pair = (lr["claim_id"], int(lr["version"]))
            if pair in already_seen:
                continue
            cond = json.loads(lr["conditions_json"])
            syms = cond.get("symbols") or []
            files_list = list(cond.get("files") or [])
            for s in syms:
                if "::" in s:
                    files_list.append(s.split("::", 1)[0])
            light_candidates.append({
                "claim_id": lr["claim_id"],
                "version": int(lr["version"]),
                "state": lr["state"],
                "pinned": int(lr["pinned"]),
                "kind": lr["kind"],
                "wording": lr["wording"],
                "scope": cond.get("scope") or "",
                "exception": cond.get("exception"),
                "symbols": syms,
                "files": files_list,
            })

        if query and light_candidates:
            if norm_file or norm_symbol:
                unanchored = [
                    c for c in light_candidates
                    if not c["symbols"] and not c["files"]
                ]
                scored = rank.rank_lexical(unanchored, query)
            else:
                scored = rank.rank_lexical(light_candidates, query)
            for score, cand in scored:
                full = _load_claim_record(store, scope, cand["claim_id"], cand["version"], cand["state"], cand["pinned"])
                if full:
                    full["_match_tier"] = "lexical"
                    full["_lexical_score"] = round(score, 4)
                    lexical_hits.append(full)
        elif not norm_file and not norm_symbol and not query:
            for cand in light_candidates:
                full = _load_claim_record(store, scope, cand["claim_id"], cand["version"], cand["state"], cand["pinned"])
                if full:
                    full["_match_tier"] = "scope"
                    lexical_hits.append(full)

    # D4-02: Sort the unified candidate pool by priority (with tier as tie-breaker) so low-priority
    # inferred observations on a file can NEVER starve resource counterexamples or pinned founder rules!
    ordered = direct_hits + resource_hits + global_mandatory_hits + lexical_hits
    ordered.sort(key=_priority_key)

    # Apply budget and max_items with mandatory overflow cursor (D-08: never double-count or silently drop!)
    selected: list[dict[str, Any]] = []
    selected_full: list[dict[str, Any]] = []
    overflow: list[dict[str, Any]] = []
    used_chars = 0

    for idx, it in enumerate(ordered):
        is_mandatory = (
            it["pinned"]
            or (
                it.get("_match_tier") in ("direct", "resource", "global")
                and it["kind"] == "rule"
                and it["state"] in ("active", "disputed")
            )
            or (it.get("model_status") or {}).get("verdict") == "counterexample"
            or it["state"] == "disputed"
        )
        compact_full = _compact_item(it, expand_required=False)
        cost = len(canonical_json(compact_full)) + (1 if selected else 2)
        if len(selected) >= max_items:
            overflow.append(it)
            continue
        if used_chars + cost > budget_chars:
            compact_ptr = _compact_item(it, expand_required=True)
            ptr_cost = len(canonical_json(compact_ptr)) + (1 if selected else 2)
            if is_mandatory and (not selected or used_chars + ptr_cost <= budget_chars):
                # Never truncate negation, exceptions, or activation conditions: emit compact
                # expand-before-relying pointer AND include in overflow for `--cursor`!
                selected.append(compact_ptr)
                selected_full.append(it)
                overflow.append(it)
                used_chars += ptr_cost
            else:
                overflow.append(it)
            continue
        selected.append(compact_full)
        selected_full.append(it)
        used_chars += cost

    cursor_token = None
    head_sha = gitmeta.probe_repo(repo_root).head if repo_root else ""
    input_digests = _input_digests_for_receipt(store, scope, selected_full + overflow, norm_file, repo_root)
    app_sig = _applicable_signature(ordered, shared_writers)
    if overflow:
        max_ver_by_claim: dict[str, int] = {}
        for it in ordered:
            cid_k = it["claim_id"]
            max_ver_by_claim[cid_k] = max(max_ver_by_claim.get(cid_k, 0), int(it["version"]))
        cursor_token = store.put_receipt(
            scope.id,
            "cursor",
            {
                "snapshot": scope.snapshot,
                "head": head_sha,
                "file": norm_file,
                "symbol": norm_symbol,
                "query": query,
                "applicable_signature": app_sig,
                "max_ver_by_claim": max_ver_by_claim,
                "file_digests": input_digests,
                "remaining": [
                    {"claim_id": it["claim_id"], "version": it["version"], "state": it["state"], "pinned": int(it["pinned"])}
                    for it in overflow
                ],
                "budget_chars": budget_chars,
                "max_items": max_items,
            },
        )

    # Identify source-backed pointers for the active file even when no claims exist yet (H08!)
    source_pointers: list[dict[str, Any]] = []
    if norm_file:
        f_rows = store.conn.execute(
            "SELECT key, digest, path, facts_json FROM node WHERE scope_id = ? AND path = ? ORDER BY key",
            (scope.id, norm_file),
        ).fetchall()
        for r in f_rows[:20]:
            facts = json.loads(r["facts_json"])
            source_pointers.append({
                "key": r["key"],
                "path": r["path"],
                "digest": r["digest"],
                "kind": facts.get("kind"),
                "line_start": facts.get("line_start"),
                "line_end": facts.get("line_end"),
                "file_role": facts.get("file_role"),
            })

    # Coverage gaps & modeling requests
    gaps: list[str] = []
    if scope.index_state != "current":
        gaps.append(f"index_state:{scope.index_state}")
    unresolved_edges = [w for w in shared_writers if w.get("resolution") == "unknown"]
    for uw in unresolved_edges:
        gaps.append(f"unresolved_writer:{uw['actor']}->{uw['resource']}")
    # D4-04: Surface dangling/moved symbol bindings whose symbol node disappeared!
    for it in ordered:
        rk = f"rule:{it['claim_id']}@{it['version']}"
        drows = store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? "
            "AND role = 'binds' AND resolution = 'unknown' AND dependency LIKE 'symbol:%'",
            (scope.id, rk),
        ).fetchall()
        for dr in drows:
            g = f"dangling_symbol_binding:{dr['dependency']}"
            if g not in gaps:
                gaps.append(g)
    modeling_requests = [
        {"claim_id": it["claim_id"], "version": it["version"], "wording": it["wording"]}
        for it in ordered
        if (it.get("conditions") or {}).get("modeling_requested") and not (it.get("model_status") or {}).get("published")
    ]

    # DB Schema & code-vs-schema drift for any SQL tables in the focus neighborhood (SQLite/Postgres/Supabase)
    focus_sql_tables: set[str] = set()
    for rk in resource_keys:
        if rk.startswith("field:sql.") and rk != "field:sql.dynamic":
            tbl_part = rk.removeprefix("field:sql.")
            if tbl_part.count(".") <= 1:
                focus_sql_tables.add(tbl_part)
    for w in shared_writers:
        res_w = str(w.get("resource") or "")
        if res_w.startswith("field:sql.") and res_w != "field:sql.dynamic":
            focus_sql_tables.add(res_w.removeprefix("field:sql."))
    if norm_file and norm_file.lower().endswith(".sql"):
        for dr in store.conn.execute(
            "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? AND role = 'defines_schema'",
            (scope.id, f"file:{norm_file}"),
        ).fetchall():
            if dr["dependency"].startswith("field:sql."):
                focus_sql_tables.add(dr["dependency"].removeprefix("field:sql."))

    db_schema_map = dbschema.load_scope_schemas(store, scope.id, tables=focus_sql_tables) if focus_sql_tables else {}
    db_schema_summaries = [dbschema.summarize_table_schema(db_schema_map[t]) for t in sorted(db_schema_map)]
    schema_drift = dbschema.detect_schema_drift(store, scope.id, tables=set(db_schema_map.keys())) if db_schema_map else []
    for d in schema_drift:
        g_drift = f"schema_drift:{d['kind']}:{d['table']}:{d['detail']}"
        if g_drift not in gaps:
            gaps.append(g_drift)

    # Issue an opaque session-scoped receipt referencing actual selected items, applicable signature, & input digests
    rcpt_digests = _input_digests_for_receipt(store, scope, selected_full, norm_file, repo_root)
    receipt_payload = {
        "scope_id": scope.id,
        "worktree": scope.worktree,
        "ref": scope.ref,
        "head": head_sha,
        "snapshot": scope.snapshot,
        "index_state": scope.index_state,
        "file": norm_file,
        "symbol": norm_symbol,
        "query": query,
        "applicable_signature": app_sig,
        "claim_versions": [
            {
                "claim_id": it["claim_id"],
                "version": it["version"],
                "state": it["state"],
                "model_published": (it.get("model_status") or {}).get("published") if isinstance(it.get("model_status"), dict) else None,
                "trace_published": (it.get("trace_status") or {}).get("published") if isinstance(it.get("trace_status"), dict) else None,
            }
            for it in selected_full
        ],
        "file_digests": rcpt_digests,
    }
    receipt_token = store.put_receipt(scope.id, "receipt", receipt_payload)

    res_out: dict[str, Any] = {
        "items": selected,
        "total_matched": len(ordered),
        "overflow_count": len(overflow),
        "cursor": cursor_token,
        "receipt": receipt_token,
        "focus": {"file": norm_file, "symbol": norm_symbol, "query": query},
        "source_pointers": source_pointers,
        "shared_writers": shared_writers[:20],
        "modeling_requests": modeling_requests[:5],
        "gaps": gaps,
        "budget": {"limit_chars": budget_chars, "used_chars": used_chars},
    }
    if db_schema_summaries:
        res_out["db_schema"] = db_schema_summaries
    if schema_drift:
        res_out["schema_drift"] = schema_drift
    return res_out


def resume_cursor(
    store: V2Store,
    scope: Scope,
    cursor_token: str,
    *,
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Resume an overflow cursor on the same snapshot or report staleness."""
    rec = store.get_receipt(cursor_token, kind="cursor")
    if rec is None or rec["scope_id"] != scope.id:
        return {"valid": False, "reason": "cursor_expired_or_unknown", "items": [], "overflow_count": 0, "cursor": None}
    payload = rec["payload"]
    stale = False
    stale_reason = "snapshot_changed_pull_fresh_context"
    # C-R1: Unconditionally check snapshot drift (catches brand-new untracked writers reconciled into scope.snapshot!)
    if payload.get("snapshot") and payload["snapshot"] != scope.snapshot:
        stale = True
    if not stale and repo_root is not None and isinstance(payload.get("file_digests"), dict):
        for rel, old_dig in payload["file_digests"].items():
            p = repo_root / rel
            cur_dig = gitmeta.file_sha256(p) if p.is_file() else "MISSING"
            if cur_dig != old_dig:
                stale = True
                break
        cur_head = gitmeta.probe_repo(repo_root).head
        if payload.get("head") and cur_head and payload.get("head") != cur_head:
            stale = True

    # D-08, D4-05 & C4-16: Recompute live `applicable_signature` for the same focus so newly added
    # critical rules OR Page-1 updates invalidate the cursor instead of being silently skipped!
    if not stale and payload.get("applicable_signature"):
        cur_check = query_context(
            store,
            scope,
            repo_root=repo_root,
            file_path=payload.get("file"),
            symbol=payload.get("symbol"),
            query=payload.get("query"),
            budget_chars=int(payload.get("budget_chars", config.DEFAULT_CONTEXT_CHARS)),
            max_items=int(payload.get("max_items", 5)),
        )
        cur_rec = store.get_receipt(cur_check["receipt"], kind="receipt")
        cur_sig = cur_rec["payload"].get("applicable_signature") if cur_rec else None
        if cur_sig and cur_sig != payload["applicable_signature"]:
            stale = True
            stale_reason = "obligations_changed_pull_fresh_context"

    if not stale:
        # D-R6-01: Compare against `max_ver_by_claim` (highest version already present at cursor creation time!)
        # instead of `entry["version"]` so an already-existing disputed `v2` alongside `v1 (active)` NEVER
        # permanently deadlocks cursor pagination!
        max_seen_map = payload.get("max_ver_by_claim") or {}
        for entry in payload.get("remaining") or []:
            baseline_ver = int(max_seen_map.get(entry["claim_id"], entry["version"]))
            newer = store.conn.execute(
                "SELECT 1 FROM active WHERE scope_id = ? AND claim_id = ? AND version > ? "
                "AND state IN ('active','disputed','candidate') LIMIT 1",
                (scope.id, entry["claim_id"], baseline_ver),
            ).fetchone()
            if newer is not None:
                stale = True
                stale_reason = "obligations_changed_pull_fresh_context"
                break

    if stale:
        return {
            "valid": False,
            "reason": stale_reason,
            "expected_snapshot": payload["snapshot"],
            "current_snapshot": scope.snapshot,
            "items": [],
            "overflow_count": len(payload["remaining"]),
            "cursor": None,
        }
    remaining = payload["remaining"]
    max_items = int(payload.get("max_items", 5))
    budget_chars = int(payload.get("budget_chars", config.DEFAULT_CONTEXT_CHARS))
    items: list[dict[str, Any]] = []
    rest: list[dict[str, Any]] = []
    used_chars = 0
    for idx_e, entry in enumerate(remaining):
        # D-08: Re-query live `active` state so retired claims are NEVER resurrected by a cursor!
        arow = store.conn.execute(
            "SELECT state, pinned FROM active WHERE scope_id = ? AND claim_id = ? AND version = ? "
            "AND state IN ('active','disputed','candidate')",
            (scope.id, entry["claim_id"], int(entry["version"])),
        ).fetchone()
        if arow is None:
            continue
        full = _load_claim_record(
            store, scope, entry["claim_id"], int(entry["version"]), arow["state"], int(arow["pinned"])
        )
        if not full:
            continue
        compact = _compact_item(full, expand_required=False)
        cost = len(canonical_json(compact))
        if len(items) >= max_items or (items and used_chars + cost > budget_chars):
            rest.extend(remaining[idx_e:])
            break
        # Explicit cursor resumption always delivers at least the first item in full (never loops expand_before_relying!)
        items.append(compact)
        used_chars += cost
    next_cursor = None
    if rest:
        next_cursor = store.put_receipt(
            scope.id,
            "cursor",
            {**payload, "remaining": rest},
        )
    return {
        "valid": True,
        "items": items,
        "overflow_count": len(rest),
        "cursor": next_cursor,
        "snapshot": scope.snapshot,
        "budget": {"limit_chars": budget_chars, "used_chars": used_chars},
    }


def revalidate_receipt(
    store: V2Store,
    scope: Scope,
    receipt_token: str,
    *,
    repo_root: Optional[Path] = None,
) -> dict[str, Any]:
    """Revalidate a previously issued receipt before applying a consequential edit (Req 5 & 8).

    Reconciles working-tree / committed drift first, then verifies file bytes,
    HEAD, claim states, model/trace evidence, AND the full applicable set
    (catching newly added rules, bindings, writers, traces, or conflicts!).
    """
    rec = store.get_receipt(receipt_token, kind="receipt")
    if rec is None:
        return {"valid": False, "reason": "receipt_expired_or_unknown", "mismatches": ["receipt_not_found"]}
    if rec["scope_id"] != scope.id:
        return {"valid": False, "reason": "scope_mismatch", "mismatches": ["different_scope"]}
    payload = rec["payload"]
    mismatches: list[str] = []

    if repo_root is not None:
        from . import worker as worker_mod
        rec_res = worker_mod.reconcile_scope_freshness(store, scope, repo_root)
        scope = store.get_scope(scope.id) or scope
        if rec_res.get("drifted_paths"):
            for dp in rec_res["drifted_paths"]:
                mismatches.append(f"repo_drifted:{dp}")

    # D-R6-09: Detect `index_state` degradation (`current -> partial` / `dirty` / `unsupported`)!
    if payload.get("index_state") and payload["index_state"] != scope.index_state:
        mismatches.append(f"index_state_changed:{payload['index_state']}->{scope.index_state}")

    # Check live file bytes (catches successive dirty edits!)
    if repo_root:
        for rel, old_digest in (payload.get("file_digests") or {}).items():
            p = repo_root / rel
            cur_digest = gitmeta.file_sha256(p) if p.is_file() else "MISSING"
            if cur_digest != old_digest:
                mismatches.append(f"file_changed:{rel}")
        cur_head = gitmeta.probe_repo(repo_root).head
        if payload.get("head") and cur_head and payload.get("head") != cur_head:
            mismatches.append("head_changed")
    elif payload.get("snapshot") != scope.snapshot:
        mismatches.append("snapshot_changed")

    # Check active claim versions and published model/trace pointers
    for cv in payload.get("claim_versions") or []:
        row = store.conn.execute(
            "SELECT version, state FROM active WHERE scope_id = ? AND claim_id = ? AND version = ?",
            (scope.id, cv["claim_id"], cv["version"]),
        ).fetchone()
        if row is None or row["state"] != cv["state"]:
            mismatches.append(f"claim_state_changed:{cv['claim_id']}@{cv['version']}")
        for stage, key_name in (("model", "model_published"), ("trace", "trace_published")):
            if key_name in cv:
                trow = store.conn.execute(
                    "SELECT published FROM target WHERE scope_id = ? AND claim_id = ? AND version = ? AND stage = ?",
                    (scope.id, cv["claim_id"], cv["version"], stage),
                ).fetchone()
                cur_pub = trow["published"] if trow else None
                if cur_pub != cv.get(key_name):
                    mismatches.append(f"{stage}_evidence_changed:{cv['claim_id']}@{cv['version']}")

    # Req 8: Recompute live applicable signature to detect new rules, new writers, new traces, or new conflicts!
    if payload.get("applicable_signature"):
        live_ctx = query_context(
            store,
            scope,
            repo_root=repo_root,
            file_path=payload.get("file"),
            symbol=payload.get("symbol"),
            query=payload.get("query"),
        )
        live_rec = store.get_receipt(live_ctx["receipt"], kind="receipt")
        live_sig = live_rec["payload"].get("applicable_signature") if live_rec else None
        if live_sig != payload["applicable_signature"]:
            mismatches.append("applicable_obligations_or_writers_changed")

    return {
        "valid": len(mismatches) == 0,
        "receipt": receipt_token,
        "snapshot": scope.snapshot,
        "expected_snapshot": payload.get("snapshot"),
        "mismatches": list(dict.fromkeys(mismatches)),
        "action": "proceed" if not mismatches else "pull_fresh_context",
    }


def get_claim_detail(store: V2Store, scope: Scope, claim_id: str) -> Optional[dict[str, Any]]:
    """Return full detail for `context --claim ID --json`, including readable TLA+ and config (B-R5-10)."""
    rows = store.conn.execute(
        "SELECT a.version, a.state, a.pinned, c.authority FROM active a "
        "JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
        "WHERE a.scope_id = ? AND a.claim_id = ? "
        "ORDER BY CASE a.state WHEN 'active' THEN 0 ELSE 1 END, "
        "a.pinned DESC, "
        "CASE c.authority WHEN 'user_stated' THEN 0 WHEN 'project_contract' THEN 0 WHEN 'legacy' THEN 1 ELSE 2 END, "
        "CASE a.state WHEN 'candidate' THEN 0 WHEN 'disputed' THEN 1 ELSE 2 END, "
        "a.version DESC",
        (scope.id, claim_id),
    ).fetchall()
    if not rows:
        return None
    primary = rows[0]
    detail = _load_claim_record(
        store, scope, claim_id, int(primary["version"]), primary["state"], int(primary["pinned"])
    )
    detail["all_versions"] = [
        {"version": int(r["version"]), "state": r["state"], "pinned": bool(r["pinned"])}
        for r in rows
    ]
    # Include readable TLA+ and configuration if a model is linked
    model_digest = (detail.get("model_status") or {}).get("model_digest")
    if model_digest:
        mrow = store.conn.execute("SELECT * FROM model WHERE digest = ?", (model_digest,)).fetchone()
        if mrow is not None:
            ir = json.loads(mrow["ir_json"])
            detail["model_ir"] = ir
            detail["model_bounds"] = json.loads(mrow["bounds_json"])
            try:
                from . import model as model_mod, tla
                detail["modeling_brief"] = model_mod.build_modeling_brief(
                    ir,
                    claim_wording=detail.get("wording", ""),
                    claim_scope=detail.get("scope", ""),
                    claim_exception=detail.get("exception"),
                    unresolved_writers=detail.get("unresolved_writers") or [],
                )
                compiled = tla.compile_ir(ir)
                detail["tla_source"] = compiled.tla_source
                detail["tla_cfg"] = compiled.cfg_source
                detail["source_map"] = compiled.source_map
            except Exception:
                pass
    return detail


def export_scope_claims(store: V2Store, scope: Scope) -> dict[str, Any]:
    """Export scoped claims excluding raw prompts for rollback/portability (Section 9)."""
    rows = store.conn.execute(
        "SELECT claim_id, version, state, pinned FROM active WHERE scope_id = ? "
        "ORDER BY claim_id ASC, version ASC",
        (scope.id,),
    ).fetchall()
    claims = []
    for r in rows:
        full = _load_claim_record(
            store, scope, r["claim_id"], int(r["version"]), r["state"], int(r["pinned"])
        )
        if full:
            # Strip any excerpt longer than 240 chars and never include raw prompts
            full["evidence"] = [
                {k: v for k, v in ev.items() if k != "raw_prompt"}
                for ev in full["evidence"]
            ]
            claims.append(full)
    return {
        "scope": {
            "id": scope.id,
            "worktree": scope.worktree,
            "ref": scope.ref,
            "snapshot": scope.snapshot,
            "index_state": scope.index_state,
        },
        "claims": claims,
        "count": len(claims),
    }
