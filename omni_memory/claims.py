"""Claim write contract, provenance checks, versioning, and dispute handling.

Enforces Section 4 rules:
- Reserved fields (`authority`, `verified`, `result`, `protected`) cannot be
  supplied by an autonomous extractor.
- Idempotency via `applied(scope_id, event_id)`: identical payload returns the
  original receipt; conflicting payload bytes return exit code 2 / ClaimError.
- Compare-and-swap via `expected_version`: divergent writes become concurrent
  disputed/candidate proposals instead of silent last-writer-wins overwrites.
- Speaker identity: user authority requires either an authenticated host user
  turn in `turn_registry` matching `source_quote`, or explicit direct user CLI
  entry (`direct_user=True`). An agent supplying JSON with a user label is
  insufficient and remains `inferred`.
- Hypotheticals, speculative questions, and untrusted fixture strings never
  promote to active user-stated requirements.
- Secrets are redacted before persistence.
"""
from __future__ import annotations

import json
import re
import unicodedata
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Optional

from . import CONTRACT_VERSION, gitmeta
from .store import Scope, V2Store, canonical_json, new_id, now_ms, sha256_text


RESERVED_FIELDS = frozenset({"authority", "verified", "result", "protected"})
VALID_KINDS = frozenset({"rule", "reason", "observation", "hypothesis"})
VALID_OPS = frozenset({"record", "correct", "retire", "propose_model", "import_trace"})

# Detect common credential/secret shapes so they are never persisted verbatim.
_SECRET_PATTERNS = [
    re.compile(r"sk-[A-Za-z0-9_-]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"AKIA[0-9A-Z]{16}"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9._/+=-]{12,}['\"]?"),
]

# Detect hypothetical/question phrasing that must not be promoted to an active rule.
_HYPOTHETICAL_PREFIX = re.compile(
    r"^\s*(could|should|would|might|may|can|what\s+if|suppose|hypothetically|maybe|perhaps|wonder\s+if)\b",
    re.IGNORECASE,
)


class ClaimError(ValueError):
    """Structured error mapping to CLI exit code 2 (malformed input or conflict)."""

    def __init__(self, code: str, message: str, detail: Optional[dict[str, Any]] = None):
        super().__init__(message)
        self.code = code
        self.message = message
        self.detail = detail or {}


def contains_secret(text: str) -> bool:
    if not text:
        return False
    return any(p.search(text) for p in _SECRET_PATTERNS)


def redact_secrets(text: str) -> tuple[str, bool]:
    """Redact credentials before persistence; return `(cleaned, had_secret)`."""
    if not text:
        return text, False
    had = False
    out = text
    for pat in _SECRET_PATTERNS:
        new_out = pat.sub("[REDACTED_SECRET]", out)
        if new_out != out:
            had = True
            out = new_out
    return out, had


def is_hypothetical_statement(text: str, quote: Optional[str] = None) -> bool:
    """Detect speculative questions or hypothetical phrasing."""
    for candidate in (quote, text):
        if not candidate:
            continue
        stripped = candidate.strip()
        if stripped.endswith("?"):
            return True
        if _HYPOTHETICAL_PREFIX.search(stripped):
            return True
    return False


def _normalize_whitespace(s: str) -> str:
    return re.sub(r"\s+", " ", unicodedata.normalize("NFC", (s or "").strip()))


def _resolve_symbols(
    store: V2Store,
    scope: Scope,
    symbols: list[str],
    repo_root: Optional[Path],
) -> tuple[list[dict[str, Any]], list[str]]:
    """Resolve proposed symbols against the current indexed snapshot.

    Returns `(bindings, ambiguities)`. Ambiguity prevents automatic exact binding.
    """
    bindings: list[dict[str, Any]] = []
    ambiguities: list[str] = []
    for sym in symbols:
        if not isinstance(sym, str) or not sym.strip():
            continue
        raw = sym.strip()
        if "::" in raw:
            file_part, qual = raw.split("::", 1)
            norm_file = gitmeta.normalize_rel_path(file_part, repo_root) if repo_root else file_part
            if not norm_file:
                ambiguities.append(f"symbol_out_of_root:{raw}")
                continue
            key = f"symbol:{norm_file}::{qual}"
            node = store.get_node(scope.id, key)
            if node is not None:
                role = node["facts"].get("file_role", "source")
                bindings.append({
                    "symbol": f"{norm_file}::{qual}",
                    "node_key": key,
                    "path": norm_file,
                    "digest": node["digest"],
                    "resolution": "exact",
                    "file_role": role,
                })
            else:
                from . import index as index_mod
                file_exists = bool(repo_root and (repo_root / norm_file).is_file())
                bindings.append({
                    "symbol": f"{norm_file}::{qual}",
                    "node_key": key,
                    "path": norm_file,
                    "digest": gitmeta.file_sha256(repo_root / norm_file) if file_exists else "",
                    "resolution": "possible" if file_exists else "unknown",
                    "file_role": index_mod.classify_file_role(norm_file),
                })
                if not file_exists:
                    ambiguities.append(f"unresolved_symbol:{raw}")
        else:
            # Short unqualified symbol: check if indexed nodes match ambiguously
            rows = store.conn.execute(
                "SELECT key, path, digest, facts_json FROM node "
                "WHERE scope_id = ? AND key LIKE ?",
                (scope.id, f"symbol:%::{raw}"),
            ).fetchall()
            if len(rows) == 1:
                r = rows[0]
                facts = json.loads(r["facts_json"])
                bindings.append({
                    "symbol": r["key"].removeprefix("symbol:"),
                    "node_key": r["key"],
                    "path": r["path"],
                    "digest": r["digest"],
                    "resolution": "exact",
                    "file_role": facts.get("file_role", "source"),
                })
            elif len(rows) > 1:
                ambiguities.append(
                    f"ambiguous_symbol:{raw} ({', '.join(r['key'].removeprefix('symbol:') for r in rows[:5])})"
                )
            else:
                # Could be a file path
                norm = gitmeta.normalize_rel_path(raw, repo_root) if repo_root else None
                if norm and repo_root and (repo_root / norm).is_file():
                    from . import index as index_mod
                    bindings.append({
                        "symbol": norm,
                        "node_key": f"file:{norm}",
                        "path": norm,
                        "digest": gitmeta.file_sha256(repo_root / norm),
                        "resolution": "exact",
                        "file_role": index_mod.classify_file_role(norm),
                    })
                else:
                    ambiguities.append(f"unresolved_symbol:{raw}")
    return bindings, ambiguities


def _verify_speaker(
    store: V2Store,
    scope: Scope,
    payload: dict[str, Any],
    *,
    direct_user: bool = False,
) -> tuple[str, str, str, Optional[str], list[str]]:
    """Verify speaker provenance and compute `(authority, evidence_kind, origin, excerpt, warnings)`.

    Rules (Section 4.2 & 4.3):
    - Direct user CLI input (`direct_user=True`) can establish `user_stated`.
    - Otherwise, `turn_ref` must match an authenticated `user` entry in
      `turn_registry` AND `source_quote` (if present) must appear in that turn.
    - Without an authenticatable user turn, authority stays `inferred` and
      evidence kind is `agent`.
    """
    warnings: list[str] = []
    turn_ref = payload.get("turn_ref")
    source_quote = payload.get("source_quote")
    wording = payload.get("wording", "")

    if source_quote:
        clean_quote, had_sec = redact_secrets(str(source_quote))
        if had_sec:
            warnings.append("secret_redacted_from_quote")
    else:
        clean_quote = None

    if direct_user:
        clean_wording, _ = redact_secrets(str(wording))
        excerpt = clean_quote or clean_wording[:240]
        return (
            "user_stated",
            "user",
            str(turn_ref or "cli:direct_user"),
            excerpt,
            warnings,
        )

    if turn_ref:
        turn = store.get_turn(scope.id, str(turn_ref))
        if turn is not None and turn["speaker"] == "user":
            norm_turn = _normalize_whitespace(turn["text_excerpt"]).lower()
            norm_quote = _normalize_whitespace(clean_quote or "").lower()
            if norm_quote and norm_quote in norm_turn:
                return (
                    "user_stated",
                    "user",
                    f"turn:{turn_ref}",
                    clean_quote,
                    warnings,
                )
            if not norm_quote:
                return (
                    "user_stated",
                    "user",
                    f"turn:{turn_ref}",
                    turn["text_excerpt"][:240],
                    warnings,
                )
            warnings.append("quote_not_found_in_registered_turn")
        else:
            warnings.append("unauthenticated_turn_ref_kept_inferred")

    return (
        "inferred",
        "agent",
        str(turn_ref or f"agent:{payload.get('event_id', 'unknown')}"),
        clean_quote,
        warnings,
    )


def _check_reserved_fields(payload: dict[str, Any]) -> None:
    present = sorted(RESERVED_FIELDS.intersection(payload.keys()))
    if present:
        raise ClaimError(
            "reserved_fields_forbidden",
            f"Autonomous proposals cannot set reserved fields: {', '.join(present)}",
            {"fields": present},
        )


def _validate_envelope(payload: dict[str, Any]) -> str:
    if not isinstance(payload, dict):
        raise ClaimError("invalid_payload", "Record payload must be a JSON object.")
    _check_reserved_fields(payload)
    contract = payload.get("contract")
    if contract != CONTRACT_VERSION:
        raise ClaimError(
            "unsupported_contract",
            f"Expected contract={CONTRACT_VERSION}, got {contract!r}.",
        )
    event_id = payload.get("event_id")
    if not isinstance(event_id, str) or not event_id.strip():
        raise ClaimError("missing_event_id", "Required non-empty string field 'event_id'.")
    op = str(payload.get("op") or "record")
    if op not in VALID_OPS:
        raise ClaimError("invalid_op", f"Unsupported op {op!r}; expected one of {sorted(VALID_OPS)}.")
    return op


def apply_record(
    store: V2Store,
    scope: Scope,
    payload: dict[str, Any],
    *,
    repo_root: Optional[Path] = None,
    direct_user: bool = False,
) -> dict[str, Any]:
    """Process one validated write-contract envelope atomically and idempotently."""
    op = _validate_envelope(payload)
    event_id = payload["event_id"].strip()
    payload_digest = sha256_text(canonical_json(payload))

    # Idempotency check (Section 4.3)
    existing_event = store.conn.execute(
        "SELECT payload_digest, receipt_json FROM applied WHERE scope_id = ? AND event_id = ?",
        (scope.id, event_id),
    ).fetchone()
    if existing_event is not None:
        if existing_event["payload_digest"] == payload_digest:
            receipt = json.loads(existing_event["receipt_json"])
            receipt["idempotent_replay"] = True
            return receipt
        raise ClaimError(
            "idempotency_conflict",
            f"event_id '{event_id}' was already applied with different payload bytes.",
            {"event_id": event_id},
        )

    if op == "propose_model":
        from . import model as model_mod
        receipt = model_mod.apply_model_proposal(store, scope, payload, repo_root=repo_root)
        _save_applied(store, scope.id, event_id, payload_digest, receipt)
        return receipt

    if op == "import_trace":
        from . import worker as worker_mod
        receipt = worker_mod.import_trace_payload(store, scope, payload, repo_root=repo_root)
        _save_applied(store, scope.id, event_id, payload_digest, receipt)
        return receipt

    if op == "retire":
        receipt = _apply_retire(store, scope, payload, direct_user=direct_user)
        _save_applied(store, scope.id, event_id, payload_digest, receipt)
        return receipt

    # op in ("record", "correct")
    receipt = _apply_claim_write(
        store, scope, payload, op=op, repo_root=repo_root, direct_user=direct_user
    )
    _save_applied(store, scope.id, event_id, payload_digest, receipt)
    return receipt


def apply_batch(
    store: V2Store,
    scope: Scope,
    payloads: list[dict[str, Any]],
    *,
    repo_root: Optional[Path] = None,
    direct_user: bool = False,
) -> list[dict[str, Any]]:
    """Apply a small batch of envelopes atomically."""
    if not isinstance(payloads, list) or not payloads:
        raise ClaimError("invalid_batch", "Batch input must be a non-empty JSON array.")
    if len(payloads) > 50:
        raise ClaimError("batch_too_large", "Batch limited to 50 records per call.")
    results: list[dict[str, Any]] = []
    with store.transaction():
        for item in payloads:
            results.append(
                apply_record(store, scope, item, repo_root=repo_root, direct_user=direct_user)
            )
    return results


def _save_applied(
    store: V2Store, scope_id: str, event_id: str, payload_digest: str, receipt: dict[str, Any]
) -> None:
    with store.transaction():
        store.conn.execute(
            "INSERT INTO applied(scope_id, event_id, payload_digest, receipt_json) "
            "VALUES (?, ?, ?, ?)",
            (scope_id, event_id, payload_digest, canonical_json(receipt)),
        )


def _apply_claim_write(
    store: V2Store,
    scope: Scope,
    payload: dict[str, Any],
    *,
    op: str,
    repo_root: Optional[Path],
    direct_user: bool,
) -> dict[str, Any]:
    claim_id = payload.get("claim_id")
    if not isinstance(claim_id, str) or not claim_id.strip():
        raise ClaimError("missing_claim_id", "Required non-empty string field 'claim_id'.")
    claim_id = claim_id.strip()

    expected_version = payload.get("expected_version")
    if not isinstance(expected_version, int) or expected_version < 0:
        raise ClaimError("invalid_expected_version", "Field 'expected_version' must be a non-negative integer.")

    kind = str(payload.get("kind") or "rule")
    if kind not in VALID_KINDS:
        raise ClaimError("invalid_kind", f"Invalid kind {kind!r}; expected one of {sorted(VALID_KINDS)}.")

    wording_raw = payload.get("wording")
    if not isinstance(wording_raw, str) or not wording_raw.strip():
        raise ClaimError("missing_wording", "Required non-empty string field 'wording'.")
    wording, had_secret = redact_secrets(wording_raw.strip())

    warnings: list[str] = []
    if had_secret:
        warnings.append("secret_redacted_from_wording")

    source_quote = payload.get("source_quote")
    scope_desc = payload.get("scope") or ""
    exception_desc = payload.get("exception")
    conditions_extra = payload.get("conditions")
    predicate = payload.get("predicate")
    symbols_raw = payload.get("symbols") or []
    if not isinstance(symbols_raw, list):
        raise ClaimError("invalid_symbols", "Field 'symbols' must be a list of strings.")
    requests_model = bool(payload.get("requests_model", False))
    dispute_case = payload.get("distinguishing_case")

    # Hypothetical safety check (Section 4.2 & H05):
    # Questions, speculative statements, or agent guesses must NEVER promote to active requirements.
    hypothetical = (kind == "hypothesis") or is_hypothetical_statement(wording, source_quote)
    if hypothetical and kind == "rule":
        kind = "hypothesis"
        warnings.append("hypothetical_downgraded_to_hypothesis")

    authority, ev_kind, ev_origin, ev_excerpt, sp_warnings = _verify_speaker(
        store, scope, payload, direct_user=direct_user
    )
    warnings.extend(sp_warnings)

    # Reject untrusted fixture/example sources from asserting production authority
    bindings, ambiguities = _resolve_symbols(store, scope, symbols_raw, repo_root)
    if bindings and all(b.get("file_role") in ("fixture", "example") for b in bindings):
        if authority == "user_stated" and not direct_user:
            authority = "inferred"
            warnings.append("fixture_only_binding_kept_inferred")

    # Inspect current versions for this logical claim_id
    latest_row = store.conn.execute(
        "SELECT MAX(version) AS max_v FROM claim WHERE id = ?",
        (claim_id,),
    ).fetchone()
    current_max = int(latest_row["max_v"]) if latest_row and latest_row["max_v"] is not None else 0

    active_row = store.conn.execute(
        "SELECT a.version, a.state, a.pinned, c.authority "
        "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
        "WHERE a.scope_id = ? AND a.claim_id = ? AND a.state = 'active'",
        (scope.id, claim_id),
    ).fetchone()
    active_version = int(active_row["version"]) if active_row else 0
    was_pinned = int(active_row["pinned"]) if active_row else 0
    active_authority = active_row["authority"] if active_row else None

    # Security guard (Audit #3): An unauthenticated `inferred` proposal can NEVER
    # retire, replace, or inherit `pinned=1` from an active `user_stated`,
    # `project_contract`, or `pinned=1` claim!
    inferred_vs_protected = (
        authority == "inferred"
        and active_row is not None
        and (active_authority in ("user_stated", "project_contract") or was_pinned == 1)
    )

    # Compare-and-swap & concurrent proposal handling
    concurrent_conflict = False
    if expected_version == 0 and active_version > 0:
        concurrent_conflict = True
        warnings.append(f"existing_active_version_{active_version}_kept_disputed")
    elif expected_version > 0 and expected_version != active_version:
        if current_max == 0:
            raise ClaimError(
                "version_not_found",
                f"Expected version {expected_version} for claim '{claim_id}', but claim does not exist.",
                {"claim_id": claim_id, "expected_version": expected_version, "current_version": 0},
            )
        # Allow clean update of a candidate claim when no active version exists yet
        if active_version == 0 and expected_version == current_max:
            concurrent_conflict = False
        else:
            concurrent_conflict = True
            warnings.append(
                f"cas_mismatch_expected_{expected_version}_active_{active_version}_stored_as_disputed"
            )

    new_version = current_max + 1
    prior_version = expected_version if (0 < expected_version <= current_max) else (active_version or None)

    if hypothetical:
        new_state = "candidate"
    elif inferred_vs_protected:
        new_state = "disputed"
        warnings.append("inferred_cannot_replace_user_or_pinned_claim")
    elif concurrent_conflict or payload.get("disputed"):
        new_state = "disputed"
    elif op == "correct":
        if authority == "user_stated":
            new_state = "active"
        else:
            new_state = "disputed"
            warnings.append("unverified_correction_stored_as_disputed")
    elif authority == "user_stated":
        new_state = "active"
    else:
        new_state = "candidate" if kind in ("rule", "hypothesis") else "active"

    conditions_obj: dict[str, Any] = {
        "scope": scope_desc,
        "exception": exception_desc,
        "symbols": [b["symbol"] for b in bindings] if bindings else list(symbols_raw),
        "ambiguities": ambiguities,
        "requests_model": requests_model,
        "modeling_requested": requests_model,
    }
    if conditions_extra is not None:
        conditions_obj["extra"] = conditions_extra
    if dispute_case:
        conditions_obj["distinguishing_case"] = dispute_case
    if payload.get("activation_scope"):
        conditions_obj["activation_scope"] = payload["activation_scope"]
    if payload.get("reason"):
        conditions_obj["reason"] = payload["reason"]

    predicate_json = canonical_json(predicate) if predicate is not None else None
    ts = now_ms()
    ev_digest = sha256_text(f"{ev_origin}\0{ev_excerpt or wording}")
    ev_id = new_id("ev_")

    with store.transaction():
        store.conn.execute(
            "INSERT INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (ev_id, ev_kind, ev_origin, ev_digest, ev_excerpt, ts),
        )
        store.conn.execute(
            "INSERT INTO claim(id, version, kind, wording, predicate_json, conditions_json, "
            "authority, prior_version, created_at) VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?)",
            (
                claim_id,
                new_version,
                kind,
                wording,
                predicate_json,
                canonical_json(conditions_obj),
                authority,
                prior_version,
                ts,
            ),
        )
        store.conn.execute(
            "INSERT INTO support(claim_id, version, evidence_id, relation) VALUES (?, ?, ?, ?)",
            (claim_id, new_version, ev_id, "supports"),
        )

        # If promoting to active and an older version is active in this scope, retire old version
        if new_state == "active" and active_row is not None:
            store.conn.execute(
                "UPDATE active SET state = 'retired' "
                "WHERE scope_id = ? AND claim_id = ? AND version = ? AND state = 'active'",
                (scope.id, claim_id, active_version),
            )

        # Only inherit pinned=1 when replacing with user_stated authority!
        inherit_pin = was_pinned if (new_state == "active" and authority == "user_stated") else 0
        store.conn.execute(
            "INSERT INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, ?, ?, ?)",
            (scope.id, claim_id, new_version, new_state, inherit_pin),
        )

        if new_state == "disputed" and active_version > 0:
            store.conn.execute(
                "INSERT OR IGNORE INTO conflict_pair("
                "scope_id, claim_a, version_a, claim_b, version_b, reason, resolved, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    scope.id,
                    claim_id,
                    active_version,
                    claim_id,
                    new_version,
                    str(dispute_case or "Conflicting interpretation proposed"),
                    ts,
                ),
            )

        # Record rule node & dependency edges to bound symbols/files
        rule_node_key = f"rule:{claim_id}@{new_version}"
        rule_facts = {
            "claim_id": claim_id,
            "version": new_version,
            "kind": kind,
            "authority": authority,
            "state": new_state,
            "scope": scope_desc,
            "exception": exception_desc,
            "requests_model": requests_model,
        }
        rule_digest = sha256_text(canonical_json(rule_facts) + (predicate_json or ""))
        store.conn.execute(
            "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
            "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, facts_json=excluded.facts_json",
            (scope.id, rule_node_key, rule_digest, None, canonical_json(rule_facts)),
        )
        for b in bindings:
            store.conn.execute(
                "INSERT INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                "VALUES (?, ?, ?, ?, ?, ?) "
                "ON CONFLICT(scope_id, dependent, dependency, role) DO UPDATE SET "
                "resolution=excluded.resolution, provenance=excluded.provenance",
                (
                    scope.id,
                    rule_node_key,
                    b["node_key"],
                    "binds",
                    b["resolution"],
                    f"claim:{claim_id}@{new_version}",
                ),
            )
            if b.get("path"):
                file_key = f"file:{b['path']}"
                store.conn.execute(
                    "INSERT INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, ?, ?, ?) "
                    "ON CONFLICT(scope_id, dependent, dependency, role) DO UPDATE SET "
                    "resolution=excluded.resolution, provenance=excluded.provenance",
                    (
                        scope.id,
                        rule_node_key,
                        file_key,
                        "binds_file",
                        b["resolution"],
                        f"claim:{claim_id}@{new_version}",
                    ),
                )

    return {
        "op": op,
        "claim_id": claim_id,
        "version": new_version,
        "next_expected_version": new_version if new_state in ("active", "candidate") else active_version,
        "kind": kind,
        "authority": authority,
        "state": new_state,
        "evidence_id": ev_id,
        "bindings": bindings,
        "ambiguities": ambiguities,
        "requests_model": requests_model,
        "warnings": warnings,
        "idempotent_replay": False,
    }


def _apply_retire(
    store: V2Store,
    scope: Scope,
    payload: dict[str, Any],
    *,
    direct_user: bool,
) -> dict[str, Any]:
    """Retire a claim version. Protected claims require explicit authenticated user intent."""
    claim_id = payload.get("claim_id")
    if not isinstance(claim_id, str) or not claim_id.strip():
        raise ClaimError("missing_claim_id", "Required non-empty string field 'claim_id'.")
    claim_id = claim_id.strip()
    expected_version = payload.get("expected_version")
    reason = str(payload.get("reason") or payload.get("wording") or "Explicit retirement")

    row = store.conn.execute(
        "SELECT version, state, pinned FROM active "
        "WHERE scope_id = ? AND claim_id = ? AND state IN ('active','candidate','disputed') "
        "ORDER BY version DESC LIMIT 1",
        (scope.id, claim_id),
    ).fetchone()
    if row is None:
        raise ClaimError("claim_not_found", f"No live claim '{claim_id}' in current scope.")
    cur_ver = int(row["version"])
    if expected_version is not None and int(expected_version) != cur_ver:
        raise ClaimError(
            "version_conflict",
            f"Expected version {expected_version}, found {cur_ver}.",
            {"claim_id": claim_id, "expected_version": expected_version, "current_version": cur_ver},
        )

    authority, ev_kind, ev_origin, ev_excerpt, warnings = _verify_speaker(
        store, scope, payload, direct_user=direct_user
    )
    # Section 4.3: A retirement needs explicit user intent. Retiring a protected statement
    # never follows automatically from code drift.
    if authority != "user_stated":
        raise ClaimError(
            "retirement_requires_user_intent",
            f"Cannot retire claim '{claim_id}' without explicit authenticated user intent.",
            {"claim_id": claim_id, "pinned": bool(row["pinned"])},
        )

    ev_id = new_id("ev_")
    ts = now_ms()
    with store.transaction():
        store.conn.execute(
            "INSERT INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
            "VALUES (?, ?, ?, ?, ?, ?)",
            (ev_id, ev_kind, ev_origin, sha256_text(reason), ev_excerpt or reason[:240], ts),
        )
        store.conn.execute(
            "INSERT INTO support(claim_id, version, evidence_id, relation) VALUES (?, ?, ?, ?)",
            (claim_id, cur_ver, ev_id, "contradicts"),
        )
        store.conn.execute(
            "UPDATE active SET state = 'retired' "
            "WHERE scope_id = ? AND claim_id = ? AND version = ?",
            (scope.id, claim_id, cur_ver),
        )

    return {
        "op": "retire",
        "claim_id": claim_id,
        "version": cur_ver,
        "state": "retired",
        "evidence_id": ev_id,
        "warnings": warnings,
        "idempotent_replay": False,
    }
