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

# Detect common credential/secret shapes so they are never persisted verbatim (B-06).
_SECRET_PATTERNS = [
    re.compile(r"(?:sk|rk)[-_](?:live|test|proj|ant)?[-_A-Za-z0-9]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"(?:hf|npm)_[A-Za-z0-9]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic|Token)\s+[A-Za-z0-9._~+/=-]{8,}"),
    re.compile(r"(?i)\bBearer\s+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"[a-zA-Z][a-zA-Z0-9+.-]*://[^/\s:@]*:[^/\s@]+@[^\s\"']+"),
    re.compile(r"-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----"),
    re.compile(r"(?i)(api[_-]?key|secret|password|passwd|token|bearer)\s*[:=]\s*['\"]?[A-Za-z0-9._/+=-]{12,}['\"]?"),
]

# Detect hypothetical/question/uncertain/reported-speech phrasing that must not be promoted to an active rule (B-04).
_HYPOTHETICAL_PREFIX = re.compile(
    r"^\s*(could|should|would|might|may|can|what\s+if|suppose|hypothetically|maybe|perhaps|probably|possibly|"
    r"assuming|imagine|wonder\s+if|is\s+it\s+true|wait,\s*(?:are|is|do|should|could))\b",
    re.IGNORECASE,
)
_HYPOTHETICAL_PHRASE = re.compile(
    r"\b(not\s+sure|unsure|not\s+decided|undecided|let'?s\s+(?:discuss|check|think|explore|revisit|consider)|"
    r"brainstorm\w*|thinking\s+about|what\s+if|if\s+we\s+were\s+to|hypothetically|suppose\s+we|"
    r"wonder\s+(?:if|whether)|maybe\s+we|perhaps\s+we|could\s+we|should\s+we|would\s+we|might\s+we|"
    r"we\s+might|in\s+theory|what\s+about|how\s+about|is\s+it\s+true\s+that|probably|possibly|"
    r"suggested\s+(?:we|that)|claimed\s+(?:that\s+)?|old\s+spec\s+said|used\s+to\s+say|i\s+(?:strongly\s+)?(?:disagree|oppose))\b",
    re.IGNORECASE,
)
_NEGATION_OR_HEDGE_RE = re.compile(
    r"\b(never|not|no|don't|do\s+not|doesn't|does\s+not|didn't|did\s+not|must\s+not|mustn't|"
    r"cannot|can't|won't|will\s+not|should\s+not|shouldn't|refuse\w*|avoid\w*|forbid\w*|prohibit\w*|"
    r"oppose\w*|disagree\w*|reject\w*|false|wrong|incorrect|terrible|bad\s+idea|"
    r"without|unless|except|only\s+if|when\s+testing|if|when)\b",
    re.IGNORECASE,
)
_SUFFIX_QUALIFIER_RE = re.compile(
    r"\b(is\s+(?:completely\s+|totally\s+|strictly\s+|a\s+)?(?:false|wrong|incorrect|forbidden|prohibited|untrue|invalid|terrible|bad\s+idea)|"
    r"not\s+true|never\s+true|do\s+not\s+want|don't\s+want|old\s+bug|must\s+change|"
    r"disagree|oppose|only\s+if|only\s+when|in\s+\w+\s+only|\bonly\b|unless|except|provided\s+that)\b",
    re.IGNORECASE,
)
_RESTRICTIVE_QUALIFIERS = frozenset({
    "only", "vip", "staging", "dev", "local", "locally", "internal", "admin",
    "require", "requires", "required", "must", "mandatory", "enforce", "enforced",
})
_ANTONYM_PAIRS = (
    ({"require", "requires", "required", "must", "mandatory", "enforce"}, {"skip", "bypass", "ignore", "optional", "waive"}),
    ({"allow", "allows", "permit", "permits"}, {"forbid", "prohibit", "block", "deny", "reject"}),
)
_STRICT_NEGATION_RE = re.compile(
    r"\b(never|not|no|don't|do\s+not|must\s+not|mustn't|cannot|can't|won't|will\s+not|"
    r"should\s+not|shouldn't|forbid\w*|prohibit\w*|disallow\w*|exceed\s+never|must\s+never)\b",
    re.IGNORECASE,
)
_RETIRE_INTENT_RE = re.compile(
    r"\b(retire\w*|remove\w*|drop\w*|revoke\w*|cancel\w*|delete\w*|no\s+longer|abolish\w*|"
    r"supersede\w*|disable\w*|stop\s+enforc\w*|deprecat\w*|scrap\w*|lift\w*|waive\w*|rescind\w*|get\s+rid\s+of)\b",
    re.IGNORECASE,
)
_CONTENT_STOPWORDS = frozenset({
    "a", "an", "the", "is", "are", "was", "were", "be", "been", "being",
    "to", "of", "in", "on", "at", "for", "with", "by", "from", "as", "it",
    "this", "that", "these", "those", "and", "or", "but", "we", "i", "you",
    "they", "our", "your", "their", "so", "very", "just", "really", "please",
    "thanks", "thank", "okay", "ok", "yes", "sure", "cool", "sounds", "good",
    "great", "looks", "carry", "hey", "hi",
})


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


def _redact_recursive(obj: Any) -> tuple[Any, bool]:
    """Recursively redact secrets across nested strings/lists/dicts (B-06)."""
    if isinstance(obj, str):
        return redact_secrets(obj)
    if isinstance(obj, list):
        had = False
        out_l = []
        for x in obj:
            nx, h = _redact_recursive(x)
            had = had or h
            out_l.append(nx)
        return out_l, had
    if isinstance(obj, dict):
        had = False
        out_d: dict[str, Any] = {}
        for k, v in obj.items():
            nv, h = _redact_recursive(v)
            had = had or h
            out_d[k] = nv
        return out_d, had
    return obj, False


def _normalize_whitespace(s: str) -> str:
    # Normalize typographic/curly quotes and apostrophes to ASCII so regexes never miss `Don’t` / `can’t` (B-04)!
    norm = unicodedata.normalize("NFC", (s or "").strip())
    norm = norm.replace("\u2019", "'").replace("\u2018", "'").replace("\u201c", '"').replace("\u201d", '"')
    return re.sub(r"\s+", " ", norm)


def is_hypothetical_statement(text: str, quote: Optional[str] = None) -> bool:
    """Detect speculative questions, mid-turn questions, or uncertain/hypothetical phrasing (RT06 & B-04)."""
    for candidate in (quote, text):
        if not candidate:
            continue
        stripped = _normalize_whitespace(candidate)
        if "?" in stripped:
            return True
        if _HYPOTHETICAL_PREFIX.search(stripped):
            return True
        if _HYPOTHETICAL_PHRASE.search(stripped):
            return True
    return False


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
                # Could be a file path, directory path, or pre-creation/unindexed symbol (D-09)
                # Security: if raw looks like a path or symlink and escapes repo_root, NEVER bind it!
                norm = gitmeta.normalize_rel_path(raw, repo_root) if repo_root else None
                raw_path_cand = (repo_root / raw) if repo_root else None
                is_hostile_path = (
                    repo_root is not None
                    and norm is None
                    and (
                        "/" in raw
                        or "\\" in raw
                        or ".." in raw
                        or (raw_path_cand is not None and (raw_path_cand.is_symlink() or raw_path_cand.exists()))
                    )
                )
                if is_hostile_path:
                    ambiguities.append(f"symbol_out_of_root:{raw}")
                elif norm and repo_root and (repo_root / norm).is_file():
                    from . import index as index_mod
                    bindings.append({
                        "symbol": norm,
                        "node_key": f"file:{norm}",
                        "path": norm,
                        "digest": gitmeta.file_sha256(repo_root / norm),
                        "resolution": "exact",
                        "file_role": index_mod.classify_file_role(norm),
                    })
                elif norm and repo_root and (repo_root / norm).is_dir():
                    bindings.append({
                        "symbol": norm,
                        "node_key": f"dir:{norm.rstrip('/')}",
                        "path": None,
                        "digest": "",
                        "resolution": "possible",
                        "file_role": "source",
                    })
                elif norm and ("/" in raw or raw.endswith((".py", ".pyi", ".sql", ".ts", ".js", ".go", ".rs"))):
                    from . import index as index_mod
                    bindings.append({
                        "symbol": norm,
                        "node_key": f"file:{norm}",
                        "path": norm,
                        "digest": "",
                        "resolution": "unknown",
                        "file_role": index_mod.classify_file_role(norm),
                    })
                    ambiguities.append(f"unresolved_symbol:{raw}")
                elif re.fullmatch(r"[A-Za-z_][A-Za-z0-9_]*", raw):
                    # Persist pending unqualified Python identifier binding so indexing can reconcile it later (D-09)
                    bindings.append({
                        "symbol": raw,
                        "node_key": f"pending_symbol:{raw}",
                        "path": None,
                        "digest": "",
                        "resolution": "unknown",
                        "file_role": "source",
                    })
                    ambiguities.append(f"unresolved_symbol:{raw}")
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
            # Req 7: A hypothetical or interrogative user turn ("Could we...?") can NEVER
            # authorize a declarative user_stated requirement, correction, or retirement!
            if is_hypothetical_statement(turn["text_excerpt"]):
                warnings.append("hypothetical_turn_cannot_authorize")
                return (
                    "inferred",
                    "agent",
                    f"turn:{turn_ref}",
                    clean_quote or turn["text_excerpt"][:240],
                    warnings,
                )
            norm_turn = _normalize_whitespace(turn["text_excerpt"]).lower()
            norm_quote = _normalize_whitespace(clean_quote or "").lower()
            if not norm_quote:
                # Require an explicit matching quote (or direct_user) rather than letting
                # an unquoted agent paraphrase claim user_stated authority!
                warnings.append("missing_source_quote_for_turn_ref_kept_inferred")
                return (
                    "inferred",
                    "agent",
                    f"turn:{turn_ref}",
                    turn["text_excerpt"][:240],
                    warnings,
                )

            # RT06: Reject tiny cherry-picked fragments (e.g. single word "capacity")!
            turn_words = re.findall(r"[A-Za-z0-9']+", norm_turn)
            quote_words = re.findall(r"[A-Za-z0-9']+", norm_quote)
            if len(quote_words) < 3 and (not turn_words or len(quote_words) / len(turn_words) < 0.6):
                warnings.append("source_quote_too_short_kept_inferred")
                return (
                    "inferred",
                    "agent",
                    f"turn:{turn_ref}",
                    clean_quote,
                    warnings,
                )

            # Require whole-word boundary match inside the user turn
            m_q = re.search(r"(?<!\w)" + re.escape(norm_quote) + r"(?!\w)", norm_turn)
            if m_q is not None:
                # RT06 & B-04: Inspect BOTH full prefix AND full suffix around the matched quote!
                prefix_raw = norm_turn[: m_q.start()]
                suffix_raw = norm_turn[m_q.end() :]
                op_name = str(payload.get("op") or "record")
                norm_wording = _normalize_whitespace(str(wording)).lower()
                q_has_neg = bool(_STRICT_NEGATION_RE.search(norm_quote))
                w_has_neg = bool(_STRICT_NEGATION_RE.search(norm_wording))
                prefix_has_hedge = bool(
                    re.search(
                        r"\b(if|when|unless|except|only\s+if|not\s+true|never\s+claim|false|wrong|incorrect|"
                        r"oppose\w*|disagree\w*|reject\w*|refuse\w*|suggested|claimed|said|old\s+spec)\b",
                        prefix_raw,
                        re.IGNORECASE,
                    )
                )
                prefix_has_neg = bool(_STRICT_NEGATION_RE.search(prefix_raw))
                # Reject conditional/opposition/double-negation prefixes unconditionally, AND reject
                # leading negation prefixes whenever wording drops the negation!
                if prefix_has_hedge or (prefix_has_neg and (q_has_neg or not w_has_neg or op_name == "retire")):
                    warnings.append("quote_stripped_negation_or_condition")
                    return (
                        "inferred",
                        "agent",
                        f"turn:{turn_ref}",
                        clean_quote,
                        warnings,
                    )
                if _SUFFIX_QUALIFIER_RE.search(suffix_raw):
                    warnings.append("quote_stripped_suffix_negation_or_exception")
                    return (
                        "inferred",
                        "agent",
                        f"turn:{turn_ref}",
                        clean_quote,
                        warnings,
                    )
                # B-01 & B-04: Check BIDIRECTIONAL polarity & lexical alignment between quote and wording
                if op_name != "retire":
                    eff_turn_neg = q_has_neg or prefix_has_neg
                    if eff_turn_neg != w_has_neg:
                        warnings.append("wording_polarity_mismatch_with_quote")
                        return (
                            "inferred",
                            "agent",
                            f"turn:{turn_ref}",
                            clean_quote,
                            warnings,
                        )
                    # Require meaningful content-token overlap so benign acknowledgments
                    # ("Sounds good, thanks for checking that!") cannot authorize fabricated rules!
                    q_toks = {t for t in re.findall(r"[a-z0-9]{2,}", norm_quote) if t not in _CONTENT_STOPWORDS}
                    w_toks = {t for t in re.findall(r"[a-z0-9]{2,}", norm_wording) if t not in _CONTENT_STOPWORDS}
                    if not q_toks or not w_toks:
                        warnings.append("quote_lacks_substantive_content_kept_inferred")
                        return (
                            "inferred",
                            "agent",
                            f"turn:{turn_ref}",
                            clean_quote,
                            warnings,
                        )
                    overlap = len(q_toks & w_toks) / max(1, min(len(q_toks), len(w_toks)))
                    if overlap < 0.35:
                        warnings.append("wording_unrelated_to_quote_kept_inferred")
                        return (
                            "inferred",
                            "agent",
                            f"turn:{turn_ref}",
                            clean_quote,
                            warnings,
                        )
                    # B-01 follow-up: Enforce preservation of numeric literals, restrictive qualifiers,
                    # and forbid antonym inversions (`require` -> `skip`, `only VIP` -> `all`)!
                    q_nums = re.findall(r"\b\d+(?:\.\d+)?\b", norm_quote)
                    w_nums = re.findall(r"\b\d+(?:\.\d+)?\b", norm_wording)
                    if q_nums and q_nums != w_nums:
                        warnings.append("wording_altered_numeric_threshold_kept_inferred")
                        return ("inferred", "agent", f"turn:{turn_ref}", clean_quote, warnings)
                    q_all_words = set(re.findall(r"[a-z]+", norm_quote))
                    w_all_words = set(re.findall(r"[a-z]+", norm_wording))
                    if "only" in q_all_words and "only" not in w_all_words and "all" in w_all_words:
                        warnings.append("wording_widened_quantifier_kept_inferred")
                        return ("inferred", "agent", f"turn:{turn_ref}", clean_quote, warnings)
                    for pos_set, neg_set in _ANTONYM_PAIRS:
                        if (q_all_words & pos_set) and (w_all_words & neg_set) and not (q_all_words & neg_set):
                            warnings.append("wording_antonym_inversion_kept_inferred")
                            return ("inferred", "agent", f"turn:{turn_ref}", clean_quote, warnings)
                        if (q_all_words & neg_set) and (w_all_words & pos_set) and not (q_all_words & pos_set):
                            warnings.append("wording_antonym_inversion_kept_inferred")
                            return ("inferred", "agent", f"turn:{turn_ref}", clean_quote, warnings)
                    # Preserve restrictive scope qualifiers (`vip`, `staging`, `dev`, `internal`, `admin`)
                    for rq in ("vip", "staging", "dev", "internal", "admin"):
                        if rq in q_all_words and rq not in w_all_words:
                            warnings.append("wording_dropped_scope_qualifier_kept_inferred")
                            return ("inferred", "agent", f"turn:{turn_ref}", clean_quote, warnings)
                return (
                    "user_stated",
                    "user",
                    f"turn:{turn_ref}",
                    clean_quote,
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
    """Process one validated write-contract envelope atomically and idempotently (D-03)."""
    op = _validate_envelope(payload)
    event_id = payload["event_id"].strip()
    payload_digest = sha256_text(canonical_json(payload))

    # D-03: Wrap idempotency lookup, CAS/version read, write, and `applied` insert inside ONE
    # BEGIN IMMEDIATE transaction so concurrent processes/threads NEVER race or leave orphaned rows!
    with store.transaction():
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
            receipt = model_mod.apply_model_proposal(
                store, scope, payload, repo_root=repo_root, direct_user=direct_user
            )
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
    has_scope_key = "scope" in payload
    has_predicate_key = "predicate" in payload
    has_symbols_key = "symbols" in payload
    scope_desc, sec_scope = redact_secrets(str(payload.get("scope") or ""))
    has_exception_key = "exception" in payload
    raw_exc = payload.get("exception")
    exception_desc, sec_exc = (redact_secrets(str(raw_exc)) if raw_exc is not None else (None, False))
    conditions_extra, sec_cond = _redact_recursive(payload.get("conditions"))
    predicate = payload.get("predicate")
    if predicate is not None:
        # B-09: Reject variable-free OR reflexive tautological predicates!
        from . import model as model_mod
        if (
            isinstance(predicate, bool)
            or not model_mod._collect_expr_identifiers(predicate)
            or model_mod._has_reflexive_tautology(predicate)
        ):
            raise ClaimError(
                "tautological_predicate",
                "Claim predicate cannot be a constant or reflexive tautology; it must express a falsifiable invariant.",
            )
    symbols_raw = payload.get("symbols") or []
    if not isinstance(symbols_raw, list):
        raise ClaimError("invalid_symbols", "Field 'symbols' must be a list of strings.")
    requests_model = bool(payload.get("requests_model", False))
    raw_dc = payload.get("distinguishing_case")
    dispute_case, sec_dc = (redact_secrets(str(raw_dc)) if raw_dc is not None else (None, False))
    raw_act_scope = payload.get("activation_scope")
    act_scope_clean, sec_as = (redact_secrets(str(raw_act_scope)) if raw_act_scope is not None else (None, False))
    raw_reason = payload.get("reason")
    reason_clean, sec_rsn = (redact_secrets(str(raw_reason)) if raw_reason is not None else (None, False))
    if any((sec_scope, sec_exc, sec_cond, sec_dc, sec_as, sec_rsn)):
        warnings.append("secret_redacted_from_metadata")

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
    if "hypothetical_turn_cannot_authorize" in sp_warnings:
        hypothetical = True
        if kind == "rule":
            kind = "hypothesis"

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
        "SELECT a.version, a.state, a.pinned, c.authority, c.kind, c.conditions_json "
        "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
        "WHERE a.scope_id = ? AND a.claim_id = ? AND a.state = 'active'",
        (scope.id, claim_id),
    ).fetchone()
    active_version = int(active_row["version"]) if active_row else 0
    was_pinned = int(active_row["pinned"]) if active_row else 0
    active_authority = active_row["authority"] if active_row else None
    active_kind = active_row["kind"] if active_row else None

    # D-10: Also check if expected_version targets a live `candidate` row (e.g., migrated V1 protected decision!)
    candidate_target_row = None
    if active_row is None and expected_version > 0:
        candidate_target_row = store.conn.execute(
            "SELECT a.version, a.state, a.pinned, c.authority, c.kind, c.conditions_json "
            "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
            "WHERE a.scope_id = ? AND a.claim_id = ? AND a.version = ? AND a.state = 'candidate'",
            (scope.id, claim_id, expected_version),
        ).fetchone()
        if candidate_target_row is not None:
            was_pinned = max(was_pinned, int(candidate_target_row["pinned"]))

    # D-01: Surface cross-scope claim_id awareness without breaking H02 strict scope isolation!
    if expected_version == 0 and active_version == 0 and current_max > 0:
        other_scope = store.conn.execute(
            "SELECT 1 FROM active WHERE claim_id = ? AND scope_id != ? LIMIT 1",
            (claim_id, scope.id),
        ).fetchone()
        if other_scope is not None:
            warnings.append("cross_scope_claim_id_exists")

    # Security guard (Audit #3 & B-07): An unauthenticated `inferred` proposal can NEVER
    # retire, replace, downgrade, or inherit `pinned=1` from an active `user_stated`,
    # `project_contract`, `legacy`, or `pinned=1` claim!
    inferred_vs_protected = (
        authority == "inferred"
        and active_row is not None
        and (active_authority in ("user_stated", "project_contract", "legacy") or was_pinned == 1)
    )
    if inferred_vs_protected and active_kind == "rule" and kind != "rule":
        warnings.append("inferred_cannot_downgrade_rule_kind")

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
        if active_version == 0 and (expected_version == current_max or candidate_target_row is not None):
            concurrent_conflict = False
        else:
            concurrent_conflict = True
            warnings.append(
                f"cas_mismatch_expected_{expected_version}_active_{active_version}_stored_as_disputed"
            )

    new_version = current_max + 1
    prior_version = expected_version if (0 < expected_version <= current_max) else (active_version or None)

    # B-08: On op="correct", preserve prior exception, scope, predicate, and symbols when omitted
    # unless explicitly supplied or cleared!
    if op == "correct" and prior_version:
        prior_row = store.conn.execute(
            "SELECT predicate_json, conditions_json FROM claim WHERE id = ? AND version = ?",
            (claim_id, prior_version),
        ).fetchone()
        if prior_row is not None:
            prior_cond = json.loads(prior_row["conditions_json"])
            if not has_exception_key and not payload.get("clear_exception") and prior_cond.get("exception") is not None:
                exception_desc = prior_cond["exception"]
            if not has_scope_key and not scope_desc and prior_cond.get("scope"):
                scope_desc = prior_cond["scope"]
            if not has_predicate_key and predicate is None and prior_row["predicate_json"]:
                predicate = json.loads(prior_row["predicate_json"])
            if not has_symbols_key and not symbols_raw and prior_cond.get("symbols"):
                symbols_raw = list(prior_cond["symbols"])
                bindings, ambiguities = _resolve_symbols(store, scope, symbols_raw, repo_root)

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
    if act_scope_clean:
        conditions_obj["activation_scope"] = act_scope_clean
    if reason_clean:
        conditions_obj["reason"] = reason_clean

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

        # If promoting to active and an older version is active or candidate in this scope, retire it (D-10)
        if new_state == "active" and active_row is not None:
            store.conn.execute(
                "UPDATE active SET state = 'retired' "
                "WHERE scope_id = ? AND claim_id = ? AND version = ? AND state = 'active'",
                (scope.id, claim_id, active_version),
            )
        if new_state == "active" and candidate_target_row is not None:
            store.conn.execute(
                "UPDATE active SET state = 'retired' "
                "WHERE scope_id = ? AND claim_id = ? AND version = ? AND state = 'candidate'",
                (scope.id, claim_id, int(candidate_target_row["version"])),
            )
        # RT10: When an authenticated user correction promotes to active, resolve open conflicts
        # and retire superseded disputed proposals for this claim (preserving immutable history!)
        if new_state == "active" and op == "correct" and authority == "user_stated":
            store.conn.execute(
                "UPDATE active SET state = 'retired' "
                "WHERE scope_id = ? AND claim_id = ? AND state = 'disputed'",
                (scope.id, claim_id),
            )
            store.conn.execute(
                "UPDATE conflict_pair SET resolved = 1 "
                "WHERE scope_id = ? AND (claim_a = ? OR claim_b = ?) AND resolved = 0",
                (scope.id, claim_id, claim_id),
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
            # C19: Also persist direct rule -> shared SQL table edges so a delete+add rename
            # of one writer file never severs the rule from its shared SQL resource!
            if b["node_key"].startswith("symbol:"):
                sql_res_rows = store.conn.execute(
                    "SELECT dependent, dependency FROM dep WHERE scope_id = ? "
                    "AND (dependent = ? OR dependency = ?)",
                    (scope.id, b["node_key"], b["node_key"]),
                ).fetchall()
                for srr in sql_res_rows:
                    for ep in (srr["dependent"], srr["dependency"]):
                        if ep.startswith("field:sql.") and ep.count(".") == 1:
                            store.conn.execute(
                                "INSERT INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'binds_resource', 'exact', ?) "
                                "ON CONFLICT(scope_id, dependent, dependency, role) DO NOTHING",
                                (scope.id, rule_node_key, ep, f"claim:{claim_id}@{new_version}"),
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
    reason_raw = str(payload.get("reason") or payload.get("wording") or "Explicit retirement")
    reason, _ = redact_secrets(reason_raw)

    if expected_version is not None:
        row = store.conn.execute(
            "SELECT version, state, pinned FROM active "
            "WHERE scope_id = ? AND claim_id = ? AND version = ? AND state IN ('active','candidate','disputed')",
            (scope.id, claim_id, int(expected_version)),
        ).fetchone()
        if row is None:
            live = store.conn.execute(
                "SELECT version, state FROM active "
                "WHERE scope_id = ? AND claim_id = ? AND state IN ('active','candidate','disputed') "
                "ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'candidate' THEN 1 ELSE 2 END, version DESC LIMIT 1",
                (scope.id, claim_id),
            ).fetchone()
            if live is None:
                raise ClaimError("claim_not_found", f"No live claim '{claim_id}' in current scope.")
            raise ClaimError(
                "version_conflict",
                f"Expected version {expected_version}, found {int(live['version'])}.",
                {"claim_id": claim_id, "expected_version": expected_version, "current_version": int(live["version"])},
            )
    else:
        row = store.conn.execute(
            "SELECT version, state, pinned FROM active "
            "WHERE scope_id = ? AND claim_id = ? AND state IN ('active','candidate','disputed') "
            "ORDER BY CASE state WHEN 'active' THEN 0 WHEN 'candidate' THEN 1 ELSE 2 END, version DESC LIMIT 1",
            (scope.id, claim_id),
        ).fetchone()
        if row is None:
            raise ClaimError("claim_not_found", f"No live claim '{claim_id}' in current scope.")
    cur_ver = int(row["version"])

    authority, ev_kind, ev_origin, ev_excerpt, warnings = _verify_speaker(
        store, scope, payload, direct_user=direct_user
    )
    # B-02: When retiring via a host turn (not direct_user):
    # 1. Forbid reusing any turn that already supports this claim.
    # 2. Require positive (NON-negated!) retirement intent ("Do not remove..." MUST NOT retire!).
    # 3. Require substantive lexical overlap with target claim wording/id (unrelated "remove unused import" MUST NOT retire!).
    if authority == "user_stated" and not direct_user:
        turn_ref = payload.get("turn_ref")
        prior_support = store.conn.execute(
            "SELECT 1 FROM support s JOIN evidence e ON e.id = s.evidence_id "
            "WHERE s.claim_id = ? AND e.origin = ? AND s.relation = 'supports' LIMIT 1",
            (claim_id, f"turn:{turn_ref}"),
        ).fetchone()
        if prior_support is not None:
            authority = "inferred"
            warnings.append("cannot_retire_using_supporting_turn")
        else:
            turn = store.get_turn(scope.id, str(turn_ref)) if turn_ref else None
            turn_txt = _normalize_whitespace(turn["text_excerpt"]).lower() if turn else ""
            m_ret = _RETIRE_INTENT_RE.search(turn_txt)
            if not m_ret:
                authority = "inferred"
                warnings.append("turn_lacks_explicit_retirement_intent")
            else:
                # Reject negated retirement verbs ("Do not remove ...", "Never retire ...")!
                before_ret = turn_txt[: m_ret.start()]
                if _STRICT_NEGATION_RE.search(before_ret):
                    authority = "inferred"
                    warnings.append("negated_retirement_phrase_rejected")
                else:
                    # Require overlap with the target claim's wording or claim_id!
                    crow_t = store.conn.execute(
                        "SELECT wording, created_at FROM claim WHERE id = ? AND version = ?",
                        (claim_id, cur_ver),
                    ).fetchone()
                    target_text = (
                        f"{claim_id.replace('.', ' ').replace('_', ' ')} {(crow_t['wording'] if crow_t else '')}"
                    ).lower()
                    t_toks = {t for t in re.findall(r"[a-z0-9]{3,}", turn_txt) if t not in _CONTENT_STOPWORDS}
                    c_toks = {t for t in re.findall(r"[a-z0-9]{3,}", target_text) if t not in _CONTENT_STOPWORDS}
                    if c_toks and not (t_toks & c_toks):
                        authority = "inferred"
                        warnings.append("retirement_turn_unrelated_to_claim")

    # Section 4.3: A retirement needs explicit user intent. Retiring a protected statement
    # never follows automatically from code drift.
    if authority != "user_stated":
        raise ClaimError(
            "retirement_requires_user_intent",
            f"Cannot retire claim '{claim_id}' without explicit authenticated user intent.",
            {"claim_id": claim_id, "pinned": bool(row["pinned"]), "warnings": warnings},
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
