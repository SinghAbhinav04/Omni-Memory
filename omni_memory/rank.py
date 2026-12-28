"""Minimal lexical field matching for optional rationale and observations.

Retained and slimmed from V1: tokenization and lexical matching ONLY.
Citation feedback, recency decay, confidence multipliers, and protection boosts
are intentionally removed from correctness decisions. Exact bindings always
take precedence over lexical matching.
"""
from __future__ import annotations

import math
import re
from typing import Any

_STOP = frozenset(
    "a an the and or of to in on for with is are be this that it its as at by "
    "from how does do we our i you what when where which who why can use using "
    "used into via".split()
)
# Keep negation tokens ("not", "no", "never", "must", "except", "only")!
_TOKEN = re.compile(r"[a-z0-9_]+")


def tokens(text: str) -> list[str]:
    """Lowercase alnum/underscore tokens preserving negation words."""
    return [
        t for t in _TOKEN.findall((text or "").lower())
        if len(t) > 1 and t not in _STOP
    ]


def lexical_score(item: dict[str, Any], query_terms: list[str], idf: dict[str, float]) -> float:
    """Pure lexical score over symbols, files, wording, scope, and exception."""
    if not query_terms:
        return 0.0
    fields = {
        "symbols": (" ".join(item.get("symbols") or []), 3.0),
        "files": (" ".join(item.get("files") or []), 2.0),
        "wording": (item.get("wording") or "", 1.2),
        "scope": (item.get("scope") or "", 1.0),
        "exception": (item.get("exception") or "", 1.0),
    }
    ftoks = {k: set(tokens(v)) for k, (v, _) in fields.items()}
    ftext = {k: v.lower() for k, (v, _) in fields.items()}

    score = 0.0
    matched = 0
    for term in query_terms:
        term_score = 0.0
        for fname, (_, weight) in fields.items():
            if term in ftoks[fname]:
                term_score += weight * 1.0
            elif any(t.startswith(term) or term.startswith(t) for t in ftoks[fname]):
                term_score += weight * 0.45
            elif term in ftext[fname]:
                term_score += weight * 0.15
        if term_score > 0:
            matched += 1
            score += idf.get(term, 1.0) * (term_score * 2.2 / (term_score + 1.2))
    if matched == 0:
        return 0.0
    coverage = matched / len(query_terms)
    return score * (0.4 + 0.6 * coverage)


def rank_lexical(items: list[dict[str, Any]], query: str) -> list[tuple[float, dict[str, Any]]]:
    """Return `(score, item)` pairs with positive lexical match, sorted descending."""
    terms = list(dict.fromkeys(tokens(query)))
    if not terms or not items:
        return []
    n = len(items)
    df: dict[str, int] = {}
    for item in items:
        bag = set(
            tokens(
                " ".join([
                    " ".join(item.get("symbols") or []),
                    " ".join(item.get("files") or []),
                    item.get("wording") or "",
                    item.get("scope") or "",
                    item.get("exception") or "",
                ])
            )
        )
        for t in terms:
            if t in bag:
                df[t] = df.get(t, 0) + 1
    idf = {t: math.log(1.0 + n / (1.0 + df.get(t, 0))) for t in terms}
    scored = []
    for item in items:
        s = lexical_score(item, terms, idf)
        if s > 0:
            scored.append((s, item))
    scored.sort(key=lambda pair: (-pair[0], pair[1].get("claim_id", ""), -int(pair[1].get("version", 0))))
    return scored
