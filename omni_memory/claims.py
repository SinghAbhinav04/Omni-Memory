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

# Detect common credential/secret shapes so they are never persisted verbatim (B-06 / B4-SEC-FMT / B6-FMT / D-R6-04).
# NOTE: Every pattern MUST stay O(N) linear time (no unbounded unanchored quantifiers before keywords!).
_SECRET_PATTERNS = [
    re.compile(r"(?:sk|rk)[-_](?:live|test|proj|ant|svcacct)?[-_A-Za-z0-9]{16,}"),
    re.compile(r"whsec_[A-Za-z0-9]{16,}"),
    re.compile(r"gh[pousr]_[A-Za-z0-9]{20,}"),
    re.compile(r"github_pat_[A-Za-z0-9_]{20,}"),
    re.compile(r"glpat-[A-Za-z0-9_-]{16,}"),
    re.compile(r"SG\.[A-Za-z0-9_-]{12,}\.[A-Za-z0-9_-]{12,}"),
    re.compile(r"pypi-[A-Za-z0-9_-]{20,}"),
    re.compile(r"(?:hf|npm)_[A-Za-z0-9]{20,}"),
    re.compile(r"(?:AKIA|ASIA)[0-9A-Z]{16}"),
    re.compile(r"xox[baprs]-[A-Za-z0-9-]{10,}"),
    re.compile(r"AIza[0-9A-Za-z_-]{35}"),
    re.compile(r"\bdapi[0-9a-fA-F]{16,}\b"),
    re.compile(r"\bdo[pru]_v1_[0-9a-fA-F]{20,}\b"),
    re.compile(r"\bhv[sb]\.[A-Za-z0-9_-]{16,}\b"),
    re.compile(r"\bAGE-SECRET-KEY-1[A-Z0-9]{30,}\b"),
    re.compile(r"eyJ[A-Za-z0-9_-]{8,}\.eyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}"),
    re.compile(r"(?i)\bAuthorization\s*:\s*(?:Bearer|Basic|Token|Digest|AWS4-HMAC-SHA256)[ \t]+[^\r\n]{8,}"),
    re.compile(r"(?i)\bBearer[ \t]+[A-Za-z0-9._~+/=-]{16,}"),
    re.compile(r"(?i)\bcurl\s+(?:-[a-zA-Z]+\s+|--[a-z-]+\s+)*(?:-u|--user)\s+[^\s:'\"]+:[^\s'\"]+"),
    re.compile(r"https://hooks\.slack\.com/services/[A-Za-z0-9/_-]{16,}"),
    re.compile(r"(?<![A-Za-z0-9+.-])[a-zA-Z][a-zA-Z0-9+.-]{1,15}://[^/\s:@]{0,64}:[^/\s@]{1,128}@[^\s\"']+"),
    re.compile(r"(?i)[?&](?:api[_-]?key|apikey|token|access[_-]?token|secret|auth|sig|signature|key)=[^&\s'\"#]{8,}"),
    re.compile(r"-----BEGIN [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----[\s\S]*?(?:-----END [A-Z0-9 ]{0,40}PRIVATE KEY(?: BLOCK)?-----|$)"),
    re.compile(
        r"(?i)['\"]?(?<![A-Za-z0-9_-])[A-Za-z0-9_-]{0,32}(?:api[_-]?key|secret(?:_access_key)?|access[_-]?key|password|passwd|db_pass|private[_-]?key|token|bearer)['\"]?[ \t]*[:=][ \t]*(?:[|>][-+]?[ \t]*\r?\n[ \t]+|\r?\n[ \t]+)?(?:'[^'\r\n]{8,}'|\"[^\"\r\n]{8,}\"|[^\s'\"\\,;]{8,})"
    ),
]

# Detect hypothetical/question/uncertain/reported-speech/retracted/sarcastic phrasing that must not be promoted to an active rule (B-04 / B4-NL / B-R5-08 / B6-NL).
_HYPOTHETICAL_PREFIX = re.compile(
    r"^\s*(could|should|would|might|may|can|what\s+if|if\s+we|suppose|hypothetically|maybe|perhaps|probably|possibly|"
    r"assuming|imagine|wonder(?:ing)?\s+(?:if|whether)|curious\s+(?:if|whether)|is\s+it\s+true|"
    r"previously\b|formerly\b|historically\b|for\s+the\s+sake\s+of\s+argument|as\s+a\s+thought\s+experiment|"
    r"in\s+a\s+hypothetical|yeah\s+sure\b|before\s+we\b|"
    r"wait[\s,\u2014-]+(?:are|is|do|should|could|no\b|actually))\b",
    re.IGNORECASE,
)
_HYPOTHETICAL_PHRASE = re.compile(
    r"(?:\b(not\s+sure|unsure|not\s+decided|haven'?t\s+decided|have\s+not\s+decided|undecided|still\s+deciding|"
    r"let'?s\s+(?:discuss|check|think|explore|revisit|consider|talk\s+about)|"
    r"brainstorm\w*|thinking\s+about|what\s+if|if\s+we\s+(?:ever|were|launch|decide|should|could)|"
    r"hypothetically|hypothetical\s+scenario|in\s+a\s+hypothetical|for\s+the\s+sake\s+of\s+argument|thought\s+experiment|"
    r"suppose\s+we|wonder(?:ing)?\s+(?:if|whether)|curious\s+(?:if|whether)|maybe\s+we|perhaps\s+we|"
    r"could\s+we|should\s+we|would\s+we|might\s+we|we\s+(?:could|might|may)\b|in\s+theory|"
    r"what\s+about|how\s+about|is\s+it\s+true\s+that|before\s+we\s+(?:remove|drop|retire|change|delete|disable|decide)|"
    r"probably|possibly|asked\s+(?:whether|if)|suggested\s+(?:we|that)|claimed\s+(?:that\s+)?|"
    r"[a-z]+\s+(?:thinks|believes|feels|suspects|guesses|wants\s+to|proposed|recommended)\s+|"
    r"need\s+to\s+decide\b|decide\s+whether\b|we\s+rejected\b|ruled\s+out\b|"
    r"previously,\s*|formerly,\s*|historically,\s*|last\s+quarter\b|"
    r"in\s+the\s+(?:legacy|old)\s+system|old\s+spec\s+said|used\s+to\s+(?:say|be)|"
    r"which\s+caused\s+outages?|decided\s+against|terrible\s+idea|bad\s+idea|should\s+avoid|"
    r"instead\s+of|rather\s+than|i\s+(?:strongly\s+)?(?:disagree|oppose)|"
    r"scratch\s+that|never\s*mind|forget\s+(?:i\s+said|that|about\s+that)|just\s+kidding|take\s+that\s+back|"
    r"disregard\s+that|ignore\s+what\s+i\s+said|yeah\s+sure\b|"
    r"wait[\s,\u2014-]+no\b|actually[\s,]+(?:scratch|never\s*mind|no\b|forget|don'?t|do\s+not)|"
    r"(?:am\s+|i'?m\s+)?not\s+saying|not\s+claiming|don'?t\s+assume|do\s+not\s+assume|not\s+suggesting)\b|(?:^|\s)/s(?:\s|$))",
    re.IGNORECASE,
)
_NEGATION_OR_HEDGE_RE = re.compile(
    r"\b(never|not|no|don't|do\s+not|doesn't|does\s+not|didn't|did\s+not|must\s+not|mustn't|"
    r"cannot|can't|won't|will\s+not|should\s+not|shouldn't|refuse\w*|avoid\w*|forbid\w*|prohibit\w*|"
    r"oppose\w*|disagree\w*|reject\w*|decided\s+against|instead\s+of|rather\s+than|"
    r"false|wrong|incorrect|terrible\s+idea|bad\s+idea|without|unless|except|only\s+if|when\s+testing|if|when)\b",
    re.IGNORECASE,
)
_SUFFIX_QUALIFIER_RE = re.compile(
    r"(?:\b(is\s+(?:completely\s+|totally\s+|strictly\s+|a\s+)?(?:false|wrong|incorrect|forbidden|prohibited|untrue|invalid|terrible|bad\s+idea|not\s+allowed)|"
    r"not\s+true|never\s+true|not\s+allowed|do\s+not\s+want|don't\s+want|old\s+bug|must\s+change|"
    r"disagree|oppose|only\s+if|only\s+when|in\s+\w+\s+only|\bonly\b|unless|except|excluding|other\s+than|provided\s+that|"
    r"no,\s*keep|keep\s+it|must\s+keep|must\s+stay|caused\s+outages?|"
    r"scratch\s+that|never\s*mind|forget\s+(?:i\s+said|that)|just\s+kidding|wait[\s,\u2014-]+no\b|no\s+one\s+is|last\s+quarter)\b|(?:^|\s)/s(?:\s|$))",
    re.IGNORECASE,
)
_EXCEPTION_CLAUSE_RE = re.compile(r"\b(except|unless|excluding|other\s+than|save\s+for)\b", re.IGNORECASE)
_RESTRICTIVE_QUALIFIERS = frozenset({
    "only", "vip", "staging", "dev", "local", "locally", "internal", "admin", "enterprise",
    "require", "requires", "required", "must", "mandatory", "enforce", "enforced",
})
_ANTONYM_PAIRS = (
    ({"require", "requires", "required", "must", "mandatory", "enforce", "necessary"}, {"skip", "bypass", "ignore", "optional", "waive", "unnecessary"}),
    ({"allow", "allows", "permit", "permits"}, {"forbid", "prohibit", "block", "deny", "reject"}),
    ({"under", "below"}, {"over", "above"}),
    ({"within", "before"}, {"after"}),
    ({"maximum", "max"}, {"minimum", "min"}),
    ({"valid"}, {"invalid"}),
    ({"enable", "enabled", "enables"}, {"disable", "disabled", "disables"}),
    ({"authenticated", "authenticate"}, {"unauthenticated"}),
    ({"encrypted", "encrypt"}, {"unencrypted"}),
    ({"verified", "verify"}, {"unverified"}),
    ({"authorized", "authorize"}, {"unauthorized"}),
    ({"active"}, {"inactive"}),
    ({"trusted"}, {"untrusted"}),
    ({"safe"}, {"unsafe"}),
    ({"mutable"}, {"immutable"}),
)
_PHRASE_ANTONYM_PAIRS = (
    ("at most", "at least"),
    ("less than", "more than"),
    ("less than", "greater than"),
    ("less than", "at most"),
    ("less than", "at least"),
    ("greater than", "at least"),
    ("greater than", "at most"),
    ("more than", "at least"),
    ("more than", "at most"),
    ("no more than", "no less than"),
    ("up to", "at least"),
)
_ROLE_SWAP_VERBS = frozenset({
    "delete", "remove", "approve", "override", "modify", "create", "cancel",
    "refund", "charge", "exempt", "bypass", "access", "read", "write", "update", "grant", "revoke",
})
_STRICT_NEGATION_RE = re.compile(
    r"\b(never|not|no|don't|do\s+not|doesn't|does\s+not|must\s+not|mustn't|cannot|can't|won't|will\s+not|"
    r"should\s+not|shouldn't|forbid\w*|prohibit\w*|disallow\w*|not\s+allowed|exceed\s+never|must\s+never)\b",
    re.IGNORECASE,
)
_POST_RETIRE_NEGATION_RE = re.compile(
    r"\b(is\s+(?:strictly\s+|completely\s+|explicitly\s+)?(?:forbidden|prohibited|disallowed|not\s+allowed|wrong|banned|unacceptable|rejected)|"
    r"would\s+break|will\s+break|unacceptable|mistake|bad\s+idea|terrible\s+idea|never\s+mind|ruled\s+out|vetoed|"
    r"not\s+allowed|no,\s*keep|keep\s+it|keep\s+the|must\s+keep|must\s+stay|do\s+not|don't|never\s+(?:do|allow))\b",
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
    "great", "looks", "carry", "hey", "hi", "must", "should", "never", "only",
    "always", "can", "will", "not", "all", "any",
})
_RETIRE_EXTRA_STOPWORDS = frozenset({
    "file", "files", "log", "logs", "cache", "temp", "temporary", "clean", "old", "new",
    "rule", "rules", "policy", "policies", "system", "code", "limit", "check", "update",
    "retire", "remove", "drop", "revoke", "cancel", "delete", "disable", "deprecate",
    "scrap", "lift", "waive", "rescind", "longer", "stop", "enforcing",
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
            # B-R5-09a: Redact BOTH dict keys AND dict values!
            nk, hk = redact_secrets(str(k)) if isinstance(k, str) else (k, False)
            nv, h = _redact_recursive(v)
            had = had or hk or h
            out_d[nk] = nv
        return out_d, had
    return obj, False


_SUSPICIOUS_INVISIBLE_CHARS = frozenset({
    "\u2800",  # Braille Pattern Blank
    "\u3164",  # Hangul Filler (NFKC -> U+1160)
    "\uffa0",  # Halfwidth Hangul Filler (NFKC -> U+1160)
    "\u02c8", "\u02cc",  # Modifier letter stress marks
    "\u2028", "\u2029",  # Line/paragraph separators
    "\u202a", "\u202b", "\u202c", "\u202d", "\u202e",  # Bidi overrides (R7-UNI-05)
    "\u2066", "\u2067", "\u2068", "\u2069",  # Bidi isolates
})
_BIDI_OVERRIDE_RE = re.compile(r"[\u202a-\u202e\u2066-\u2069]")


def _strip_combining_marks(s: str) -> str:
    """Fold combining diacritical marks (`Mn`) for secondary polarity/antonym defense (R7-UNI-09)."""
    return "".join(ch for ch in unicodedata.normalize("NFD", s) if unicodedata.category(ch) != "Mn")


def _has_mixed_script_confusable(s: str) -> bool:
    """Detect mixed-script & full-script homoglyph spoofing, bidi overrides, and invisible obfuscators (B4-UNI / B6-UNI / R7-UNI)."""
    if not s:
        return False
    has_latin = False
    has_non_latin = False
    for ch in s:
        cp = ord(ch)
        cat = unicodedata.category(ch)
        # Flag control chars (except \n, \r, \t), bidi overrides, and known invisible obfuscators
        if (cat == "Cc" and ch not in ("\n", "\r", "\t")) or ch in _SUSPICIOUS_INVISIBLE_CHARS:
            return True
        # IPA / Phonetic Extensions / Latin Extended-D small-cap lookalikes (`U+0250..U+02AF`, `U+1D00..U+1DBF`, `U+A720..U+A7FF`)
        if (0x0250 <= cp <= 0x02AF) or (0x1D00 <= cp <= 0x1DBF) or (0xA720 <= cp <= 0xA7FF):
            return True
        if not ch.isalpha():
            continue
        name = unicodedata.name(ch, "")
        if "LATIN" in name:
            has_latin = True
        elif name:
            # Universally catch ANY non-Latin script (Cyrillic, Greek, Armenian, Cherokee, Lisu, Georgian, etc.) mixed with Latin!
            has_non_latin = True
    if has_latin and has_non_latin:
        return True
    return False


_INVISIBLE_MN_CHARS = frozenset({
    "\u034f",  # Combining Grapheme Joiner (CGJ)
    "\u115f", "\u1160",  # Hangul fillers
    "\u17b4", "\u17b5",  # Khmer vowel inherent
    "\u180b", "\u180c", "\u180d", "\u180e", "\u180f",  # Mongolian free variation selectors
    "\u2800", "\u3164", "\uffa0", "\u02c8", "\u02cc",  # Braille blank, Hangul fillers, stress marks (B6-UNI)
    *(chr(c) for c in range(0xFE00, 0xFE10)),  # Variation Selectors 1..16
    *(chr(c) for c in range(0xE0100, 0xE01F0)),  # Variation Selectors Supplement
})


def _strip_invisible(s: str) -> str:
    return "".join(
        ch for ch in (s or "")
        if unicodedata.category(ch) != "Cf"
        and not (unicodedata.category(ch) == "Cc" and ch not in ("\n", "\r", "\t"))
        and ch not in _INVISIBLE_MN_CHARS
    )


def _normalize_whitespace(s: str) -> str:
    # B4-UNI-01..04, B4-NL-10, B-R5-07 & B6-UNI:
    # 1. Strip invisible format (`Cf`), control (`Cc`), & invisible filler/selector chars BEFORE NFKC.
    # 2. Apply NFKC so real diacritics (NFC `café` == NFD `cafe\u0301`) compose identically AND fullwidth `？` -> `?`!
    # 3. Strip again AFTER NFKC (since NFKC maps `U+3164`/`U+FFA0` -> `U+1160`!).
    # 4. Normalize all apostrophe/quote variants to ASCII.
    cleaned = _strip_invisible(s or "")
    norm = _strip_invisible(unicodedata.normalize("NFKC", cleaned.strip()))
    for ch in ("\u2019", "\u2018", "\u02bc", "\u02b9", "\u2032"):
        norm = norm.replace(ch, "'")
    for ch in ("\u201c", "\u201d", "\u2033"):
        norm = norm.replace(ch, '"')
    norm = norm.replace("\u00a0", " ")
    return re.sub(r"\s+", " ", norm)


_RATE_UNIT_RE = re.compile(
    r"\b(?:(once|twice|thrice)\s+(?:per|a|an|every)\s+|(?:per|every)\s+)"
    r"(second|sec|minute|min|hour|hr|day|week|month|year|millisecond|ms)s?\b|"
    r"\b(hourly|daily|weekly|monthly|yearly|annually)\b",
    re.IGNORECASE,
)
_RATE_UNIT_NORM = {
    "sec": "second", "min": "minute", "hr": "hour", "ms": "millisecond",
    "hourly": "hour", "daily": "day", "weekly": "week", "monthly": "month",
    "yearly": "year", "annually": "year",
}


def _extract_rate_units(text: str) -> list[str]:
    out: list[str] = []
    for m in _RATE_UNIT_RE.finditer(text.lower()):
        if m.group(3):
            out.append(_RATE_UNIT_NORM.get(m.group(3), m.group(3)))
        else:
            freq = (m.group(1) or "").strip()
            unit = _RATE_UNIT_NORM.get(m.group(2), m.group(2))
            out.append(f"{freq} per {unit}".strip())
    return out


def _extract_numeric_tokens(text: str) -> list[str]:
    """Extract signed numbers with attached OR space-separated units (`$10`, `10%`, `24h`, `24 hours`, `-10`) (B4-SEM / B-R5-08e)."""
    raw = re.findall(
        r"(?:[$€£¥]-?\d+(?:\.\d+)?|"
        r"(?<![A-Za-z0-9])-?\d+(?:\.\d+)?(?:"
        r"(?:%|ms|us|ns|hr|hrs|sec|min|kb|mb|gb|[smhd])(?![A-Za-z0-9])|"
        r"\s+(?:hours?|hrs?|days?|minutes?|mins?|seconds?|secs?|weeks?|months?|years?|dollars?|cents?|percent|usd|eur|gbp|ms|kb|mb|gb)\b"
        r")?)",
        text.lower(),
    )
    out: list[str] = []
    for tok in raw:
        t = re.sub(r"\s+", " ", tok.strip())
        # Normalize plural unit word (`hours` -> `hour`, `days` -> `day`)
        parts = t.split(" ")
        if len(parts) == 2:
            parts[1] = _stem_token(parts[1])
            t = " ".join(parts)
        out.append(t)
    return out


def _stem_token(tok: str) -> str:
    if len(tok) > 3 and tok.endswith("s") and not tok.endswith("ss"):
        return tok[:-1]
    return tok


def _has_entity_role_swap(quote_norm: str, wording_norm: str) -> bool:
    """Detect swapped subject/object roles around a shared transitive verb OR `from X to Y` prepositions (B4-SEM-07 / B-R5-08f)."""
    # Prepositional swap: `from <X> to <Y>` vs `from <Y> to <X>`
    m_q_ft = re.search(r"\bfrom\s+([a-z][a-z0-9_-]{2,})\s+to\s+([a-z][a-z0-9_-]{2,})\b", quote_norm)
    m_w_ft = re.search(r"\bfrom\s+([a-z][a-z0-9_-]{2,})\s+to\s+([a-z][a-z0-9_-]{2,})\b", wording_norm)
    if m_q_ft and m_w_ft:
        qx, qy = _stem_token(m_q_ft.group(1)), _stem_token(m_q_ft.group(2))
        wx, wy = _stem_token(m_w_ft.group(1)), _stem_token(m_w_ft.group(2))
        if qx != qy and qx == wy and qy == wx:
            return True

    q_words = re.findall(r"[a-z]+", quote_norm)
    w_words = re.findall(r"[a-z]+", wording_norm)
    for verb in _ROLE_SWAP_VERBS:
        if verb in q_words and verb in w_words:
            qi = q_words.index(verb)
            wi = w_words.index(verb)
            q_subj = {_stem_token(t) for t in q_words[:qi] if len(t) >= 3 and t not in _CONTENT_STOPWORDS}
            q_obj = {_stem_token(t) for t in q_words[qi + 1 :] if len(t) >= 3 and t not in _CONTENT_STOPWORDS}
            w_subj = {_stem_token(t) for t in w_words[:wi] if len(t) >= 3 and t not in _CONTENT_STOPWORDS}
            w_obj = {_stem_token(t) for t in w_words[wi + 1 :] if len(t) >= 3 and t not in _CONTENT_STOPWORDS}
            if q_subj and q_obj and w_subj and w_obj:
                if (q_subj & w_obj) and (q_obj & w_subj) and not (q_subj & w_subj):
                    return True
    return False


_PRED_WHITELIST_ARITY: dict[str, tuple[int, int]] = {
    "eq": (2, 2),
    "ne": (2, 2),
    "lt": (2, 2),
    "le": (2, 2),
    "gt": (2, 2),
    "ge": (2, 2),
    "add": (2, 2),
    "sub": (2, 2),
    "and": (1, 16),
    "or": (1, 16),
    "not": (1, 1),
    "if": (3, 3),
    "enum": (1, 1),
}


def _validate_predicate_shape(expr: Any) -> None:
    """Validate predicate operator whitelist & arity at claim-record time (B4-PM-01)."""
    if isinstance(expr, bool):
        return
    if isinstance(expr, int):
        return
    if isinstance(expr, str):
        if not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}", expr):
            raise ClaimError("invalid_predicate", f"Invalid predicate identifier: {expr!r}.")
        return
    if isinstance(expr, list) and expr:
        op = expr[0]
        if not isinstance(op, str) or op not in _PRED_WHITELIST_ARITY:
            raise ClaimError("invalid_predicate", f"Unsupported predicate operator: {op!r}.")
        lo, hi = _PRED_WHITELIST_ARITY[op]
        argc = len(expr) - 1
        if argc < lo or argc > hi:
            raise ClaimError("invalid_predicate", f"Operator {op!r} expects {lo}..{hi} args, got {argc}.")
        if op == "enum":
            if not isinstance(expr[1], str) or not re.fullmatch(r"[A-Za-z][A-Za-z0-9_]{0,47}", expr[1]):
                raise ClaimError("invalid_predicate", f"Invalid enum literal: {expr[1]!r}.")
            return
        for ch in expr[1:]:
            _validate_predicate_shape(ch)
        return
    raise ClaimError("invalid_predicate", f"Malformed predicate expression: {expr!r}.")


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
        clean_origin, _ = redact_secrets(str(turn_ref or "cli:direct_user"))
        return (
            "user_stated",
            "user",
            clean_origin,
            excerpt,
            warnings,
        )

    clean_turn_ref_str, _ = redact_secrets(str(turn_ref)) if turn_ref is not None else ("", False)
    if turn_ref:
        turn = store.get_turn(scope.id, str(turn_ref))
        if turn is not None and turn["speaker"] == "user":
            # B4-UNI-03: Mixed-script homoglyph spoofing in wording/quote/turn cannot earn user_stated authority!
            if _has_mixed_script_confusable(str(wording)) or _has_mixed_script_confusable(str(source_quote or "")):
                warnings.append("suspicious_homoglyph_kept_inferred")
                return (
                    "inferred",
                    "agent",
                    f"turn:{clean_turn_ref_str}",
                    clean_quote or turn["text_excerpt"][:240],
                    warnings,
                )
            # Req 7 & B4-NL: A hypothetical, conditional, reported-speech, or interrogative user turn
            # can NEVER authorize a declarative user_stated requirement, correction, or retirement!
            if is_hypothetical_statement(turn["text_excerpt"]):
                warnings.append("hypothetical_turn_cannot_authorize")
                return (
                    "inferred",
                    "agent",
                    f"turn:{clean_turn_ref_str}",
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
                    f"turn:{clean_turn_ref_str}",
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
                    f"turn:{clean_turn_ref_str}",
                    clean_quote,
                    warnings,
                )

            # Require whole-word boundary match inside the user turn
            m_q = re.search(r"(?<!\w)" + re.escape(norm_quote) + r"(?!\w)", norm_turn)
            if m_q is not None:
                # RT06, B-04 & B4-NL: Inspect BOTH prefix/suffix AND full turn semantics!
                prefix_raw = norm_turn[: m_q.start()]
                suffix_raw = norm_turn[m_q.end() :]
                op_name = str(payload.get("op") or "record")
                norm_wording = _normalize_whitespace(str(wording)).lower()
                # R7-UNI-09: Also check diacritic-stripped form (`n\u0323ot` -> `not`) for polarity/antonym defense!
                norm_quote_plain = _strip_combining_marks(norm_quote)
                norm_wording_plain = _strip_combining_marks(norm_wording)
                q_has_neg = bool(_STRICT_NEGATION_RE.search(norm_quote) or _STRICT_NEGATION_RE.search(norm_quote_plain))
                w_has_neg = bool(_STRICT_NEGATION_RE.search(norm_wording) or _STRICT_NEGATION_RE.search(norm_wording_plain))
                prefix_has_hedge = bool(
                    re.search(
                        r"\b(if|when|unless|except|only\s+if|not\s+true|never\s+claim|false|wrong|incorrect|"
                        r"oppose\w*|disagree\w*|reject\w*|refuse\w*|decided\s+against|terrible\s+idea|bad\s+idea|"
                        r"avoid\w*|instead\s+of|rather\s+than|asked\s+(?:whether|if)|in\s+the\s+(?:legacy|old)\s+system|"
                        r"suggested|claimed|said|old\s+spec)\b",
                        prefix_raw,
                        re.IGNORECASE,
                    )
                )
                prefix_has_neg = bool(_STRICT_NEGATION_RE.search(prefix_raw))
                if prefix_has_hedge or (prefix_has_neg and (q_has_neg or not w_has_neg or op_name == "retire")):
                    warnings.append("quote_stripped_negation_or_condition")
                    return (
                        "inferred",
                        "agent",
                        f"turn:{clean_turn_ref_str}",
                        clean_quote,
                        warnings,
                    )
                if _SUFFIX_QUALIFIER_RE.search(suffix_raw):
                    warnings.append("quote_stripped_suffix_negation_or_exception")
                    return (
                        "inferred",
                        "agent",
                        f"turn:{clean_turn_ref_str}",
                        clean_quote,
                        warnings,
                    )
                # B-01, B-04, B4-NL, B4-SEM & B6-EXC/MORPH/SEM: Check BIDIRECTIONAL polarity, exceptions & semantic fidelity
                if op_name != "retire":
                    # B4-NL-08, B6-EXC-01..03 & R7/R8-EXC: Collect ALL exception clauses across the turn
                    # (both `except`/`unless`/`excluding` clauses AND positive `exempt`/`waive` sentences,
                    # skipping negated prohibitions like "No customers are exempt from payment verification.").
                    _exc_kw_stop = _CONTENT_STOPWORDS | {
                        "except", "unless", "excluding", "other", "than", "save", "for",
                        "exempt", "exempted", "exemption", "waive", "waived", "waiver",
                        "also", "too",
                    }
                    _neg_exempt_re = re.compile(
                        r"\b(?:no|none|never|not|nobody|nothing|zero|neither|nor|cannot|can't|won't|"
                        r"don't|doesn't|isn't|aren't|wasn't|weren't|without|forbid\w*|prohibit\w*|"
                        r"disallow\w*|ban\w*|deny|denied|refus\w*|reject\w*)\b"
                    )

                    def _extract_exc_clauses(text: str) -> list[str]:
                        clauses: list[str] = []
                        for sent in re.split(r"[.;!\n]+", text):
                            s = sent.strip()
                            if not s:
                                continue
                            m_ex = _EXCEPTION_CLAUSE_RE.search(s)
                            if m_ex:
                                tail = s[m_ex.end() :].strip()
                                if tail:
                                    clauses.append(tail)
                                continue
                            # Check for affirmative `exempt`/`waive` clauses (split on contrast conjunctions too)
                            for sub in re.split(r",\s*(?:but|though|although|however|while|whereas)\b", s):
                                sub_s = sub.strip()
                                if re.search(r"\b(?:exempt\w*|waiv\w*)\b", sub_s) and not _neg_exempt_re.search(sub_s):
                                    clauses.append(sub_s)
                        return clauses

                    def _exc_toks(text: str) -> set[str]:
                        return {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", text) if t not in _exc_kw_stop}

                    turn_exc_clauses = _extract_exc_clauses(norm_turn)
                    exc_field_raw = str(payload.get("exception") or "").strip()
                    exc_field_norm = _normalize_whitespace(exc_field_raw).lower() if exc_field_raw else ""
                    if turn_exc_clauses:
                        wording_exc_clauses = _extract_exc_clauses(norm_wording)
                        if not wording_exc_clauses and not exc_field_norm:
                            warnings.append("wording_dropped_exception_from_turn_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                        # Every exception clause from the turn must be preserved across wording + exception!
                        agent_exc_toks = _exc_toks(
                            " ".join(wording_exc_clauses + ([exc_field_norm] if exc_field_norm else []))
                        )
                        combined_t_exc_toks: set[str] = set()
                        for cl in turn_exc_clauses:
                            cl_toks = _exc_toks(cl)
                            combined_t_exc_toks |= cl_toks
                            if cl_toks and (len(cl_toks & agent_exc_toks) / len(cl_toks)) < 0.6:
                                warnings.append("wording_dropped_exception_from_turn_kept_inferred")
                                return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                        if exc_field_norm:
                            if exc_field_norm in ("none", "n/a", "na", "null", "nil", "no exception", "no exceptions"):
                                warnings.append("exception_mismatch_with_turn_kept_inferred")
                                return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                            f_exc_toks = _exc_toks(exc_field_norm)
                            # Require `exc_field_norm` to match at least one turn exception clause (>=60% recall),
                            # preserve negation polarity, reject widening quantifiers, AND reject silently tacking
                            # on extra coordinated groups (`and enterprise partner accounts`) not in the turn!
                            t_joined = " ".join(turn_exc_clauses)
                            t_has_non = bool(re.search(r"\b(?:non-[a-z]+|not|no|without)\b", t_joined))
                            f_has_non = bool(re.search(r"\b(?:non-[a-z]+|not|no|without)\b", exc_field_norm))
                            f_widens_quant = bool(
                                re.search(r"\b(all|every|any|everyone|anyone)\b", exc_field_norm)
                                and not re.search(r"\b(all|every|any|everyone|anyone)\b", t_joined)
                            )
                            # Split `exc_field_norm` on coordinating conjunctions/separators to catch silent
                            # exception widening ("Staff previews and enterprise partner accounts are exempt.")
                            coord_segs = [
                                seg.strip()
                                for seg in re.split(
                                    r"(?:\s*,\s*|\s*[/&+]\s*|\b(?:and|or|plus|also|including|along\s+with|as\s+well\s+as|together\s+with)\b)",
                                    exc_field_norm,
                                )
                                if seg.strip()
                            ]
                            f_widens_group = False
                            if len(coord_segs) >= 2:
                                for seg in coord_segs:
                                    seg_toks = _exc_toks(seg)
                                    if seg_toks and (len(seg_toks & combined_t_exc_toks) / len(seg_toks)) < 0.5:
                                        f_widens_group = True
                                        break
                            best_clause_cov = max(
                                ((len(_exc_toks(cl) & f_exc_toks) / len(_exc_toks(cl))) if _exc_toks(cl) else 1.0)
                                for cl in turn_exc_clauses
                            )
                            if combined_t_exc_toks and (
                                not f_exc_toks
                                or best_clause_cov < 0.6
                                or (f_has_non != t_has_non)
                                or f_widens_quant
                                or f_widens_group
                            ):
                                warnings.append("exception_mismatch_with_turn_kept_inferred")
                                return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    elif exc_field_norm:
                        # B6-EXC-03 & R7-EXC-03: Fabricating an exception on an unconditional turn must stay inferred,
                        # while legitimate turn-grounded exceptions (e.g. "and staff previews use a separate pool")
                        # whose distinctive tokens genuinely appear in `norm_turn` remain allowed!
                        exc_kw_stop = _CONTENT_STOPWORDS | {"except", "unless", "excluding", "other", "than", "save", "for"}
                        f_exc_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", exc_field_norm) if t not in exc_kw_stop}
                        t_all_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", norm_turn) if t not in _CONTENT_STOPWORDS}
                        w_all_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", norm_wording) if t not in _CONTENT_STOPWORDS}
                        distinct_exc = f_exc_toks - w_all_toks
                        starts_with_exc_kw = bool(re.match(r"^(?:except|unless|excluding|other\s+than|save\s+for)\b", exc_field_norm))
                        turn_mentions_exc = bool(re.search(r"\b(except|unless|excluding|exempt\w*|waiv\w*|other\s+than|save\s+for)\b", norm_turn))
                        if (
                            exc_field_norm in ("none", "n/a", "na", "null", "nil", "no exception", "no exceptions")
                            or (starts_with_exc_kw and not turn_mentions_exc)
                            or not distinct_exc
                            or not distinct_exc.issubset(t_all_toks)
                        ):
                            warnings.append("fabricated_exception_not_in_turn_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    # B4-NL-01..07: Even on full-turn quote, if turn has conditional/opposition/rejection
                    # clause that wording drops, reject!
                    if re.search(r"\b(if\s+\w+|when\s+\w+|only\s+if|only\s+when)\b", norm_turn) and not re.search(
                        r"\b(if\s+\w+|when\s+\w+|only\s+if|only\s+when)\b", norm_wording
                    ):
                        warnings.append("wording_dropped_condition_from_turn_kept_inferred")
                        return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    eff_turn_neg = q_has_neg or prefix_has_neg
                    if eff_turn_neg != w_has_neg:
                        warnings.append("wording_polarity_mismatch_with_quote")
                        return (
                            "inferred",
                            "agent",
                            f"turn:{clean_turn_ref_str}",
                            clean_quote,
                            warnings,
                        )
                    q_toks = {t for t in re.findall(r"[a-z0-9]{2,}", norm_quote) if t not in _CONTENT_STOPWORDS}
                    w_toks = {t for t in re.findall(r"[a-z0-9]{2,}", norm_wording) if t not in _CONTENT_STOPWORDS}
                    if not q_toks or not w_toks:
                        warnings.append("quote_lacks_substantive_content_kept_inferred")
                        return (
                            "inferred",
                            "agent",
                            f"turn:{clean_turn_ref_str}",
                            clean_quote,
                            warnings,
                        )
                    overlap = len(q_toks & w_toks) / max(1, min(len(q_toks), len(w_toks)))
                    if overlap < 0.35:
                        warnings.append("wording_unrelated_to_quote_kept_inferred")
                        return (
                            "inferred",
                            "agent",
                            f"turn:{clean_turn_ref_str}",
                            clean_quote,
                            warnings,
                        )
                    # B4-SEM-05/06/08 & B6-MORPH-11: Signed/currency/unit numeric & rate-unit preservation!
                    q_nums = _extract_numeric_tokens(norm_quote)
                    w_nums = _extract_numeric_tokens(norm_wording)
                    if q_nums and q_nums != w_nums:
                        warnings.append("wording_altered_numeric_threshold_kept_inferred")
                        return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    q_rates = _extract_rate_units(norm_quote)
                    w_rates = _extract_rate_units(norm_wording)
                    if q_rates and q_rates != w_rates:
                        warnings.append("wording_altered_numeric_threshold_kept_inferred")
                        return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    q_all_words = set(re.findall(r"[a-z]+", norm_quote_plain))
                    w_all_words = set(re.findall(r"[a-z]+", norm_wording_plain))
                    q_stems = {_stem_token(w) for w in q_all_words}
                    w_stems = {_stem_token(w) for w in w_all_words}
                    # B4-SEM-01/02 & B6-SEM-ONLY: Dropping `only` (without equivalent `solely`/`exclusively`)
                    # OR widening `only <target>` to extra actors must stay inferred!
                    if "only" in q_all_words:
                        if not (w_all_words & {"only", "solely", "exclusively"}):
                            warnings.append("wording_widened_quantifier_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                        if (w_all_words & {"all", "every", "any"}) or any(
                            _stem_token(m.group(1)) not in w_stems
                            for m in re.finditer(r"\bonly\s+([a-z]+)", norm_quote)
                        ):
                            warnings.append("wording_widened_quantifier_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                        # Catch `"Only admins and guests..."` widening `"Only admins..."`
                        for m_only in re.finditer(r"\bonly\s+([a-z]+)(?:\s+(?:and|or)\s+([a-z]+))?", norm_wording):
                            extra_role = m_only.group(2)
                            if extra_role and _stem_token(extra_role) not in q_stems:
                                warnings.append("wording_widened_quantifier_kept_inferred")
                                return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    # B4-SEM-03/04 & B6-MORPH: Phrase comparator inversions & strict/inclusive shifts!
                    for p_pos, p_neg in _PHRASE_ANTONYM_PAIRS:
                        if (p_pos in norm_quote and p_neg in norm_wording and p_neg not in norm_quote) or (
                            p_neg in norm_quote and p_pos in norm_wording and p_pos not in norm_quote
                        ):
                            warnings.append("wording_antonym_inversion_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    for pos_set, neg_set in _ANTONYM_PAIRS:
                        if (q_all_words & pos_set) and (w_all_words & neg_set) and not (q_all_words & neg_set):
                            warnings.append("wording_antonym_inversion_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                        if (q_all_words & neg_set) and (w_all_words & pos_set) and not (q_all_words & pos_set):
                            warnings.append("wording_antonym_inversion_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    # B4-SEM-02: Preserve restrictive scope qualifiers (with plural stem matching!)
                    for rq in ("vip", "staging", "dev", "internal", "admin", "enterprise"):
                        if rq in q_stems and rq not in w_stems:
                            warnings.append("wording_dropped_scope_qualifier_kept_inferred")
                            return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                    # B4-SEM-07: Entity role swap detection (`Admins delete users` vs `Users delete admins`)!
                    if _has_entity_role_swap(norm_quote, norm_wording):
                        warnings.append("wording_swapped_entity_roles_kept_inferred")
                        return ("inferred", "agent", f"turn:{clean_turn_ref_str}", clean_quote, warnings)
                return (
                    "user_stated",
                    "user",
                    f"turn:{clean_turn_ref_str}",
                    clean_quote,
                    warnings,
                )
            warnings.append("quote_not_found_in_registered_turn")
        else:
            warnings.append("unauthenticated_turn_ref_kept_inferred")

    fallback_origin, _ = redact_secrets(str(turn_ref or f"agent:{payload.get('event_id', 'unknown')}"))
    return (
        "inferred",
        "agent",
        fallback_origin,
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
    # R7-SEC-02: Reject secret credentials embedded inside `event_id` before persisting to `applied`!
    if contains_secret(event_id):
        raise ClaimError("secret_in_event_id", "Field 'event_id' cannot contain secret-like credentials.")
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
    # D4-15: Include `direct_user` in idempotency digest so changing privilege level is never silently replayed!
    payload_digest = sha256_text(canonical_json({"payload": payload, "direct_user": bool(direct_user)}))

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
    # B4-SEC-PATH-01: Redact secrets even if smuggled inside `claim_id`!
    claim_id, sec_cid = redact_secrets(claim_id.strip())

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
    # R7-UNI-05: Strip Trojan-Source bidi override characters before persisting wording!
    wording = _BIDI_OVERRIDE_RE.sub("", wording)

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
    predicate_raw = payload.get("predicate")
    predicate, sec_pred = _redact_recursive(predicate_raw) if predicate_raw is not None else (None, False)
    if predicate is not None:
        # B-09 & B4-PM-01: Validate operator whitelist/arity AND reject constant/syntactic tautologies!
        _validate_predicate_shape(predicate)
        from . import model as model_mod
        if (
            isinstance(predicate, bool)
            or not model_mod._collect_expr_identifiers(predicate)
            or model_mod._has_reflexive_tautology(predicate)
        ):
            raise ClaimError(
                "tautological_predicate",
                "Claim predicate cannot be a constant or syntactic tautology; it must express a falsifiable invariant.",
            )
    symbols_raw_in = payload.get("symbols") or []
    if not isinstance(symbols_raw_in, list):
        raise ClaimError("invalid_symbols", "Field 'symbols' must be a list of strings.")
    # B4-SEC-PATH-02: Redact secrets in symbols before resolution/persistence!
    symbols_raw, sec_syms = _redact_recursive(symbols_raw_in)
    requests_model = bool(payload.get("requests_model", False))
    raw_dc = payload.get("distinguishing_case")
    dispute_case, sec_dc = (redact_secrets(str(raw_dc)) if raw_dc is not None else (None, False))
    raw_act_scope = payload.get("activation_scope")
    act_scope_clean, sec_as = (redact_secrets(str(raw_act_scope)) if raw_act_scope is not None else (None, False))
    raw_reason = payload.get("reason")
    reason_clean, sec_rsn = (redact_secrets(str(raw_reason)) if raw_reason is not None else (None, False))
    if any((sec_cid, sec_scope, sec_exc, sec_cond, sec_pred, sec_syms, sec_dc, sec_as, sec_rsn)):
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

    # Inspect current versions for this logical claim_id:
    # D-R6-02: `current_max` is ONLY for allocating globally unique PK `new_version = current_max + 1`;
    # ALL CAS / `expected_version` / `prior_version` resolution MUST stay strictly inside `scope.id`!
    latest_row = store.conn.execute(
        "SELECT MAX(version) AS max_v FROM claim WHERE id = ?",
        (claim_id,),
    ).fetchone()
    current_max = int(latest_row["max_v"]) if latest_row and latest_row["max_v"] is not None else 0

    scope_ver_rows = store.conn.execute(
        "SELECT a.version, a.state, a.pinned, c.authority, c.kind, c.conditions_json "
        "FROM active a JOIN claim c ON c.id = a.claim_id AND c.version = a.version "
        "WHERE a.scope_id = ? AND a.claim_id = ? ORDER BY a.version DESC",
        (scope.id, claim_id),
    ).fetchall()
    scope_ver_map = {int(r["version"]): r for r in scope_ver_rows}
    scope_max = max(scope_ver_map.keys()) if scope_ver_map else 0

    active_row = next((r for r in scope_ver_rows if r["state"] == "active"), None)
    active_version = int(active_row["version"]) if active_row else 0
    was_pinned = int(active_row["pinned"]) if active_row else 0
    active_authority = active_row["authority"] if active_row else None
    active_kind = active_row["kind"] if active_row else None

    # D-10 & D4-13: Also check existing live `candidate` rows in this scope (e.g., migrated V1 protected
    # rules or concurrent inferred proposals on `expected_version == 0`)!
    candidate_target_row = None
    existing_candidate_row = None
    if active_row is None:
        if expected_version > 0:
            cand = scope_ver_map.get(expected_version)
            if cand is not None and cand["state"] == "candidate":
                candidate_target_row = cand
                was_pinned = max(was_pinned, int(candidate_target_row["pinned"]))
        else:
            existing_candidate_row = next((r for r in scope_ver_rows if r["state"] == "candidate"), None)

    # D-01: Surface cross-scope claim_id awareness without breaking H02 strict scope isolation!
    if expected_version == 0 and active_version == 0 and current_max > 0:
        other_scope = store.conn.execute(
            "SELECT 1 FROM active WHERE claim_id = ? AND scope_id != ? LIMIT 1",
            (claim_id, scope.id),
        ).fetchone()
        if other_scope is not None:
            warnings.append("cross_scope_claim_id_exists")

    # Compare-and-swap & concurrent proposal handling (D4-13 & D-R6-02: strictly scope-local!)
    concurrent_conflict = False
    conflict_base_version = active_version
    if expected_version == 0 and active_version > 0:
        concurrent_conflict = True
        warnings.append(f"existing_active_version_{active_version}_kept_disputed")
    elif expected_version == 0 and existing_candidate_row is not None:
        concurrent_conflict = True
        conflict_base_version = int(existing_candidate_row["version"])
        warnings.append(f"existing_candidate_version_{conflict_base_version}_kept_disputed")
    elif expected_version > 0 and expected_version != active_version:
        if scope_max == 0:
            raise ClaimError(
                "version_not_found",
                f"Expected version {expected_version} for claim '{claim_id}', but claim does not exist in current scope.",
                {"claim_id": claim_id, "expected_version": expected_version, "current_version": 0},
            )
        # Allow clean update of a candidate claim in THIS scope when no active version exists yet
        if active_version == 0 and candidate_target_row is not None:
            concurrent_conflict = False
            conflict_base_version = int(candidate_target_row["version"])
        else:
            concurrent_conflict = True
            warnings.append(
                f"cas_mismatch_expected_{expected_version}_active_{active_version}_stored_as_disputed"
            )

    new_version = current_max + 1
    # D-R6-02: NEVER inherit `prior_version` from another branch/scope!
    prior_version = expected_version if (expected_version in scope_ver_map) else (active_version or None)

    # B-08, B4-LC-02/09/10, D4-03 & B6-AUTH-01..05b:
    # Enforce anti-hijacking, anti-rollback, field-preservation, and anti-tampering guards
    # for BOTH `op="correct"` AND `op="record"` whenever updating an existing version in this scope!
    is_updating_existing = prior_version is not None and (
        op == "correct" or active_row is not None or candidate_target_row is not None
    )
    if is_updating_existing and prior_version:
        prior_row = store.conn.execute(
            "SELECT kind, wording, predicate_json, conditions_json, authority, created_at "
            "FROM claim WHERE id = ? AND version = ?",
            (claim_id, prior_version),
        ).fetchone()
        if prior_row is not None:
            prior_cond = json.loads(prior_row["conditions_json"])
            turn_c = None
            turn_text_c = ""
            if authority == "user_stated" and not direct_user:
                turn_ref_c = payload.get("turn_ref")
                turn_c = store.get_turn(scope.id, str(turn_ref_c)) if turn_ref_c else None
                turn_text_c = _normalize_whitespace(turn_c["text_excerpt"]).lower() if turn_c else ""
                # B4-LC-10 & B6-AUTH-05b: Reject replaying a turn that already supported a retired version
                # of this claim OR pre-dates prior_row!
                if turn_c is not None:
                    clean_tr_c, _ = redact_secrets(str(turn_ref_c))
                    replayed_retired = store.conn.execute(
                        "SELECT 1 FROM support s JOIN evidence e ON e.id = s.evidence_id "
                        "JOIN active a ON a.claim_id = s.claim_id AND a.version = s.version "
                        "WHERE a.scope_id = ? AND s.claim_id = ? AND a.state = 'retired' "
                        "AND e.origin = ? AND s.relation = 'supports' LIMIT 1",
                        (scope.id, claim_id, f"turn:{clean_tr_c}"),
                    ).fetchone()
                    if replayed_retired is not None or int(turn_c["observed_at"]) < int(prior_row["created_at"]):
                        authority = "inferred"
                        warnings.append("superseded_or_stale_turn_cannot_correct_claim")
                    else:
                        # B4-LC-09 & B-R5-05: Require substantive topic relevance (>=2 distinctive tokens or
                        # explicit claim_id match) between correction turn and target claim!
                        all_stop_c = _CONTENT_STOPWORDS | _RETIRE_EXTRA_STOPWORDS
                        prior_text = f"{claim_id.replace('.', ' ').replace('_', ' ')} {prior_row['wording']}".lower()
                        p_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{3,}", prior_text) if t not in all_stop_c}
                        t_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{3,}", turn_text_c) if t not in all_stop_c}
                        min_need_c = 1 if len(p_toks) <= 2 else 2
                        if claim_id.lower() not in turn_text_c and p_toks and len(p_toks & t_toks) < min_need_c:
                            authority = "inferred"
                            warnings.append("correction_turn_unrelated_to_prior_claim")

            # B6-AUTH-02: Agent (`direct_user=False`) cannot silently downgrade a `rule` to `observation`/`reason`!
            if not direct_user and authority == "user_stated" and prior_row["kind"] == "rule" and kind != "rule":
                if not re.search(r"\b(observation\s+only|not\s+a\s+rule|no\s+longer\s+a\s+rule|just\s+a\s+(?:note|reason|observation))\b", turn_text_c):
                    authority = "inferred"
                    warnings.append("agent_cannot_downgrade_rule_kind")

            # B4-LC-02, B-R5-05 & B6-AUTH-04: Preserve prior `exception` & `scope`, AND forbid agent from
            # silently fabricating/overwriting them with values ungrounded in the user turn!
            if prior_cond.get("exception") is not None:
                user_allows_clear_exc = bool(direct_user and payload.get("clear_exception"))
                if not user_allows_clear_exc and not direct_user and payload.get("clear_exception"):
                    if re.search(
                        r"\b(no\s+exceptions?|remove\w*\s+.*exception|drop\w*\s+.*exception|"
                        r"without\s+exception|no\s+longer\s+exempt|remove\w*\s+.*exempt\w*)\b",
                        turn_text_c,
                    ):
                        user_allows_clear_exc = True
                if not user_allows_clear_exc:
                    if (not has_exception_key) or (not direct_user and (exception_desc is None or not str(exception_desc).strip())):
                        exception_desc = prior_cond["exception"]
            if not direct_user and authority == "user_stated" and exception_desc != prior_cond.get("exception") and exception_desc:
                exc_toks_c = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", _normalize_whitespace(str(exception_desc)).lower()) if t not in _CONTENT_STOPWORDS and t not in ("except", "unless", "excluding", "other", "than")}
                turn_toks_c = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", turn_text_c) if t not in _CONTENT_STOPWORDS}
                if not exc_toks_c or not (exc_toks_c & turn_toks_c) or not re.search(r"\b(except|unless|excluding|exempt\w*|waiv\w*|other\s+than)\b", turn_text_c):
                    authority = "inferred"
                    warnings.append("unverified_exception_change_kept_disputed")

            if prior_cond.get("scope") and (not has_scope_key or (not direct_user and not scope_desc)):
                scope_desc = prior_cond["scope"]
            if not direct_user and authority == "user_stated" and scope_desc and scope_desc != (prior_cond.get("scope") or ""):
                # R7-SCOPE-01: Require EVERY newly added substantive scope token (e.g. `staging`, `tests`, `only`)
                # to be grounded in `turn_text_c`!
                prior_sc_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", _normalize_whitespace(str(prior_cond.get("scope") or "")).lower()) if t not in _CONTENT_STOPWORDS}
                sc_toks_c = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", _normalize_whitespace(scope_desc).lower()) if t not in _CONTENT_STOPWORDS}
                new_sc_toks = sc_toks_c - prior_sc_toks
                turn_toks_c = {_stem_token(t) for t in re.findall(r"[a-z0-9]{2,}", turn_text_c) if t not in _CONTENT_STOPWORDS}
                if not sc_toks_c or not (sc_toks_c & turn_toks_c) or (new_sc_toks and not new_sc_toks.issubset(turn_toks_c)):
                    authority = "inferred"
                    warnings.append("unverified_scope_change_kept_disputed")

            # B6-AUTH-01 & R7-PRED-01..04: Preserve prior predicate when omitted/None, AND NEVER allow an
            # autonomous agent (`direct_user=False`) to unilaterally mutate a founder/protected typed predicate
            # into `active` (store as `disputed` for founder review instead)!
            if prior_row["predicate_json"] and (not has_predicate_key or (not direct_user and predicate is None)):
                predicate = json.loads(prior_row["predicate_json"])
            elif prior_row["predicate_json"] and predicate is not None and not direct_user and authority == "user_stated":
                prior_pred = json.loads(prior_row["predicate_json"])
                if canonical_json(predicate) != canonical_json(prior_pred):
                    authority = "inferred"
                    warnings.append("unverified_predicate_change_kept_disputed")

            # Resolve existing scope-local rebound symbols for preservation AND rebind checking (D4-03 / B6-AUTH-03 / R7-SYM)
            prior_rule_key = f"rule:{claim_id}@{prior_version}"
            rebound_syms = store.conn.execute(
                "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? "
                "AND role = 'binds' AND dependency LIKE 'symbol:%'",
                (scope.id, prior_rule_key),
            ).fetchall()
            prior_eff_syms: list[str] = []
            if rebound_syms:
                prior_eff_syms = [r["dependency"].removeprefix("symbol:") for r in rebound_syms]
            else:
                rebound_files = store.conn.execute(
                    "SELECT dependency FROM dep WHERE scope_id = ? AND dependent = ? "
                    "AND role IN ('binds', 'binds_file') AND dependency LIKE 'file:%'",
                    (scope.id, prior_rule_key),
                ).fetchall()
                if rebound_files:
                    prior_eff_syms = [r["dependency"].removeprefix("file:") for r in rebound_files]
                elif prior_cond.get("symbols"):
                    prior_eff_syms = list(prior_cond["symbols"])

            if not symbols_raw and (not has_symbols_key or not direct_user):
                if prior_eff_syms:
                    symbols_raw = list(prior_eff_syms)
                    bindings, ambiguities = _resolve_symbols(store, scope, symbols_raw, repo_root)
            elif prior_eff_syms and symbols_raw and not direct_user and authority == "user_stated":
                # B6-AUTH-03 & R7-SYM-01/02: Agent cannot silently sever a founder rule from its existing bound
                # symbols/files; require BOTH explicit move/rebind intent AND whole-token match on the file path!
                new_sym_set = {b["symbol"] for b in bindings} | set(symbols_raw)
                dropped_syms = [s for s in prior_eff_syms if s not in new_sym_set]
                if dropped_syms:
                    added_syms = [s for s in new_sym_set if s not in set(prior_eff_syms)]
                    rebind_intent = bool(re.search(r"\b(mov\w*|renam\w*|rebind\w*|migrat\w*|switch\w*|instead\s+of)\b", turn_text_c))
                    mentions_new = rebind_intent and bool(added_syms) and all(
                        bool(re.search(r"(?<![a-z0-9_])" + re.escape(s.split("::")[0].lower()) + r"(?![a-z0-9_])", turn_text_c))
                        for s in added_syms
                    )
                    if not mentions_new:
                        authority = "inferred"
                        warnings.append("unverified_symbol_rebind_kept_disputed")

    # Security guard (Audit #3, B-07, B4-LC-01 & B6-AUTH-01..05): Re-evaluate AFTER all correction/update guards
    # so any downgraded `inferred` proposal can NEVER retire, replace, downgrade, or unpin ANY live protected claim!
    target_protected_row = active_row or candidate_target_row or existing_candidate_row
    target_protected_auth = target_protected_row["authority"] if target_protected_row else None
    target_protected_pin = int(target_protected_row["pinned"]) if target_protected_row else 0
    inferred_vs_protected = (
        authority == "inferred"
        and target_protected_row is not None
        and (target_protected_auth in ("user_stated", "project_contract", "legacy") or target_protected_pin == 1)
    )
    if inferred_vs_protected and (target_protected_row["kind"] == "rule") and kind != "rule":
        if "inferred_cannot_downgrade_rule_kind" not in warnings:
            warnings.append("inferred_cannot_downgrade_rule_kind")

    if hypothetical:
        new_state = "candidate"
    elif inferred_vs_protected:
        new_state = "disputed"
        warnings.append("inferred_cannot_replace_user_or_pinned_claim")
    elif concurrent_conflict or (payload.get("disputed") and (direct_user or authority == "user_stated")):
        # B4-LC-07: Unauthenticated brand-new inferred claims cannot self-set `state='disputed'` to jump ranking!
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

    # B4-SEC-PATH-02: Redact secrets in ambiguities too!
    ambiguities, sec_amb = _redact_recursive(ambiguities)
    if sec_amb and "secret_redacted_from_metadata" not in warnings:
        warnings.append("secret_redacted_from_metadata")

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

        if new_state == "disputed" and conflict_base_version > 0:
            store.conn.execute(
                "INSERT OR IGNORE INTO conflict_pair("
                "scope_id, claim_a, version_a, claim_b, version_b, reason, resolved, created_at) "
                "VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                (
                    scope.id,
                    claim_id,
                    conflict_base_version,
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
    # B-02, B4-LC-03/05/06, B4-RET-POST-01..03 & D4-08:
    # When retiring via a host turn (not direct_user):
    # 1. Scope supporting-turn check strictly to CURRENT `scope_id` (`D4-08`).
    # 2. Require turn timestamp >= claim `created_at` (`B4-LC-05`).
    # 3. Require positive retirement intent with NO pre-verb OR post-verb negation (`B4-RET-POST`).
    # 4. Require substantive topic overlap (>=2 distinctive tokens or >=50% or claim_id match) (`B4-LC-03`).
    # 5. Forbid reusing one retirement turn across multiple unrelated claims (`B4-LC-06`).
    if authority == "user_stated" and not direct_user:
        turn_ref = payload.get("turn_ref")
        clean_tr, _ = redact_secrets(str(turn_ref)) if turn_ref is not None else ("", False)
        prior_support = store.conn.execute(
            "SELECT 1 FROM support s JOIN evidence e ON e.id = s.evidence_id "
            "JOIN active a ON a.claim_id = s.claim_id AND a.version = s.version "
            "WHERE a.scope_id = ? AND s.claim_id = ? AND e.origin = ? AND s.relation = 'supports' LIMIT 1",
            (scope.id, claim_id, f"turn:{clean_tr}"),
        ).fetchone()
        if prior_support is not None:
            authority = "inferred"
            warnings.append("cannot_retire_using_supporting_turn")
        else:
            turn = store.get_turn(scope.id, str(turn_ref)) if turn_ref else None
            turn_txt = _normalize_whitespace(turn["text_excerpt"]).lower() if turn else ""
            m_ret = _RETIRE_INTENT_RE.search(turn_txt)
            if not m_ret or turn is None:
                authority = "inferred"
                warnings.append("turn_lacks_explicit_retirement_intent")
            else:
                before_ret = turn_txt[: m_ret.start()]
                after_ret = turn_txt[m_ret.end() :]
                _DEFER_COND_RE = re.compile(
                    r"\b(before\s+we|after\s+we|once\s+we|if\s+we|when\s+we|we\s+(?:could|might|may|will)|"
                    r"talk\s+about|discuss|consider|next\s+sprint|in\s+the\s+future|plan(?:ning)?\s+to|later\s+on)\b",
                    re.IGNORECASE,
                )
                if (
                    _STRICT_NEGATION_RE.search(before_ret)
                    or _POST_RETIRE_NEGATION_RE.search(after_ret)
                    or _DEFER_COND_RE.search(before_ret)
                    or _DEFER_COND_RE.search(after_ret)
                ):
                    authority = "inferred"
                    warnings.append("negated_or_conditional_retirement_phrase_rejected")
                else:
                    crow_t = store.conn.execute(
                        "SELECT wording, created_at FROM claim WHERE id = ? AND version = ?",
                        (claim_id, cur_ver),
                    ).fetchone()
                    if crow_t is not None and int(turn["observed_at"]) < int(crow_t["created_at"]):
                        authority = "inferred"
                        warnings.append("pre_creation_turn_cannot_retire_claim")
                    else:
                        # B4-LC-06 & B-R5-06a: Never reuse one retirement turn on a second claim unless the turn
                        # explicitly names the second claim's `claim_id`!
                        already_retired_other = store.conn.execute(
                            "SELECT DISTINCT s.claim_id FROM support s JOIN evidence e ON e.id = s.evidence_id "
                            "JOIN active a ON a.claim_id = s.claim_id AND a.version = s.version "
                            "WHERE a.scope_id = ? AND s.claim_id != ? AND e.origin = ? AND s.relation = 'contradicts' LIMIT 1",
                            (scope.id, claim_id, f"turn:{clean_tr}"),
                        ).fetchone()
                        explicit_cid = claim_id.lower() in turn_txt
                        if already_retired_other is not None and not explicit_cid:
                            authority = "inferred"
                            warnings.append("retirement_turn_already_used_for_other_claim")
                        elif not explicit_cid and re.search(
                            r"\b(debug\s+logs?|log\s+files?|temp\w*\s+files?|cache\s+files?|"
                            r"todos?|comments?|dead\s+code|unused\s+(?:imports?|code|variables?|functions?)|"
                            r"docstrings?|docs?|documentation|print\s+statements?|debug\s+(?:code|prints?|statements?)|"
                            r"fixtures?|mocks?|unit\s+tests?|test\s+cases?|tests?|feature\s+flags?|flags?|"
                            r"migrations?|endpoints?|branches?|metrics?|alerts?|dashboards?|banners?)\b",
                            turn_txt,
                        ) and not re.search(r"\b(rule|invariant|policy|requirement|claim)\b", turn_txt):
                            authority = "inferred"
                            warnings.append("retirement_turn_targets_files_not_rule")
                        else:
                            all_stop = _CONTENT_STOPWORDS | _RETIRE_EXTRA_STOPWORDS
                            id_parts = {_stem_token(t) for t in re.findall(r"[a-z0-9]{3,}", claim_id.lower()) if t not in all_stop}
                            wording_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{3,}", (crow_t["wording"] if crow_t else "").lower()) if t not in all_stop}
                            c_toks = id_parts | wording_toks
                            t_toks = {_stem_token(t) for t in re.findall(r"[a-z0-9]{3,}", turn_txt) if t not in all_stop}
                            shared = t_toks & c_toks
                            min_needed = 1 if len(c_toks) <= 2 else 2
                            if not explicit_cid and c_toks and len(shared) < min_needed:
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
