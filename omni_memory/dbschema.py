"""SQLite, PostgreSQL, and Supabase SQL DDL schema extractor, migration folder,
drift detector, and instant schema-claim verifier for Omni-Memory V2.

Fits natively into the core 11-table V2 store (`node` + `dep`) with zero SQLite
schema changes:
- Parses SQLite, Postgres, and Supabase DDL (CREATE TABLE, ALTER TABLE,
  DROP TABLE, CREATE/DROP [UNIQUE] INDEX, CREATE/DROP TRIGGER, CREATE/DROP
  POLICY, CREATE VIEW, RLS enable/disable, CHECK/UNIQUE/PRIMARY KEY/FOREIGN KEY
  constraints including ON DELETE/UPDATE CASCADE/SET NULL/SET DEFAULT).
- Folds ordered migrations chronologically into an effective schema stored on
  existing `field:sql.<table>` nodes plus `field:sql.<table>.<col>` nodes.
- Emits `defines_schema`, `references_fk`, and soundness-preserving
  `unresolved_writer` edges for DB triggers and cascading foreign keys
  (Section 5.2: triggers and cascades widen coverage or block complete claims).
- Detects code-vs-schema drift (unknown column writes, missing NOT NULL columns
  on INSERT, RLS enabled with zero policies, triggers/cascades on written tables).
- Supports instant 0ms schema-query verification (Section 4.4) for uniqueness,
  foreign keys, NOT NULL, CHECK constraints, and RLS policies.
"""
from __future__ import annotations

import json
import re
from pathlib import Path
from typing import Any, Optional

from .store import V2Store, canonical_json, sha256_text

_CASCADE_ACTIONS = frozenset({"cascade", "set null", "set default"})
_AUTO_TYPES = frozenset({"serial", "bigserial", "smallserial", "serial2", "serial4", "serial8"})
_TABLE_CONSTRAINT_STARTERS = frozenset({"constraint", "primary", "unique", "check", "foreign", "exclude"})
_DML_LEADING_RE = re.compile(
    r"^\s*(?:WITH\b[\s\S]*?\b)?(UPDATE|INSERT|DELETE|REPLACE|MERGE|TRUNCATE)\b",
    re.IGNORECASE,
)
_SAFE_NOOP_DDL_RE = re.compile(
    r"^\s*(?:BEGIN|COMMIT|START\s+TRANSACTION|END|SET|PRAGMA|COMMENT\s+ON|GRANT|REVOKE|"
    r"CREATE\s+(?:OR\s+REPLACE\s+)?(?:EXTENSION|SCHEMA|TYPE|DOMAIN|SEQUENCE|FUNCTION|PROCEDURE|ROLE|PUBLICATION|RULE)|"
    r"ALTER\s+(?:TYPE|SEQUENCE|SCHEMA|FUNCTION|POLICY|VIEW|DEFAULT\s+PRIVILEGES|PUBLICATION)|"
    r"DROP\s+(?:EXTENSION|SCHEMA|TYPE|DOMAIN|SEQUENCE|FUNCTION|PROCEDURE|VIEW|MATERIALIZED\s+VIEW|RULE|PUBLICATION)|"
    r"SELECT\s+setval\b)",
    re.IGNORECASE,
)
_IDENT_PART = r'(?:"[^"]+"|`[^`]+`|\[[^\]]+\]|[A-Za-z_][A-Za-z0-9_$]*)'
_QUAL_NAME = rf"(?:(?P<schema>{_IDENT_PART})\.)?(?P<name>{_IDENT_PART})"


def _unquote_ident(tok: str) -> str:
    s = (tok or "").strip()
    if len(s) >= 2 and ((s[0] == '"' and s[-1] == '"') or (s[0] == "`" and s[-1] == "`") or (s[0] == "[" and s[-1] == "]")):
        s = s[1:-1]
    return s.strip().lower()


def _canon_table_name(schema: Optional[str], name: str) -> tuple[str, Optional[str]]:
    """Return `(canonical_table_key, pg_schema)`.

    `public.bookings` normalizes to `("bookings", "public")` so Python SQL
    (`UPDATE bookings SET ...`) links seamlessly with Postgres/Supabase migrations.
    Non-public schemas (e.g. `auth.users`) stay qualified as `("auth.users", "auth")`.
    """
    t = _unquote_ident(name)
    s = _unquote_ident(schema) if schema else None
    if not s or s in ("public", "main"):
        return t, s
    return f"{s}.{t}", s


def _strip_comments_preserve_dollars(sql: str) -> str:
    """Strip `--` and `/* ... */` comments outside single/double quotes and Postgres `$tag$...$tag$` blocks."""
    out: list[str] = []
    i = 0
    n = len(sql)
    in_sq = False
    in_dq = False
    dollar_tag: Optional[str] = None
    while i < n:
        ch = sql[i]
        if dollar_tag is not None:
            if sql.startswith(dollar_tag, i):
                out.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
            else:
                out.append(ch)
                i += 1
        elif in_sq:
            out.append(ch)
            if ch == "'":
                if i + 1 < n and sql[i + 1] == "'":
                    out.append("'")
                    i += 2
                    continue
                in_sq = False
            i += 1
        elif in_dq:
            out.append(ch)
            if ch == '"':
                if i + 1 < n and sql[i + 1] == '"':
                    out.append('"')
                    i += 2
                    continue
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
        elif ch == "$":
            m_tag = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", sql[i:])
            if m_tag:
                dollar_tag = m_tag.group(0)
                out.append(dollar_tag)
                i += len(dollar_tag)
            else:
                out.append(ch)
                i += 1
        elif ch == "-" and i + 1 < n and sql[i + 1] == "-":
            nl = sql.find("\n", i + 2)
            if nl == -1:
                break
            out.append("\n")
            i = nl + 1
        elif ch == "/" and i + 1 < n and sql[i + 1] == "*":
            depth = 1
            j = i + 2
            while j < n and depth > 0:
                if sql[j : j + 2] == "/*":
                    depth += 1
                    j += 2
                elif sql[j : j + 2] == "*/":
                    depth -= 1
                    j += 2
                else:
                    j += 1
            out.append(" ")
            i = j
        else:
            out.append(ch)
            i += 1
    return "".join(out)


def split_ddl_statements(sql_text: str) -> list[str]:
    """Split SQL script into top-level statements, respecting quotes, `$tag$...$tag$`,
    parentheses, and SQLite `CREATE TRIGGER ... BEGIN ... END;` blocks."""
    cleaned = _strip_comments_preserve_dollars(sql_text or "")
    stmts: list[str] = []
    buf: list[str] = []
    i = 0
    n = len(cleaned)
    in_sq = False
    in_dq = False
    dollar_tag: Optional[str] = None
    paren_depth = 0
    begin_end_depth = 0

    while i < n:
        ch = cleaned[i]
        if dollar_tag is not None:
            if cleaned.startswith(dollar_tag, i):
                buf.append(dollar_tag)
                i += len(dollar_tag)
                dollar_tag = None
            else:
                buf.append(ch)
                i += 1
            continue
        if in_sq:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and cleaned[i + 1] == "'":
                    buf.append("'")
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if in_dq:
            buf.append(ch)
            if ch == '"':
                if i + 1 < n and cleaned[i + 1] == '"':
                    buf.append('"')
                    i += 2
                    continue
                in_dq = False
            i += 1
            continue

        if ch == "'":
            in_sq = True
            buf.append(ch)
            i += 1
            continue
        if ch == '"':
            in_dq = True
            buf.append(ch)
            i += 1
            continue
        if ch == "$":
            m_tag = re.match(r"\$([A-Za-z_][A-Za-z0-9_]*)?\$", cleaned[i:])
            if m_tag:
                dollar_tag = m_tag.group(0)
                buf.append(dollar_tag)
                i += len(dollar_tag)
                continue
        if ch == "(":
            paren_depth += 1
            buf.append(ch)
            i += 1
            continue
        if ch == ")":
            paren_depth = max(0, paren_depth - 1)
            buf.append(ch)
            i += 1
            continue

        # Track SQLite `CREATE TRIGGER ... BEGIN ... END;` blocks (avoid counting standalone `BEGIN;` tx)
        if paren_depth == 0 and (ch in "BbEe"):
            m_kw = re.match(r"\b(BEGIN|END)\b", cleaned[i:], re.IGNORECASE)
            if m_kw and (i == 0 or not (cleaned[i - 1].isalnum() or cleaned[i - 1] == "_")):
                kw_u = m_kw.group(1).upper()
                cur_prefix = "".join(buf).strip()
                if kw_u == "BEGIN" and re.search(r"\bCREATE\b[\s\S]*\bTRIGGER\b", cur_prefix, re.IGNORECASE):
                    begin_end_depth += 1
                elif kw_u == "END" and begin_end_depth > 0:
                    begin_end_depth -= 1
                buf.append(m_kw.group(0))
                i += len(m_kw.group(0))
                continue

        if ch == ";" and paren_depth == 0 and begin_end_depth == 0:
            s = "".join(buf).strip()
            if s:
                stmts.append(s)
            buf = []
            i += 1
            continue

        buf.append(ch)
        i += 1

    tail = "".join(buf).strip()
    if tail:
        stmts.append(tail)
    return stmts


def _split_top_level_commas(text: str) -> list[str]:
    """Split `text` on commas at parenthesis depth 0 outside quotes."""
    parts: list[str] = []
    buf: list[str] = []
    depth = 0
    in_sq = False
    in_dq = False
    i = 0
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            buf.append(ch)
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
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
        elif ch == "(":
            depth += 1
            buf.append(ch)
        elif ch == ")":
            depth = max(0, depth - 1)
            buf.append(ch)
        elif ch == "," and depth == 0:
            seg = "".join(buf).strip()
            if seg:
                parts.append(seg)
            buf = []
        else:
            buf.append(ch)
        i += 1
    tail = "".join(buf).strip()
    if tail:
        parts.append(tail)
    return parts


def _extract_balanced_parens(text: str, open_idx: int) -> tuple[str, int]:
    """Given index of `(`, return `(inner_text, index_after_closing_paren)`."""
    depth = 0
    in_sq = False
    in_dq = False
    i = open_idx
    n = len(text)
    while i < n:
        ch = text[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and text[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
        elif in_dq:
            if ch == '"':
                in_dq = False
        elif ch == "'":
            in_sq = True
        elif ch == '"':
            in_dq = True
        elif ch == "(":
            depth += 1
        elif ch == ")":
            depth -= 1
            if depth == 0:
                return text[open_idx + 1 : i], i + 1
        i += 1
    return text[open_idx + 1 :], n


def _parse_col_list(raw: str) -> list[str]:
    cols: list[str] = []
    for seg in _split_top_level_commas(raw):
        s = seg.strip()
        if not s:
            continue
        # Strip index sort order / opclass / COLLATE suffixes (`email DESC NULLS LAST`)
        m = re.match(rf"^({_IDENT_PART})", s)
        if m:
            cols.append(_unquote_ident(m.group(1)))
    return cols


def _parse_literal_default(expr: str) -> Any:
    s = (expr or "").strip()
    # Strip Postgres typecasts like `'draft'::text` or `0::integer`
    s = re.sub(r"::[A-Za-z_][A-Za-z0-9_\s\[\]()]*$", "", s).strip()
    if s.startswith("(") and s.endswith(")"):
        s = s[1:-1].strip()
    low = s.lower()
    if low == "null":
        return None
    if low == "true":
        return True
    if low == "false":
        return False
    if re.match(r"^-?\d+$", s):
        return int(s)
    if len(s) >= 2 and s[0] == "'" and s[-1] == "'":
        return s[1:-1].replace("''", "'")
    return "__EXPR__"


def _extract_default_expr(clause: str) -> Optional[str]:
    m = re.search(r"\bDEFAULT\s+", clause, re.IGNORECASE)
    if not m:
        return None
    rest = clause[m.end() :].lstrip()
    if not rest:
        return None
    # Read expression until next column-constraint keyword at paren depth 0
    _stop_re = re.compile(
        r"^(?:NOT\s+NULL|NULL\b|PRIMARY\s+KEY|UNIQUE\b|CHECK\b|REFERENCES\b|CONSTRAINT\b|COLLATE\b|GENERATED\b|ON\s+(?:DELETE|UPDATE)\b)",
        re.IGNORECASE,
    )
    depth = 0
    in_sq = False
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if in_sq:
            if ch == "'":
                if i + 1 < n and rest[i + 1] == "'":
                    i += 2
                    continue
                in_sq = False
            i += 1
            continue
        if ch == "'":
            in_sq = True
            i += 1
            continue
        if ch == "(":
            depth += 1
            i += 1
            continue
        if ch == ")":
            depth = max(0, depth - 1)
            i += 1
            continue
        if depth == 0 and (i == 0 or rest[i - 1].isspace()):
            if _stop_re.match(rest[i:]):
                break
        i += 1
    return rest[:i].strip() or None


def _extract_check_exprs(clause: str) -> list[str]:
    out: list[str] = []
    for m in re.finditer(r"\bCHECK\s*\(", clause, re.IGNORECASE):
        open_idx = m.end() - 1
        inner, _ = _extract_balanced_parens(clause, open_idx)
        inner_clean = " ".join(inner.strip().split())
        if inner_clean:
            out.append(inner_clean)
    return out


def _extract_fk_spec(clause: str, local_cols: list[str], constraint_name: Optional[str] = None) -> Optional[dict[str, Any]]:
    m = re.search(rf"\bREFERENCES\s+{_QUAL_NAME}", clause, re.IGNORECASE)
    if not m:
        return None
    ref_table, ref_schema = _canon_table_name(m.group("schema"), m.group("name"))
    tail = clause[m.end() :]
    ref_cols: list[str] = []
    m_cols = re.match(r"\s*\(", tail)
    if m_cols:
        inner, after = _extract_balanced_parens(tail, m_cols.end() - 1)
        ref_cols = _parse_col_list(inner)
        tail = tail[after:]
    m_del = re.search(r"\bON\s+DELETE\s+(CASCADE|SET\s+NULL|SET\s+DEFAULT|RESTRICT|NO\s+ACTION)\b", tail, re.IGNORECASE)
    m_upd = re.search(r"\bON\s+UPDATE\s+(CASCADE|SET\s+NULL|SET\s+DEFAULT|RESTRICT|NO\s+ACTION)\b", tail, re.IGNORECASE)
    on_delete = " ".join(m_del.group(1).lower().split()) if m_del else "no action"
    on_update = " ".join(m_upd.group(1).lower().split()) if m_upd else "no action"
    return {
        "name": constraint_name,
        "columns": local_cols,
        "ref_table": ref_table,
        "ref_schema": ref_schema,
        "ref_columns": ref_cols,
        "on_delete": on_delete,
        "on_update": on_update,
    }


def _parse_column_def(item: str) -> Optional[tuple[dict[str, Any], list[dict[str, Any]], list[dict[str, Any]]]]:
    """Parse a single column definition inside CREATE TABLE or ALTER TABLE ADD COLUMN.

    Returns `(col_dict, inline_checks, inline_fks)` or None.
    """
    m_name = re.match(rf"^\s*({_IDENT_PART})\s+(.+)$", item, re.DOTALL)
    if not m_name:
        return None
    col_name = _unquote_ident(m_name.group(1))
    rest = m_name.group(2).strip()

    # Extract SQL type up to first constraint keyword at paren depth 0
    _kw_start = re.compile(
        r"^(?:CONSTRAINT\b|NOT\s+NULL\b|NULL\b|PRIMARY\s+KEY\b|UNIQUE\b|CHECK\b|DEFAULT\b|"
        r"REFERENCES\b|COLLATE\b|GENERATED\b|AUTOINCREMENT\b|AUTO_INCREMENT\b)",
        re.IGNORECASE,
    )
    depth = 0
    i = 0
    n = len(rest)
    while i < n:
        ch = rest[i]
        if ch == "(":
            depth += 1
        elif ch == ")":
            depth = max(0, depth - 1)
        elif depth == 0 and (i == 0 or rest[i - 1].isspace()):
            if _kw_start.match(rest[i:]):
                break
        i += 1
    col_type = " ".join(rest[:i].strip().split()).lower() or "any"
    constraints_str = rest[i:].strip()

    pk = bool(re.search(r"\bPRIMARY\s+KEY\b", constraints_str, re.IGNORECASE))
    not_null = pk or bool(re.search(r"\bNOT\s+NULL\b", constraints_str, re.IGNORECASE))
    unique = pk or bool(re.search(r"\bUNIQUE\b", constraints_str, re.IGNORECASE))
    generated = bool(re.search(r"\bGENERATED\s+(?:ALWAYS|BY\s+DEFAULT)\s+AS\b", constraints_str, re.IGNORECASE))
    auto_inc = (
        bool(re.search(r"\bAUTOINCREMENT\b|\bAUTO_INCREMENT\b|\bAS\s+IDENTITY\b", constraints_str, re.IGNORECASE))
        or (col_type.split("(")[0].strip() in _AUTO_TYPES)
        or (pk and col_type in ("integer", "int", "bigint", "int4", "int8"))
    )
    default_raw = _extract_default_expr(constraints_str)
    default_val = _parse_literal_default(default_raw) if default_raw is not None else "__NONE__"

    inline_checks = [{"name": None, "expr": cx} for cx in _extract_check_exprs(constraints_str)]
    fk = _extract_fk_spec(constraints_str, [col_name])
    inline_fks = [fk] if fk else []

    col_dict: dict[str, Any] = {
        "name": col_name,
        "type": col_type,
        "not_null": not_null,
        "primary_key": pk,
        "unique": unique,
        "default": default_raw,
        "default_value": default_val if default_val != "__NONE__" else None,
        "has_default": default_raw is not None,
        "auto_populated": auto_inc or generated or (default_raw is not None),
        "generated": generated,
    }
    return col_dict, inline_checks, inline_fks


def _parse_table_constraint(item: str) -> Optional[dict[str, Any]]:
    s = item.strip()
    cname: Optional[str] = None
    m_c = re.match(rf"^CONSTRAINT\s+({_IDENT_PART})\s+(.+)$", s, re.IGNORECASE | re.DOTALL)
    if m_c:
        cname = _unquote_ident(m_c.group(1))
        s = m_c.group(2).strip()

    m_pk = re.match(r"^PRIMARY\s+KEY\s*\(", s, re.IGNORECASE)
    if m_pk:
        inner, _ = _extract_balanced_parens(s, m_pk.end() - 1)
        return {"kind": "primary_key", "name": cname, "columns": _parse_col_list(inner)}

    m_uq = re.match(r"^UNIQUE(?:\s+NULLS\s+(?:NOT\s+)?DISTINCT)?\s*\(", s, re.IGNORECASE)
    if m_uq:
        inner, _ = _extract_balanced_parens(s, m_uq.end() - 1)
        return {"kind": "unique", "name": cname, "columns": _parse_col_list(inner)}

    m_chk = re.match(r"^CHECK\s*\(", s, re.IGNORECASE)
    if m_chk:
        inner, _ = _extract_balanced_parens(s, m_chk.end() - 1)
        return {"kind": "check", "name": cname, "expr": " ".join(inner.strip().split())}

    m_fk = re.match(r"^FOREIGN\s+KEY\s*\(", s, re.IGNORECASE)
    if m_fk:
        inner, after = _extract_balanced_parens(s, m_fk.end() - 1)
        fk = _extract_fk_spec(s[after:], _parse_col_list(inner), constraint_name=cname)
        if fk:
            return {"kind": "foreign_key", **fk}
    return None


def parse_sql_ddl_file(rel_path: str, text: str) -> dict[str, Any]:
    """Parse SQLite / Postgres / Supabase SQL file into structured DDL ops + DML/soundness flags."""
    stmts = split_ddl_statements(text)
    ops: list[dict[str, Any]] = []
    dml_tables: set[str] = set()
    read_tables: set[str] = set()
    has_dml = False
    has_dynamic_sql = False
    unparsed_count = 0
    dialect_hints: set[str] = set()

    for stmt in stmts:
        s = stmt.strip()
        if not s:
            continue

        # Detect dialect signals
        if re.search(r"\bROW\s+LEVEL\s+SECURITY\b|\bCREATE\s+POLICY\b|\bauth\.uid\s*\(|\bsupabase\b", s, re.IGNORECASE):
            dialect_hints.add("supabase" if re.search(r"\bauth\.|supabase", s, re.IGNORECASE) else "postgres")
        elif re.search(r"\b(?:TIMESTAMPTZ|JSONB|UUID|BIGSERIAL|SERIAL|BYTEA|GENERATED\s+ALWAYS\s+AS\s+IDENTITY)\b|::[A-Za-z_]+", s, re.IGNORECASE):
            dialect_hints.add("postgres")
        elif re.search(r"\bAUTOINCREMENT\b|\bPRAGMA\b|\bWITHOUT\s+ROWID\b", s, re.IGNORECASE):
            dialect_hints.add("sqlite")

        # 1. CREATE TABLE
        m_ct = re.match(
            rf"^\s*CREATE\s+(?:(?:TEMP|TEMPORARY|UNLOGGED)\s+)?TABLE\s+(?:IF\s+NOT\s+EXISTS\s+)?{_QUAL_NAME}\s*\(",
            s,
            re.IGNORECASE,
        )
        if m_ct:
            tbl, pg_schema = _canon_table_name(m_ct.group("schema"), m_ct.group("name"))
            body, _ = _extract_balanced_parens(s, m_ct.end() - 1)
            cols: list[dict[str, Any]] = []
            pk_cols: list[str] = []
            uniques: list[dict[str, Any]] = []
            checks: list[dict[str, Any]] = []
            fks: list[dict[str, Any]] = []
            for item in _split_top_level_commas(body):
                item_s = item.strip()
                if not item_s:
                    continue
                first_w = re.match(r"^([A-Za-z_]+)", item_s)
                if first_w and first_w.group(1).lower() in _TABLE_CONSTRAINT_STARTERS:
                    tc = _parse_table_constraint(item_s)
                    if tc:
                        k = tc["kind"]
                        if k == "primary_key":
                            for c in tc["columns"]:
                                if c not in pk_cols:
                                    pk_cols.append(c)
                        elif k == "unique":
                            uniques.append({"name": tc.get("name"), "columns": tc["columns"], "partial": False})
                        elif k == "check":
                            checks.append({"name": tc.get("name"), "expr": tc["expr"]})
                        elif k == "foreign_key":
                            fks.append({x: v for x, v in tc.items() if x != "kind"})
                    continue
                parsed_col = _parse_column_def(item_s)
                if parsed_col:
                    cdict, c_checks, c_fks = parsed_col
                    cols.append(cdict)
                    if cdict["primary_key"] and cdict["name"] not in pk_cols:
                        pk_cols.append(cdict["name"])
                    if cdict["unique"] and not cdict["primary_key"]:
                        uniques.append({"name": None, "columns": [cdict["name"]], "partial": False})
                    checks.extend(c_checks)
                    fks.extend(c_fks)
            ops.append({
                "op": "create_table",
                "table": tbl,
                "pg_schema": pg_schema,
                "columns": cols,
                "primary_key": pk_cols,
                "uniques": uniques,
                "checks": checks,
                "foreign_keys": fks,
                "path": rel_path,
            })
            continue

        # 2. ALTER TABLE
        m_at = re.match(
            rf"^\s*ALTER\s+TABLE\s+(?:IF\s+EXISTS\s+)?(?:ONLY\s+)?{_QUAL_NAME}\s+(.+)$",
            s,
            re.IGNORECASE | re.DOTALL,
        )
        if m_at:
            tbl, pg_schema = _canon_table_name(m_at.group("schema"), m_at.group("name"))
            actions: list[dict[str, Any]] = []
            for act_raw in _split_top_level_commas(m_at.group(3)):
                act = act_raw.strip()
                if not act:
                    continue
                if re.match(r"^ENABLE\s+ROW\s+LEVEL\s+SECURITY\b", act, re.IGNORECASE):
                    actions.append({"action": "rls", "enabled": True})
                elif re.match(r"^DISABLE\s+ROW\s+LEVEL\s+SECURITY\b", act, re.IGNORECASE):
                    actions.append({"action": "rls", "enabled": False})
                elif re.match(r"^(?:NO\s+)?FORCE\s+ROW\s+LEVEL\s+SECURITY\b", act, re.IGNORECASE):
                    actions.append({"action": "rls_force", "forced": not act.lower().startswith("no")})
                elif re.match(rf"^RENAME\s+TO\s+({_IDENT_PART})$", act, re.IGNORECASE):
                    m_rt = re.match(rf"^RENAME\s+TO\s+({_IDENT_PART})$", act, re.IGNORECASE)
                    actions.append({"action": "rename_table", "new_table": _unquote_ident(m_rt.group(1))})  # type: ignore[union-attr]
                elif re.match(rf"^RENAME\s+(?:COLUMN\s+)?({_IDENT_PART})\s+TO\s+({_IDENT_PART})$", act, re.IGNORECASE):
                    m_rc = re.match(rf"^RENAME\s+(?:COLUMN\s+)?({_IDENT_PART})\s+TO\s+({_IDENT_PART})$", act, re.IGNORECASE)
                    actions.append({
                        "action": "rename_column",
                        "old_name": _unquote_ident(m_rc.group(1)),  # type: ignore[union-attr]
                        "new_name": _unquote_ident(m_rc.group(2)),  # type: ignore[union-attr]
                    })
                elif re.match(rf"^DROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?({_IDENT_PART})", act, re.IGNORECASE):
                    m_dc = re.match(rf"^DROP\s+CONSTRAINT\s+(?:IF\s+EXISTS\s+)?({_IDENT_PART})", act, re.IGNORECASE)
                    actions.append({"action": "drop_constraint", "name": _unquote_ident(m_dc.group(1))})  # type: ignore[union-attr]
                elif re.match(rf"^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?({_IDENT_PART})", act, re.IGNORECASE):
                    m_dcol = re.match(rf"^DROP\s+(?:COLUMN\s+)?(?:IF\s+EXISTS\s+)?({_IDENT_PART})", act, re.IGNORECASE)
                    actions.append({"action": "drop_column", "name": _unquote_ident(m_dcol.group(1))})  # type: ignore[union-attr]
                elif re.match(r"^ADD\s+(?:CONSTRAINT|PRIMARY\s+KEY|UNIQUE|CHECK|FOREIGN\s+KEY)\b", act, re.IGNORECASE):
                    tc = _parse_table_constraint(re.sub(r"^ADD\s+", "", act, flags=re.IGNORECASE).strip())
                    if tc:
                        actions.append({"action": "add_constraint", "constraint": tc})
                elif re.match(r"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?", act, re.IGNORECASE):
                    col_body = re.sub(r"^ADD\s+(?:COLUMN\s+)?(?:IF\s+NOT\s+EXISTS\s+)?", "", act, flags=re.IGNORECASE).strip()
                    pc = _parse_column_def(col_body)
                    if pc:
                        cdict, c_checks, c_fks = pc
                        actions.append({"action": "add_column", "column": cdict, "checks": c_checks, "foreign_keys": c_fks})
                elif re.match(rf"^ALTER\s+(?:COLUMN\s+)?({_IDENT_PART})\s+(.+)$", act, re.IGNORECASE | re.DOTALL):
                    m_ac = re.match(rf"^ALTER\s+(?:COLUMN\s+)?({_IDENT_PART})\s+(.+)$", act, re.IGNORECASE | re.DOTALL)
                    cname_a = _unquote_ident(m_ac.group(1))  # type: ignore[union-attr]
                    sub_a = m_ac.group(2).strip()  # type: ignore[union-attr]
                    if re.match(r"^SET\s+NOT\s+NULL\b", sub_a, re.IGNORECASE):
                        actions.append({"action": "alter_column", "name": cname_a, "not_null": True})
                    elif re.match(r"^DROP\s+NOT\s+NULL\b", sub_a, re.IGNORECASE):
                        actions.append({"action": "alter_column", "name": cname_a, "not_null": False})
                    elif re.match(r"^SET\s+DEFAULT\s+(.+)$", sub_a, re.IGNORECASE | re.DOTALL):
                        d_expr = re.match(r"^SET\s+DEFAULT\s+(.+)$", sub_a, re.IGNORECASE | re.DOTALL).group(1).strip()  # type: ignore[union-attr]
                        actions.append({
                            "action": "alter_column",
                            "name": cname_a,
                            "default": d_expr,
                            "default_value": _parse_literal_default(d_expr),
                            "has_default": True,
                        })
                    elif re.match(r"^DROP\s+DEFAULT\b", sub_a, re.IGNORECASE):
                        actions.append({"action": "alter_column", "name": cname_a, "default": None, "default_value": None, "has_default": False})
                    elif re.match(r"^(?:SET\s+DATA\s+)?TYPE\s+(.+?)(?:\s+USING\b.*)?$", sub_a, re.IGNORECASE | re.DOTALL):
                        t_new = re.match(r"^(?:SET\s+DATA\s+)?TYPE\s+(.+?)(?:\s+USING\b.*)?$", sub_a, re.IGNORECASE | re.DOTALL).group(1).strip().lower()  # type: ignore[union-attr]
                        actions.append({"action": "alter_column", "name": cname_a, "type": t_new})
            if actions:
                ops.append({"op": "alter_table", "table": tbl, "pg_schema": pg_schema, "actions": actions, "path": rel_path})
            continue

        # 3. DROP TABLE
        m_dt = re.match(rf"^\s*DROP\s+TABLE\s+(?:IF\s+EXISTS\s+)?{_QUAL_NAME}\b", s, re.IGNORECASE)
        if m_dt:
            tbl, _ = _canon_table_name(m_dt.group("schema"), m_dt.group("name"))
            ops.append({"op": "drop_table", "table": tbl, "path": rel_path})
            continue

        # 4. CREATE [UNIQUE] INDEX
        m_ci = re.match(
            rf"^\s*CREATE\s+(?P<uq>UNIQUE\s+)?INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+NOT\s+EXISTS\s+)?"
            rf"(?:(?P<idx>{_IDENT_PART})\s+)?ON\s+(?:ONLY\s+)?{_QUAL_NAME}(?:\s+USING\s+\w+)?\s*\(",
            s,
            re.IGNORECASE,
        )
        if m_ci:
            tbl, _ = _canon_table_name(m_ci.group("schema"), m_ci.group("name"))
            inner, after = _extract_balanced_parens(s, m_ci.end() - 1)
            tail = s[after:].strip()
            where_m = re.search(r"\bWHERE\s+(.+)$", tail, re.IGNORECASE | re.DOTALL)
            ops.append({
                "op": "create_index",
                "index_name": _unquote_ident(m_ci.group("idx")) if m_ci.group("idx") else "",
                "table": tbl,
                "unique": bool(m_ci.group("uq")),
                "columns": _parse_col_list(inner),
                "where": " ".join(where_m.group(1).strip().split()) if where_m else None,
                "path": rel_path,
            })
            continue

        # 5. DROP INDEX
        m_di = re.match(rf"^\s*DROP\s+INDEX\s+(?:CONCURRENTLY\s+)?(?:IF\s+EXISTS\s+)?{_QUAL_NAME}\b", s, re.IGNORECASE)
        if m_di:
            ops.append({"op": "drop_index", "index_name": _unquote_ident(m_di.group("name")), "path": rel_path})
            continue

        # 6. CREATE TRIGGER (SQLite & Postgres/Supabase) -> emits soundness `unresolved_writer`!
        m_tr = re.match(
            rf"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?(?:CONSTRAINT\s+)?TRIGGER\s+"
            rf"(?:IF\s+NOT\s+EXISTS\s+)?(?P<tname>{_IDENT_PART})\s+"
            rf"(?P<timing>BEFORE|AFTER|INSTEAD\s+OF)\s+(?P<events>(?:INSERT|UPDATE(?:\s+OF\s+[^O]+?)?|DELETE|TRUNCATE)(?:\s+OR\s+(?:INSERT|UPDATE(?:\s+OF\s+[^O]+?)?|DELETE|TRUNCATE))*)\s+"
            rf"ON\s+{_QUAL_NAME}\b(?P<body>[\s\S]*)$",
            s,
            re.IGNORECASE,
        )
        if m_tr:
            tbl, _ = _canon_table_name(m_tr.group("schema"), m_tr.group("name"))
            body_txt = m_tr.group("body") or ""
            # Detect any additional tables written inside a SQLite trigger body
            extra_targets: list[str] = []
            for m_w in re.finditer(
                r"\b(?:UPDATE(?:\s+OR\s+\w+)?|INSERT(?:\s+OR\s+\w+)?\s+INTO|DELETE\s+FROM)\s+"
                r"(?:[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?",
                body_txt,
                re.IGNORECASE,
            ):
                et = (m_w.group(1) or "").lower()
                if et and et != tbl and et not in extra_targets:
                    extra_targets.append(et)
            ops.append({
                "op": "create_trigger",
                "trigger_name": _unquote_ident(m_tr.group("tname")),
                "table": tbl,
                "timing": " ".join(m_tr.group("timing").lower().split()),
                "events": " ".join(m_tr.group("events").lower().split()),
                "extra_tables": extra_targets,
                "path": rel_path,
            })
            continue

        # 7. DROP TRIGGER
        m_dtr = re.match(
            rf"^\s*DROP\s+TRIGGER\s+(?:IF\s+EXISTS\s+)?(?P<tname>{_IDENT_PART})(?:\s+ON\s+{_QUAL_NAME})?\b",
            s,
            re.IGNORECASE,
        )
        if m_dtr:
            tbl = _canon_table_name(m_dtr.group("schema"), m_dtr.group("name"))[0] if m_dtr.group("name") else None
            ops.append({"op": "drop_trigger", "trigger_name": _unquote_ident(m_dtr.group("tname")), "table": tbl, "path": rel_path})
            continue

        # 8. CREATE POLICY (Postgres / Supabase RLS)
        m_pol = re.match(
            rf"^\s*CREATE\s+POLICY\s+(?P<pname>{_IDENT_PART})\s+ON\s+{_QUAL_NAME}\b(?P<tail>[\s\S]*)$",
            s,
            re.IGNORECASE,
        )
        if m_pol:
            tbl, _ = _canon_table_name(m_pol.group("schema"), m_pol.group("name"))
            tail = m_pol.group("tail") or ""
            m_as = re.search(r"\bAS\s+(PERMISSIVE|RESTRICTIVE)\b", tail, re.IGNORECASE)
            m_for = re.search(r"\bFOR\s+(ALL|SELECT|INSERT|UPDATE|DELETE)\b", tail, re.IGNORECASE)
            m_to = re.search(r"\bTO\s+([A-Za-z0-9_,\s\"']+?)(?=\bUSING\b|\bWITH\s+CHECK\b|$)", tail, re.IGNORECASE)
            using_expr: Optional[str] = None
            m_u = re.search(r"\bUSING\s*\(", tail, re.IGNORECASE)
            if m_u:
                inner_u, _ = _extract_balanced_parens(tail, m_u.end() - 1)
                using_expr = " ".join(inner_u.strip().split())
            check_expr: Optional[str] = None
            m_wc = re.search(r"\bWITH\s+CHECK\s*\(", tail, re.IGNORECASE)
            if m_wc:
                inner_wc, _ = _extract_balanced_parens(tail, m_wc.end() - 1)
                check_expr = " ".join(inner_wc.strip().split())
            roles = [_unquote_ident(r) for r in (m_to.group(1).split(",") if m_to else []) if r.strip()]
            ops.append({
                "op": "create_policy",
                "policy_name": _unquote_ident(m_pol.group("pname")),
                "table": tbl,
                "mode": m_as.group(1).lower() if m_as else "permissive",
                "command": m_for.group(1).lower() if m_for else "all",
                "roles": roles,
                "using": using_expr,
                "with_check": check_expr,
                "path": rel_path,
            })
            continue

        # 9. DROP POLICY
        m_dp = re.match(
            rf"^\s*DROP\s+POLICY\s+(?:IF\s+EXISTS\s+)?(?P<pname>{_IDENT_PART})\s+ON\s+{_QUAL_NAME}\b",
            s,
            re.IGNORECASE,
        )
        if m_dp:
            tbl, _ = _canon_table_name(m_dp.group("schema"), m_dp.group("name"))
            ops.append({"op": "drop_policy", "policy_name": _unquote_ident(m_dp.group("pname")), "table": tbl, "path": rel_path})
            continue

        # 10. CREATE VIEW
        m_vw = re.match(
            rf"^\s*CREATE\s+(?:OR\s+REPLACE\s+)?(?:TEMP(?:ORARY)?\s+)?(?:MATERIALIZED\s+)?VIEW\s+(?:IF\s+NOT\s+EXISTS\s+)?{_QUAL_NAME}\s+AS\s+(.+)$",
            s,
            re.IGNORECASE | re.DOTALL,
        )
        if m_vw:
            vname, _ = _canon_table_name(m_vw.group("schema"), m_vw.group("name"))
            for m_fr in re.finditer(rf"\b(?:FROM|JOIN)\s+{_QUAL_NAME}\b", m_vw.group(3), re.IGNORECASE):
                rt, _ = _canon_table_name(m_fr.group("schema"), m_fr.group("name"))
                read_tables.add(rt)
            ops.append({"op": "create_view", "view": vname, "path": rel_path})
            continue

        # 11. DO $$ ... $$ anonymous blocks (Postgres/Supabase)
        if re.match(r"^\s*DO\b", s, re.IGNORECASE):
            dialect_hints.add("postgres")
            if re.search(r"\bEXECUTE\b", s, re.IGNORECASE):
                has_dynamic_sql = True
                has_dml = True
            for m_w in re.finditer(
                r"\b(?:UPDATE(?:\s+OR\s+\w+)?|INSERT(?:\s+OR\s+\w+)?\s+INTO|DELETE\s+FROM)\s+"
                r"(?:[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?",
                s,
                re.IGNORECASE,
            ):
                has_dml = True
                dml_tables.add(m_w.group(1).lower())
            if not has_dml:
                # Conservative: anonymous DO blocks can mutate DDL/data procedurally
                has_dynamic_sql = True
            continue

        # 12. Raw DML statements inside `.sql` files -> MUST stay unresolved_writer & mark partial!
        if _DML_LEADING_RE.match(s):
            has_dml = True
            for m_w in re.finditer(
                r"\b(?:UPDATE(?:\s+OR\s+\w+)?|INSERT(?:\s+OR\s+\w+)?\s+INTO|REPLACE\s+INTO|DELETE\s+FROM|TRUNCATE(?:\s+TABLE)?)\s+"
                r"(?:[`\"'\[]?[A-Za-z_][A-Za-z0-9_]*[`\"'\]]?\.)?[`\"'\[]?([A-Za-z_][A-Za-z0-9_]*)[`\"'\]]?",
                s,
                re.IGNORECASE,
            ):
                dml_tables.add(m_w.group(1).lower())
            continue

        # 13. Safe non-table DDL / transactions / comments / grants / functions
        if _SAFE_NOOP_DDL_RE.match(s):
            continue

        # 14. Pure SELECT queries in `.sql`
        if re.match(r"^\s*SELECT\b", s, re.IGNORECASE):
            for m_fr in re.finditer(rf"\b(?:FROM|JOIN)\s+{_QUAL_NAME}\b", s, re.IGNORECASE):
                rt, _ = _canon_table_name(m_fr.group("schema"), m_fr.group("name"))
                read_tables.add(rt)
            continue

        # Unknown statement -> conservative flag!
        unparsed_count += 1

    # Pure DDL with no raw DML, no dynamic SQL, and no unparsed statements is authoritative schema
    pure_ddl_authoritative = (len(ops) > 0) and not has_dml and not has_dynamic_sql and unparsed_count == 0
    return {
        "ops": ops,
        "dml_tables": sorted(dml_tables),
        "read_tables": sorted(read_tables - dml_tables),
        "has_dml": has_dml,
        "has_dynamic_sql": has_dynamic_sql,
        "unparsed_count": unparsed_count,
        "dialect_hints": sorted(dialect_hints),
        "pure_ddl_authoritative": pure_ddl_authoritative,
    }


def migration_sort_key(rel_path: str) -> tuple[int, int, str]:
    """Order SQL files chronologically: base `schema.sql` first, then numbered/timestamped migrations, then others."""
    p = Path(rel_path)
    name = p.name.lower()
    if name in ("schema.sql", "init.sql", "base.sql"):
        return (0, 0, rel_path)
    m_num = re.match(r"^v?(\d+)[_\-.]", name)
    if m_num:
        return (1, int(m_num.group(1)), rel_path)
    return (2, 0, rel_path)


def fold_ddl_ops(file_ops_list: list[tuple[str, list[dict[str, Any]]]]) -> dict[str, dict[str, Any]]:
    """Chronologically fold DDL operations across migrations into effective per-table schema dicts."""
    ordered = sorted(file_ops_list, key=lambda pair: migration_sort_key(pair[0]))
    tables: dict[str, dict[str, Any]] = {}
    indexes_by_name: dict[str, str] = {}

    def _ensure_table(tbl: str, pg_schema: Optional[str], path: str) -> dict[str, Any]:
        if tbl not in tables:
            tables[tbl] = {
                "table": tbl,
                "pg_schema": pg_schema,
                "columns": {},
                "column_order": [],
                "primary_key": [],
                "uniques": [],
                "checks": [],
                "foreign_keys": [],
                "indexes": [],
                "triggers": [],
                "rls_enabled": False,
                "rls_forced": False,
                "policies": [],
                "defined_in": [],
            }
        t = tables[tbl]
        if pg_schema and not t.get("pg_schema"):
            t["pg_schema"] = pg_schema
        if path not in t["defined_in"]:
            t["defined_in"].append(path)
        return t

    for rel_path, ops in ordered:
        for op in ops:
            kind = op.get("op")
            if kind == "create_table":
                tbl = op["table"]
                t = _ensure_table(tbl, op.get("pg_schema"), rel_path)
                for c in op.get("columns") or []:
                    c_copy = dict(c)
                    c_copy["defined_in"] = rel_path
                    t["columns"][c["name"]] = c_copy
                    if c["name"] not in t["column_order"]:
                        t["column_order"].append(c["name"])
                for pkc in op.get("primary_key") or []:
                    if pkc not in t["primary_key"]:
                        t["primary_key"].append(pkc)
                    if pkc in t["columns"]:
                        t["columns"][pkc]["primary_key"] = True
                        t["columns"][pkc]["not_null"] = True
                        t["columns"][pkc]["unique"] = True
                for uq in op.get("uniques") or []:
                    t["uniques"].append({**uq, "defined_in": rel_path})
                for chk in op.get("checks") or []:
                    t["checks"].append({**chk, "defined_in": rel_path})
                for fk in op.get("foreign_keys") or []:
                    t["foreign_keys"].append({**fk, "defined_in": rel_path})

            elif kind == "alter_table":
                tbl = op["table"]
                t = _ensure_table(tbl, op.get("pg_schema"), rel_path)
                for act in op.get("actions") or []:
                    ak = act.get("action")
                    if ak == "rls":
                        t["rls_enabled"] = bool(act.get("enabled"))
                    elif ak == "rls_force":
                        t["rls_forced"] = bool(act.get("forced"))
                    elif ak == "rename_table":
                        new_tbl = act["new_table"]
                        tables.pop(tbl, None)
                        t["table"] = new_tbl
                        tables[new_tbl] = t
                        tbl = new_tbl
                    elif ak == "add_column":
                        c_copy = dict(act["column"])
                        c_copy["defined_in"] = rel_path
                        t["columns"][c_copy["name"]] = c_copy
                        if c_copy["name"] not in t["column_order"]:
                            t["column_order"].append(c_copy["name"])
                        if c_copy.get("unique") and not c_copy.get("primary_key"):
                            t["uniques"].append({"name": None, "columns": [c_copy["name"]], "partial": False, "defined_in": rel_path})
                        for chk in act.get("checks") or []:
                            t["checks"].append({**chk, "defined_in": rel_path})
                        for fk in act.get("foreign_keys") or []:
                            t["foreign_keys"].append({**fk, "defined_in": rel_path})
                    elif ak == "drop_column":
                        cn = act["name"]
                        t["columns"].pop(cn, None)
                        t["column_order"] = [c for c in t["column_order"] if c != cn]
                        t["primary_key"] = [c for c in t["primary_key"] if c != cn]
                        t["uniques"] = [u for u in t["uniques"] if cn not in (u.get("columns") or [])]
                        t["foreign_keys"] = [f for f in t["foreign_keys"] if cn not in (f.get("columns") or [])]
                    elif ak == "rename_column":
                        old_n, new_n = act["old_name"], act["new_name"]
                        if old_n in t["columns"]:
                            c_obj = t["columns"].pop(old_n)
                            c_obj["name"] = new_n
                            t["columns"][new_n] = c_obj
                            t["column_order"] = [new_n if c == old_n else c for c in t["column_order"]]
                            t["primary_key"] = [new_n if c == old_n else c for c in t["primary_key"]]
                    elif ak == "alter_column":
                        cn = act["name"]
                        if cn in t["columns"]:
                            col = t["columns"][cn]
                            if "not_null" in act:
                                col["not_null"] = bool(act["not_null"])
                            if "has_default" in act:
                                col["has_default"] = bool(act["has_default"])
                                col["default"] = act.get("default")
                                col["default_value"] = act.get("default_value")
                                col["auto_populated"] = col["auto_populated"] or bool(act["has_default"])
                            if "type" in act:
                                col["type"] = act["type"]
                    elif ak == "add_constraint":
                        tc = act["constraint"]
                        ck = tc.get("kind")
                        if ck == "primary_key":
                            for pkc in tc.get("columns") or []:
                                if pkc not in t["primary_key"]:
                                    t["primary_key"].append(pkc)
                                if pkc in t["columns"]:
                                    t["columns"][pkc]["primary_key"] = True
                                    t["columns"][pkc]["not_null"] = True
                        elif ck == "unique":
                            t["uniques"].append({"name": tc.get("name"), "columns": tc["columns"], "partial": False, "defined_in": rel_path})
                        elif ck == "check":
                            t["checks"].append({"name": tc.get("name"), "expr": tc["expr"], "defined_in": rel_path})
                        elif ck == "foreign_key":
                            t["foreign_keys"].append({**{x: v for x, v in tc.items() if x != "kind"}, "defined_in": rel_path})
                    elif ak == "drop_constraint":
                        cname = act["name"]
                        t["uniques"] = [u for u in t["uniques"] if u.get("name") != cname]
                        t["checks"] = [c for c in t["checks"] if c.get("name") != cname]
                        t["foreign_keys"] = [f for f in t["foreign_keys"] if f.get("name") != cname]

            elif kind == "drop_table":
                tables.pop(op["table"], None)

            elif kind == "create_index":
                tbl = op["table"]
                t = _ensure_table(tbl, None, rel_path)
                idx_entry = {
                    "name": op["index_name"],
                    "columns": op["columns"],
                    "unique": bool(op["unique"]),
                    "where": op.get("where"),
                    "defined_in": rel_path,
                }
                t["indexes"] = [ix for ix in t["indexes"] if not op["index_name"] or ix["name"] != op["index_name"]]
                t["indexes"].append(idx_entry)
                if op["index_name"]:
                    indexes_by_name[op["index_name"]] = tbl
                if op["unique"]:
                    t["uniques"].append({
                        "name": op["index_name"] or None,
                        "columns": op["columns"],
                        "partial": bool(op.get("where")),
                        "where": op.get("where"),
                        "defined_in": rel_path,
                    })

            elif kind == "drop_index":
                iname = op["index_name"]
                tgt_tbl = indexes_by_name.pop(iname, None)
                if tgt_tbl and tgt_tbl in tables:
                    tables[tgt_tbl]["indexes"] = [ix for ix in tables[tgt_tbl]["indexes"] if ix["name"] != iname]
                    tables[tgt_tbl]["uniques"] = [u for u in tables[tgt_tbl]["uniques"] if u.get("name") != iname]

            elif kind == "create_trigger":
                tbl = op["table"]
                t = _ensure_table(tbl, None, rel_path)
                t["triggers"] = [tr for tr in t["triggers"] if tr["name"] != op["trigger_name"]]
                t["triggers"].append({
                    "name": op["trigger_name"],
                    "timing": op["timing"],
                    "events": op["events"],
                    "extra_tables": op.get("extra_tables") or [],
                    "defined_in": rel_path,
                })

            elif kind == "drop_trigger":
                tname = op["trigger_name"]
                tgt_tbl = op.get("table")
                if tgt_tbl and tgt_tbl in tables:
                    tables[tgt_tbl]["triggers"] = [tr for tr in tables[tgt_tbl]["triggers"] if tr["name"] != tname]
                else:
                    for t in tables.values():
                        t["triggers"] = [tr for tr in t["triggers"] if tr["name"] != tname]

            elif kind == "create_policy":
                tbl = op["table"]
                t = _ensure_table(tbl, None, rel_path)
                t["policies"] = [p for p in t["policies"] if p["name"] != op["policy_name"]]
                t["policies"].append({
                    "name": op["policy_name"],
                    "mode": op["mode"],
                    "command": op["command"],
                    "roles": op.get("roles") or [],
                    "using": op.get("using"),
                    "with_check": op.get("with_check"),
                    "defined_in": rel_path,
                })

            elif kind == "drop_policy":
                tbl = op["table"]
                if tbl in tables:
                    tables[tbl]["policies"] = [p for p in tables[tbl]["policies"] if p["name"] != op["policy_name"]]

    return tables


def rebuild_scope_schema(store: V2Store, scope_id: str) -> dict[str, dict[str, Any]]:
    """Rebuild folded DB schema nodes & `schema:*` dependency edges for `scope_id` from all indexed SQL files."""
    sql_files: list[tuple[str, list[dict[str, Any]]]] = []
    for row in store.conn.execute(
        "SELECT path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'file:%' AND path IS NOT NULL",
        (scope_id,),
    ).fetchall():
        facts = json.loads(row["facts_json"])
        if facts.get("language") == "sql" and facts.get("sql_ddl_ops"):
            sql_files.append((row["path"], facts["sql_ddl_ops"]))

    effective = fold_ddl_ops(sql_files)

    with store.transaction():
        # Clear previous schema-authored edges & column nodes so deleted/edited migrations take effect immediately
        store.conn.execute(
            "DELETE FROM dep WHERE scope_id = ? AND provenance LIKE 'schema:%'",
            (scope_id,),
        )
        store.conn.execute(
            "DELETE FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%.%'",
            (scope_id,),
        )
        # Strip stale `schema` sub-dict from any `field:sql.*` table node no longer defined by DDL
        for row in store.conn.execute(
            "SELECT key, facts_json FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%'",
            (scope_id,),
        ).fetchall():
            tbl_k = row["key"].removeprefix("field:sql.")
            if tbl_k not in effective:
                f_old = json.loads(row["facts_json"])
                if "schema" in f_old:
                    f_old.pop("schema", None)
                    store.conn.execute(
                        "UPDATE node SET digest = ?, facts_json = ? WHERE scope_id = ? AND key = ?",
                        (sha256_text(canonical_json(f_old)), canonical_json(f_old), scope_id, row["key"]),
                    )

        for tbl, schema_obj in sorted(effective.items()):
            res_key = f"field:sql.{tbl}"
            existing = store.conn.execute(
                "SELECT facts_json FROM node WHERE scope_id = ? AND key = ?",
                (scope_id, res_key),
            ).fetchone()
            base_facts = json.loads(existing["facts_json"]) if existing else {"kind": "sql_table", "table": tbl}
            base_facts["kind"] = "sql_table"
            base_facts["table"] = tbl
            base_facts["schema"] = schema_obj
            new_facts_json = canonical_json(base_facts)
            new_digest = sha256_text(new_facts_json)
            primary_file = schema_obj["defined_in"][0] if schema_obj.get("defined_in") else None
            store.conn.execute(
                "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
                "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, path=COALESCE(excluded.path, node.path), facts_json=excluded.facts_json",
                (scope_id, res_key, new_digest, primary_file, new_facts_json),
            )

            # Column provenance nodes: `field:sql.<table>.<col>`
            for cname in schema_obj.get("column_order") or []:
                cobj = schema_obj["columns"][cname]
                ckey = f"field:sql.{tbl}.{cname}"
                cfacts = {"kind": "sql_column", "table": tbl, **cobj}
                cf_json = canonical_json(cfacts)
                store.conn.execute(
                    "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, ?, ?) "
                    "ON CONFLICT(scope_id, key) DO UPDATE SET digest=excluded.digest, path=excluded.path, facts_json=excluded.facts_json",
                    (scope_id, ckey, sha256_text(cf_json), cobj.get("defined_in"), cf_json),
                )

            # `defines_schema` edges: migration file -> table resource
            for mpath in schema_obj.get("defined_in") or []:
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'defines_schema', 'exact', ?)",
                    (scope_id, f"file:{mpath}", res_key, f"schema:ddl:{mpath}"),
                )

            # `references_fk` edges + soundness `unresolved_writer` for cascading FK actions!
            for fk in schema_obj.get("foreign_keys") or []:
                parent_tbl = fk["ref_table"]
                parent_key = f"field:sql.{parent_tbl}"
                # Ensure parent table resource node exists even for external schemas like `auth.users`
                p_row = store.conn.execute(
                    "SELECT 1 FROM node WHERE scope_id = ? AND key = ?", (scope_id, parent_key)
                ).fetchone()
                if p_row is None:
                    pf = canonical_json({"kind": "sql_table", "table": parent_tbl})
                    store.conn.execute(
                        "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
                        (scope_id, parent_key, sha256_text(pf), pf),
                    )
                f_path = fk.get("defined_in") or primary_file or ""
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'references_fk', 'exact', ?)",
                    (scope_id, res_key, parent_key, f"schema:fk:{f_path}:{tbl}->{parent_tbl}"),
                )
                if fk.get("on_delete") in _CASCADE_ACTIONS or fk.get("on_update") in _CASCADE_ACTIONS:
                    # Soundness (Section 5.2): Parent DELETE/UPDATE cascades mutate/delete child rows outside Python!
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                        (scope_id, res_key, parent_key, f"schema:cascade:{f_path}:{parent_tbl}->{tbl}"),
                    )

            # Soundness `unresolved_writer` for every active DB trigger!
            for tr in schema_obj.get("triggers") or []:
                t_path = tr.get("defined_in") or primary_file or ""
                t_name = tr["name"]
                store.conn.execute(
                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                    "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                    (scope_id, res_key, f"file:{t_path}", f"schema:trigger:{t_path}:{t_name}"),
                )
                for extra_tbl in tr.get("extra_tables") or []:
                    ex_key = f"field:sql.{extra_tbl}"
                    if store.conn.execute("SELECT 1 FROM node WHERE scope_id = ? AND key = ?", (scope_id, ex_key)).fetchone() is None:
                        ef = canonical_json({"kind": "sql_table", "table": extra_tbl})
                        store.conn.execute(
                            "INSERT INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
                            (scope_id, ex_key, sha256_text(ef), ef),
                        )
                    store.conn.execute(
                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                        "VALUES (?, ?, ?, 'unresolved_writer', 'unknown', ?)",
                        (scope_id, ex_key, f"file:{t_path}", f"schema:trigger:{t_path}:{t_name}"),
                    )

    return effective


def load_scope_schemas(store: V2Store, scope_id: str, tables: Optional[set[str]] = None) -> dict[str, dict[str, Any]]:
    """Load effective schema dicts for all (or selected) DDL-backed `field:sql.<table>` nodes."""
    out: dict[str, dict[str, Any]] = {}
    for row in store.conn.execute(
        "SELECT key, facts_json FROM node WHERE scope_id = ? AND key LIKE 'field:sql.%'",
        (scope_id,),
    ).fetchall():
        tbl = row["key"].removeprefix("field:sql.")
        if tables is not None and tbl not in tables:
            continue
        facts = json.loads(row["facts_json"])
        if facts.get("kind") == "sql_table" and isinstance(facts.get("schema"), dict):
            out[tbl] = facts["schema"]
    return out


def detect_schema_drift(
    store: V2Store,
    scope_id: str,
    tables: Optional[set[str]] = None,
) -> list[dict[str, Any]]:
    """Detect code-vs-schema drift across indexed Python SQL effects and effective DB schemas."""
    schemas = load_scope_schemas(store, scope_id, tables=tables)
    if not schemas:
        return []

    findings: list[dict[str, Any]] = []
    seen: set[tuple[str, str, str, str]] = set()

    def _add(kind: str, table: str, detail: str, actor: str = "") -> None:
        key = (kind, table, detail, actor)
        if key not in seen:
            seen.add(key)
            findings.append({"kind": kind, "table": table, "detail": detail, "actor": actor})

    # Table-level schema hazards (e.g. Supabase RLS enabled with zero policies)
    for tbl, sch in sorted(schemas.items()):
        if sch.get("rls_enabled") and not (sch.get("policies") or []):
            _add(
                "rls_enabled_without_policies",
                tbl,
                f"Table '{tbl}' has ROW LEVEL SECURITY enabled with 0 policies (non-bypass roles will be denied all rows).",
                ",".join(sch.get("defined_in") or []),
            )

    # Compare Python production SQL effects against effective DDL columns & constraints
    for row in store.conn.execute(
        "SELECT key, path, facts_json FROM node WHERE scope_id = ? AND key LIKE 'symbol:%'",
        (scope_id,),
    ).fetchall():
        facts = json.loads(row["facts_json"])
        if facts.get("file_role") not in ("source", "generated", "vendor"):
            continue
        sym_key = row["key"]
        for eff in facts.get("sql_effects") or []:
            tbl = (eff.get("table") or "").lower()
            if tbl not in schemas:
                continue
            sch = schemas[tbl]
            declared_cols = set((sch.get("columns") or {}).keys())
            op = (eff.get("op") or "").upper()

            if op == "UPDATE":
                for col in (eff.get("assignments") or {}).keys():
                    if declared_cols and col.lower() not in declared_cols:
                        _add(
                            "unknown_column_write",
                            tbl,
                            f"{sym_key} writes unknown column '{tbl}.{col}' (declared: {sorted(declared_cols)}).",
                            sym_key,
                        )
            elif op == "INSERT":
                ins_cols = [c.lower() for c in (eff.get("columns") or [])]
                if ins_cols:
                    for col in ins_cols:
                        if declared_cols and col not in declared_cols:
                            _add(
                                "unknown_column_write",
                                tbl,
                                f"{sym_key} inserts unknown column '{tbl}.{col}' (declared: {sorted(declared_cols)}).",
                                sym_key,
                            )
                    # Check required NOT NULL columns lacking defaults/auto-population
                    ins_set = set(ins_cols)
                    for cname, cobj in (sch.get("columns") or {}).items():
                        if cobj.get("not_null") and not cobj.get("auto_populated") and cname not in ins_set:
                            _add(
                                "missing_not_null_column",
                                tbl,
                                f"{sym_key} INSERT into '{tbl}' omits required NOT NULL column '{cname}' (no DEFAULT).",
                                sym_key,
                            )

    return findings


def verify_schema_claim(
    store: V2Store,
    scope_id: str,
    *,
    table: str,
    check_kind: str,
    columns: Optional[list[str]] = None,
    ref_table: Optional[str] = None,
    expr_contains: Optional[str] = None,
    policy_command: Optional[str] = None,
) -> dict[str, Any]:
    """Instant 0ms schema-query verification (Section 4.4) against effective SQLite/Postgres/Supabase DDL.

    Supported `check_kind` values:
    - `unique`: verifies full (non-partial) PRIMARY KEY / UNIQUE constraint / UNIQUE INDEX on `columns`.
    - `not_null`: verifies every column in `columns` is declared `NOT NULL`.
    - `foreign_key`: verifies FOREIGN KEY from `columns` -> `ref_table` (reporting ON DELETE/UPDATE action).
    - `check`: verifies a `CHECK (...)` constraint containing `expr_contains` (whitespace/case-normalized).
    - `rls`: verifies `ROW LEVEL SECURITY` is enabled AND at least one policy covers `policy_command` (or `all`).
    """
    tbl = table.strip().lower()
    schemas = load_scope_schemas(store, scope_id, tables={tbl})
    if tbl not in schemas:
        return {
            "verdict": "unknown",
            "table": tbl,
            "check_kind": check_kind,
            "reason": f"No DDL schema indexed for table '{tbl}'.",
        }
    sch = schemas[tbl]
    cols = [c.strip().lower() for c in (columns or []) if c.strip()]
    defined_in = sch.get("defined_in") or []

    if check_kind == "unique":
        target_set = set(cols)
        if not target_set:
            return {"verdict": "unknown", "table": tbl, "check_kind": check_kind, "reason": "No columns specified."}
        pk_set = set(sch.get("primary_key") or [])
        if pk_set and pk_set == target_set:
            return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "enforced_by": "primary_key", "defined_in": defined_in}
        for uq in sch.get("uniques") or []:
            if set(uq.get("columns") or []) == target_set:
                if uq.get("partial"):
                    return {
                        "verdict": "partial",
                        "table": tbl,
                        "check_kind": check_kind,
                        "reason": f"Only a partial unique index exists (WHERE {uq.get('where')}); not globally unique.",
                        "defined_in": defined_in,
                    }
                return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "enforced_by": uq.get("name") or "unique_constraint", "defined_in": defined_in}
        return {
            "verdict": "counterexample",
            "table": tbl,
            "check_kind": check_kind,
            "reason": f"Table '{tbl}' has no UNIQUE constraint or full UNIQUE index on {cols}.",
            "defined_in": defined_in,
        }

    if check_kind == "not_null":
        if not cols:
            return {"verdict": "unknown", "table": tbl, "check_kind": check_kind, "reason": "No columns specified."}
        missing = [c for c in cols if c not in (sch.get("columns") or {})]
        if missing:
            return {"verdict": "counterexample", "table": tbl, "check_kind": check_kind, "reason": f"Column(s) not declared on '{tbl}': {missing}.", "defined_in": defined_in}
        nullable = [c for c in cols if not sch["columns"][c].get("not_null")]
        if nullable:
            return {"verdict": "counterexample", "table": tbl, "check_kind": check_kind, "reason": f"Column(s) on '{tbl}' allow NULL: {nullable}.", "defined_in": defined_in}
        return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "enforced_by": "not_null", "defined_in": defined_in}

    if check_kind == "foreign_key":
        ref_t = (ref_table or "").strip().lower()
        for fk in sch.get("foreign_keys") or []:
            cols_ok = (not cols) or (fk.get("columns") == cols)
            ref_ok = (not ref_t) or (fk.get("ref_table") == ref_t)
            if cols_ok and ref_ok:
                return {
                    "verdict": "complete",
                    "table": tbl,
                    "check_kind": check_kind,
                    "enforced_by": fk.get("name") or "foreign_key",
                    "on_delete": fk.get("on_delete"),
                    "on_update": fk.get("on_update"),
                    "defined_in": defined_in,
                }
        return {
            "verdict": "counterexample",
            "table": tbl,
            "check_kind": check_kind,
            "reason": f"Table '{tbl}' has no FOREIGN KEY on {cols or '*'} referencing '{ref_t or '*'}'.",
            "defined_in": defined_in,
        }

    if check_kind == "check":
        needle = re.sub(r"\s+", "", (expr_contains or "").lower())
        if not needle:
            if sch.get("checks"):
                return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "checks": sch["checks"], "defined_in": defined_in}
            return {"verdict": "counterexample", "table": tbl, "check_kind": check_kind, "reason": f"Table '{tbl}' has no CHECK constraints.", "defined_in": defined_in}
        for chk in sch.get("checks") or []:
            hay = re.sub(r"\s+", "", str(chk.get("expr") or "").lower())
            if needle in hay:
                return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "enforced_by": chk.get("name") or chk["expr"], "defined_in": defined_in}
        return {
            "verdict": "counterexample",
            "table": tbl,
            "check_kind": check_kind,
            "reason": f"No CHECK constraint matching '{expr_contains}' found on table '{tbl}'.",
            "defined_in": defined_in,
        }

    if check_kind == "rls":
        if not sch.get("rls_enabled"):
            return {
                "verdict": "counterexample",
                "table": tbl,
                "check_kind": check_kind,
                "reason": f"ROW LEVEL SECURITY is NOT enabled on table '{tbl}'.",
                "defined_in": defined_in,
            }
        pols = sch.get("policies") or []
        if not pols:
            return {
                "verdict": "counterexample",
                "table": tbl,
                "check_kind": check_kind,
                "reason": f"ROW LEVEL SECURITY is enabled on '{tbl}' but 0 policies are defined.",
                "defined_in": defined_in,
            }
        if policy_command:
            want = policy_command.strip().lower()
            matched = [p for p in pols if p.get("command") in ("all", want)]
            if not matched:
                return {
                    "verdict": "counterexample",
                    "table": tbl,
                    "check_kind": check_kind,
                    "reason": f"No RLS policy on '{tbl}' covers command '{want}'.",
                    "defined_in": defined_in,
                }
            return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "policies": matched, "defined_in": defined_in}
        return {"verdict": "complete", "table": tbl, "check_kind": check_kind, "policies": pols, "defined_in": defined_in}

    return {"verdict": "unknown", "table": tbl, "check_kind": check_kind, "reason": f"Unsupported check_kind: {check_kind!r}"}


def summarize_table_schema(schema: dict[str, Any]) -> dict[str, Any]:
    """Produce a compact, token-efficient summary of a table's effective schema for `context` / host hooks."""
    cols_compact: list[str] = []
    for cname in schema.get("column_order") or []:
        c = schema["columns"][cname]
        flags: list[str] = []
        if c.get("primary_key"):
            flags.append("PK")
        if c.get("not_null") and not c.get("primary_key"):
            flags.append("NOT NULL")
        if c.get("unique") and not c.get("primary_key"):
            flags.append("UNIQUE")
        if c.get("has_default"):
            flags.append(f"DEFAULT {c.get('default')}")
        flag_str = f" {' '.join(flags)}" if flags else ""
        cols_compact.append(f"{cname} {c.get('type', 'any')}{flag_str}")

    out: dict[str, Any] = {
        "table": schema["table"],
        "columns": cols_compact,
        "defined_in": schema.get("defined_in") or [],
    }
    if schema.get("pg_schema"):
        out["pg_schema"] = schema["pg_schema"]
    if schema.get("primary_key"):
        out["primary_key"] = schema["primary_key"]
    if schema.get("uniques"):
        out["uniques"] = [
            {"columns": u["columns"], **({"where": u["where"]} if u.get("where") else {})}
            for u in schema["uniques"]
        ]
    if schema.get("checks"):
        out["checks"] = [c["expr"] for c in schema["checks"]]
    if schema.get("foreign_keys"):
        out["foreign_keys"] = [
            {
                "columns": fk["columns"],
                "references": f"{fk['ref_table']}({','.join(fk.get('ref_columns') or [])})" if fk.get("ref_columns") else fk["ref_table"],
                "on_delete": fk.get("on_delete"),
                "on_update": fk.get("on_update"),
            }
            for fk in schema["foreign_keys"]
        ]
    if schema.get("triggers"):
        out["triggers"] = [f"{tr['name']} ({tr['timing']} {tr['events']})" for tr in schema["triggers"]]
    if schema.get("rls_enabled") or schema.get("policies"):
        out["rls_enabled"] = bool(schema.get("rls_enabled"))
        out["policies"] = [
            {
                "name": p["name"],
                "command": p["command"],
                **({"roles": p["roles"]} if p.get("roles") else {}),
                **({"using": p["using"]} if p.get("using") else {}),
                **({"with_check": p["with_check"]} if p.get("with_check") else {}),
            }
            for p in (schema.get("policies") or [])
        ]
    return out
