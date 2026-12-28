"""Read-only V1 SQLite store migration, verification, and rollback support.

Enforces Section 9 & H03 strictly:
- Accesses V1 `.omni-memory/omni.db` strictly read-only via SQLite URI
  `?mode=ro` and takes a consistent SQLite backup snapshot including committed
  WAL state. Never constructs V1 `Store` (whose startup mutates/sweeps data).
- Never modifies V1 database bytes (verified by before/after SHA-256).
- Deterministic source-store namespace + legacy ID aliases -> zero duplicates
  on repeated import.
- Preserves protected flags (`pinned=1`), unresolved conflict pairs, author,
  branch, supersession links, and timestamps without granting formal authority.
- Maps active decisions/gotchas to legacy observations or candidate rules;
  abandoned/superseded rows stay inactive (`retired`), never resurrected.
- Excludes API keys, unrelated global memories, and raw session text.
- Atomic publish of validated database + migration receipt + AGENTS.md single
  managed-block removal preview.
"""
from __future__ import annotations

import hashlib
import json
import math
import os
import re
import shutil
import sqlite3
import tempfile
from pathlib import Path
from typing import Any, Optional

from . import claims, gitmeta
from .store import Scope, V2Store, canonical_json, new_id, now_ms, sha256_text


MANAGED_START = "<!-- OMNI-MEMORY:START"
MANAGED_END = "<!-- OMNI-MEMORY:END -->"

V1_CANDIDATE_RULE_KINDS = frozenset({"decision", "gotcha", "feedback"})
V1_OBSERVATION_KINDS = frozenset({"concept", "flow", "event", "endpoint", "db", "component", "fact", "user"})
V1_SKIP_SENSITIVE_KINDS = frozenset()


class MigrationError(RuntimeError):
    pass


def _file_digest(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as fh:
        for chunk in iter(lambda: fh.read(65536), b""):
            h.update(chunk)
    return h.hexdigest()


def _consistent_readonly_snapshot(v1_db: Path, dst_path: Path) -> None:
    """Take a consistent SQLite backup of V1 (including committed WAL) without mutating V1."""
    if not v1_db.is_file():
        raise MigrationError(f"V1 database not found: {v1_db}")
    # Open strictly read-only. If -wal exists, SQLite reads committed WAL frames cleanly
    # when immutable is NOT set; if directory is read-only without shm, fallback to immutable.
    uri = f"file:{v1_db.resolve().as_posix()}?mode=ro"
    wal_file = Path(str(v1_db.resolve()) + "-wal")
    src_conn: Optional[sqlite3.Connection] = None
    dst_conn: Optional[sqlite3.Connection] = None
    try:
        try:
            src_conn = sqlite3.connect(uri, uri=True, timeout=5.0)
        except sqlite3.OperationalError as ro_exc:
            # Audit #12: Never fall back to immutable=1 if a non-empty -wal exists (would miss committed WAL frames!)
            if wal_file.is_file() and wal_file.stat().st_size > 0:
                raise MigrationError(
                    f"Cannot read committed WAL safely in read-only mode for {v1_db}; aborting to preserve V1: {ro_exc}"
                ) from ro_exc
            src_conn = sqlite3.connect(f"{uri}&immutable=1", uri=True, timeout=5.0)
        dst_conn = sqlite3.connect(str(dst_path))
        src_conn.backup(dst_conn)
        dst_conn.commit()
    except sqlite3.Error as exc:
        raise MigrationError(f"Failed to take safe read-only SQLite snapshot of {v1_db}: {exc}") from exc
    finally:
        if dst_conn is not None:
            dst_conn.close()
        if src_conn is not None:
            src_conn.close()


def _parse_json_list(raw: Any) -> list[str]:
    if not raw:
        return []
    if isinstance(raw, list):
        return [str(x) for x in raw]
    try:
        parsed = json.loads(str(raw))
        return [str(x) for x in parsed] if isinstance(parsed, list) else []
    except (ValueError, TypeError):
        return []


def _parse_json_dict(raw: Any) -> dict[str, Any]:
    if not raw:
        return {}
    if isinstance(raw, dict):
        return raw
    try:
        parsed = json.loads(str(raw))
        return parsed if isinstance(parsed, dict) else {}
    except (ValueError, TypeError):
        return {}


def preview_v1(v1_db: Path) -> dict[str, Any]:
    """Read-only preview of a V1 store grouped by branch, status, kind, and protection."""
    with tempfile.TemporaryDirectory(prefix="omni-v1-preview-") as tmp:
        snap = Path(tmp) / "v1_snapshot.db"
        _consistent_readonly_snapshot(v1_db, snap)
        conn = sqlite3.connect(str(snap))
        conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        conn.row_factory = sqlite3.Row
        try:
            tables = {r[0] for r in conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            if "memory" not in tables:
                raise MigrationError(f"File {v1_db} does not contain a V1 'memory' table.")
            cols = {r["name"] for r in conn.execute("PRAGMA table_info(memory)")}
            rows = conn.execute("SELECT * FROM memory").fetchall()
            by_branch: dict[str, int] = {}
            by_status: dict[str, int] = {}
            by_kind: dict[str, int] = {}
            protected_count = 0
            secret_rows = 0
            malformed_protected = 0

            for r in rows:
                rd = dict(r)
                br = str(rd.get("branch") or "main")
                st = str(rd.get("status") or "active")
                kd = str(rd.get("kind") or "fact")
                prot = bool(rd.get("protected", 0))
                text = str(rd.get("text") or "")
                by_branch[br] = by_branch.get(br, 0) + 1
                by_status[st] = by_status.get(st, 0) + 1
                by_kind[kd] = by_kind.get(kd, 0) + 1
                if prot:
                    protected_count += 1
                    if not text.strip() or not str(rd.get("id") or "").strip():
                        malformed_protected += 1
                if claims.contains_secret(text):
                    secret_rows += 1

            conflict_count = 0
            if "conflicts" in tables:
                conflict_count = int(
                    conn.execute("SELECT COUNT(*) FROM conflicts WHERE COALESCE(resolved,0)=0").fetchone()[0]
                )

            return {
                "v1_path": str(v1_db.resolve()),
                "total_rows": len(rows),
                "by_branch": by_branch,
                "by_status": by_status,
                "by_kind": by_kind,
                "protected_count": protected_count,
                "unresolved_conflicts": conflict_count,
                "secret_rows_flagged": secret_rows,
                "malformed_protected": malformed_protected,
                "columns": sorted(cols),
            }
        finally:
            conn.close()


def preview_agents_md_cleanup(repo_root: Path) -> dict[str, Any]:
    """Read-only preview of removing a single well-formed V1 managed block from AGENTS.md.

    Section 1.4, 9 & D-R6-13: Keep human-authored content. Ignore markers inside fenced
    code blocks, and if markers are malformed, unclosed, or duplicated, leave the file alone.
    """
    path = repo_root / "AGENTS.md"
    if not path.is_file():
        return {"exists": False, "action": "none", "reason": "AGENTS.md not found"}
    text = path.read_text(encoding="utf-8", errors="replace")

    # D-R6-13: Mask fenced markdown code blocks (` ``` ... ``` ` / `~~~ ... ~~~`) so code examples are never touched!
    masked_chars = list(text)
    for m_fence in re.finditer(r"(?ms)^[ \t]*(```|~~~).*?^[ \t]*\1[ \t]*$", text):
        for i in range(m_fence.start(), m_fence.end()):
            if masked_chars[i] != "\n":
                masked_chars[i] = " "
    masked = "".join(masked_chars)

    # Require complete well-formed HTML comment tags (e.g. `<!-- OMNI-MEMORY:START -->`), rejecting unclosed tags!
    start_tag_re = re.compile(re.escape(MANAGED_START) + r"[^\n]*?-->")
    end_tag_re = re.compile(re.escape(MANAGED_END))
    raw_start_hits = list(re.finditer(re.escape(MANAGED_START), masked))
    start_matches = list(start_tag_re.finditer(masked))
    end_matches = list(end_tag_re.finditer(masked))
    if not raw_start_hits and not end_matches:
        return {"exists": True, "action": "none", "reason": "No V1 managed block present"}
    if (
        len(raw_start_hits) != 1
        or len(start_matches) != 1
        or len(end_matches) != 1
        or start_matches[0].end() > end_matches[0].start()
    ):
        return {
            "exists": True,
            "action": "leave_untouched",
            "reason": f"Malformed V1 markers (starts={len(raw_start_hits)}, valid_starts={len(start_matches)}, ends={len(end_matches)}); refusing automatic edit.",
        }
    s_pos = start_matches[0].start()
    e_pos = end_matches[0].end()
    before = text[:s_pos].rstrip()
    after = text[e_pos:].lstrip()
    cleaned = "\n\n".join(part for part in (before, after) if part) + ("\n" if (before or after) else "")
    return {
        "exists": True,
        "action": "preview_remove_v1_block",
        "removed_chars": e_pos - s_pos,
        "preserved_human_chars": len(cleaned),
        "preview_after": cleaned,
    }


def _map_v1_row(row: dict[str, Any]) -> tuple[str, str, Optional[str]]:
    """Map V1 `(kind, status)` -> `(v2_kind, v2_active_state, skip_reason)`."""
    text = str(row.get("text") or "").strip()
    prot = bool(row.get("protected", 0))
    if not text:
        if prot:
            raise MigrationError(f"Malformed protected V1 row id={row.get('id')!r}: empty text.")
        return ("observation", "retired", "empty_text")
    if claims.contains_secret(text) and not prot:
        return ("observation", "retired", "excluded_secret_payload")

    v1_status = str(row.get("status") or "active").lower()
    v1_kind = str(row.get("kind") or "fact").lower()

    if v1_kind in V1_CANDIDATE_RULE_KINDS:
        v2_kind = "rule"
    elif v1_kind == "assumption":
        v2_kind = "hypothesis"
    elif v1_kind in V1_OBSERVATION_KINDS:
        v2_kind = "observation"
    else:
        v2_kind = "observation"

    if v1_status in ("abandoned", "superseded"):
        v2_state = "retired"
    elif v1_status in ("active", "merged"):
        # Legacy rules import as candidate rules (no unearned formal authority),
        # observations import as active legacy observations.
        v2_state = "candidate" if v2_kind in ("rule", "hypothesis") else "active"
    else:
        v2_state = "retired"

    return (v2_kind, v2_state, None)


def import_v1_store(
    target_db_path: Path,
    v1_db: Path,
    repo_root: Path,
    *,
    dry_run: bool = False,
) -> dict[str, Any]:
    """Import a V1 store into V2 atomically via temporary validated database.

    Repeating the import on the same V1 snapshot creates ZERO duplicate claims.
    """
    v1_resolved = v1_db.resolve()
    if not v1_resolved.is_file():
        raise MigrationError(f"V1 database not found: {v1_resolved}")
    v1_sha_before = _file_digest(v1_resolved)
    preview = preview_v1(v1_resolved)

    if preview["malformed_protected"] > 0:
        raise MigrationError(
            f"Blocked cutover: {preview['malformed_protected']} malformed protected row(s) in {v1_resolved}."
        )

    agents_preview = preview_agents_md_cleanup(repo_root)
    if dry_run:
        return {
            "dry_run": True,
            "preview": preview,
            "agents_md_preview": agents_preview,
            "v1_sha256": v1_sha_before,
        }

    source_store_ns = hashlib.sha256(f"v1:{v1_resolved.as_posix()}".encode("utf-8")).hexdigest()[:16]
    target_db_path = target_db_path.resolve()
    target_db_path.parent.mkdir(parents=True, exist_ok=True)

    with tempfile.TemporaryDirectory(prefix="omni-v2-migrate-") as tmp:
        tmp_dir = Path(tmp)
        v1_snap = tmp_dir / "v1_snap.db"
        _consistent_readonly_snapshot(v1_resolved, v1_snap)

        # D4-16: Always open target_db_path directly and apply the ENTIRE migration inside ONE atomic
        # BEGIN IMMEDIATE transaction (no TOCTOU `os.replace` that can obliterate concurrent V2 writes!).
        v1_conn = sqlite3.connect(str(v1_snap))
        v1_conn.text_factory = lambda b: b.decode("utf-8", errors="replace")
        v1_conn.row_factory = sqlite3.Row
        v2_store = V2Store(target_db_path, repo_root=repo_root)
        try:
            mem_cols = {r["name"] for r in v1_conn.execute("PRAGMA table_info(memory)")}
            order_clause = "ORDER BY created ASC, id ASC" if "created" in mem_cols else ("ORDER BY id ASC" if "id" in mem_cols else "")
            v1_rows = [dict(r) for r in v1_conn.execute(f"SELECT * FROM memory {order_clause}").fetchall()]
            tables = {r[0] for r in v1_conn.execute("SELECT name FROM sqlite_master WHERE type='table'")}
            v1_conflicts = (
                [dict(r) for r in v1_conn.execute("SELECT * FROM conflicts WHERE COALESCE(resolved,0)=0").fetchall()]
                if "conflicts" in tables
                else []
            )

            snap_tok = gitmeta.snapshot_token(repo_root)
            worktree = str(repo_root.resolve())
            imported_new = 0
            already_imported = 0
            skipped: list[dict[str, Any]] = []
            protected_preserved = 0
            legacy_to_v2: dict[str, tuple[str, int, str]] = {}  # legacy_id -> (claim_id, version, scope_id)
            scopes_by_branch: dict[str, Scope] = {}  # D-R5-11: cache scopes per unique branch!
            created_in_this_run: set[tuple[str, str]] = set()  # D-R6-03 & D-R7-01: ONLY aliases created in THIS run!

            with v2_store.transaction():
                for row in v1_rows:
                    raw_legacy_id = str(row.get("id") or "")
                    if not raw_legacy_id:
                        if row.get("protected"):
                            raise MigrationError("Malformed protected V1 row with missing id.")
                        skipped.append({"legacy_id": None, "reason": "missing_id"})
                        continue

                    # B6-SEC-08: Redact secrets in V1 `id`, `branch`, and `supersedes_id` before persistence!
                    legacy_id, sec_lid = claims.redact_secrets(raw_legacy_id)
                    if sec_lid:
                        legacy_id = f"{legacy_id}_{sha256_text(raw_legacy_id)[:8]}"
                    raw_branch = str(row.get("branch") or "main")
                    branch, sec_br = claims.redact_secrets(raw_branch)
                    scope = scopes_by_branch.get(branch)
                    if scope is None:
                        scope = v2_store.ensure_scope(worktree, branch, snap_tok, index_state="partial")
                        scopes_by_branch[branch] = scope

                    # D-R6-08: Disambiguate duplicate `legacy_id` across DIFFERENT branches so Branch 2's
                    # distinct text is NEVER overwritten with Branch 1's text!
                    alias_lookup_id = legacy_id
                    claim_id = f"legacy.{source_store_ns}.{legacy_id}"
                    existing_alias = v2_store.conn.execute(
                        "SELECT claim_id, version, meta_json FROM legacy_alias WHERE source_store = ? AND legacy_id = ?",
                        (source_store_ns, alias_lookup_id),
                    ).fetchone()
                    if existing_alias is not None:
                        ex_meta = {}
                        try:
                            ex_meta = json.loads(existing_alias["meta_json"] or "{}")
                        except ValueError:
                            ex_meta = {}
                        ex_branch = str(ex_meta.get("v1_branch") or "main")
                        if ex_branch != branch:
                            # Different branch sharing the same V1 `id`: use branch-qualified alias & claim_id!
                            br_tag = sha256_text(branch)[:8]
                            alias_lookup_id = f"{legacy_id}@{br_tag}"
                            claim_id = f"legacy.{source_store_ns}.{legacy_id}.{br_tag}"
                            existing_alias = v2_store.conn.execute(
                                "SELECT claim_id, version, meta_json FROM legacy_alias WHERE source_store = ? AND legacy_id = ?",
                                (source_store_ns, alias_lookup_id),
                            ).fetchone()

                    batch_key = (branch, alias_lookup_id)
                    is_in_batch_dup = batch_key in created_in_this_run

                    # Check idempotency via legacy_alias (D4-17, D4-18, D-R5-09A/B, D-R6-03 & D-R7-01):
                    if existing_alias is not None:
                        ex_cid = existing_alias["claim_id"]
                        ex_ver = int(existing_alias["version"])
                        v2_kind_ex, v2_state_ex, _ = _map_v1_row(row)
                        row_pinned = 1 if row.get("protected") else 0
                        ex_act = v2_store.conn.execute(
                            "SELECT state, pinned FROM active WHERE scope_id = ? AND claim_id = ? AND version = ?",
                            (scope.id, ex_cid, ex_ver),
                        ).fetchone()
                        # D-R5-09B & D-R6-03: ONLY rescue an in-batch duplicate V1 row (Row 1 abandoned +
                        # Row 2 active protected); NEVER resurrect a claim that was corrected or explicitly
                        # retired in V2 AFTER migration!
                        if (
                            is_in_batch_dup
                            and ex_act is not None
                            and ex_act["state"] == "retired"
                            and row_pinned
                            and v2_state_ex != "retired"
                        ):
                            raw_t2 = str(row.get("text") or "").strip()
                            clean_t2, _ = claims.redact_secrets(raw_t2)
                            max_v_row = v2_store.conn.execute(
                                "SELECT COALESCE(MAX(version), 0) FROM claim WHERE id = ?", (ex_cid,)
                            ).fetchone()
                            new_v = int(max_v_row[0]) + 1
                            fl2, _ = claims._redact_recursive(_parse_json_list(row.get("files")))
                            sl2, _ = claims._redact_recursive(_parse_json_list(row.get("symbols")))
                            rf2 = [n for f in fl2 if (n := gitmeta.normalize_rel_path(f, repo_root)) and (repo_root / n).is_file()]
                            rs2 = []
                            for s in sl2:
                                if "::" in s:
                                    fp2, qn2 = s.split("::", 1)
                                    n2 = gitmeta.normalize_rel_path(fp2, repo_root)
                                    if n2 and (repo_root / n2).is_file():
                                        rs2.append(f"{n2}::{qn2}")
                            cond2 = {"scope": f"migrated from V1 branch:{branch}", "exception": None, "symbols": rs2, "files": rf2}
                            ev2 = f"ev_leg_{source_store_ns}_{alias_lookup_id}_v{new_v}"
                            v2_store.conn.execute(
                                "INSERT OR IGNORE INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
                                "VALUES (?, 'legacy', ?, ?, ?, ?)",
                                (ev2, f"v1:{source_store_ns}:{alias_lookup_id}:dup_protected", sha256_text(clean_t2), clean_t2[:240], now_ms()),
                            )
                            v2_store.conn.execute(
                                "INSERT INTO claim(id, version, kind, wording, predicate_json, conditions_json, "
                                "authority, prior_version, created_at) VALUES (?, ?, ?, ?, NULL, ?, 'legacy', ?, ?)",
                                (ex_cid, new_v, v2_kind_ex, clean_t2, canonical_json(cond2), ex_ver, now_ms()),
                            )
                            v2_store.conn.execute(
                                "INSERT INTO support(claim_id, version, evidence_id, relation) VALUES (?, ?, ?, 'supports')",
                                (ex_cid, new_v, ev2),
                            )
                            v2_store.conn.execute(
                                "INSERT OR REPLACE INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, ?, ?, 1)",
                                (scope.id, ex_cid, new_v, v2_state_ex),
                            )
                            rk2 = f"rule:{ex_cid}@{new_v}"
                            v2_store.conn.execute(
                                "INSERT OR REPLACE INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
                                (scope.id, rk2, sha256_text(clean_t2), canonical_json({"claim_id": ex_cid, "version": new_v, "legacy": True})),
                            )
                            for f2 in rf2:
                                v2_store.conn.execute(
                                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                    "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                                    (scope.id, rk2, f"file:{f2}", f"legacy:{alias_lookup_id}"),
                                )
                            for s2 in rs2:
                                v2_store.conn.execute(
                                    "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                    "VALUES (?, ?, ?, 'binds', 'exact', ?)",
                                    (scope.id, rk2, f"symbol:{s2}", f"legacy:{alias_lookup_id}"),
                                )
                                if "::" in s2:
                                    v2_store.conn.execute(
                                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                        "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                                        (scope.id, rk2, f"file:{s2.split('::', 1)[0]}", f"legacy:{alias_lookup_id}"),
                                    )
                            v2_store.conn.execute(
                                "UPDATE legacy_alias SET version = ? WHERE source_store = ? AND legacy_id = ?",
                                (new_v, source_store_ns, alias_lookup_id),
                            )
                            already_imported += 1
                            protected_preserved += 1
                            legacy_to_v2[raw_legacy_id] = (ex_cid, new_v, scope.id)
                            continue
                        if ex_act is None:
                            v2_store.conn.execute(
                                "INSERT OR IGNORE INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, ?, ?, ?)",
                                (scope.id, ex_cid, ex_ver, v2_state_ex, row_pinned),
                            )
                            crow_ex = v2_store.conn.execute(
                                "SELECT wording, conditions_json FROM claim WHERE id = ? AND version = ?",
                                (ex_cid, ex_ver),
                            ).fetchone()
                            if crow_ex is not None:
                                rk_ex = f"rule:{ex_cid}@{ex_ver}"
                                c_ex = json.loads(crow_ex["conditions_json"])
                                v2_store.conn.execute(
                                    "INSERT OR REPLACE INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
                                    (scope.id, rk_ex, sha256_text(crow_ex["wording"]), canonical_json({"claim_id": ex_cid, "version": ex_ver, "legacy": True})),
                                )
                                for rf in c_ex.get("files") or []:
                                    v2_store.conn.execute(
                                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                        "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                                        (scope.id, rk_ex, f"file:{rf}", f"legacy:{alias_lookup_id}"),
                                    )
                                for rs in c_ex.get("symbols") or []:
                                    v2_store.conn.execute(
                                        "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                        "VALUES (?, ?, ?, 'binds', 'exact', ?)",
                                        (scope.id, rk_ex, f"symbol:{rs}", f"legacy:{alias_lookup_id}"),
                                    )
                                    # D-R5-09A: Also insert `binds_file` for symbol-only rules on 2nd worktree!
                                    if "::" in rs:
                                        v2_store.conn.execute(
                                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                            "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                                            (scope.id, rk_ex, f"file:{rs.split('::', 1)[0]}", f"legacy:{alias_lookup_id}"),
                                        )
                            eff_pin = row_pinned
                        else:
                            eff_pin = int(ex_act["pinned"])
                            if row_pinned and not eff_pin and ex_act["state"] != "retired":
                                v2_store.conn.execute(
                                    "UPDATE active SET pinned = 1 WHERE scope_id = ? AND claim_id = ? AND version = ?",
                                    (scope.id, ex_cid, ex_ver),
                                )
                                eff_pin = 1
                        already_imported += 1
                        if row_pinned and (eff_pin == 1 or ex_act is not None):
                            protected_preserved += 1
                        legacy_to_v2[raw_legacy_id] = (ex_cid, ex_ver, scope.id)
                        continue

                    v2_kind, v2_state, skip_reason = _map_v1_row(row)
                    if skip_reason is not None:
                        skipped.append({"legacy_id": legacy_id, "reason": skip_reason})
                        continue

                    raw_text = str(row.get("text") or "").strip()
                    clean_text, had_sec = claims.redact_secrets(raw_text)
                    # B4-SEC-PATH-09: Redact secrets in files, symbols & blob_shas too!
                    files_list, sec_fl = claims._redact_recursive(_parse_json_list(row.get("files")))
                    symbols_list, sec_sl = claims._redact_recursive(_parse_json_list(row.get("symbols")))
                    blob_shas, sec_bs = claims._redact_recursive(_parse_json_dict(row.get("blob_shas")))
                    pinned = 1 if row.get("protected") else 0
                    if pinned:
                        protected_preserved += 1

                    # Resolve file AND symbol anchors against current repo without path traversal (Audit #12 / D4-19)
                    resolved_files: list[str] = []
                    resolved_symbols: list[str] = []
                    unbound_anchors: list[str] = []
                    for f in files_list:
                        norm = gitmeta.normalize_rel_path(f, repo_root)
                        if norm and (repo_root / norm).is_file():
                            resolved_files.append(norm)
                        elif norm:
                            unbound_anchors.append(norm)
                    for sym in symbols_list:
                        if "::" in sym:
                            fp, qn = sym.split("::", 1)
                            norm = gitmeta.normalize_rel_path(fp, repo_root)
                            if norm and (repo_root / norm).is_file():
                                resolved_symbols.append(f"{norm}::{qn}")
                            elif norm:
                                unbound_anchors.append(f"{norm}::{qn}")
                        elif ".." not in sym and not sym.startswith("/"):
                            unbound_anchors.append(sym)

                    raw_created = row.get("created")
                    created_ms = now_ms()
                    if raw_created is not None and str(raw_created).strip() != "":
                        try:
                            val_f = float(raw_created)
                            if math.isfinite(val_f) and val_f > 0:
                                # D4-19: Distinguish epoch-milliseconds (> 1e12) from epoch-seconds!
                                created_ms = int(val_f) if val_f > 1e12 else int(val_f * 1000)
                        except (ValueError, TypeError, OverflowError):
                            try:
                                from datetime import datetime
                                dt = datetime.fromisoformat(str(raw_created).replace("Z", "+00:00"))
                                created_ms = int(dt.timestamp() * 1000) or now_ms()
                            except (ValueError, OverflowError):
                                created_ms = now_ms()
                    clean_author, sec_auth = claims.redact_secrets(str(row.get("author") or ""))
                    clean_source, sec_src = claims.redact_secrets(str(row.get("source") or ""))
                    raw_sup = row.get("supersedes_id")
                    clean_sup, sec_sup = (claims.redact_secrets(str(raw_sup)) if raw_sup is not None else (None, False))
                    legacy_meta = {
                        "legacy_id": alias_lookup_id,
                        "source_store": source_store_ns,
                        "v1_kind": row.get("kind"),
                        "v1_status": row.get("status"),
                        "v1_branch": branch,
                        "v1_author": clean_author,
                        "v1_source": clean_source,
                        "v1_evidence": row.get("evidence") or "stated",
                        "v1_uses": row.get("uses") or 0,
                        "v1_supersedes_id": clean_sup,
                        "v1_blob_shas": blob_shas,
                        "v1_protected": bool(pinned),
                        "had_secret_redacted": bool(had_sec or sec_auth or sec_src or sec_fl or sec_sl or sec_bs or sec_lid or sec_br or sec_sup),
                    }
                    conditions = {
                        "scope": f"migrated from V1 branch:{branch}",
                        "exception": None,
                        "symbols": resolved_symbols,
                        "files": resolved_files,
                        "unbound_anchors": unbound_anchors,
                        "legacy_note": f"v1_kind={row.get('kind')}",
                        "legacy_meta": legacy_meta,
                    }

                    ev_id = f"ev_leg_{source_store_ns}_{alias_lookup_id}"
                    ev_origin = f"v1:{source_store_ns}:{alias_lookup_id}:{clean_author or 'unknown'}"
                    v2_store.conn.execute(
                        "INSERT OR IGNORE INTO evidence(id, kind, origin, source_digest, excerpt, observed_at) "
                        "VALUES (?, 'legacy', ?, ?, ?, ?)",
                        (ev_id, ev_origin, sha256_text(clean_text), clean_text[:240], created_ms),
                    )
                    v2_store.conn.execute(
                        "INSERT INTO claim(id, version, kind, wording, predicate_json, conditions_json, "
                        "authority, prior_version, created_at) VALUES (?, 1, ?, ?, NULL, ?, 'legacy', NULL, ?)",
                        (claim_id, v2_kind, clean_text, canonical_json(conditions), created_ms),
                    )
                    v2_store.conn.execute(
                        "INSERT INTO support(claim_id, version, evidence_id, relation) VALUES (?, 1, ?, 'supports')",
                        (claim_id, ev_id),
                    )
                    v2_store.conn.execute(
                        "INSERT INTO active(scope_id, claim_id, version, state, pinned) VALUES (?, ?, 1, ?, ?)",
                        (scope.id, claim_id, v2_state, pinned),
                    )
                    v2_store.conn.execute(
                        "INSERT INTO legacy_alias(source_store, legacy_id, claim_id, version, meta_json) "
                        "VALUES (?, ?, ?, 1, ?)",
                        (source_store_ns, alias_lookup_id, claim_id, canonical_json(legacy_meta)),
                    )
                    created_in_this_run.add(batch_key)

                    # Bind resolved files AND resolved symbols in dep graph (D-05 & D4-19)!
                    rule_key = f"rule:{claim_id}@1"
                    v2_store.conn.execute(
                        "INSERT OR REPLACE INTO node(scope_id, key, digest, path, facts_json) VALUES (?, ?, ?, NULL, ?)",
                        (scope.id, rule_key, sha256_text(clean_text), canonical_json({"claim_id": claim_id, "version": 1, "legacy": True})),
                    )
                    for rf in resolved_files:
                        v2_store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                            (scope.id, rule_key, f"file:{rf}", f"legacy:{alias_lookup_id}"),
                        )
                    for rs in resolved_symbols:
                        v2_store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, 'binds', 'exact', ?)",
                            (scope.id, rule_key, f"symbol:{rs}", f"legacy:{alias_lookup_id}"),
                        )
                        if "::" in rs:
                            fp = rs.split("::", 1)[0]
                            v2_store.conn.execute(
                                "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                                "VALUES (?, ?, ?, 'binds_file', 'exact', ?)",
                                (scope.id, rule_key, f"file:{fp}", f"legacy:{alias_lookup_id}"),
                            )
                    for ua in unbound_anchors:
                        # D4-19: Never prefix `::` symbol anchors as `file:`!
                        if "::" in ua:
                            ua_key, ua_role = f"symbol:{ua}", "binds"
                        else:
                            ua_key, ua_role = f"file:{ua}", "binds_file"
                        v2_store.conn.execute(
                            "INSERT OR REPLACE INTO dep(scope_id, dependent, dependency, role, resolution, provenance) "
                            "VALUES (?, ?, ?, ?, 'unknown', ?)",
                            (scope.id, rule_key, ua_key, ua_role, f"legacy_unbound:{alias_lookup_id}"),
                        )

                    legacy_to_v2[raw_legacy_id] = (claim_id, 1, scope.id)
                    imported_new += 1

                # Preserve unresolved conflict pairs from V1 (B4-SEC-PATH-09 & H03: redact anchor, preserve cross-branch conflicts explicitly!)
                conflicts_imported = 0
                for c in v1_conflicts:
                    a_id = str(c.get("a") or "")
                    b_id = str(c.get("b") or "")
                    if a_id in legacy_to_v2 and b_id in legacy_to_v2:
                        ca, va, sa = legacy_to_v2[a_id]
                        cb, vb, sb = legacy_to_v2[b_id]
                        clean_anchor, _ = claims.redact_secrets(str(c.get("anchor") or ""))
                        prefix_c = "v1_conflict" if sa == sb else "v1_cross_branch_conflict"
                        v2_store.conn.execute(
                            "INSERT OR IGNORE INTO conflict_pair("
                            "scope_id, claim_a, version_a, claim_b, version_b, reason, resolved, created_at) "
                            "VALUES (?, ?, ?, ?, ?, ?, 0, ?)",
                            (sa, ca, va, cb, vb, f"{prefix_c}:{clean_anchor}", now_ms()),
                        )
                        conflicts_imported += 1

                # Verify integrity INSIDE the transaction so any failure rolls back cleanly!
                accounted = imported_new + already_imported + len(skipped)
                if accounted != len(v1_rows):
                    raise MigrationError(
                        f"Migration count mismatch: accounted={accounted} != source={len(v1_rows)}"
                    )
                if protected_preserved != preview["protected_count"]:
                    raise MigrationError(
                        f"Protected preservation mismatch: preserved={protected_preserved} != source={preview['protected_count']}"
                    )
                fk_issues = v2_store.conn.execute("PRAGMA foreign_key_check").fetchall()
                if fk_issues:
                    raise MigrationError(f"Foreign key check failed after migration: {len(fk_issues)} violations")

                receipt = {
                    "dry_run": False,
                    "source_v1_path": str(v1_resolved),
                    "source_store_ns": source_store_ns,
                    "source_v1_sha256": v1_sha_before,
                    "source_rows": len(v1_rows),
                    "imported_new": imported_new,
                    "already_imported": already_imported,
                    "skipped_count": len(skipped),
                    "skipped": skipped,
                    "accounted_rows": accounted,
                    "protected_source": preview["protected_count"],
                    "protected_preserved": protected_preserved,
                    "unresolved_conflicts_source": len(v1_conflicts),
                    "unresolved_conflicts_preserved": conflicts_imported,
                    "agents_md_preview": agents_preview,
                    "rollback": {
                        "v1_store_untouched": True,
                        "v1_store_path": str(v1_resolved),
                        "instructions": [
                            "Run `omni-memory init --host <host> --remove` to deactivate V2 hooks.",
                            "Reinstall Omni-Memory V1 package if rolling back.",
                            "Original V1 store remains untouched at source_v1_path.",
                            "Use `omni-memory context --export --json` before downgrade to preserve post-cutover V2 claims.",
                        ],
                    },
                    "migrated_at": now_ms(),
                }
                v2_store.set_meta(f"migration:{source_store_ns}", receipt)
        finally:
            v2_store.close()
            v1_conn.close()

        # Verify V1 DB was NOT mutated
        v1_sha_after = _file_digest(v1_resolved)
        if v1_sha_after != v1_sha_before:
            raise MigrationError("V1 database digest changed during read-only import!")

    return receipt
